//! Unified owner-scoped selection orchestration.
//!
//! This is deliberately a thin coordinator: candidate ranking/prefiltering
//! and owner scoring remain in their existing Rust modules.

use anyhow::{Context, Result};
use serde::Serialize;
use std::{fs, path::{Path, PathBuf}};

#[derive(Debug, Serialize)]
pub struct CandidateSelectionRun {
    pub version: u32,
    pub mode: String,
    pub inventory: PathBuf,
    pub output_dir: PathBuf,
    pub selection_plan: String,
    pub owner_selection: Option<String>,
    pub fs_map_plan: Option<String>,
    pub execution_policy: ExecutionPolicy,
    pub stages: Vec<StageStatus>,
    pub status: String,
}

#[derive(Debug, Serialize, Clone)]
pub struct ExecutionPolicy {
    pub primary: String,
    pub best_available: String,
    pub historical: String,
    pub alternate: String,
}

fn parse_execution_policy(value: &str) -> Result<ExecutionPolicy> {
    let mut policy = ExecutionPolicy {
        primary: "full".into(),
        best_available: "fallback_only".into(),
        historical: "delta_only".into(),
        alternate: "audit_only".into(),
    };
    for item in value.split(',').filter(|s| !s.trim().is_empty()) {
        let (role, action) = item.split_once('=').or_else(|| item.split_once('-'))
            .ok_or_else(|| anyhow::anyhow!("invalid execution policy item: {item}; expected role=action"))?;
        let action = action.trim().to_string();
        match role.trim() {
            "primary" => anyhow::ensure!(action == "full", "primary policy must be full"),
            "best" | "best_available" => anyhow::ensure!(matches!(action.as_str(), "fallback_only" | "full"), "invalid best_available policy: {action}"),
            "historical" => anyhow::ensure!(matches!(action.as_str(), "delta_only" | "deferred" | "full"), "invalid historical policy: {action}"),
            "alternate" => anyhow::ensure!(matches!(action.as_str(), "audit_only" | "deferred" | "full"), "invalid alternate policy: {action}"),
            _ => anyhow::bail!("unknown execution policy role: {role}"),
        }
        match role.trim() {
            "primary" => policy.primary = action,
            "best" | "best_available" => policy.best_available = action,
            "historical" => policy.historical = action,
            "alternate" => policy.alternate = action,
            _ => unreachable!(),
        }
    }
    Ok(policy)
}

fn identity_fields(candidate: &serde_json::Value) -> (serde_json::Value, serde_json::Value, serde_json::Value) {
    let id = candidate.get("candidate_id").cloned().unwrap_or(serde_json::Value::Null);
    let mut generation = candidate.get("generation").cloned().unwrap_or(serde_json::Value::Null);
    let mut level = candidate.get("level").cloned().unwrap_or(serde_json::Value::Null);
    if let Some(s) = id.as_str() {
        if let Some(gen) = s.split("-gen-").nth(1).and_then(|x| x.split("-level-").next()).and_then(|x| x.parse::<u64>().ok()) {
            if generation.is_null() { generation = serde_json::json!(gen); }
        }
        if let Some(lvl) = s.split("-level-").nth(1).and_then(|x| x.parse::<u8>().ok()) {
            if level.is_null() { level = serde_json::json!(lvl); }
        }
    }
    (id, generation, level)
}

#[derive(Debug, Serialize)]
pub struct StageStatus {
    pub name: String,
    pub status: String,
    pub output: String,
    pub note: String,
}

pub fn run(
    inventory: &Path,
    fs_map_dir: Option<&Path>,
    output_dir: &Path,
    mode: &str,
    threshold: usize,
    quota: usize,
    execution_policy: &str,
) -> Result<CandidateSelectionRun> {
    anyhow::ensure!(matches!(mode, "fast" | "full" | "historical" | "audit"),
        "invalid mode: {mode} (expected fast, full, historical, or audit)");
    fs::create_dir_all(output_dir)?;
    let execution_policy = parse_execution_policy(execution_policy)
        .context("parse candidate execution policy")?;

    let plan_mode = if mode == "historical" { "full" } else if mode == "audit" { "fast" } else { mode };
    let plan_path = output_dir.join("selection-plan.json");
    crate::inventory::write_selection_plan(inventory, &plan_path, plan_mode, threshold, quota)
        .context("build selection plan")?;

    let mut stages = vec![StageStatus {
        name: "selection-plan".into(), status: "success".into(),
        output: plan_path.display().to_string(),
        note: "复用现有 Rust owner 分组、root_tree_referenced 优先和稳定排序；未运行恢复".into(),
    }];
    let owner_selection = if let Some(dir) = fs_map_dir {
        if dir.exists() {
            let output = output_dir.join("owner-selection.json");
            let audit = output_dir.join("owner-selection-report.md");
            crate::owner_selection::run(dir, &output, &audit).context("run owner-scoped scorer")?;
            let value: serde_json::Value = serde_json::from_slice(&fs::read(&output)?)?;
            let mut fs_map_candidates = Vec::new();
            let mut deferred_candidates = Vec::new();
            for owner in value.get("owners").and_then(|v| v.as_array()).into_iter().flatten() {
                let owner_id = owner.get("owner").and_then(|v| v.as_u64());
                for role in ["primary", "companion", "best_available"] {
                    if let (Some(owner_id), Some(candidate)) = (owner_id, owner.get(role).filter(|v| !v.is_null())) {
                        let fallback_required = owner.get("fallback_required").and_then(|v| v.as_bool()).unwrap_or(false);
                        let action = if role == "primary" { &execution_policy.primary } else if role == "companion" && fallback_required { &execution_policy.primary } else if role == "companion" { &execution_policy.historical } else { &execution_policy.best_available };
                        let selected = role == "primary" || (role == "best_available" && owner.get("primary").map(|v| v.is_null()).unwrap_or(true)) || (role == "companion" && fallback_required);
                        let (candidate_id, generation, level) = identity_fields(candidate);
                        let entry = serde_json::json!({
                            "owner": owner_id, "role": role, "execution": action, "selected": selected,
                            "candidate_id": candidate_id,
                            "root_bytenr": candidate.get("root"),
                            "generation": generation,
                            "level": level,
                            "candidate": candidate
                        });
                        if selected { fs_map_candidates.push(entry); } else { deferred_candidates.push(entry); }
                    }
                }
                for role in ["historical", "alternate"] {
                    if let (Some(owner_id), Some(items)) = (owner_id, owner.get(role).and_then(|v| v.as_array())) {
                        let action = if role == "historical" { &execution_policy.historical } else { &execution_policy.alternate };
                        for candidate in items {
                            let (candidate_id, generation, level) = identity_fields(candidate);
                            deferred_candidates.push(serde_json::json!({
                                "owner": owner_id, "role": role, "execution": action, "selected": false,
                                "candidate_id": candidate_id,
                                "root_bytenr": candidate.get("root"),
                                "generation": generation,
                                "level": level,
                                "candidate": candidate
                            }));
                        }
                    }
                }
            }
            let fs_map_plan = output_dir.join("fs-map-selection.json");
            let deferred_path = output_dir.join("deferred-role-plan.json");
            fs::write(&deferred_path, serde_json::to_vec_pretty(&serde_json::json!({
                "version": 1,
                "execution_policy": execution_policy,
                "candidates": deferred_candidates
            }))?)?;
            fs::write(&fs_map_plan, serde_json::to_vec_pretty(&serde_json::json!({
                "version": 1,
                "selection": "explicit-owner-roles-only",
                "execution_policy": execution_policy,
                "candidates": fs_map_candidates,
                "deferred_roles": deferred_path.display().to_string(),
                "unresolved_owners": value.get("owners").and_then(|v| v.as_array()).map(|xs| xs.iter().filter_map(|x| x.get("owner").and_then(|v| v.as_u64()).filter(|_| x.get("primary").map(|v| v.is_null()).unwrap_or(true))).collect::<Vec<_>>()).unwrap_or_default(),
                "tree_walk": "not_run",
                "fs_map": "not_run"
            }))?)?;
            stages.push(StageStatus {
                name: "owner-selection".into(), status: "success".into(),
                output: output.display().to_string(),
                note: "复用现有 CandidateMetrics/scorer；未重新评分、未运行 tree-walk/fs-map".into(),
            });
            stages.push(StageStatus {
                name: "fs-map-selection".into(), status: "success".into(),
                output: fs_map_plan.display().to_string(),
                note: "仅登记 scorer 已确定的 owner role；未决 owner 不生成空 fs-map".into(),
            });
            Some(output.display().to_string())
        } else {
            stages.push(StageStatus { name: "owner-selection".into(), status: "pending".into(), output: String::new(), note: "fs-map 目录不存在，未伪造 owner 角色结果".into() });
            None
        }
    } else {
        stages.push(StageStatus { name: "owner-selection".into(), status: "pending".into(), output: String::new(), note: "未提供 --fs-map-dir；仅生成 candidate plan".into() });
        None
    };

    let status = if owner_selection.is_some() { "success" } else { "plan_only" };
    let run = CandidateSelectionRun {
        version: 1, mode: mode.into(), inventory: inventory.to_path_buf(),
        output_dir: output_dir.to_path_buf(), selection_plan: plan_path.display().to_string(),
        owner_selection: owner_selection.clone(), fs_map_plan: owner_selection.as_ref().map(|_| output_dir.join("fs-map-selection.json").display().to_string()), stages, status: status.into(),
        execution_policy,
    };
    fs::write(output_dir.join("selection-manifest.json"), serde_json::to_vec_pretty(&run)?)?;
    let mut report = String::from("# 统一候选选择编排报告\n\n");
    report.push_str("本工具只编排既有 Rust 选择模块，不复制评分算法，也不运行 tree-walk/fs-map。\n\n");
    report.push_str(&format!("- 模式：{}\n- 状态：{}\n- inventory：`{}`\n\n", run.mode, run.status, run.inventory.display()));
    for stage in &run.stages { report.push_str(&format!("- **{}**：{} — {}\n", stage.name, stage.status, stage.note)); }
    fs::write(output_dir.join("selection-report.md"), report)?;
    Ok(run)
}
