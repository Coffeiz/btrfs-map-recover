use anyhow::{bail, Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, path::Path};

use crate::{db::Database, model::BlockRow, selection_orchestration::{build_plan, SelectionCandidate, SelectionMode, SelectionPolicy}};

#[derive(Debug, Serialize)]
struct SourceRecord { source: String, physical_offset: u64, source_file: String, source_line: u64 }
#[derive(Debug, Serialize)]
struct Candidate { candidate_id: String, owner: u64, bytenr: u64, generation: u64, level: u8, nritems: u32, first_key: Option<u64>, record_type: String, root_tree_referenced: bool, source_records: Vec<SourceRecord>, inventory_index: usize }
#[derive(Debug, Serialize)]
struct Manifest { version: u32, artifact_type: &'static str, index_path: String, index_sha256: String, index_schema: &'static str, raw_index_records: usize, duplicate_identity_records: usize, candidate_count: usize, owner_count: usize, identity: &'static str, selection: &'static str, tree_walk: &'static str, fs_map: &'static str }

fn sha256_file(path: &Path) -> Result<String> {
    Ok(hex::encode(Sha256::digest(fs::read(path).with_context(|| format!("read {}", path.display()))?)))
}

pub fn build(index: &Path, output: &Path, force: bool) -> Result<serde_json::Value> {
    if output.exists() && !force && fs::read_dir(output)?.next().is_some() { bail!("inventory output is not empty: {} (use --force)", output.display()); }
    fs::create_dir_all(output)?;
    let rows = Database::open_read_only(index)?.all_indexed_blocks()?;
    let raw_count = rows.len();
    let mut grouped: BTreeMap<(u64,u64,u64,u8), Vec<BlockRow>> = BTreeMap::new();
    for row in rows { grouped.entry((row.owner,row.bytenr,row.generation,row.level)).or_default().push(row); }
    let duplicate_count = raw_count.saturating_sub(grouped.len());
    let candidate_count = grouped.len();
    let mut owners = BTreeMap::<u64, usize>::new();
    let mut out = String::new();
    for (idx, ((owner, bytenr, generation, level), mut records)) in grouped.into_iter().enumerate() {
        records.sort_by_key(|r| (r.source.clone(), r.physical_offset, r.record_type.to_string(), r.source_line));
        let first = &records[0];
        let root_tree_referenced = records.iter().any(|r| r.record_type.to_string() == "PRI");
        let candidate = Candidate { candidate_id: format!("{}:{}:{}:{}", owner, bytenr, generation, level), owner, bytenr, generation, level, nritems: first.nritems, first_key: first.first_key, record_type: first.record_type.to_string(), root_tree_referenced, source_records: records.into_iter().map(|r| SourceRecord { source:r.source, physical_offset:r.physical_offset, source_file:r.source_file, source_line:r.source_line }).collect(), inventory_index: idx };
        *owners.entry(owner).or_default() += 1;
        out.push_str(&serde_json::to_string(&candidate)?); out.push('\n');
    }
    fs::write(output.join("candidate-inventory.jsonl"), out)?;
    let counts = serde_json::to_vec_pretty(&owners)?;
    fs::write(output.join("owner-counts.json"), counts)?;
    let manifest = Manifest { version:1, artifact_type:"candidate-inventory", index_path:index.display().to_string(), index_sha256:sha256_file(index)?, index_schema:"scan-index.schema_version=1", raw_index_records:raw_count, duplicate_identity_records:duplicate_count, candidate_count, owner_count:owners.len(), identity:"(owner, bytenr, generation, level)", selection:"not_run", tree_walk:"not_run", fs_map:"not_run" };
    let value = serde_json::to_value(&manifest)?;
    fs::write(output.join("inventory-manifest.json"), serde_json::to_vec_pretty(&value)?)?;
    let report = format!("# 完整 Candidate Inventory\n\n- 来源索引：`{}`\n- 索引 SHA256：`{}`\n- 索引原始记录（含 level=0）：{}\n- 唯一 candidate：{}\n- 严格 identity 重复记录：{}\n- owner 数量：{}\n- 去重 identity：`(owner, bytenr, generation, level)`\n- Fast 选择：owner 内优先 root-tree-referenced、generation/level；无内部候选时保留 level=0 fallback\n\n本阶段未运行 selection、tree-walk 或 fs-map。\n", index.display(), manifest.index_sha256, raw_count, manifest.candidate_count, duplicate_count, manifest.owner_count);
    fs::write(output.join("inventory-report.md"), report)?;
    Ok(value)
}

/// Convert the frozen inventory into the v5-compatible owner-scoped execution
/// plan. This is prefiltering only; it does not score or select a root.
pub fn write_selection_plan(inventory: &Path, output: &Path, mode: &str, threshold: usize, quota: usize) -> Result<serde_json::Value> {
    let mode = match mode { "fast" => SelectionMode::Fast, "full" => SelectionMode::Full, other => bail!("invalid selection plan mode: {other} (expected fast or full)"), };
    let mut candidates = Vec::new();
    for (line_no, line) in fs::read_to_string(inventory)?.lines().enumerate() {
        if line.trim().is_empty() { continue; }
        let value: serde_json::Value = serde_json::from_str(line).with_context(|| format!("parse inventory line {}", line_no + 1))?;
        let root_tree_referenced = value.get("root_tree_referenced").and_then(|v| v.as_bool()).unwrap_or(false);
        candidates.push(SelectionCandidate {
            owner: value.get("owner").and_then(|v| v.as_u64()).context("inventory candidate missing owner")?,
            bytenr: value.get("bytenr").and_then(|v| v.as_u64()).context("inventory candidate missing bytenr")?,
            generation: value.get("generation").and_then(|v| v.as_u64()).context("inventory candidate missing generation")?,
            level: value.get("level").and_then(|v| v.as_u64()).context("inventory candidate missing level")? as u8,
            root_tree_referenced,
        });
    }
    let plan = build_plan(&candidates, &SelectionPolicy { mode, large_owner_threshold: threshold, large_owner_quota: quota });
    if let Some(parent) = output.parent() { fs::create_dir_all(parent)?; }
    fs::write(output, serde_json::to_vec_pretty(&plan)?)?;
    let available = plan.owners.iter().map(|o| o.available_candidates).sum::<usize>();
    let selected = plan.owners.iter().map(|o| o.selected_candidates.len()).sum::<usize>();
    let report = serde_json::json!({
        "mode": mode,
        "owner_count": plan.owners.len(),
        "available_candidates": available,
        "selected_candidates": selected,
        "policy": plan.policy,
        "input_inventory": inventory,
        "selection": "prefilter_only",
        "scorer": "not_run",
        "tree_walk": "not_run",
        "fs_map": "not_run"
    });
    let report_path = output.with_file_name("selection-plan-report.json");
    fs::write(report_path, serde_json::to_vec_pretty(&report)?)?;
    Ok(report)
}
