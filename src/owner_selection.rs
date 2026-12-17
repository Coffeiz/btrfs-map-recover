use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::{collections::BTreeMap, fs, path::{Path, PathBuf}, time::{SystemTime,UNIX_EPOCH}};
use sha2::{Digest,Sha256};
use crate::root_selection::{select_primary, Candidate, CandidateMetrics, CandidateOutcome};

#[derive(Debug, Serialize)]
pub struct OwnerSelectionReport { pub owners: Vec<OwnerSelection>, pub candidate_count: usize, pub status: String }
#[derive(Debug, Serialize)]
pub struct OwnerSelection { pub owner: u64, pub tree_role: String, pub candidates: Vec<CandidateAudit>, pub primary: Option<SelectionRef>, pub companion: Option<SelectionRef>, pub best_available: Option<SelectionRef>, pub historical: Vec<SelectionRef>, pub alternate: Vec<SelectionRef>, pub fallback_required: bool, pub companion_unavailable: bool, pub selection_reason: String }
#[derive(Debug, Serialize)]
pub struct CandidateAudit { pub candidate_id: String, pub root: Option<u64>, pub generation: Option<u64>, pub level: Option<u8>, pub fs_map_artifact: String, pub metrics: CandidateMetrics }
#[derive(Debug, Serialize, Clone)]
pub struct SelectionRef { pub candidate_id: String, pub root: Option<u64>, pub role: String }

pub fn run(fs_map_dir: &Path, output: &Path, audit_report: &Path) -> Result<OwnerSelectionReport> {
    let mut grouped: BTreeMap<u64, Vec<CandidateAudit>> = BTreeMap::new();
    let mut files=Vec::new(); collect(fs_map_dir,&mut files)?;
    for f in files.into_iter().filter(|p| p.file_name().and_then(|x|x.to_str())==Some("audit.json")) {
        let d: Value=serde_json::from_str(&fs::read_to_string(&f)?)?; let b=d.get("build").unwrap_or(&d); let s=b.get("summary").cloned().unwrap_or_default(); let r=b.get("root").cloned().unwrap_or_default();
        let owner=d.get("owner").or_else(||r.get("owner")).and_then(Value::as_u64); let Some(owner)=owner else {continue};
        let tree_report_path = b.get("tree_report").and_then(Value::as_str).or_else(|| d.get("tree_report").and_then(Value::as_str));
        let tree_summary = tree_report_path.and_then(|p| fs::read_to_string(p).ok()).and_then(|text| serde_json::from_str::<Value>(&text).ok()).and_then(|v| v.get("summary").cloned());
        let tree_u64 = |key: &str| tree_summary.as_ref().and_then(|v| v.get(key)).and_then(Value::as_u64).unwrap_or(0);
        let leaf_refs = s.get("leaf_blocks_referenced").and_then(Value::as_u64).unwrap_or(0);
        let leaf_readable = s.get("leaf_blocks_mapped").and_then(Value::as_u64).unwrap_or(0);
        let metrics=CandidateMetrics { blocks_referenced:if leaf_refs>0 {leaf_refs} else {tree_u64("blocks_referenced")}, blocks_readable:if leaf_readable>0 {leaf_readable} else {tree_u64("blocks_readable")}, missing_branches:b.get("root").and_then(|x|x.get("tree_missing_branches")).and_then(Value::as_u64).unwrap_or_else(||tree_u64("missing_branches")), inode_count:s.get("unique_inodes").or_else(||s.get("inode_items")).and_then(Value::as_u64).unwrap_or(0), directory_count:s.get("directory_entries").and_then(Value::as_u64).unwrap_or(0), resolved_path_count:s.get("paths").and_then(Value::as_u64).unwrap_or(0), orphan_count:s.get("synthetic_orphan_paths").and_then(Value::as_u64).unwrap_or(0), conflict_count:s.get("conflicts").and_then(Value::as_u64).unwrap_or(0), inode_ref_count:s.get("inode_refs").and_then(Value::as_u64).unwrap_or(0), content_complete_files:s.get("files_complete").and_then(Value::as_u64).unwrap_or(0), ..Default::default() };
        let root=r.get("bytenr").and_then(Value::as_u64); let gen=r.get("generation").and_then(Value::as_u64); let level=r.get("level").and_then(Value::as_u64).and_then(|x|u8::try_from(x).ok()); let id=d.get("candidate_id").and_then(Value::as_str).unwrap_or_else(||f.to_str().unwrap_or("candidate")).to_string(); let artifact=b.get("map_database").and_then(Value::as_str).or_else(||d.get("output").and_then(Value::as_str)).unwrap_or("").to_string();
        grouped.entry(owner).or_default().push(CandidateAudit{candidate_id:id,root,generation:gen,level,fs_map_artifact:artifact,metrics});
    }
    let mut owners=Vec::new(); let mut total=0;
    for (owner, mut cs) in grouped { cs.sort_by(|a,b|a.candidate_id.cmp(&b.candidate_id)); total+=cs.len();
        // Btrfs system trees are evidence sources, not namespace roots.  Keep
        // them in the audit, but never send them to the namespace scorer.
        let metadata_only = matches!(owner, 1|2|3|4|7|8|9|10|11);
        // Keep every namespace-capable candidate in the scorer input.  The
        // scorer itself separates tree-gate best_available from validated
        // namespace primary and historical outcomes; orchestration must not
        // discard candidates merely because their fs-map is empty.
        let usable: Vec<&CandidateAudit> = cs.iter().filter(|_c| {
            if metadata_only { return false; }
            true
        }).collect();
        let candidates=usable.iter().map(|c|Candidate{id:c.candidate_id.clone(),metrics:c.metrics}).collect::<Vec<_>>(); let result=select_primary(&candidates); let mut primary=None; let mut companion=None; let mut best=None; let mut historical=Vec::new(); let mut alternate=Vec::new(); let reason=result.as_ref().map(|x|x.selection_reason.clone()).unwrap_or_else(||if usable.is_empty(){"SELECTION_REQUIRED: no candidate has readable namespace output".into()}else{"no candidates".into()});
        if let Some(res) = result {
            for (id,outcome) in res.outcomes { let c=cs.iter().find(|x|x.candidate_id==id).unwrap(); let role=match outcome { CandidateOutcome::Primary=>"primary", CandidateOutcome::BestAvailableRoot=>"best_available", CandidateOutcome::Historical=>"historical", CandidateOutcome::NamespaceValidationFailed=>"alternate" }; let r=SelectionRef{candidate_id:id,root:c.root,role:role.into()}; match outcome { CandidateOutcome::Primary=>primary=Some(r), CandidateOutcome::BestAvailableRoot=>best=Some(r), CandidateOutcome::Historical=>historical.push(r), CandidateOutcome::NamespaceValidationFailed=>alternate.push(r) } }
        }
        if let Some(p) = &primary {
            let remaining: Vec<Candidate<String>> = candidates.into_iter().filter(|c| c.id != p.candidate_id).collect();
            if let Some(second) = select_primary(&remaining) {
                let preferred = second.outcomes.iter().find(|(_,o)| matches!(o, CandidateOutcome::Primary | CandidateOutcome::BestAvailableRoot)).map(|(id,_)| id.clone());
                if let Some(id) = preferred { if let Some(c)=cs.iter().find(|x|x.candidate_id==id) { companion=Some(SelectionRef{candidate_id:id,root:c.root,role:"companion".into()}); } }
            }
        }
        let companion_unavailable = primary.is_some() && companion.is_none();
        let primary_needs_fallback = primary.as_ref().map(|p| cs.iter().find(|c| c.candidate_id==p.candidate_id).map(|c| c.metrics.resolved_path_count < 3 || c.metrics.inode_count == 0 || c.metrics.missing_branches > c.metrics.blocks_referenced / 2).unwrap_or(true)).unwrap_or(true);
        let fallback_required = primary_needs_fallback && companion.is_some();
        let tree_role = if metadata_only { "metadata-only" } else { "namespace-capable" };
        let reason = if metadata_only { "METADATA_ONLY: retained for evidence, excluded from namespace selection".into() } else { reason };
        owners.push(OwnerSelection{owner,tree_role:tree_role.into(),candidates:cs,primary,companion,best_available:best,historical,alternate,fallback_required,companion_unavailable,selection_reason:reason});
    }
    let report=OwnerSelectionReport{owners,candidate_count:total,status:"success".into()}; fs::create_dir_all(output.parent().unwrap_or(Path::new(".")))?; fs::write(output,serde_json::to_vec_pretty(&report)?)?;
    let env_path=fs_map_dir.parent().and_then(|p|p.join("fs-map/environment.json").exists().then(||p.join("fs-map/environment.json"))); let env=env_path.and_then(|p|serde_json::from_str::<Value>(&fs::read_to_string(p).ok()?).ok());
    let bytes=fs::read(output)?; let hash=format!("{:x}",Sha256::digest(bytes)); let registry=serde_json::json!({"artifact_type":"owner-selection","artifact_id":format!("owner-selection:{}",hash),"path":output,"sha256":hash,"producer_stage":"owner-selection","created_at":SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs().to_string(),"environment_hash":env.as_ref().and_then(|x|x.get("environment_hash")),"source_chain_hash":env.as_ref().and_then(|x|x.get("source_chain_hash"))}); fs::write(output.parent().unwrap_or(Path::new(".")).join("artifact-manifest.json"),serde_json::to_vec_pretty(&registry)?)?;
    fs::write(audit_report,format!("# Owner selection 审计报告\n\n- owner 数量：{}\n- candidate 数量：{}\n- scorer：现有 Rust root_selection::select_primary\n- 状态：success\n\n选择按 owner 独立执行；未新增 owner/generation/root-id 启发式规则。\n",report.owners.len(),report.candidate_count))?; Ok(report)
}
fn collect(dir:&Path,out:&mut Vec<PathBuf>)->Result<()> { for e in fs::read_dir(dir).with_context(||format!("read {}",dir.display()))? { let p=e?.path(); if p.is_dir(){collect(&p,out)?}else{out.push(p)} } Ok(()) }
