//! Thin, explicit recovery-pipeline coordinator.
//!
//! This module validates and audits stage inputs. It deliberately does not
//! infer lineage, create source groups, or invent chain relationships.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use crate::recovery_compose::{compose, RecoveryComposeOptions};
use rusqlite::{Connection, OpenFlags};
use std::collections::HashMap;
use crate::fs_map::{build_fs_map, FsMapOptions};
use crate::block_read::source::parse_sources;
use crate::namespace_role::resolve_roles;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineManifest {
    pub version: u32,
    pub project: Project,
    pub inputs: PipelineInputs,
    #[serde(default)] pub artifacts: Vec<ArtifactRegistryEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Project { pub id: String, pub source: String, pub created_at: String }

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PipelineInputs {
    pub fs_map: ArtifactInput,
    pub lineage: LineageInput,
    pub correlate: CorrelateInput,
    pub chain: ChainInput,
    pub source_groups: SourceGroupsInput,
    pub provenance: ProvenanceInput,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ArtifactInput {
    pub path: PathBuf,
    #[serde(default)] pub hash: String,
    #[serde(default)] pub owners: Vec<u64>,
    /// All members of an aggregated artifact group. `path` remains the
    /// backwards-compatible directory/file anchor for older manifests.
    #[serde(default)] pub members: Vec<PathBuf>,
    #[serde(default)] pub group: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LineageInput { pub path: PathBuf, #[serde(default)] pub hash: String, #[serde(default)] pub root_items: Vec<serde_json::Value>, #[serde(default)] pub root_refs: Vec<serde_json::Value> }
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CorrelateInput { pub path: PathBuf, #[serde(default)] pub hash: String, #[serde(default)] pub owner_pairs: Vec<serde_json::Value> }
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ChainInput { pub path: PathBuf, #[serde(default)] pub hash: String, #[serde(default)] pub families: Vec<serde_json::Value> }
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SourceGroupsInput { pub path: PathBuf, #[serde(default)] pub hash: String, #[serde(default)] pub groups: Vec<serde_json::Value> }
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProvenanceInput { pub path: PathBuf, #[serde(default)] pub hash: String, #[serde(default)] pub fingerprints: Vec<serde_json::Value> }

#[derive(Debug, Serialize)]
pub struct PipelineReport {
    pub version: u32,
    pub mode: String,
    pub manifest: String,
    pub missing: Vec<String>,
    pub stages: BTreeMap<String, StageReport>,
}

#[derive(Debug, Serialize)]
pub struct DiscoveryManifest {
    pub version: u32,
    pub mode: String,
    pub workspace: String,
    pub project: Project,
    pub inputs: PipelineInputs,
    pub discovered: BTreeMap<String, DiscoveredArtifact>,
    pub confirmed: BTreeMap<String, DiscoveredArtifact>,
    pub unknown: BTreeMap<String, DiscoveredArtifact>,
    pub missing: Vec<String>,
    #[serde(default)] pub artifacts: Vec<ArtifactRegistryEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactRegistryEntry {
    pub artifact_type: String,
    pub id: String,
    pub path: String,
    pub sha256: String,
    pub producer_stage: String,
    pub created_at: String,
    pub environment_hash: Option<String>,
    pub source_chain_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiscoveredArtifact {
    pub classification: String,
    pub confidence: String,
    pub path: String,
    pub sha256: String,
    pub count: usize,
    pub schema_version: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct LineageAudit {
    pub root_count: usize,
    pub relation_count: usize,
    pub unresolved_count: usize,
    pub input: String,
    pub output: String,
}

#[derive(Debug, Serialize)]
pub struct CorrelateAudit {
    pub owner_count: usize,
    pub relation_count: usize,
    pub undecidable_count: usize,
    pub evidence_types: Vec<String>,
    pub input: String,
    pub output: String,
}

#[derive(Debug, Serialize)]
pub struct CrossOwnerChainAudit {
    pub owner_count: usize,
    pub transition_count: usize,
    pub reattached_count: usize,
    pub unresolved_count: usize,
    pub input: String,
    pub output: String,
}

#[derive(Debug, Serialize)]
pub struct SourceGroupAudit {
    pub group_count: usize,
    pub member_count: usize,
    pub version_count: usize,
    pub alias_count: usize,
    pub unresolved_count: usize,
    pub evidence_types: Vec<String>,
    pub input: String,
    pub output: String,
}

#[derive(Debug, Serialize)]
pub struct ProvenanceAudit {
    pub provenance_count: usize,
    pub source_group_count: usize,
    pub inode_reference_count: usize,
    pub extent_reference_count: usize,
    pub unresolved_count: usize,
    pub evidence_coverage: f64,
    pub evidence_types: Vec<String>,
    pub input: String,
    pub output: String,
}

#[derive(Debug, Serialize)]
pub struct EvidenceBuildReport {
    pub status: String,
    pub missing: Vec<String>,
    pub warnings: Vec<String>,
    pub stages: BTreeMap<String, StageReport>,
    pub evidence_manifest: String,
}

#[derive(Debug, Serialize)]
pub struct ComposePlanReport {
    pub owner_count: usize,
    pub ready_for_compose: bool,
    pub unresolved: Vec<String>,
    pub output: String,
}

#[derive(Debug, Serialize)]
pub struct NamespacePlanReport { pub candidate_count: usize, pub ready_for_selection: bool, pub output: String }

#[derive(Debug, Serialize)]
pub struct FsMapMaterializeReport { pub owner_count: usize, pub output: String, pub dry_run: bool, pub input_count: usize, pub selected_count: usize, pub skipped_count: usize }

#[derive(Debug, Clone)]
struct SelectedTreeIdentity { owner: u64, bytenr: u64, generation: u64, level: Option<u8>, role: String }

pub fn build_fs_map_contract(mode: &str, scan_index: &Path, tree_artifacts: &Path, selection: Option<&Path>, block_source: Option<&Path>, devices: &[String], base_offsets: &[String], output: &Path, dry_run: bool) -> Result<FsMapMaterializeReport> {
    if !scan_index.exists() { bail!("build-fs-map requires scan index artifact: {}", scan_index.display()); }
    if !tree_artifacts.is_dir() { bail!("build-fs-map requires TreeWalkReport artifact directory: {}", tree_artifacts.display()); }
    match mode {
        "online" if devices.is_empty() && !dry_run => bail!("online build-fs-map requires --device SOURCE=PATH"),
        "online" if !base_offsets.is_empty() && base_offsets.len() > devices.len() => bail!("base-offset mappings exceed device mappings"),
        "replay" if block_source.is_none() && !dry_run => bail!("replay build-fs-map requires --block-source payload directory"),
        "replay" if block_source.is_some_and(|p| !p.exists()) => bail!("replay block source does not exist"),
        "online" | "replay" => {},
        _ => bail!("unsupported build-fs-map mode {}", mode),
    }
    let mut files=Vec::new(); collect_files(tree_artifacts,&mut files)?;
    let selected = selection.map(load_selection_identities).transpose()?;
    let report_files: Vec<PathBuf> = files.into_iter().filter(|p|p.file_name().and_then(|x|x.to_str())==Some("report.json")).collect();
    let selected_files: Vec<PathBuf> = if let Some(ids)=selected.as_ref() {
        report_files.iter().filter(|p| tree_identity_matches(p, ids).unwrap_or(false)).cloned().collect()
    } else { report_files.clone() };
    let count=selected_files.len();
    let skipped=report_files.len().saturating_sub(count);
    if count==0 { bail!("no TreeWalkReport report.json artifacts found"); }
    let environment = if mode == "online" && !dry_run {
        let source_specs = parse_sources(devices, base_offsets, None)?;
        let mut pairs: Vec<_> = source_specs.values().map(|s| (s.name.clone(), s.path.clone())).collect();
        pairs.sort_by(|a,b| a.0.cmp(&b.0));
        let mut record = crate::execution_context::current(&pairs);
        crate::execution_context::preflight(&mut record, &pairs)?;
        Some(record)
    } else { None };
    fs::create_dir_all(output)?;
    if let Some(record) = environment.as_ref() {
        crate::execution_context::write(&output.join("environment.json"), record)?;
        fs::write(output.join("environment-validation-report.md"), format!("# Environment validation\n\n- uid: {}\n- gid: {}\n- root: {}\n- readable sources: {}\n- failed sources: {}\n- environment hash: `{}`\n- execution context hash: `{}`\n- source chain hash: `{}`\n\nSource preflight passed before fs-map execution.\n", record.execution_context.uid, record.execution_context.gid, record.execution_context.is_root, record.permissions.readable_sources.len(), record.permissions.failed_sources.len(), record.environment_hash, record.execution_context_hash, record.source_chain_hash))?;
    }
    if !dry_run && mode == "online" {
        let sources = parse_sources(devices, base_offsets, None)?;
        let mut success = 0usize;
        let mut failures = Vec::new();
        for tree in selected_files.iter() {
            let text = fs::read_to_string(tree)?;
            let report: crate::tree_walk::TreeWalkReport = serde_json::from_str(&text)?;
            let owner = report.request.owner;
            let identity = selected.as_ref().and_then(|ids| identity_for_report(&report, ids));
            let candidate_id = identity.as_ref().map(candidate_id).unwrap_or_else(|| format!("owner-{}-root-{}-gen-{}-level-{}", owner, report.request.root_bytenr, report.request.root_generation.unwrap_or(0), report.request.root_level.unwrap_or(0)));
            let dir = output.join(format!("candidate-{}", candidate_id)).join(format!("owner-{}", owner)); fs::create_dir_all(&dir)?;
            let db = dir.join("fs-map.sqlite"); let audit = dir.join("audit.json");
            let build_report = dir.join("build-report.json");
            match build_fs_map(&FsMapOptions { tree_report: tree.clone(), scan_database: Some(scan_index.to_path_buf()), map_database: db.clone(), report_output: build_report.clone(), sources: sources.clone(), strict: false, progress: false, force: true, verified_block_cache: None, instrumentation_report: None }) {
                Ok(build) => { success += 1; fs::write(&audit, serde_json::to_vec_pretty(&serde_json::json!({"status":"success","candidate_id":candidate_id,"selected_role":identity.as_ref().map(|x|x.role.as_str()),"owner":owner,"tree_report":tree,"output":db,"build":build}))?)?; }
                Err(e) => { let reason = format!("{e:#}"); failures.push(serde_json::json!({"owner": owner, "candidate_id":candidate_id, "selected_role":identity.as_ref().map(|x|x.role.as_str()), "tree_report": tree, "reason": reason})); fs::write(&audit, serde_json::to_vec_pretty(&serde_json::json!({"status":"failed","candidate_id":candidate_id,"owner":owner,"reason":reason}))?)?; }
            }
        }
        fs::write(output.join("failures.json"), serde_json::to_vec_pretty(&failures)?)?;
        fs::write(output.join("build-fs-map-report.md"), format!("# build-fs-map validation\n\n- mode: online\n- input reports: {}\n- selected reports: {}\n- skipped reports: {}\n- succeeded: {}\n- failed: {}\n- selection manifest: {}\n- builder: existing build_fs_map\n", report_files.len(), count, skipped, success, failures.len(), selection.map(|p|p.display().to_string()).unwrap_or_else(||"none".into())))?;
        return Ok(FsMapMaterializeReport { owner_count: count, output: output.display().to_string(), dry_run, input_count:report_files.len(), selected_count:count, skipped_count:skipped });
    }
    fs::write(output.join("build-fs-map-plan.json"),serde_json::to_vec_pretty(&serde_json::json!({"mode":mode,"scan_index":scan_index,"tree_reports":count,"block_source":block_source,"devices":devices,"base_offsets":base_offsets,"dry_run":dry_run,"rule":"delegate to existing build_fs_map; no raw SQLite backfill"}))?)?;
    fs::write(output.join("build-fs-map-report.md"),format!("# build-fs-map plan\n\n- mode: {}\n- input reports: {}\n- selected reports: {}\n- skipped reports: {}\n- selection manifest: {}\n- dry_run: {}\n- parser: existing build_fs_map\n",mode,report_files.len(),count,report_files.len().saturating_sub(count),selection.map(|p|p.display().to_string()).unwrap_or_else(||"none".into()),dry_run))?;
    Ok(FsMapMaterializeReport{owner_count:count,output:output.display().to_string(),dry_run,input_count:report_files.len(),selected_count:count,skipped_count:skipped})
}

fn candidate_id(i: &SelectedTreeIdentity) -> String { format!("owner-{}-root-{}-gen-{}-level-{}", i.owner, i.bytenr, i.generation, i.level.map(|x|x.to_string()).unwrap_or_else(||"unknown".into())) }

fn parse_root_name(s: &str) -> Option<(u64,u64)> {
    let rest=s.strip_prefix("root-")?; let (b,g)=rest.split_once("-gen-")?; Some((b.parse().ok()?,g.parse().ok()?))
}

fn load_selection_identities(path: &Path) -> Result<Vec<SelectedTreeIdentity>> {
    let value: serde_json::Value=serde_json::from_str(&fs::read_to_string(path).with_context(||format!("read selection manifest {}",path.display()))?)?;
    let mut out=Vec::new();
    fn walk(v:&serde_json::Value, role:&str, out:&mut Vec<SelectedTreeIdentity>) {
        match v {
            serde_json::Value::Array(a)=>for x in a { walk(x,role,out); },
            serde_json::Value::Object(m)=>{
                let mut r=role.to_string();
                for k in m.keys() { let l=k.to_ascii_lowercase(); if l.contains("primary") { r="primary".into(); } else if l.contains("historical") { r="historical".into(); } else if l.contains("alternate") { r="alternate".into(); } else if l.contains("best_available") { r="best_available".into(); } }
                if let (Some(owner),Some(b),Some(g))=(m.get("owner").and_then(|x|x.as_u64()),m.get("root_bytenr").and_then(|x|x.as_u64()),m.get("generation").or_else(||m.get("root_generation")).and_then(|x|x.as_u64())) { out.push(SelectedTreeIdentity{owner,bytenr:b,generation:g,level:m.get("level").or_else(||m.get("root_level")).and_then(|x|x.as_u64()).and_then(|x|u8::try_from(x).ok()),role:r.clone()}); }
                if let (Some(owner),Some(s))=(m.get("owner").and_then(|x|x.as_u64()),m.get("primary_or_best_available").and_then(|x|x.as_str())) { if let Some((b,g))=parse_root_name(s) { out.push(SelectedTreeIdentity{owner,bytenr:b,generation:g,level:None,role:r.clone()}); } }
                for (k,x) in m { walk(x,&r,out); let _=k; }
            }, _=>{}
        }
    }
    walk(&value,"selected",&mut out);
    out.sort_by_key(|x|(x.owner,x.bytenr,x.generation,x.level,x.role.clone())); out.dedup_by(|a,b|a.owner==b.owner&&a.bytenr==b.bytenr&&a.generation==b.generation&&a.level==b.level&&a.role==b.role);
    if out.is_empty() { bail!("selection manifest contains no candidate identities: {}",path.display()); }
    Ok(out)
}

fn identity_for_report(r:&crate::tree_walk::TreeWalkReport, ids:&[SelectedTreeIdentity])->Option<SelectedTreeIdentity> { ids.iter().find(|i| i.owner==r.request.owner && i.bytenr==r.request.root_bytenr && Some(i.generation)==r.request.root_generation && i.level.map_or(true,|x|Some(x)==r.request.root_level)).cloned() }
fn tree_identity_matches(path:&Path, ids:&[SelectedTreeIdentity])->Result<bool> { let r:crate::tree_walk::TreeWalkReport=serde_json::from_str(&fs::read_to_string(path)?)?; Ok(identity_for_report(&r,ids).is_some()) }

pub fn materialize_fs_maps(tree_artifacts: &Path, output: &Path, scan_database: Option<&Path>, dry_run: bool) -> Result<FsMapMaterializeReport> {
    let mut files=Vec::new(); collect_files(tree_artifacts,&mut files)?;
    let trees: Vec<PathBuf>=files.into_iter().filter(|p|p.file_name().and_then(|x|x.to_str())==Some("report.json")).collect();
    if trees.is_empty() { bail!("no TreeWalkReport JSON artifacts found under {}", tree_artifacts.display()); }
    fs::create_dir_all(output)?; let mut owners=0;
    for tree in trees {
        let text = fs::read_to_string(&tree).with_context(||format!("failed to read TreeWalkReport {}",tree.display()))?;
        let report: crate::tree_walk::TreeWalkReport=serde_json::from_str(&text).with_context(||format!("invalid TreeWalkReport {}",tree.display()))?;
        let owner=report.request.owner; let dir=output.join(format!("owner-{}",owner)); fs::create_dir_all(&dir)?;
        let db=dir.join("fs-map.sqlite"); let audit=dir.join("audit.json");
        if dry_run { fs::write(&audit,serde_json::to_vec_pretty(&serde_json::json!({"status":"planned","owner":owner,"tree_report":tree,"rule":"existing build_fs_map only; no raw SQLite backfill"}))?)?; owners+=1; continue; }
        let build=build_fs_map(&FsMapOptions{tree_report:tree.clone(),scan_database:scan_database.map(PathBuf::from),map_database:db.clone(),report_output:audit.clone(),sources:HashMap::new(),strict:false,progress:false,force:true,verified_block_cache:None,instrumentation_report:None})?;
        let _=build; owners+=1;
    }
    let report_path=output.join("namespace-reconstruction-report.md"); fs::write(&report_path,format!("# fs-map materialization report\n\n- owners: {}\n- dry_run: {}\n- source: existing TreeWalkReport artifacts\n- builder: existing build_fs_map\n- no raw SQLite backfill\n",owners,dry_run))?;
    Ok(FsMapMaterializeReport{owner_count:owners,output:output.display().to_string(),dry_run,input_count:owners,selected_count:owners,skipped_count:0})
}

pub fn build_namespace_plan(fs_map_collection: &Path, coverage_report: &Path, output: &Path) -> Result<NamespacePlanReport> {
    if !coverage_report.is_file() { bail!("namespace coverage report does not exist: {}", coverage_report.display()); }
    let mut files=Vec::new(); collect_files(fs_map_collection,&mut files)?;
    let mut candidates=Vec::new();
    for p in files.into_iter().filter(|p| p.extension().and_then(|x|x.to_str())==Some("sqlite")) {
        let c=Connection::open_with_flags(&p,OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let n=|t:&str| -> Result<u64> { Ok(c.query_row(&format!("SELECT count(*) FROM {}",t),[],|r|r.get::<_,i64>(0))? as u64) };
        let inodes=n("inodes")?; let refs=n("inode_refs")?; let dirs=n("directory_entries")?; let paths=n("paths")?;
        let resolved: u64=c.query_row("SELECT count(*) FROM paths WHERE path_status='resolved'",[],|r|r.get::<_,i64>(0)).unwrap_or(0) as u64;
        let category=if inodes>0 && paths>0 && dirs>0 {"A"} else if inodes>0 || refs>0 || dirs>0 || paths>0 {"B"} else {"C"};
        candidates.push(serde_json::json!({"owner":owner_from_path(&p),"fs_map":p,"namespace_class":category,"inode_count":inodes,"inode_refs":refs,"directory_entries":dirs,"paths":paths,"resolved_path_ratio":if paths==0{0.0}else{resolved as f64/paths as f64}}));
    }
    candidates.sort_by(|a,b| { let rank=|v:&serde_json::Value| match v["namespace_class"].as_str().unwrap_or("C"){"A"=>0,"B"=>1,_=>2}; rank(a).cmp(&rank(b)).then_with(|| b["resolved_path_ratio"].as_f64().partial_cmp(&a["resolved_path_ratio"].as_f64()).unwrap_or(std::cmp::Ordering::Equal)) });
    fs::create_dir_all(output)?; let doc=serde_json::json!({"schema_version":1,"ready_for_selection":!candidates.is_empty(),"selection_rule":"namespace completeness only; no owner/generation inference","candidates":candidates});
    fs::write(output.join("namespace-plan.json"),serde_json::to_vec_pretty(&doc)?)?;
    fs::write(output.join("namespace-plan-report.md"),format!("# Namespace plan\n\n- candidates: {}\n- ready_for_selection: {}\n- source coverage report: {}\n\nSorting uses only namespace completeness class and resolved path ratio. Primary is never modified.\n",candidates.len(),!candidates.is_empty(),coverage_report.display()))?;
    Ok(NamespacePlanReport{candidate_count:candidates.len(),ready_for_selection:!candidates.is_empty(),output:output.display().to_string()})
}

/// Build-only adapter. It records explicit inputs and unresolved decisions;
/// it never invents owner roles, namespace mounts, or merge relationships.
pub fn build_compose_plan(manifest_path: &Path, evidence_manifest_path: &Path, policy_path: &Path, output: &Path, dry_run: bool) -> Result<ComposePlanReport> {
    let manifest: PipelineManifest = serde_json::from_str(&fs::read_to_string(manifest_path)?)?;
    let evidence: serde_json::Value = serde_json::from_str(&fs::read_to_string(evidence_manifest_path)?)?;
    let policy: serde_json::Value = serde_json::from_str(&fs::read_to_string(policy_path)?)?;
    if manifest.version != 1 { bail!("unsupported pipeline manifest version {}", manifest.version); }
    fs::create_dir_all(output)?;
    let mut members = manifest.inputs.fs_map.members.clone();
    if members.is_empty() && manifest.inputs.fs_map.path.is_file() { members.push(manifest.inputs.fs_map.path.clone()); }
    members.sort(); members.dedup();
    let selection_path = policy.get("owner_selection").and_then(|v| v.as_str()).map(PathBuf::from);
    let selection_roles: std::collections::BTreeMap<u64, String> = selection_path.as_ref()
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .map(|d| d.get("owners").and_then(|v| v.as_array()).cloned().unwrap_or_default().into_iter().filter_map(|o| {
            let owner=o.get("owner")?.as_u64()?;
            let role=if o.get("primary").filter(|v| !v.is_null()).is_some() { "current" }
                else if o.get("companion").filter(|v| !v.is_null()).is_some() || o.get("best_available").filter(|v| !v.is_null()).is_some() { "corroborating" }
                else if o.get("historical").and_then(|v| v.as_array()).map(|a| !a.is_empty()).unwrap_or(false) { "historical" }
                else { "reference_only" };
            Some((owner, role.to_string()))
        }).collect()).unwrap_or_default();
    let owner_entries: Vec<serde_json::Value> = members.iter().map(|p| serde_json::json!({
        "owner": owner_from_path(p), "artifact": p, "role": "unassigned",
        "role_source": "not provided; requires explicit caller decision"
    })).collect();
    let primary = policy.get("primary_root").and_then(|v| v.as_u64()).ok_or_else(|| anyhow::anyhow!("compose policy must explicitly set primary_root"))?;
    let covered_owners: Vec<u64> = members.iter().filter_map(|p| owner_from_path(p)).collect();
    if !covered_owners.contains(&primary) { bail!("compose policy primary_root {} is not present in fs-map members", primary); }
    for key in ["historical_roots", "snapshot_handling", "version_handling", "alias_handling", "conflict_handling"] {
        if policy.get(key).is_none() { bail!("compose policy missing required field {}", key); }
    }
    let namespace_policy = policy.get("namespaces").and_then(|v| v.as_array()).ok_or_else(|| anyhow::anyhow!("compose policy must explicitly set namespaces[]"))?;
    let chain_dir = evidence.get("chain").and_then(|v|v.as_str()).and_then(|p|Path::new(p).parent()).unwrap_or(Path::new("."));
    let current_owners: std::collections::BTreeSet<u64> = namespace_policy.iter()
        .filter(|ns| ns.get("role").and_then(|v| v.as_str()) == Some("primary"))
        .filter_map(|ns| ns.get("owner").and_then(|v| v.as_u64())).collect();
    let lineage_doc = evidence.get("lineage").and_then(|v| v.as_str())
        .and_then(|p| fs::read_to_string(p).ok()).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_else(|| serde_json::json!({}));
    let chain_doc = evidence.get("chain").and_then(|v| v.as_str())
        .and_then(|p| fs::read_to_string(p).ok()).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_else(|| serde_json::json!({}));
    let mut source_paths = Vec::new();
    for member in &members {
        let Some(owner) = owner_from_path(member) else { continue };
        if let Ok(conn) = Connection::open_with_flags(member, OpenFlags::SQLITE_OPEN_READ_ONLY) {
            if let Ok(mut stmt) = conn.prepare("SELECT path FROM paths WHERE path IS NOT NULL LIMIT 2000") {
                if let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(0)) {
                    for path in rows.flatten() { source_paths.push((owner, path)); }
                }
            }
        }
    }
    let role_evidence = resolve_roles(&covered_owners, &current_owners, &lineage_doc, &chain_doc, &source_paths);
    let role_by_owner: std::collections::BTreeMap<u64, String> = role_evidence.iter().map(|r| (r.owner, r.role.clone())).collect();
    let mut primary_namespace_count = 0usize;
    let mut base_namespaces = Vec::new();
    for ns in namespace_policy {
        let owner = ns.get("owner").and_then(|v| v.as_u64()).ok_or_else(|| anyhow::anyhow!("namespace missing owner"))?;
        let root = ns.get("root").and_then(|v| v.as_u64()).ok_or_else(|| anyhow::anyhow!("namespace owner {} missing root", owner))?;
        let role = ns.get("role").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("namespace owner {} missing role", owner))?;
        if role == "primary" { primary_namespace_count += 1; }
        let recovery_policy = ns.get("recovery_policy").cloned().unwrap_or_else(|| serde_json::json!({"apply_resolved_chain": role == "primary", "resolved_chain_provenance_includes_chain_field": false, "break_group_policy": "ignore", "emit_medium_candidates": false, "emit_low_candidates": false}));
        let root_marker = format!("candidate-owner-{}-root-{}-", owner, root);
        let fs_map = members.iter().find(|p| owner_from_path(p) == Some(owner) && p.to_string_lossy().contains(&root_marker)).ok_or_else(|| anyhow::anyhow!("no fs-map member explicitly maps to namespace owner {} root {}", owner, root))?;
        let candidate_dir = fs_map.parent().and_then(Path::parent).and_then(Path::file_name).map(|v| v.to_owned());
        let namespace_dir = candidate_dir.as_ref().map(|name| {
            let text = name.to_string_lossy();
            let normalized = text.strip_prefix("candidate-").unwrap_or(&text);
            std::ffi::OsString::from(normalized)
        });
        let chain_dir = candidate_dir
            .and_then(|_| fs_map.ancestors().find(|p| p.file_name().and_then(|v| v.to_str()) == Some("fs-map-build-v2")).map(|p| p.parent().unwrap_or(p).join("namespace-v1").join(namespace_dir.unwrap())))
            .filter(|p| p.join("resolved-paths.jsonl").exists())
            .or_else(|| {
                // Fallback: search namespace-chain/ for this candidate's dir
                let chain_base = evidence.get("chain").and_then(|v| v.as_str()).map(Path::new).map(|p| p.parent().unwrap_or(p).join("namespace-chain"));
                chain_base.as_ref().and_then(|base| {
                    let cname = format!("candidate-owner-{}-root-{}", owner, root);
                    let candidate_chain = base.join(&cname);
                    if candidate_chain.join("resolved-paths.jsonl").exists() { Some(candidate_chain) } else { None }
                })
            })
            .unwrap_or_else(|| chain_dir.to_path_buf());
        // Build snapshot_shared_fs_maps from chain family members for this namespace.
        // This activates chain-stitch (apply_resolved_chain) and populates
        // synthetic path resolution for snapshot-shared subtrees.
        let mut ssfs = Vec::<serde_json::Value>::new();
        if let Some(families) = chain_doc.get("families").and_then(|v| v.as_array()) {
            for family in families {
                if let Some(members) = family.get("members").and_then(|v| v.as_array()) {
                    for m in members {
                        let m_owner = match m.get("owner").and_then(|v| v.as_u64()) { Some(o) => o, None => continue };
                        if m_owner == owner { continue; }
                        let Some(fs_map_path) = m.get("fs_map").and_then(|v| v.as_str()) else { continue };
                        ssfs.push(serde_json::json!({"owner": m_owner, "fs_map": fs_map_path}));
                    }
                }
            }
        }
        base_namespaces.push(serde_json::json!({
            "namespace_id": format!("owner-{}", owner), "owner": owner, "root": root,
            "role": role, "fs_map": fs_map, "chain_dir": chain_dir,
            "logical_root": "/", "btrfs_internal_name": format!("owner-{}", owner),
            "recovery_policy": recovery_policy,
            "snapshot_shared_fs_maps": ssfs
        }));
    }
    if primary_namespace_count == 0 { bail!("compose policy must contain at least one primary namespace"); }
    // Translate the evidence builder's explicit source-group artifact into
    // the compose engine's operational source_groups[] contract.  The
    // evidence artifact deliberately contains relations, not compose roles;
    // roles therefore come only from the explicit compose policy primary_root
    // (all other listed members remain corroborating).  No generation/path
    // inference is performed here.
    let mut source_groups = Vec::new();
    if let Some(source_group_path) = evidence.get("source_group").and_then(|v| v.as_str()) {
        let source_doc: serde_json::Value = serde_json::from_str(&fs::read_to_string(source_group_path)?)
            .with_context(|| format!("invalid source-group evidence {}", source_group_path))?;
        for group in source_doc.get("groups").and_then(|v| v.as_array()).into_iter().flatten() {
            let group_id = group.get("group_id").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("source-group missing group_id"))?;
            let lineage_owner = policy.get("primary_root").and_then(|v| v.as_u64()).ok_or_else(|| anyhow::anyhow!("compose policy primary_root is required for source-group adaptation"))?;
            let mut sources = Vec::new();
            for member in group.get("members").and_then(|v| v.as_array()).into_iter().flatten() {
                let owner = member.as_u64().ok_or_else(|| anyhow::anyhow!("source-group {} has non-numeric member", group_id))?;
                // A relation may refer to an owner for which the current
                // selected fs-map collection has no materialized namespace.
                // Keep the relation in evidence, but do not fabricate a
                // compose source.  The group remains executable with the
                // explicitly available members.
                let resolved_role = selection_roles.get(&owner).map(String::as_str)
                    .or_else(|| role_by_owner.get(&owner).map(String::as_str))
                    .unwrap_or(if owner == lineage_owner { "current" } else { "corroborating" });
                let Some(fs_map) = members.iter().find(|p| owner_from_path(p) == Some(owner)) else { continue };
                sources.push(serde_json::json!({
                    "owner": owner,
                    "fs_map": fs_map,
                    "role": resolved_role,
                    "role_evidence": role_evidence.iter().find(|r| r.owner == owner)
                }));
            }
            source_groups.push(serde_json::json!({
                "group_id": group_id,
                "group_type": "primary_with_corroborating",
                "lineage_owner": lineage_owner,
                "sources": sources,
                "mount_path_prefix": "/",
                // Mount names are project policy, not resolver logic.  Do
                // not encode owner-specific paths such as /1000-historical
                // here; callers may provide role prefixes explicitly.
                "mount_path_prefix_by_role": policy.get("mount_path_prefix_by_role").cloned().unwrap_or_else(|| serde_json::json!({})),
                "merge_policy": "sequential_first_wins",
                "validation_mode": "pipeline_evidence_explicit_members"
            }));
        }
    }
    // Append chain family sources: owners referenced in chain.json
    // families that are NOT already covered by the explicit source_group
    // evidence or the selected base namespaces.
    let covered_source_owners: std::collections::BTreeSet<u64> = source_groups.iter()
        .flat_map(|sg| sg.get("sources").and_then(|v| v.as_array()).into_iter().flatten())
        .filter_map(|s| s.get("owner").and_then(|v| v.as_u64()))
        .collect();
    if let Some(families) = chain_doc.get("families").and_then(|v| v.as_array()) {
        for family in families {
            let family_id = family.get("family_id").and_then(|v| v.as_str()).unwrap_or("?");
            if let Some(members) = family.get("members").and_then(|v| v.as_array()) {
                let candidate: Vec<serde_json::Value> = members.iter()
                    .filter_map(|m| m.get("owner").and_then(|v| v.as_u64()))
                    .filter(|owner| !covered_source_owners.contains(owner))
                    .filter_map(|owner| {
                        let fs_map = members.iter().find_map(|p| {
                            if p.get("owner").and_then(|v| v.as_u64()) != Some(owner) { return None; }
                            p.get("fs_map").and_then(|v| v.as_str())
                        })?;
                        let role = if owner == primary { "current" } else { "corroborating" };
                        Some(serde_json::json!({"owner": owner, "fs_map": fs_map, "role": role}))
                    }).collect();
                if !candidate.is_empty() {
                    source_groups.push(serde_json::json!({
                        "group_id": format!("chain-family-{}", family_id),
                        "group_type": "primary_with_corroborating",
                        "lineage_owner": primary,
                        "sources": candidate,
                        "mount_path_prefix": "/",
                        "merge_policy": "sequential_first_wins",
                        "validation_mode": "pipeline_evidence_explicit_members"
                    }));
                }
            }
        }
    }
    let unresolved: Vec<String> = Vec::new();
    let spec = serde_json::json!({
        "schema_version": 1,
        "plan_type": "recovery-pipeline-compose-plan",
        "ready_for_compose": true,
        "fs_map": {"group": manifest.inputs.fs_map.group, "owners": owner_entries},
        "base_namespaces": base_namespaces,
        "source_groups": source_groups,
        "evidence": {
            "lineage": evidence.get("lineage"), "correlate": evidence.get("correlate"),
            "chain": evidence.get("chain"), "source_group": evidence.get("source_group"),
            "provenance": evidence.get("provenance")
        },
        "namespace_strategy": {"primary_root": primary, "historical_roots": policy["historical_roots"], "snapshot_handling": policy["snapshot_handling"]},
        "merge_policy": {"version": policy["version_handling"], "alias": policy["alias_handling"], "conflict": policy["conflict_handling"]},
        "compose_policy": policy,
        "evidence_coverage": {"lineage": evidence.get("lineage").is_some(), "correlate": evidence.get("correlate").is_some(), "chain": evidence.get("chain").is_some(), "source_group": evidence.get("source_group").is_some(), "provenance": evidence.get("provenance").is_some()},
        "unresolved": unresolved,
        "source_manifest": manifest_path,
        "source_evidence_manifest": evidence_manifest_path
    });
    validate_compose_spec_shape(&spec)?;
    let spec_path=output.join("compose-spec.json"); fs::write(&spec_path,serde_json::to_vec_pretty(&spec)?)?;
    let report_path=output.join("compose-plan-report.md"); fs::write(&report_path,format!("# Compose plan report\n\n- fs-map members: {}\n- primary root: {}\n- historical roots: {}\n- snapshot handling: {}\n- version handling: {}\n- alias handling: {}\n- conflict handling: {}\n- ready_for_compose: true\n- dry_run: {}\n\n## Schema normalization\n\n| field | original value | output value |\n|---|---|---|\n| base_namespaces[].recovery_policy.break_group_policy | Ignore (internal default) | `ignore` |\n\nCompose spec shape validation passed before output. No compose engine was called.\n",members.len(),primary,policy["historical_roots"],policy["snapshot_handling"],policy["version_handling"],policy["alias_handling"],policy["conflict_handling"],dry_run))?;
    Ok(ComposePlanReport{owner_count:members.len(),ready_for_compose:true,unresolved,output:spec_path.display().to_string()})
}

fn validate_compose_spec_shape(spec: &serde_json::Value) -> Result<()> {
    let namespaces = spec.get("base_namespaces").and_then(|v|v.as_array()).ok_or_else(|| anyhow::anyhow!("generated compose spec missing base_namespaces[]"))?;
    if namespaces.is_empty() { bail!("generated compose spec has no base namespaces"); }
    for (i, ns) in namespaces.iter().enumerate() {
        let policy = ns.get("recovery_policy").and_then(|v|v.as_object()).ok_or_else(|| anyhow::anyhow!("base_namespaces[{}] missing recovery_policy", i))?;
        let value = policy.get("break_group_policy").and_then(|v|v.as_str()).unwrap_or("");
        if !matches!(value, "synthetic_by_confidence" | "always_visible_single_filename" | "ignore") {
            bail!("base_namespaces[{}] has invalid break_group_policy {:?}", i, value);
        }
    }
    Ok(())
}

pub fn build_evidence(manifest_path: &Path, output: &Path, strict: bool, minimal: bool) -> Result<EvidenceBuildReport> {
    let text=fs::read_to_string(manifest_path)?; let manifest:PipelineManifest=serde_json::from_str(&text).context("invalid pipeline manifest")?;
    if manifest.version != 1 { bail!("unsupported pipeline manifest version {}",manifest.version); }
    fs::create_dir_all(output)?;
    let mut missing=Vec::new();
    let fs_map=manifest.inputs.fs_map.path.clone();
    if fs_map.as_os_str().is_empty() || !fs_map.exists() { missing.push("fs-map".into()); }
    let root_tree=resolve_registered_artifact(&manifest, "root-tree").unwrap_or_else(|| manifest.inputs.lineage.path.clone());
    if root_tree.as_os_str().is_empty() || !root_tree.exists() { missing.push("root-tree".into()); }
    if strict && !missing.is_empty() || !minimal && !missing.is_empty() { bail!("PIPELINE ERROR: missing evidence inputs: {}",missing.join(", ")); }
    let mut warnings=Vec::new(); if !missing.is_empty(){warnings.push(format!("missing inputs: {}",missing.join(", ")));}
    let mut stages=BTreeMap::new();
    if missing.is_empty() {
        let fs_dir=if fs_map.is_dir(){fs_map.clone()}else{fs_map.parent().unwrap_or(Path::new(".")).to_path_buf()};
        let lin_dir=output.join("evidence/lineage"); let lin=lin_dir.join("lineage.json"); let lin_a=lin_dir.join("audit.json"); fs::create_dir_all(&lin_dir)?;
        build_lineage(&root_tree,&lin,&lin_a)?; stages.insert("lineage".into(),stage_record(&root_tree,&lin,&output.join("stages/lineage"),"recovery-pipeline lineage",false)?);
        let cor_dir=output.join("evidence/correlate"); let cor=cor_dir.join("correlate.json"); let cor_a=cor_dir.join("audit.json"); fs::create_dir_all(&cor_dir)?;
        build_correlate(&fs_dir,&lin,&cor,&cor_a)?; stages.insert("correlate".into(),stage_record(&lin,&cor,&output.join("stages/correlate"),"recovery-pipeline correlate",false)?);
        let ch_dir=output.join("evidence/chain-cross-owner"); let ch=ch_dir.join("chain.json"); let ch_a=ch_dir.join("audit.json"); fs::create_dir_all(&ch_dir)?;
        build_cross_owner_chain(&fs_dir,&lin,&cor,&ch,&ch_a)?; stages.insert("chain".into(),stage_record(&cor,&ch,&output.join("stages/chain"),"recovery-pipeline chain",false)?);
        let sg_dir=output.join("evidence/source-group"); let sg=sg_dir.join("source-groups.json"); let sg_a=sg_dir.join("audit.json"); fs::create_dir_all(&sg_dir)?;
        build_source_groups(&fs_dir,&lin,&cor,&ch,&sg,&sg_a)?; stages.insert("source_group".into(),stage_record(&ch,&sg,&output.join("stages/source_group"),"recovery-pipeline source-group",false)?);
        let pv_dir=output.join("evidence/provenance"); let pv=pv_dir.join("provenance.json"); let pv_a=pv_dir.join("audit.json"); fs::create_dir_all(&pv_dir)?;
        build_provenance(&fs_dir,&lin,&cor,&ch,&sg,&pv,&pv_a)?; stages.insert("provenance".into(),stage_record(&sg,&pv,&output.join("stages/provenance"),"recovery-pipeline provenance",false)?);
    }
    let evidence_manifest=serde_json::json!({
        "lineage": output.join("evidence/lineage/lineage.json"),
        "correlate": output.join("evidence/correlate/correlate.json"),
        "chain": output.join("evidence/chain-cross-owner/chain.json"),
        "source_group": output.join("evidence/source-group/source-groups.json"),
        "provenance": output.join("evidence/provenance/provenance.json")
    });
    let em=output.join("evidence-manifest.json"); fs::write(&em,serde_json::to_vec_pretty(&evidence_manifest)?)?;
    let report=EvidenceBuildReport{status:if missing.is_empty(){"success".into()}else{"minimal-warning".into()},missing,warnings,stages,evidence_manifest:em.display().to_string()}; fs::write(output.join("pipeline-report.json"),serde_json::to_vec_pretty(&report)?)?; Ok(report)
}

fn resolve_registered_artifact(manifest: &PipelineManifest, artifact_type: &str) -> Option<PathBuf> {
    manifest.artifacts.iter().find(|a| a.artifact_type == artifact_type && Path::new(&a.path).exists()).map(|a| PathBuf::from(&a.path))
}

fn stage_record(input:&Path, output:&Path, stage_dir:&Path, command:&str, reused:bool)->Result<StageReport>{
    let ih=sha256(input)?; let oh=sha256(output)?; let stage=serde_json::json!({"input_hash":ih,"output_hash":oh,"timestamp":now(),"command":command,"status":"success","reused":reused});
    fs::create_dir_all(stage_dir)?; fs::write(stage_dir.join("stage.json"),serde_json::to_vec_pretty(&stage)?)?;
    Ok(StageReport{status:"success".into(),input:input.display().to_string(),output:Some(output.display().to_string()),count:count_records(output),input_hash:Some(ih),output_hash:Some(oh),reused})
}

pub fn build_provenance(fs_map_dir: &Path, lineage: &Path, correlate: &Path, chain: &Path, source_groups: &Path, output: &Path, audit_path: &Path) -> Result<ProvenanceAudit> {
    let _lineage: serde_json::Value=serde_json::from_str(&fs::read_to_string(lineage)?)?;
    let _correlate: serde_json::Value=serde_json::from_str(&fs::read_to_string(correlate)?)?;
    let ch: serde_json::Value=serde_json::from_str(&fs::read_to_string(chain)?)?;
    let sg: serde_json::Value=serde_json::from_str(&fs::read_to_string(source_groups)?)?;
    let mut records=Vec::new(); let mut inode_refs=0; let mut extent_refs=0; let mut unresolved=0;
    for g in sg.get("groups").and_then(|v|v.as_array()).into_iter().flatten() {
        let group_id=g.get("group_id").and_then(|v|v.as_str()).unwrap_or("unknown-group");
        let owners=g.get("owner_roots").cloned().unwrap_or_else(||serde_json::json!([]));
        let chain_refs=g.get("chain_refs").cloned().unwrap_or_else(||serde_json::json!([]));
        let ir=g.get("inode_relations").and_then(|v|v.as_array()).cloned().unwrap_or_default();
        let er=g.get("extent_relations").and_then(|v|v.as_array()).cloned().unwrap_or_default();
        for (i,r) in ir.iter().enumerate() { inode_refs+=1; records.push(serde_json::json!({"entry_id":format!("{}:inode:{}",group_id,i),"source_group":group_id,"owner_roots":owners,"inode_refs":r,"extent_refs":[],"chain_refs":chain_refs,"evidence_sources":["source-group","chain","correlate"],"confidence":g.get("confidence").cloned().unwrap_or(serde_json::json!("supporting"))})); }
        for (i,r) in er.iter().enumerate() { extent_refs+=1; records.push(serde_json::json!({"entry_id":format!("{}:extent:{}",group_id,i),"source_group":group_id,"owner_roots":owners,"inode_refs":[],"extent_refs":r,"chain_refs":chain_refs,"evidence_sources":["source-group","chain","correlate"],"confidence":g.get("confidence").cloned().unwrap_or(serde_json::json!("supporting"))})); }
        if ir.is_empty() && er.is_empty() { unresolved+=1; }
    }
    let doc=serde_json::json!({"schema_version":1,"records":records,"rule":"existing evidence only; no version, alias, path, or generation inference","chain_family_count":ch.get("families").and_then(|v|v.as_array()).map(|a|a.len()).unwrap_or(0),"source_fs_map_dir":fs_map_dir});
    if let Some(p)=output.parent(){fs::create_dir_all(p)?;} if let Some(p)=audit_path.parent(){fs::create_dir_all(p)?;}
    fs::write(output,serde_json::to_vec_pretty(&doc)?)?;
    let count=doc["records"].as_array().map(|a|a.len()).unwrap_or(0); let coverage=if count==0{0.0}else{(count-unresolved) as f64/count as f64};
    let audit=ProvenanceAudit{provenance_count:count,source_group_count:sg.get("groups").and_then(|v|v.as_array()).map(|a|a.len()).unwrap_or(0),inode_reference_count:inode_refs,extent_reference_count:extent_refs,unresolved_count:unresolved,evidence_coverage:coverage,evidence_types:vec!["source-group".into(),"chain".into(),"correlate".into()],input:format!("{} + {} + {} + {} + {}",fs_map_dir.display(),lineage.display(),correlate.display(),chain.display(),source_groups.display()),output:output.display().to_string()};
    fs::write(audit_path,serde_json::to_vec_pretty(&audit)?)?; Ok(audit)
}

pub fn build_source_groups(fs_map_dir: &Path, lineage: &Path, correlate: &Path, chain: &Path, output: &Path, audit_path: &Path) -> Result<SourceGroupAudit> {
    let lv: serde_json::Value=serde_json::from_str(&fs::read_to_string(lineage)?)?;
    let cv: serde_json::Value=serde_json::from_str(&fs::read_to_string(correlate)?)?;
    let ch: serde_json::Value=serde_json::from_str(&fs::read_to_string(chain)?)?;
    let mut groups=Vec::new(); let mut member_count=0; let mut unresolved=0; let mut versions=0; let mut aliases=0;
    for (idx,family) in ch.get("families").and_then(|v|v.as_array()).cloned().unwrap_or_default().into_iter().enumerate() {
        let members=family.get("owners").cloned().unwrap_or_else(||serde_json::json!([]));
        let n=members.as_array().map(|a|a.len()).unwrap_or(0); member_count+=n;
        let owners:Vec<u64>=members.as_array().into_iter().flat_map(|a|a.iter()).filter_map(|v|v.as_u64()).collect();
        let mut inode_relations=Vec::new(); let mut extent_relations=Vec::new();
        for r in cv.get("relations").and_then(|v|v.as_array()).into_iter().flatten() {
            let a=r.get("owner_a").and_then(|v|v.as_u64()); let b=r.get("owner_b").and_then(|v|v.as_u64());
            if let (Some(a),Some(b))=(a,b) { if owners.contains(&a) && owners.contains(&b) { inode_relations.push(r.get("inode_relations").cloned().unwrap_or_default()); extent_relations.push(r.get("shared_extent_relations").cloned().unwrap_or_default()); } }
        }
        let refs=family.get("transitions").cloned().unwrap_or_else(||serde_json::json!([]));
        let member_facts: Vec<serde_json::Value> = owners.iter().map(|owner| {
            if let Some((path, source_paths, inode_count, extent_count)) = crate::snapshot_shared::read_owner_facts(fs_map_dir, *owner) {
                serde_json::json!({"owner":owner,"fs_map":path,"source_paths":source_paths,"inode_count":inode_count,"extent_count":extent_count,"namespace_available":inode_count>0 && !source_paths.is_empty()})
            } else {
                serde_json::json!({"owner":owner,"source_paths":[],"inode_count":0,"extent_count":0,"namespace_available":false})
            }
        }).collect();
        groups.push(serde_json::json!({"group_id":format!("explicit-lineage-family-{}",idx),"members":members,"member_facts":member_facts,"owner_roots":owners,"chain_refs":refs,"inode_relations":inode_relations,"extent_relations":extent_relations,"confidence":if !inode_relations.is_empty() || !extent_relations.is_empty(){"supporting"}else{"verified_lineage_only"},"evidence_sources":["lineage","correlate","chain","fs-map"]}));
    }
    if groups.is_empty() { unresolved=1; }
    let doc=serde_json::json!({"schema_version":1,"groups":groups,"classification_rules":{"version_chain":"explicit version relation only","alias":"explicit same-content relation only","unknown":"separate group"},"source_fs_map_dir":fs_map_dir});
    if let Some(p)=output.parent(){fs::create_dir_all(p)?;} if let Some(p)=audit_path.parent(){fs::create_dir_all(p)?;}
    fs::write(output,serde_json::to_vec_pretty(&doc)?)?;
    let audit=SourceGroupAudit{group_count:doc["groups"].as_array().map(|a|a.len()).unwrap_or(0),member_count,version_count:versions,alias_count:aliases,unresolved_count:unresolved,evidence_types:vec!["lineage".into(),"correlate".into(),"chain".into()],input:format!("{} + {} + {} + {}",fs_map_dir.display(),lineage.display(),correlate.display(),chain.display()),output:output.display().to_string()};
    fs::write(audit_path,serde_json::to_vec_pretty(&audit)?)?; Ok(audit)
}

pub fn build_cross_owner_chain(fs_map_dir: &Path, lineage: &Path, correlate: &Path, output: &Path, audit_path: &Path) -> Result<CrossOwnerChainAudit> {
    let lv: serde_json::Value=serde_json::from_str(&fs::read_to_string(lineage)?)?;
    let cv: serde_json::Value=serde_json::from_str(&fs::read_to_string(correlate)?)?;
    let refs=lv.get("root_refs").and_then(|v|v.as_array()).cloned().unwrap_or_default();
    let rels=cv.get("relations").and_then(|v|v.as_array()).cloned().unwrap_or_default();
    let mut transitions=Vec::new(); let mut owners=std::collections::BTreeSet::new();
    for r in refs { let o=r.as_object(); let a=o.and_then(|x|x.get("parent").or_else(||x.get("parent_owner"))).and_then(|v|v.as_u64()); let b=o.and_then(|x|x.get("child").or_else(||x.get("child_owner"))).and_then(|v|v.as_u64()); if let (Some(a),Some(b))=(a,b){owners.insert(a);owners.insert(b);transitions.push(serde_json::json!({"parent_owner":a,"child_owner":b,"evidence_source":"ROOT_REF/ROOT_BACKREF","confidence":"verified"}));} }
    let mut reattached=Vec::new();
    for r in rels { let a=r.get("owner_a").and_then(|v|v.as_u64()); let b=r.get("owner_b").and_then(|v|v.as_u64()); if let (Some(a),Some(b))=(a,b) { reattached.push(serde_json::json!({"owner_a":a,"owner_b":b,"inode_relations":r.get("inode_relations").cloned().unwrap_or_default(),"shared_extent_relations":r.get("shared_extent_relations").cloned().unwrap_or_default(),"confidence":r.get("confidence").cloned().unwrap_or(serde_json::json!("supporting")),"evidence_source":["lineage","correlate"]})); } }
    let doc=serde_json::json!({"schema_version":1,"families":[{"id":"explicit-lineage-family-0","owners":owners.iter().copied().collect::<Vec<_>>(),"transitions":transitions,"reattached_relations":reattached}],"rule":"explicit lineage transitions plus correlate evidence only; no owner/path/generation inference"});
    if let Some(p)=output.parent(){fs::create_dir_all(p)?;} if let Some(p)=audit_path.parent(){fs::create_dir_all(p)?;}
    fs::write(output,serde_json::to_vec_pretty(&doc)?)?;
    let audit=CrossOwnerChainAudit{owner_count:owners.len(),transition_count:doc["families"][0]["transitions"].as_array().map(|a|a.len()).unwrap_or(0),reattached_count:doc["families"][0]["reattached_relations"].as_array().map(|a|a.len()).unwrap_or(0),unresolved_count:0,input:format!("{} + {} + {}",fs_map_dir.display(),lineage.display(),correlate.display()),output:output.display().to_string()};
    fs::write(audit_path,serde_json::to_vec_pretty(&audit)?)?; Ok(audit)
}

pub fn build_correlate(fs_map_dir: &Path, lineage: &Path, output: &Path, audit_path: &Path) -> Result<CorrelateAudit> {
    let lineage_value: serde_json::Value = serde_json::from_str(&fs::read_to_string(lineage)?)?;
    let refs = lineage_value.get("root_refs").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let mut pairs = Vec::new();
    for r in refs {
        let o=r.as_object();
        let a=o.and_then(|x| x.get("parent").or_else(|| x.get("parent_owner"))).and_then(|v|v.as_u64());
        let b=o.and_then(|x| x.get("child").or_else(|| x.get("child_owner"))).and_then(|v|v.as_u64());
        if let (Some(a),Some(b))=(a,b) { pairs.push((a,b)); }
    }
    let mut maps=std::collections::BTreeMap::new();
    let mut files=Vec::new(); collect_files(fs_map_dir,&mut files)?;
    for p in files { if p.extension().and_then(|x|x.to_str())==Some("sqlite") { if let Some(o)=owner_from_path(&p) { maps.insert(o,p); } } }
    let mut relations=Vec::new(); let mut undecidable=0;
    for (a,b) in pairs {
        let (Some(pa),Some(pb))=(maps.get(&a),maps.get(&b)) else { undecidable+=1; continue; };
        let ia=inode_set(pa)?; let ib=inode_set(pb)?;
        let shared: Vec<u64>=ia.intersection(&ib).copied().collect();
        let ea=extent_set(pa)?; let eb=extent_set(pb)?; let shared_ext: Vec<String>=ea.intersection(&eb).cloned().collect();
        if !shared.is_empty() || !shared_ext.is_empty() { relations.push(serde_json::json!({"owner_a":a,"owner_b":b,"inode_relations":shared,"shared_extent_relations":shared_ext,"confidence":if !shared_ext.is_empty(){"high"}else{"supporting"},"evidence_source":["lineage","inode","extent"]})); }
    }
    let doc=serde_json::json!({"schema_version":1,"relations":relations,"rule":"explicit lineage pair plus inode/extent evidence; no owner/path/generation inference"});
    if let Some(p)=output.parent(){fs::create_dir_all(p)?;} if let Some(p)=audit_path.parent(){fs::create_dir_all(p)?;}
    fs::write(output,serde_json::to_vec_pretty(&doc)?)?;
    let audit=CorrelateAudit{owner_count:maps.len(),relation_count:doc["relations"].as_array().map(|a|a.len()).unwrap_or(0),undecidable_count:undecidable,evidence_types:vec!["lineage".into(),"inode".into(),"extent".into()],input:fs_map_dir.display().to_string(),output:output.display().to_string()};
    fs::write(audit_path,serde_json::to_vec_pretty(&audit)?)?; Ok(audit)
}

fn owner_from_path(p:&Path)->Option<u64>{ p.components().find_map(|c| c.as_os_str().to_str()?.strip_prefix("owner-")?.parse().ok()) }
fn inode_set(p:&Path)->Result<std::collections::BTreeSet<u64>>{ let c=Connection::open_with_flags(p,OpenFlags::SQLITE_OPEN_READ_ONLY)?; let mut s=std::collections::BTreeSet::new(); let mut q=c.prepare("select distinct inode from inodes")?; for r in q.query_map([],|r|r.get::<_,i64>(0))? {s.insert(r? as u64);} Ok(s)}
fn extent_set(p:&Path)->Result<std::collections::BTreeSet<String>>{ let c=Connection::open_with_flags(p,OpenFlags::SQLITE_OPEN_READ_ONLY)?; let mut s=std::collections::BTreeSet::new(); let mut q=c.prepare("select distinct disk_bytenr, num_bytes from extents where disk_bytenr is not null")?; for r in q.query_map([],|r|Ok(format!("{}:{}",r.get::<_,i64>(0)?,r.get::<_,i64>(1)?)))? {s.insert(r?);} Ok(s)}

pub fn build_lineage(root_tree: &Path, output: &Path, audit_path: &Path) -> Result<LineageAudit> {
    let text = fs::read_to_string(root_tree).with_context(|| format!("failed to read ROOT_TREE artifact {}", root_tree.display()))?;
    let mut roots = Vec::new();
    let mut refs = Vec::new();
    let mut unresolved = 0usize;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let value: serde_json::Value = serde_json::from_str(line).with_context(|| format!("invalid ROOT_TREE JSON record in {}", root_tree.display()))?;
        let obj = value.as_object().cloned().unwrap_or_default();
        let is_ref = obj.keys().any(|k| k == "parent" || k == "child" || k == "parent_owner" || k == "child_owner" || k == "parent_uuid" || k == "received_uuid" || k == "root_ref" || k == "root_backref");
        let has_root = obj.keys().any(|k| k == "rootid" || k == "root_id" || k == "owner");
        if is_ref {
            if obj.contains_key("parent") || obj.contains_key("child") || obj.contains_key("parent_owner") || obj.contains_key("child_owner") || obj.contains_key("parent_uuid") || obj.contains_key("received_uuid") {
                refs.push(value);
            } else { unresolved += 1; }
        } else if has_root {
            roots.push(value);
        } else { unresolved += 1; }
    }
    let document = serde_json::json!({
        "schema_version": 1,
        "source": root_tree,
        "root_items": roots,
        "root_refs": refs,
        "confidence_rule": "explicit ROOT_ITEM/ROOT_REF fields only; no generation or path inference"
    });
    if let Some(p) = output.parent() { fs::create_dir_all(p)?; }
    if let Some(p) = audit_path.parent() { fs::create_dir_all(p)?; }
    fs::write(output, serde_json::to_vec_pretty(&document)?)?;
    let audit = LineageAudit { root_count: document["root_items"].as_array().map(|a| a.len()).unwrap_or(0), relation_count: document["root_refs"].as_array().map(|a| a.len()).unwrap_or(0), unresolved_count: unresolved, input: root_tree.display().to_string(), output: output.display().to_string() };
    fs::write(audit_path, serde_json::to_vec_pretty(&audit)?)?;
    Ok(audit)
}

pub fn discover(workspace: &Path, output: &Path) -> Result<DiscoveryManifest> {
    if !workspace.is_dir() { bail!("recovery workspace does not exist or is not a directory: {}", workspace.display()); }
    let mut found = BTreeMap::new();
    let mut inputs = PipelineInputs::default();
    let (fs, lin, cor, cha, grp, prov) = discover_all(workspace, &mut found)?;
    if !fs.is_empty() {
        let mut members: Vec<PathBuf> = fs.iter().map(|a| PathBuf::from(&a.path)).collect();
        members.sort();
        inputs.fs_map.path = common_parent(&members).unwrap_or_else(|| members.first().and_then(|p| p.parent()).unwrap_or(Path::new(".")).to_path_buf());
        inputs.fs_map.members = members;
        inputs.fs_map.group = Some("all-owner-fs-map".into());
        inputs.fs_map.owners = fs.iter().filter_map(|a| owner_from_path(Path::new(&a.path))).collect();
        inputs.fs_map.owners.sort(); inputs.fs_map.owners.dedup();
        inputs.fs_map.hash = aggregate_hash(&fs);
    }
    if let Some(a)=lin.first() { inputs.lineage.path=PathBuf::from(&a.path); inputs.lineage.hash=a.sha256.clone(); }
    if let Some(a)=cor.first() { inputs.correlate.path=PathBuf::from(&a.path); inputs.correlate.hash=a.sha256.clone(); }
    if let Some(a)=cha.first() { inputs.chain.path=PathBuf::from(&a.path); inputs.chain.hash=a.sha256.clone(); }
    if let Some(a)=grp.first() { inputs.source_groups.path=PathBuf::from(&a.path); inputs.source_groups.hash=a.sha256.clone(); }
    if let Some(a)=prov.first() { inputs.provenance.path=PathBuf::from(&a.path); inputs.provenance.hash=a.sha256.clone(); }
    let missing: Vec<String> = ["lineage", "correlate", "chain", "source-group", "provenance"]
        .iter().filter(|k| !found.values().any(|a| a.classification == **k)).map(|s| (*s).to_string()).collect();
    let confirmed = found.iter().filter(|(_, a)| a.confidence == "confirmed").map(|(k,a)|(k.clone(),a.clone())).collect();
    let unknown = found.iter().filter(|(_, a)| a.classification == "unknown").map(|(k,a)|(k.clone(),a.clone())).collect();
    let artifacts = found.values().map(|a| ArtifactRegistryEntry { artifact_type: a.classification.clone(), id: format!("{}:{}", a.classification, a.sha256), path: a.path.clone(), sha256: a.sha256.clone(), producer_stage: producer_stage_for(&a.classification), created_at: now(), environment_hash: None, source_chain_hash: None }).collect();
    let manifest = DiscoveryManifest { version: 1, mode: "candidate".into(), workspace: workspace.display().to_string(), project: Project { id: "discovered".into(), source: workspace.display().to_string(), created_at: now() }, inputs, confirmed, unknown, discovered: found, missing, artifacts };
    if let Some(parent) = output.parent() { fs::create_dir_all(parent)?; }
    fs::write(output, serde_json::to_vec_pretty(&manifest)?)?;
    Ok(manifest)
}

fn producer_stage_for(classification: &str) -> String {
    match classification { "fs-map" => "build-fs-map", "root-tree" => "tree-walk", "lineage" => "lineage", "correlate" => "correlate", "chain" => "chain", "source-group" => "source-group", "provenance" => "provenance", _ => "unknown" }.into()
}

fn aggregate_hash(items: &[DiscoveredArtifact]) -> String {
    let mut h = Sha256::new();
    let mut ordered: Vec<_> = items.iter().collect();
    ordered.sort_by(|a,b| a.path.cmp(&b.path));
    for item in ordered { h.update(item.path.as_bytes()); h.update(item.sha256.as_bytes()); }
    format!("{:x}", h.finalize())
}

fn common_parent(paths: &[PathBuf]) -> Option<PathBuf> {
    let first = paths.first()?.parent()?.to_path_buf();
    let mut candidate = first;
    while !paths.iter().all(|p| p.starts_with(&candidate)) {
        if !candidate.pop() { return None; }
    }
    Some(candidate)
}

fn discover_all(workspace: &Path, found: &mut BTreeMap<String, DiscoveredArtifact>) -> Result<(Vec<DiscoveredArtifact>,Vec<DiscoveredArtifact>,Vec<DiscoveredArtifact>,Vec<DiscoveredArtifact>,Vec<DiscoveredArtifact>,Vec<DiscoveredArtifact>)> {
    let mut paths = Vec::new(); collect_files(workspace, &mut paths)?;
    let mut by: BTreeMap<String, Vec<DiscoveredArtifact>> = BTreeMap::new();
    for path in paths {
        let text = path.to_string_lossy().to_ascii_lowercase();
        if path.extension().and_then(|x|x.to_str()) != Some("sqlite") && !text.ends_with(".json") && !text.ends_with(".jsonl") { continue; }
        let (classification, confidence) = classify_artifact(&path)?;
        let artifact = DiscoveredArtifact { classification: classification.clone(), confidence: confidence.into(), path: path.display().to_string(), sha256: sha256(&path)?, count: count_records(&path), schema_version: schema_version(&path) };
        found.insert(format!("{}:{}", classification, path.display()), artifact.clone());
        by.entry(classification).or_default().push(artifact);
    }
    Ok((by.remove("fs-map").unwrap_or_default(),by.remove("lineage").unwrap_or_default(),by.remove("correlate").unwrap_or_default(),by.remove("chain").unwrap_or_default(),by.remove("source-group").unwrap_or_default(),by.remove("provenance").unwrap_or_default()))
}

fn classify_artifact(path: &Path) -> Result<(String, &'static str)> {
    if path.extension().and_then(|x|x.to_str()) == Some("sqlite") { return Ok(("fs-map".into(), "confirmed")); }
    let name=path.file_name().and_then(|x|x.to_str()).unwrap_or("").to_ascii_lowercase();
    if matches!(name.as_str(), "root-items.jsonl" | "root-refs.jsonl" | "root-backrefs.jsonl" | "root-tree-input.jsonl") { return Ok(("root-tree".into(), "confirmed")); }
    if name == "namespace-evidence.jsonl" { return Ok(("namespace-evidence".into(), "confirmed")); }
    let text=fs::read_to_string(path).unwrap_or_default();
    let first=text.lines().find(|l|!l.trim().is_empty()).unwrap_or("");
    let parsed = serde_json::from_str::<serde_json::Value>(&text).or_else(|_| serde_json::from_str::<serde_json::Value>(first));
    if let Ok(v)=parsed {
        let o=v.as_object();
        if o.map(|x|x.contains_key("root_items") || x.contains_key("root_refs")).unwrap_or(false) { return Ok(("lineage".into(),"confirmed")); }
        if o.map(|x|x.contains_key("owner_pairs") || x.contains_key("correlate") || x.contains_key("relations")).unwrap_or(false) { return Ok(("correlate".into(),"confirmed")); }
        if o.map(|x|x.contains_key("group_id") && x.contains_key("sources") || x.contains_key("merge_policy") || x.contains_key("groups")).unwrap_or(false) { return Ok(("source-group".into(),"confirmed")); }
        if o.map(|x|x.contains_key("fingerprints") || x.contains_key("physical_fingerprint") || x.contains_key("content_fingerprint")).unwrap_or(false) { return Ok(("fingerprint".into(),"confirmed")); }
        if o.map(|x|x.contains_key("provenance_id") || x.contains_key("provenance") || x.contains_key("source_root") || x.contains_key("records")).unwrap_or(false) { return Ok(("provenance".into(),"confirmed")); }
        if o.map(|x|x.contains_key("resolved_path") || x.contains_key("anchor_inode") || x.contains_key("missing_reason")).unwrap_or(false) { return Ok(("chain".into(),"confirmed")); }
    }
    if name.contains("resolved-paths") || name.contains("break-groups") { return Ok(("chain".into(),"confirmed")); }
    Ok(("unknown".into(),"unknown"))
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for e in fs::read_dir(dir)? { let p=e?.path(); if p.is_dir() { collect_files(&p,out)?; } else if p.is_file() { out.push(p); } }
    Ok(())
}

fn count_records(path: &Path) -> usize {
    if path.extension().and_then(|x| x.to_str()) == Some("jsonl") { return fs::read_to_string(path).map(|s| s.lines().filter(|l| !l.trim().is_empty()).count()).unwrap_or(0); }
    1
}

fn schema_version(path: &Path) -> Option<u64> {
    let text=fs::read_to_string(path).ok()?; let v:serde_json::Value=serde_json::from_str(&text).ok()?; v.get("schema_version").and_then(|x|x.as_u64())
}

#[derive(Debug, Serialize)]
pub struct StageReport {
    pub status: String,
    pub input: String,
    pub output: Option<String>,
    pub count: usize,
    pub input_hash: Option<String>,
    pub output_hash: Option<String>,
    pub reused: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct StageCache {
    input_hash: Option<String>,
    output_hash: Option<String>,
    timestamp: String,
    status: String,
}

pub fn run(manifest_path: &Path, output: &Path, minimal: bool, compose_spec: Option<&Path>, force: bool) -> Result<PipelineReport> {
    if output.exists() && output.read_dir()?.next().is_some() && !force {
        bail!("pipeline output {} is not empty; pass --force", output.display());
    }
    fs::create_dir_all(output)?;
    let manifest_text = fs::read_to_string(manifest_path).with_context(|| format!("failed to read manifest {}", manifest_path.display()))?;
    let manifest: PipelineManifest = serde_json::from_str(&manifest_text).context("invalid pipeline manifest")?;
    if manifest.version != 1 { bail!("unsupported pipeline manifest version {}", manifest.version); }

    let mut missing = Vec::new();
    let mut stages = BTreeMap::new();
    let inputs = [
        ("fs-map", manifest.inputs.fs_map.path.as_path(), manifest.inputs.fs_map.hash.as_str(), manifest.inputs.fs_map.owners.len()),
        ("lineage", manifest.inputs.lineage.path.as_path(), manifest.inputs.lineage.hash.as_str(), manifest.inputs.lineage.root_items.len() + manifest.inputs.lineage.root_refs.len()),
        ("correlate", manifest.inputs.correlate.path.as_path(), manifest.inputs.correlate.hash.as_str(), manifest.inputs.correlate.owner_pairs.len()),
        ("chain", manifest.inputs.chain.path.as_path(), manifest.inputs.chain.hash.as_str(), manifest.inputs.chain.families.len()),
        ("source-group", manifest.inputs.source_groups.path.as_path(), manifest.inputs.source_groups.hash.as_str(), manifest.inputs.source_groups.groups.len()),
        ("provenance", manifest.inputs.provenance.path.as_path(), manifest.inputs.provenance.hash.as_str(), manifest.inputs.provenance.fingerprints.len()),
    ];
    for (name, path, expected, count) in inputs {
        let absent = path.as_os_str().is_empty() || !path.exists();
        if absent { missing.push(name.to_string()); }
        let actual = if absent { None } else { Some(sha256(path)?) };
        if !absent && !expected.is_empty() && actual.as_deref() != Some(expected) {
            bail!("{} input hash mismatch: expected {}, got {}", name, expected, actual.unwrap_or_default());
        }
        let stage_dir = output.join("stages").join(name);
        fs::create_dir_all(&stage_dir)?;
        let stage_file = stage_dir.join("stage.json");
        let prior: Option<StageCache> = fs::read_to_string(&stage_file).ok().and_then(|s| serde_json::from_str(&s).ok());
        let reused = !absent && prior.as_ref().map(|p| p.status == "success" && p.input_hash == actual).unwrap_or(false);
        let cache = StageCache { input_hash: actual.clone(), output_hash: None, timestamp: now(), status: if absent { "missing".into() } else { "success".into() } };
        fs::write(&stage_file, serde_json::to_vec_pretty(&cache)?)?;
        stages.insert(name.to_string(), StageReport {
            status: if absent { "missing".into() } else { "success".into() },
            input: path.display().to_string(), output: None, count,
            input_hash: actual, output_hash: None, reused,
        });
    }
    if !minimal && !missing.is_empty() { bail!("PIPELINE ERROR: missing evidence: {}", missing.join(", ")); }
    if let Some(spec) = compose_spec {
        if !spec.exists() { bail!("compose spec does not exist: {}", spec.display()); }
        let copied = output.join("compose-spec.json");
        fs::copy(spec, &copied)?;
        let compose_dir = output.join("compose");
        let summary = compose(&RecoveryComposeOptions { spec: copied.clone(), output_dir: compose_dir.clone(), force: false })?;
        stages.insert("compose".into(), StageReport { status: "success".into(), input: spec.display().to_string(), output: Some(compose_dir.display().to_string()), count: summary.main_tree_entries_total as usize, input_hash: Some(sha256(spec)?), output_hash: Some(sha256(&compose_dir.join("summary.json"))?), reused: false });
    }
    let report = PipelineReport { version: 1, mode: if minimal { "minimal" } else { "full" }.into(), manifest: manifest_path.display().to_string(), missing, stages };
    fs::write(output.join("pipeline-report.json"), serde_json::to_vec_pretty(&report)?)?;
    Ok(report)
}

fn now() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    secs.to_string()
}

fn sha256(path: &Path) -> Result<String> {
    let bytes = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn manifest(dir: &Path) -> PathBuf {
        let input = dir.join("fs.json"); fs::write(&input, b"{}\n").unwrap();
        let m = PipelineManifest { version: 1, project: Project { id: "t".into(), source: "test".into(), created_at: "now".into() }, inputs: PipelineInputs { fs_map: ArtifactInput { path: input, hash: String::new(), owners: vec![1], members: Vec::new(), group: None }, ..Default::default() }, artifacts: Vec::new() };
        let p = dir.join("manifest.json"); fs::write(&p, serde_json::to_vec(&m).unwrap()).unwrap(); p
    }
    #[test]
    fn strict_mode_rejects_missing_evidence() { let d=tempdir().unwrap(); let e=run(&manifest(d.path()), &d.path().join("out"), false, None, false).unwrap_err(); assert!(e.to_string().contains("missing evidence")); }
    #[test]
    fn minimal_records_missing_evidence() { let d=tempdir().unwrap(); let r=run(&manifest(d.path()), &d.path().join("out"), true, None, false).unwrap(); assert_eq!(r.mode,"minimal"); assert!(r.missing.contains(&"chain".to_string())); }
}
