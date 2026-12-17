// SPDX-License-Identifier: GPL-3.0-or-later

//! The generic, spec-driven base compose pipeline: loads one namespace's
//! base fs-map, optionally reattaches its resolved inode_ref chain,
//! processes its break-groups per `BreakGroupPolicy`, optionally runs
//! cross-snapshot prefix recovery (`CorrelateRecoverySpec`), and applies
//! chain-stitch -- entirely driven by `BaseNamespaceSpec`/
//! `BaseRecoveryPolicy`. No owner number is ever compared or matched on;
//! every behavioral difference the old owner=256/259/81900 pipelines had
//! is expressed as policy data instead (see `spec::normalize_legacy_spec`
//! for where the literal 256/259/81900/81891 values live).

use super::model::{CatalogEntry, ChainStitchStats, EvidenceLink, ProvenanceRecord, SyntheticDirectoryRecord};
use super::output::{join_root, read_jsonl, write_jsonl};
use super::spec::{BaseNamespaceSpec, BreakGroupPolicy};
use crate::chain_stitch::{build_family_index, resolve_chain, ChainOutcome, FsMapSource};
use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

/// Outcome of one namespace's optional cross-snapshot prefix-recovery
/// (`CorrelateRecoverySpec`) step.
pub(crate) struct CorrelateOutcome {
    pub(crate) prefix_high_applied_groups: usize,
    pub(crate) prefix_high_applied_paths: usize,
    pub(crate) medium_prefix_len: usize,
    pub(crate) ambiguous_len: usize,
    pub(crate) no_evidence_len: usize,
    pub(crate) skipped_insufficient_evidence: usize,
}

/// Audit-only outcome of `compose_base_namespace` (entries are returned
/// separately, see that function's return type).
pub(crate) struct BaseNamespaceResult {
    pub(crate) namespace_id: String,
    pub(crate) owner: u64,
    pub(crate) base_count: usize,
    pub(crate) chain_applied: usize,
    pub(crate) syn_dirs_created: usize,
    pub(crate) syn_members_applied: usize,
    pub(crate) skipped_base_exists: usize,
    pub(crate) medium_candidates_len: usize,
    pub(crate) low_candidates_len: usize,
    pub(crate) chain_stitch: ChainStitchStats,
    pub(crate) correlate: Option<CorrelateOutcome>,
}

/// Everything `compose_base_pipeline` produces: every namespace's merged
/// entries plus the shared provenance/evidence/synthetic-dir collections
/// (shared because provenance/evidence ids are a single global sequence
/// across all namespaces, exactly as the old fixed-3-owner code had them).
pub(crate) struct BasePipelineResult {
    pub(crate) all_entries: Vec<CatalogEntry>,
    pub(crate) provenance: Vec<ProvenanceRecord>,
    pub(crate) evidence: Vec<EvidenceLink>,
    pub(crate) synthetic_dirs: Vec<SyntheticDirectoryRecord>,
    pub(crate) prov_seq: u64,
    pub(crate) ev_seq: u64,
    pub(crate) namespace_results: Vec<BaseNamespaceResult>,
}

/// Runs `compose_base_namespace` for every namespace in spec order (never
/// branching on `owner`), accumulating the shared provenance/evidence/
/// synthetic-dir sequences and merging every namespace's entries into one
/// list, in the same order the old fixed 256/259/81900 calls produced.
pub(crate) fn compose_base_pipeline(namespaces: &[BaseNamespaceSpec], output_dir: &Path) -> Result<BasePipelineResult> {
    let mut all_entries: Vec<CatalogEntry> = Vec::new();
    let mut provenance: Vec<ProvenanceRecord> = Vec::new();
    let mut evidence: Vec<EvidenceLink> = Vec::new();
    let mut synthetic_dirs: Vec<SyntheticDirectoryRecord> = Vec::new();
    let mut prov_seq = 0u64;
    let mut ev_seq = 0u64;
    let mut namespace_results = Vec::new();

    for ns in namespaces {
        let (entries, result) = compose_base_namespace(ns, output_dir, &mut provenance, &mut evidence, &mut synthetic_dirs, &mut prov_seq, &mut ev_seq)?;
        all_entries.extend(entries);
        namespace_results.push(result);
    }

    Ok(BasePipelineResult {
        all_entries,
        provenance,
        evidence,
        synthetic_dirs,
        prov_seq,
        ev_seq,
        namespace_results,
    })
}

/// Composes one base namespace: load base -> apply resolved chain (if
/// `recovery_policy.apply_resolved_chain`) -> process break-groups (per
/// `recovery_policy.break_group_policy`) -> optional correlate recovery
/// (if `correlate.is_some()`) -> chain-stitch (opt-in via
/// `snapshot_shared_fs_maps`, already fully generic). Writes this
/// namespace's mid-pipeline candidate/unresolved JSONL files (named from
/// `namespace_id`, never a literal owner number) at the same point in
/// program order the old per-owner functions did.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compose_base_namespace(
    spec: &BaseNamespaceSpec,
    output_dir: &Path,
    provenance: &mut Vec<ProvenanceRecord>,
    evidence: &mut Vec<EvidenceLink>,
    synthetic_dirs: &mut Vec<SyntheticDirectoryRecord>,
    prov_seq: &mut u64,
    ev_seq: &mut u64,
) -> Result<(Vec<CatalogEntry>, BaseNamespaceResult)> {
    let conn = Connection::open_with_flags(&spec.fs_map, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("failed to open {}", spec.fs_map.display()))?;
    let root_id = owner_root_id(&conn, spec.owner)?;
    let root_generation = owner_root_generation(&conn, root_id)?;
    let (mut entries, inode_meta) = load_base_entries(&conn, root_id, spec.owner, &spec.logical_root, &spec.btrfs_internal_name, root_generation)?;
    let base_count = entries.len();
    let mut base_paths: BTreeSet<String> = entries.iter().map(|e| e.composed_path.clone()).collect();
    let mut skipped_base_exists = 0usize;

    // ---- resolved-chain reattach ----
    let mut chain_applied = 0usize;
    if spec.recovery_policy.apply_resolved_chain {
        let resolved: Vec<ChainResolvedPath> = read_jsonl(&spec.chain_dir.join("resolved-paths.jsonl"))?;
        for r in &resolved {
            if r.confidence != "high" || r.resolution_method != "inode_ref_chain" {
                continue;
            }
            let composed_path = join_root(&spec.logical_root, &r.recovered_path);
            if base_paths.contains(&composed_path) {
                skipped_base_exists += 1;
                continue;
            }
            base_paths.insert(composed_path.clone());
            *prov_seq += 1;
            let prov_id = format!("prov-{prov_seq:08}");
            *ev_seq += 1;
            let ev_id = format!("ev-{ev_seq:08}");
            let description = if spec.recovery_policy.resolved_chain_provenance_includes_chain_field {
                format!("inode_ref_chain reattach: inode={} anchor_inode={} chain={:?}", r.inode, r.anchor_inode, r.source_parent_chain)
            } else {
                format!("inode_ref_chain reattach: inode={} anchor_inode={}", r.inode, r.anchor_inode)
            };
            provenance.push(ProvenanceRecord {
                provenance_id: prov_id.clone(),
                composed_path: composed_path.clone(),
                owner: spec.owner,
                source_root: Some(root_id),
                source_generation: root_generation,
                source_path: Some(r.anchor_known_path.clone()),
                description,
            });
            evidence.push(EvidenceLink {
                evidence_id: ev_id.clone(),
                composed_path: composed_path.clone(),
                kind: "inode_ref_chain".to_string(),
                member_inode: Some(r.inode),
                matched_reference_path: None,
            });
            entries.push(CatalogEntry {
                composed_path,
                logical_root: spec.logical_root.clone(),
                owner: spec.owner,
                inode: r.inode,
                file_type: file_type_from_mode(inode_meta.get(&r.inode).and_then(|m| m.mode)).to_string(),
                size: inode_meta.get(&r.inode).and_then(|m| m.size),
                completeness: "unknown".to_string(),
                source_root: Some(root_id),
                source_generation: root_generation,
                source_path: Some(r.anchor_known_path.clone()),
                resolution_method: "inode_ref_chain".to_string(),
                confidence: "high".to_string(),
                physical_fingerprint: None,
                inline_hash: None,
                synthetic_root: false,
                synthetic_path_component: false,
                missing_directory_inode: None,
                anchor_inode: Some(r.anchor_inode),
                original_directory_name: None,
                visible_mount_name: "unresolved".to_string(),
                btrfs_internal_name: spec.btrfs_internal_name.clone(),
                reference_owner: None,
                provenance_ids: vec![prov_id],
                evidence_ids: vec![ev_id],
                conflict_id: None,
                version_group_id: None,
                candidate_status: "applied".to_string(),
            });
            chain_applied += 1;
        }
    }

    // ---- namespace-evidence (needed by break-group processing and/or correlate) ----
    let need_namespace_evidence = spec.recovery_policy.break_group_policy != BreakGroupPolicy::Ignore || spec.correlate.is_some();
    let mut chain_names_by_orphan: HashMap<u64, Vec<String>> = HashMap::new();
    if need_namespace_evidence {
        let namespace_evidence: Vec<ChainEvidence> = read_jsonl(&spec.chain_dir.join("namespace-evidence.jsonl"))?;
        for e in &namespace_evidence {
            if e.kind == "broken" {
                chain_names_by_orphan.insert(e.orphan_inode, e.chain_names.clone());
            }
        }
    }

    // ---- break-group policy ----
    let mut syn_dirs_created = 0usize;
    let mut syn_members_applied = 0usize;
    let mut medium_candidates: Vec<serde_json::Value> = Vec::new();
    let mut low_candidates: Vec<serde_json::Value> = Vec::new();

    match spec.recovery_policy.break_group_policy {
        BreakGroupPolicy::Ignore => {}
        BreakGroupPolicy::SyntheticByConfidence => {
            let break_groups: Vec<ChainBreakGroup> = read_jsonl(&spec.chain_dir.join("break-groups.jsonl"))?;
            for group in &break_groups {
                if group.structure_confidence != "high" {
                    let value = serde_json::to_value(group)?;
                    if group.structure_confidence == "medium" {
                        medium_candidates.push(value);
                    } else {
                        low_candidates.push(value);
                    }
                    continue;
                }

                let synthetic_name = format!("__missing_dir_inode_{}", group.missing_ancestor_inode);
                let synthetic_dir_path = format!("{}/{}", spec.logical_root.trim_end_matches('/'), synthetic_name);
                synthetic_dirs.push(SyntheticDirectoryRecord {
                    owner: spec.owner,
                    logical_root: spec.logical_root.clone(),
                    synthetic_path: synthetic_dir_path.clone(),
                    missing_directory_inode: group.missing_ancestor_inode,
                    structure_confidence: group.structure_confidence.clone(),
                    member_count: group.member_count,
                });
                syn_dirs_created += 1;

                for &member_inode in &group.member_inodes {
                    let Some(chain) = chain_names_by_orphan.get(&member_inode) else {
                        continue;
                    };
                    let suffix = chain.iter().rev().cloned().collect::<Vec<_>>().join("/");
                    let composed_path = format!("{synthetic_dir_path}/{suffix}");
                    if base_paths.contains(&composed_path) {
                        skipped_base_exists += 1;
                        continue;
                    }
                    base_paths.insert(composed_path.clone());
                    *prov_seq += 1;
                    let prov_id = format!("prov-{prov_seq:08}");
                    *ev_seq += 1;
                    let ev_id = format!("ev-{ev_seq:08}");
                    provenance.push(ProvenanceRecord {
                        provenance_id: prov_id.clone(),
                        composed_path: composed_path.clone(),
                        owner: spec.owner,
                        source_root: Some(root_id),
                        source_generation: root_generation,
                        source_path: None,
                        description: format!("shared_unresolved_ancestor_inode_ref_chain: anchor={} member_inode={}", group.missing_ancestor_inode, member_inode),
                    });
                    evidence.push(EvidenceLink {
                        evidence_id: ev_id.clone(),
                        composed_path: composed_path.clone(),
                        kind: "inode_ref_chain_partial".to_string(),
                        member_inode: Some(member_inode),
                        matched_reference_path: None,
                    });
                    entries.push(CatalogEntry {
                        composed_path,
                        logical_root: spec.logical_root.clone(),
                        owner: spec.owner,
                        inode: member_inode,
                        file_type: file_type_from_mode(inode_meta.get(&member_inode).and_then(|m| m.mode)).to_string(),
                        size: inode_meta.get(&member_inode).and_then(|m| m.size),
                        completeness: "unknown".to_string(),
                        source_root: Some(root_id),
                        source_generation: root_generation,
                        source_path: None,
                        resolution_method: "shared_unresolved_ancestor_inode_ref_chain".to_string(),
                        confidence: "high".to_string(),
                        physical_fingerprint: None,
                        inline_hash: None,
                        synthetic_root: false,
                        synthetic_path_component: true,
                        missing_directory_inode: Some(group.missing_ancestor_inode),
                        anchor_inode: Some(group.missing_ancestor_inode),
                        original_directory_name: None,
                        visible_mount_name: "unresolved".to_string(),
                        btrfs_internal_name: spec.btrfs_internal_name.clone(),
                        reference_owner: None,
                        provenance_ids: vec![prov_id],
                        evidence_ids: vec![ev_id],
                        conflict_id: None,
                        version_group_id: None,
                        candidate_status: "applied".to_string(),
                    });
                    syn_members_applied += 1;
                }
            }
        }
        BreakGroupPolicy::AlwaysVisibleSingleFilename => {
            let break_groups: Vec<ChainBreakGroup> = read_jsonl(&spec.chain_dir.join("break-groups.jsonl"))?;
            for group in &break_groups {
                let synthetic_name = format!("__unresolved_anchor_inode_{}__", group.missing_ancestor_inode);
                let synthetic_dir_path = format!("{}/{}", spec.logical_root.trim_end_matches('/'), synthetic_name);
                synthetic_dirs.push(SyntheticDirectoryRecord {
                    owner: spec.owner,
                    logical_root: spec.logical_root.clone(),
                    synthetic_path: synthetic_dir_path.clone(),
                    missing_directory_inode: group.missing_ancestor_inode,
                    structure_confidence: group.structure_confidence.clone(),
                    member_count: group.member_count,
                });
                syn_dirs_created += 1;

                for &member_inode in &group.member_inodes {
                    let Some(chain) = chain_names_by_orphan.get(&member_inode) else {
                        continue;
                    };
                    // real filename, deepest (first) component only -- no fabricated subdirectories.
                    let original_filename = chain.first().cloned().unwrap_or_default();
                    let composed_path = format!("{synthetic_dir_path}/{original_filename}");
                    if base_paths.contains(&composed_path) {
                        skipped_base_exists += 1;
                        continue;
                    }
                    base_paths.insert(composed_path.clone());
                    *prov_seq += 1;
                    let prov_id = format!("prov-{prov_seq:08}");
                    *ev_seq += 1;
                    let ev_id = format!("ev-{ev_seq:08}");
                    provenance.push(ProvenanceRecord {
                        provenance_id: prov_id.clone(),
                        composed_path: composed_path.clone(),
                        owner: spec.owner,
                        source_root: Some(root_id),
                        source_generation: root_generation,
                        source_path: None,
                        description: format!(
                            "partial_inode_ref_chain: anchor={} member_inode={} original_filename={}",
                            group.missing_ancestor_inode, member_inode, original_filename
                        ),
                    });
                    evidence.push(EvidenceLink {
                        evidence_id: ev_id.clone(),
                        composed_path: composed_path.clone(),
                        kind: "inode_ref_chain_partial".to_string(),
                        member_inode: Some(member_inode),
                        matched_reference_path: None,
                    });
                    entries.push(CatalogEntry {
                        composed_path,
                        logical_root: spec.logical_root.clone(),
                        owner: spec.owner,
                        inode: member_inode,
                        file_type: file_type_from_mode(inode_meta.get(&member_inode).and_then(|m| m.mode)).to_string(),
                        size: inode_meta.get(&member_inode).and_then(|m| m.size),
                        completeness: "unknown".to_string(),
                        source_root: Some(root_id),
                        source_generation: root_generation,
                        source_path: None,
                        resolution_method: "partial_inode_ref_chain".to_string(),
                        confidence: "low".to_string(),
                        physical_fingerprint: None,
                        inline_hash: None,
                        synthetic_root: false,
                        synthetic_path_component: true,
                        missing_directory_inode: Some(group.missing_ancestor_inode),
                        anchor_inode: Some(group.missing_ancestor_inode),
                        original_directory_name: None,
                        visible_mount_name: "unresolved".to_string(),
                        btrfs_internal_name: spec.btrfs_internal_name.clone(),
                        reference_owner: None,
                        provenance_ids: vec![prov_id],
                        evidence_ids: vec![ev_id],
                        conflict_id: None,
                        version_group_id: None,
                        candidate_status: "applied".to_string(),
                    });
                    syn_members_applied += 1;
                }
            }
        }
    }

    if spec.recovery_policy.emit_medium_candidates {
        write_jsonl(&output_dir.join(format!("candidates/{}-medium.jsonl", spec.namespace_id)), &medium_candidates)?;
    }
    if spec.recovery_policy.emit_low_candidates {
        write_jsonl(&output_dir.join(format!("candidates/{}-low.jsonl", spec.namespace_id)), &low_candidates)?;
    }

    // ---- optional correlate (cross-snapshot prefix recovery) ----
    let mut skipped_insufficient_evidence = 0usize;
    let correlate_outcome = if let Some(correlate) = &spec.correlate {
        let inode_modes = load_inode_modes(&spec.fs_map, spec.owner)?;
        let compose_ready: Vec<CorrelateRecoveredGroup> = read_jsonl(&correlate.evidence_dir.join("compose-ready.jsonl"))?;
        let recovered_all: Vec<CorrelateRecoveredGroup> = read_jsonl(&correlate.evidence_dir.join("recovered-group-names.jsonl"))?;
        let ambiguous: Vec<CorrelateAmbiguous> = read_jsonl(&correlate.evidence_dir.join("ambiguous-prefixes.jsonl"))?;
        let no_evidence: Vec<CorrelateUnresolvedGroup> = read_jsonl(&correlate.evidence_dir.join("unresolved-break-groups.jsonl"))?;

        let compose_ready_anchors: BTreeSet<u64> = compose_ready.iter().map(|g| g.missing_ancestor_inode).collect();
        let medium_prefix: Vec<&CorrelateRecoveredGroup> = recovered_all.iter().filter(|g| !compose_ready_anchors.contains(&g.missing_ancestor_inode)).collect();

        write_jsonl(&output_dir.join(format!("candidates/{}-medium-prefix.jsonl", spec.namespace_id)), &medium_prefix)?;
        write_jsonl(&output_dir.join(format!("unresolved/{}-ambiguous-prefix.jsonl", spec.namespace_id)), &ambiguous)?;
        write_jsonl(&output_dir.join(format!("unresolved/{}-no-evidence-groups.jsonl", spec.namespace_id)), &no_evidence)?;

        let mut prefix_high_applied_groups = 0usize;
        let mut prefix_high_applied_paths = 0usize;

        for group in &compose_ready {
            if group.confidence != correlate.required_confidence
                || (correlate.reject_competing_prefixes && !group.competing_prefixes.is_empty())
                || group.supporting_member_count < correlate.min_supporting_members
            {
                skipped_insufficient_evidence += 1;
                continue;
            }
            prefix_high_applied_groups += 1;
            for &member_inode in &group.supporting_member_inodes {
                let Some(chain) = chain_names_by_orphan.get(&member_inode) else {
                    continue;
                };
                let suffix = chain.iter().rev().cloned().collect::<Vec<_>>().join("/");
                let prefix = group.recovered_prefix_from_owner_81891.trim_end_matches('/');
                let composed_path = format!("{}{}/{}", spec.logical_root.trim_end_matches('/'), prefix, suffix);
                if base_paths.contains(&composed_path) {
                    skipped_base_exists += 1;
                    continue;
                }
                base_paths.insert(composed_path.clone());
                *prov_seq += 1;
                let prov_id = format!("prov-{prov_seq:08}");
                *ev_seq += 1;
                let ev_id = format!("ev-{ev_seq:08}");
                provenance.push(ProvenanceRecord {
                    provenance_id: prov_id.clone(),
                    composed_path: composed_path.clone(),
                    owner: spec.owner,
                    source_root: None,
                    source_generation: None,
                    source_path: None,
                    description: format!(
                        "cross_snapshot_prefix_recovery: anchor={} member_inode={} recovered_prefix={} reference_owner={} ({} used only as fingerprint/path evidence source, node not copied)",
                        group.missing_ancestor_inode, member_inode, group.recovered_prefix_from_owner_81891, correlate.reference_owner, correlate.reference_owner
                    ),
                });
                evidence.push(EvidenceLink {
                    evidence_id: ev_id.clone(),
                    composed_path: composed_path.clone(),
                    kind: "cross_snapshot_fingerprint".to_string(),
                    member_inode: Some(member_inode),
                    matched_reference_path: Some(format!("{}/{}", group.recovered_prefix_from_owner_81891, suffix)),
                });
                entries.push(CatalogEntry {
                    composed_path,
                    logical_root: spec.logical_root.clone(),
                    owner: spec.owner,
                    inode: member_inode,
                    file_type: file_type_from_mode(inode_modes.get(&member_inode).copied()).to_string(),
                    size: None,
                    completeness: "unknown".to_string(),
                    source_root: None,
                    source_generation: None,
                    source_path: None,
                    resolution_method: "cross_snapshot_prefix_recovery".to_string(),
                    confidence: "high".to_string(),
                    physical_fingerprint: None,
                    inline_hash: None,
                    synthetic_root: false,
                    synthetic_path_component: false,
                    missing_directory_inode: Some(group.missing_ancestor_inode),
                    anchor_inode: Some(group.missing_ancestor_inode),
                    original_directory_name: None,
                    visible_mount_name: "unresolved".to_string(),
                    btrfs_internal_name: spec.btrfs_internal_name.clone(),
                    reference_owner: Some(correlate.reference_owner),
                    provenance_ids: vec![prov_id],
                    evidence_ids: vec![ev_id],
                    conflict_id: None,
                    version_group_id: None,
                    candidate_status: "applied".to_string(),
                });
                prefix_high_applied_paths += 1;
            }
        }

        Some(CorrelateOutcome {
            prefix_high_applied_groups,
            prefix_high_applied_paths,
            medium_prefix_len: medium_prefix.len(),
            ambiguous_len: ambiguous.len(),
            no_evidence_len: no_evidence.len(),
            skipped_insufficient_evidence,
        })
    } else {
        None
    };

    // ---- chain-stitch (already fully generic; opt-in via snapshot_shared_fs_maps) ----
    let chain_stitch = apply_chain_stitch(&mut entries, spec, provenance, prov_seq)?;

    let result = BaseNamespaceResult {
        namespace_id: spec.namespace_id.clone(),
        owner: spec.owner,
        base_count,
        chain_applied,
        syn_dirs_created,
        syn_members_applied,
        skipped_base_exists,
        medium_candidates_len: medium_candidates.len(),
        low_candidates_len: low_candidates.len(),
        chain_stitch,
        correlate: correlate_outcome,
    };
    Ok((entries, result))
}

pub(crate) fn owner_root_id(conn: &Connection, owner: u64) -> Result<i64> {
    conn.query_row("SELECT id FROM roots WHERE owner=?1 ORDER BY root_generation DESC LIMIT 1", [owner as i64], |row| row.get(0))
        .with_context(|| format!("no root found for owner={owner}"))
}

pub(crate) fn owner_root_generation(conn: &Connection, root_id: i64) -> Result<Option<i64>> {
    Ok(conn.query_row("SELECT root_generation FROM roots WHERE id=?1", [root_id], |row| row.get(0))?)
}

pub(crate) fn load_inode_modes(fs_map: &Path, owner: u64) -> Result<HashMap<u64, i64>> {
    let conn = Connection::open_with_flags(fs_map, OpenFlags::SQLITE_OPEN_READ_ONLY).with_context(|| format!("failed to open {}", fs_map.display()))?;
    let root_id = owner_root_id(&conn, owner)?;
    let mut modes = HashMap::new();
    let mut stmt = conn.prepare("SELECT inode, mode FROM inodes WHERE root_id=?1")?;
    let mut rows = stmt.query([root_id])?;
    while let Some(row) = rows.next()? {
        let inode: u64 = row.get::<_, i64>(0)? as u64;
        let mode: Option<i64> = row.get(1)?;
        if let Some(m) = mode {
            modes.insert(inode, m);
        }
    }
    Ok(modes)
}

pub(crate) fn file_type_from_mode(mode: Option<i64>) -> &'static str {
    match mode {
        Some(m) => match (m as u32) & 0o170000 {
            0o040000 => "directory",
            0o100000 => "regular",
            0o120000 => "symlink",
            0 => "unknown",
            _ => "other",
        },
        None => "unknown",
    }
}

pub(crate) struct BaseInode {
    pub(crate) size: Option<i64>,
    pub(crate) mode: Option<i64>,
}

pub(crate) fn load_base_entries(
    conn: &Connection,
    root_id: i64,
    owner: u64,
    logical_root: &str,
    btrfs_internal_name: &str,
    root_generation: Option<i64>,
) -> Result<(Vec<CatalogEntry>, HashMap<u64, BaseInode>)> {
    let mut inode_meta: HashMap<u64, BaseInode> = HashMap::new();
    {
        let mut stmt = conn.prepare("SELECT inode, size, mode FROM inodes WHERE root_id=?1")?;
        let mut rows = stmt.query([root_id])?;
        while let Some(row) = rows.next()? {
            let inode: u64 = row.get::<_, i64>(0)? as u64;
            let size: Option<i64> = row.get(1)?;
            let mode: Option<i64> = row.get(2)?;
            inode_meta.insert(inode, BaseInode { size, mode });
        }
    }

    // A damaged/incomplete fs-map can retain an explicit DIR_ITEM/DIR_INDEX
    // target type even when the corresponding INODE_ITEM is absent.  Preserve
    // that objective metadata so a known directory is not rendered as
    // `unknown`; this is not path, owner, or generation inference.
    let mut directory_targets = HashSet::new();
    {
        let mut stmt = conn.prepare("SELECT DISTINCT target_inode FROM directory_entries WHERE root_id=?1 AND entry_type_name='DIR'")?;
        let mut rows = stmt.query([root_id])?;
        while let Some(row) = rows.next()? {
            directory_targets.insert(row.get::<_, i64>(0)? as u64);
        }
    }

    let mut entries = Vec::new();
    let mut stmt = conn.prepare("SELECT path, inode FROM paths WHERE root_id=?1 AND path_status='resolved'")?;
    let mut rows = stmt.query([root_id])?;
    while let Some(row) = rows.next()? {
        let path: String = row.get(0)?;
        let inode: u64 = row.get::<_, i64>(1)? as u64;
        let meta = inode_meta.get(&inode);
        let composed_path = join_root(logical_root, &path);
        entries.push(CatalogEntry {
            composed_path,
            logical_root: logical_root.to_string(),
            owner,
            inode,
            file_type: if meta.is_none() && directory_targets.contains(&inode) { "directory" } else { file_type_from_mode(meta.and_then(|m| m.mode)) }.to_string(),
            size: meta.and_then(|m| m.size),
            completeness: "complete".to_string(),
            source_root: Some(root_id),
            source_generation: root_generation,
            source_path: Some(path),
            resolution_method: "primary_base".to_string(),
            confidence: "high".to_string(),
            physical_fingerprint: None,
            inline_hash: None,
            synthetic_root: false,
            synthetic_path_component: false,
            missing_directory_inode: None,
            anchor_inode: None,
            original_directory_name: None,
            visible_mount_name: "unresolved".to_string(),
            btrfs_internal_name: btrfs_internal_name.to_string(),
            reference_owner: None,
            provenance_ids: Vec::new(),
            evidence_ids: Vec::new(),
            conflict_id: None,
            version_group_id: None,
            candidate_status: "applied".to_string(),
        });
    }
    Ok((entries, inode_meta))
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ChainResolvedPath {
    pub(crate) owner: u64,
    pub(crate) inode: u64,
    pub(crate) recovered_path: String,
    pub(crate) source_parent_chain: Vec<String>,
    pub(crate) anchor_known_path: String,
    pub(crate) anchor_inode: u64,
    pub(crate) resolution_method: String,
    pub(crate) confidence: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct ChainBreakGroup {
    pub(crate) owner: u64,
    pub(crate) missing_ancestor_inode: u64,
    pub(crate) member_count: usize,
    pub(crate) distinct_suffix_count: usize,
    pub(crate) distinct_fingerprint_count: usize,
    pub(crate) member_inodes: Vec<u64>,
    pub(crate) structure_confidence: String,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ChainEvidence {
    pub(crate) orphan_inode: u64,
    pub(crate) kind: String,
    pub(crate) chain_names: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct CorrelateRecoveredGroup {
    pub(crate) missing_ancestor_inode: u64,
    pub(crate) recovered_prefix_from_owner_81891: String,
    pub(crate) supporting_member_count: usize,
    pub(crate) supporting_member_inodes: Vec<u64>,
    pub(crate) confidence: String,
    pub(crate) competing_prefixes: Vec<String>,
    pub(crate) evidence_samples: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct CorrelateAmbiguous {
    #[serde(default)]
    pub(crate) missing_ancestor_inode: Option<u64>,
    #[serde(flatten)]
    pub(crate) rest: serde_json::Value,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct CorrelateUnresolvedGroup {
    #[serde(default)]
    pub(crate) missing_ancestor_inode: Option<u64>,
    #[serde(flatten)]
    pub(crate) rest: serde_json::Value,
}

/// Re-attempts to resolve this namespace's existing `__missing_dir_inode_*`
/// anchors using `chain_stitch` (real DIR_ITEM/DIR_INDEX +
/// INODE_REF/INODE_EXTREF edges from this namespace's own fs-map plus every
/// fs-map listed in `spec.snapshot_shared_fs_maps` -- all must already be
/// verified members of the same btrfs lineage; this function does not
/// itself verify that). A no-op (returns default stats, touches nothing)
/// when `spec.snapshot_shared_fs_maps` is empty, so existing spec files
/// behave exactly as before.
///
/// For every anchor chain-stitch resolves, every entry carrying that
/// `missing_directory_inode` has its `composed_path` rewritten (the
/// synthetic anchor prefix replaced by the real resolved path chain-stitch
/// found; everything after the anchor -- the entry's own already-resolved
/// relative subpath -- is preserved unchanged) and its
/// `resolution_method` becomes `"chain_stitch_resolved"`, with a new
/// provenance record capturing the original path and every hop's
/// provenance. Anchors chain-stitch leaves unresolved or flags as a
/// conflict are left completely untouched.
pub(crate) fn apply_chain_stitch(entries: &mut [CatalogEntry], spec: &BaseNamespaceSpec, provenance: &mut Vec<ProvenanceRecord>, prov_seq: &mut u64) -> Result<ChainStitchStats> {
    let mut stats = ChainStitchStats::default();
    if spec.snapshot_shared_fs_maps.is_empty() {
        return Ok(stats);
    }

    let mut sources = vec![FsMapSource {
        owner: spec.owner,
        path: spec.fs_map.clone(),
    }];
    for extra in &spec.snapshot_shared_fs_maps {
        sources.push(FsMapSource {
            owner: extra.owner,
            path: extra.fs_map.clone(),
        });
    }
    let (edges, resolved_paths) = build_family_index(&sources)?;

    let mut anchors: BTreeSet<u64> = BTreeSet::new();
    for entry in entries.iter() {
        if let Some(anchor) = entry.missing_directory_inode {
            anchors.insert(anchor);
        }
    }
    stats.anchors_considered = anchors.len();

    let mut resolved_anchor_paths: HashMap<u64, (String, serde_json::Value)> = HashMap::new();
    for anchor in anchors {
        match resolve_chain(anchor, &edges, &resolved_paths) {
            ChainOutcome::Resolved { full_path, hops, .. } => {
                stats.resolved += 1;
                resolved_anchor_paths.insert(anchor, (full_path, serde_json::to_value(&hops)?));
            }
            ChainOutcome::Unresolved { .. } => stats.unresolved += 1,
            ChainOutcome::Conflict { .. } => stats.conflict += 1,
        }
    }

    for entry in entries.iter_mut() {
        let Some(anchor) = entry.missing_directory_inode else {
            continue;
        };
        let Some((resolved_path, hops)) = resolved_anchor_paths.get(&anchor) else {
            continue;
        };
        let marker = format!("/__missing_dir_inode_{anchor}");
        let Some(idx) = entry.composed_path.find(&marker) else {
            continue;
        };
        let suffix = &entry.composed_path[idx + marker.len()..];
        if !suffix.is_empty() && !suffix.starts_with('/') {
            continue;
        }
        let old_path = entry.composed_path.clone();
        entry.composed_path = format!("{resolved_path}{suffix}");
        entry.resolution_method = "chain_stitch_resolved".to_string();
        entry.candidate_status = "applied".to_string();

        *prov_seq += 1;
        let prov_id = format!("prov-{prov_seq:08}");
        provenance.push(ProvenanceRecord {
            provenance_id: prov_id.clone(),
            composed_path: entry.composed_path.clone(),
            owner: entry.owner,
            source_root: entry.source_root,
            source_generation: entry.source_generation,
            source_path: Some(old_path.clone()),
            description: format!("chain_stitch_resolved: __missing_dir_inode_{anchor} -> {resolved_path} (hops={hops})"),
        });
        entry.provenance_ids.push(prov_id);
        stats.entries_moved += 1;
    }

    Ok(stats)
}
