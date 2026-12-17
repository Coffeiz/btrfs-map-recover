// SPDX-License-Identifier: GPL-3.0-or-later

//! Generic, spec-driven source-group ingestion: builds one `Candidate` per
//! namespace entry a group's members produce, classifies it via
//! `classify_candidate` (duplicate/alias/version/conflict/new -- never
//! dropped without a recorded decision), and folds/adds/records it
//! accordingly. No owner numbers or role names are hard-coded here.

use super::evidence::{content_signature_equal, load_entry_evidence, load_readability_by_inode, LoadedEvidence};
use super::model::{
    AliasRecord, CandidateDecisionRecord, Candidate, CatalogEntry, ConflictRecord, DuplicateRecord, ProvenanceRecord, SkippedEntryRecord, SourceGroupOutputs,
    SourceGroupStats, VersionRecord,
};
use super::output::{join_root, write_jsonl};
use super::spec::{BaseNamespaceSpec, SourceGroupMember, SourceGroupSpec};
use crate::recovery_audit::compute_entries;
use anyhow::{bail, Result};
use std::path::Path;
use std::collections::HashMap;

/// Seeds the compose-wide identity/path indices from every entry the base
/// pipeline already composed (owner=256/259/81900), so source-group
/// candidates are classified against the real pre-existing output. Each of
/// the three hard-wired owners is its own lineage (lineage_owner == owner);
/// evidence comes from that owner's own `RecoveryComposeOwnerSpec::evidence`.
#[allow(clippy::type_complexity)]
pub(crate) fn seed_candidate_indexes(base_namespaces: &[BaseNamespaceSpec], all_entries: &[CatalogEntry]) -> Result<(HashMap<(u64, u64), Candidate>, HashMap<String, Candidate>, HashMap<String, usize>)> {
    let mut evidence_by_owner: HashMap<u64, LoadedEvidence> = HashMap::new();
    for ns in base_namespaces {
        evidence_by_owner.insert(ns.owner, load_entry_evidence(&ns.evidence)?);
    }
    let mut identity_index: HashMap<(u64, u64), Candidate> = HashMap::new();
    let mut path_index: HashMap<String, Candidate> = HashMap::new();
    let mut entry_index_by_path: HashMap<String, usize> = HashMap::new();
    for (idx, entry) in all_entries.iter().enumerate() {
        let owner_evidence = evidence_by_owner.get(&entry.owner);
        let seed = seed_candidate_from_entry(entry, owner_evidence);
        identity_index.insert((seed.lineage_owner, seed.inode), seed.clone());
        path_index.insert(seed.composed_path.clone(), seed);
        entry_index_by_path.insert(entry.composed_path.clone(), idx);
    }
    Ok((identity_index, path_index, entry_index_by_path))
}

/// Runs `ingest_source_group` for every group in spec order, then writes the
/// 4 per-candidate audit files (`candidate-decisions.jsonl`,
/// `duplicates.jsonl`, `aliases.jsonl`, `skipped-entries.jsonl`) at the same
/// point in program order the pre-split code did.
#[allow(clippy::too_many_arguments)]
pub(crate) fn ingest_all_source_groups(
    source_groups: &[SourceGroupSpec],
    output_dir: &Path,
    all_entries: &mut Vec<CatalogEntry>,
    identity_index: &mut HashMap<(u64, u64), Candidate>,
    path_index: &mut HashMap<String, Candidate>,
    entry_index_by_path: &mut HashMap<String, usize>,
    provenance: &mut Vec<ProvenanceRecord>,
    prov_seq: &mut u64,
    versions: &mut Vec<VersionRecord>,
    version_group_seq: &mut u64,
    conflicts: &mut Vec<ConflictRecord>,
    conflict_seq: &mut u64,
) -> Result<Vec<SourceGroupStats>> {
    let mut source_group_stats = Vec::new();
    let mut candidate_decisions: Vec<CandidateDecisionRecord> = Vec::new();
    let mut duplicate_records: Vec<DuplicateRecord> = Vec::new();
    let mut alias_records: Vec<AliasRecord> = Vec::new();
    let mut skipped_entries: Vec<SkippedEntryRecord> = Vec::new();
    for group_spec in source_groups {
        let outputs = ingest_source_group(
            group_spec,
            all_entries,
            identity_index,
            path_index,
            entry_index_by_path,
            provenance,
            prov_seq,
            versions,
            version_group_seq,
            conflicts,
            conflict_seq,
        )?;
        source_group_stats.push(outputs.stats);
        candidate_decisions.extend(outputs.decisions);
        duplicate_records.extend(outputs.duplicates);
        alias_records.extend(outputs.aliases);
        skipped_entries.extend(outputs.skipped);
    }

    write_jsonl(&output_dir.join("candidate-decisions.jsonl"), &candidate_decisions)?;
    write_jsonl(&output_dir.join("duplicates.jsonl"), &duplicate_records)?;
    write_jsonl(&output_dir.join("aliases.jsonl"), &alias_records)?;
    write_jsonl(&output_dir.join("skipped-entries.jsonl"), &skipped_entries)?;

    Ok(source_group_stats)
}

pub(crate) fn mount_prefix_for_role<'a>(spec: &'a SourceGroupSpec, role: &str) -> &'a str {
    spec.mount_path_prefix_by_role
        .get(role)
        .map(|s| s.as_str())
        .unwrap_or(spec.mount_path_prefix.as_str())
}

pub(crate) enum Decision {
    New,
    Duplicate { matched: Candidate, reason: &'static str },
    Alias { matched: Candidate, reason: &'static str },
    Version { matched: Candidate, reason: &'static str },
    Conflict { matched: Candidate, reason: &'static str },
}

/// Classifies one candidate against everything already kept (seeded from
/// the pre-existing owner=256/259/81900 output, plus every candidate
/// already accepted by an earlier source or an earlier group in spec
/// order). Two independent evidence paths are checked, in order:
///
/// 1. Same (lineage_owner, inode) -- real btrfs same-object identity within
///    one CoW snapshot lineage. Directories need no content check (real
///    namespace evidence is already sufficient); files additionally need
///    `content_signature_equal`.
/// 2. Same composed_path with a *different* identity -- a real namespace
///    collision. Directories can never be resolved this way (two distinct
///    directory objects can't both legitimately own one path) and are
///    always a conflict; files fall back to the same content check.
///
/// Neither path ever consults path text, file name, or extension.
pub(crate) fn classify_candidate(c: &Candidate, identity_index: &HashMap<(u64, u64), Candidate>, path_index: &HashMap<String, Candidate>) -> Decision {
    if let Some(existing) = identity_index.get(&(c.lineage_owner, c.inode)) {
        if c.file_type == "directory" && existing.file_type == "directory" && c.composed_path == existing.composed_path {
            return Decision::Duplicate {
                matched: existing.clone(),
                reason: "same_lineage_inode_directory_namespace_identity",
            };
        }
        if c.file_type == "directory" && existing.file_type == "directory" && !path_index.contains_key(&c.composed_path) {
            return Decision::New;
        }
        return match content_signature_equal(c, existing) {
            Some(true) if c.composed_path == existing.composed_path => Decision::Duplicate {
                matched: existing.clone(),
                reason: "same_lineage_inode_same_content_same_path",
            },
            Some(true) => Decision::Alias {
                matched: existing.clone(),
                reason: "same_lineage_inode_same_content_different_path",
            },
            Some(false) => Decision::Version {
                matched: existing.clone(),
                reason: "same_lineage_inode_content_differs",
            },
            None => Decision::Conflict {
                matched: existing.clone(),
                reason: "same_lineage_inode_insufficient_content_evidence",
            },
        };
    }
    if let Some(existing) = path_index.get(&c.composed_path) {
        if c.file_type == "directory" || existing.file_type == "directory" {
            return Decision::Conflict {
                matched: existing.clone(),
                reason: "path_collision_different_identity_directory_never_auto_resolved",
            };
        }
        return match content_signature_equal(c, existing) {
            Some(true) => Decision::Duplicate {
                matched: existing.clone(),
                reason: "path_collision_different_identity_same_content",
            },
            Some(false) => Decision::Version {
                matched: existing.clone(),
                reason: "path_collision_different_identity_content_differs",
            },
            None => Decision::Conflict {
                matched: existing.clone(),
                reason: "path_collision_insufficient_content_evidence",
            },
        };
    }
    Decision::New
}

/// Builds the seed `Candidate` view of an already-composed `CatalogEntry`
/// (from the owner=256/259/81900 phases) so source-group candidates can be
/// classified against it. `lineage_owner` is the entry's own `owner` --
/// each of the three hard-wired owners is its own lineage. Only fields
/// `CatalogEntry` actually carries are populated; extent_count/
/// logical_bytes/checksum_status are unavailable at this layer (that detail
/// lives in `AuditEntry`, not `CatalogEntry`), so `content_signature_equal`
/// can only fall back to size + `completeness`-as-readability for these.
pub(crate) fn seed_candidate_from_entry(entry: &CatalogEntry, evidence: Option<&LoadedEvidence>) -> Candidate {
    let readability_status = evidence
        .and_then(|ev| ev.readability.as_ref())
        .and_then(|r| r.get(&entry.inode))
        .map(|(s, _)| s.clone())
        .unwrap_or_else(|| entry.completeness.clone());
    let validation_mode = evidence
        .and_then(|ev| ev.validation_overrides.as_ref())
        .and_then(|m| m.get(&entry.inode))
        .cloned()
        .unwrap_or_else(|| "exact".to_string());
    let facts = evidence.and_then(|ev|ev.content_facts.as_ref())
        .and_then(|f|f.get(&(entry.owner,entry.inode))).cloned().unwrap_or_default();
    Candidate {
        candidate_id: format!("existing:{}", entry.composed_path),
        group_id: "primary_compose".to_string(),
        source_owner: entry.owner,
        lineage_owner: entry.owner,
        inode: entry.inode,
        path: entry.source_path.clone().unwrap_or_default(),
        composed_path: entry.composed_path.clone(),
        file_type: entry.file_type.clone(),
        size: entry.size,
        extent_count: 0,
        logical_bytes: None,
        mapped_bytes: 0,
        checksum_status: "not_available".to_string(),
        readability_status,
        temporal_role: "primary_compose".to_string(),
        validation_mode,
        namespace_source: entry.resolution_method.clone(),
        source_fs_map: entry.source_path.clone().unwrap_or_default(),
        source_snapshot_owner: None,
        facts,
    }
}

/// Ingests one `SourceGroupSpec`, classifying every candidate via
/// `classify_candidate` rather than dropping it on first contact with a
/// dedup rule. `identity_index`/`path_index`/`entry_index_by_path` are
/// mutated in place so later groups (and later sources within this same
/// group, in spec order) see everything already kept -- this is what makes
/// "current before historical, never overwritten" hold: the first
/// candidate to claim an identity/path always wins the `New` slot.
#[allow(clippy::too_many_arguments)]
pub(crate) fn ingest_source_group(
    spec: &SourceGroupSpec,
    all_entries: &mut Vec<CatalogEntry>,
    identity_index: &mut HashMap<(u64, u64), Candidate>,
    path_index: &mut HashMap<String, Candidate>,
    entry_index_by_path: &mut HashMap<String, usize>,
    provenance: &mut Vec<ProvenanceRecord>,
    prov_seq: &mut u64,
    versions: &mut Vec<VersionRecord>,
    version_seq: &mut u64,
    conflicts: &mut Vec<ConflictRecord>,
    conflict_seq: &mut u64,
) -> Result<SourceGroupOutputs> {
    let mut stats = SourceGroupStats {
        group_id: spec.group_id.clone(),
        ..Default::default()
    };
    let mut decisions = Vec::new();
    let mut duplicates = Vec::new();
    let mut aliases = Vec::new();
    let mut skipped = Vec::new();

    let readability = match &spec.readability_report {
        Some(p) => Some(load_readability_by_inode(p)?),
        None => None,
    };

    let mut candidate_seq = 0u64;

    for member in &spec.sources {
        let contributes = match spec.merge_policy.as_str() {
            "primary_only" => member.role == "primary",
            "sequential_first_wins" => true,
            other => bail!("source group {}: unknown merge_policy {other:?}", spec.group_id),
        };
        if !contributes {
            stats.sources_reference_only += 1;
            continue;
        }
        stats.sources_ingested += 1;

        let entries = compute_entries(&member.fs_map, member.owner, member.source_snapshot_owner)?;
        let prefix = mount_prefix_for_role(spec, &member.role);

        // Per-member evidence, falling back to the group-level
        // readability_report when the member doesn't specify its own.
        let member_evidence = load_entry_evidence(&member.evidence)?;

        for e in entries {
            if e.path == "/" {
                continue;
            }
            candidate_seq += 1;
            stats.candidates_considered += 1;

            let (readability_status, _readable_bytes) = match member_evidence.readability.as_ref().or(readability.as_ref()) {
                Some(r) => r.get(&e.inode).map(|(s, b)| (s.clone(), *b)).unwrap_or((e.readability_status.clone(), None)),
                None => (e.readability_status.clone(), None),
            };
            let validation_mode = member_evidence
                .validation_overrides
                .as_ref()
                .and_then(|m| m.get(&e.inode))
                .cloned()
                .unwrap_or_else(|| e.validation_mode.clone());
            let facts = member_evidence.content_facts.as_ref()
                .and_then(|f|f.get(&(e.owner,e.inode))).cloned().unwrap_or_default();
            let composed_path = join_root(prefix, &e.path);
            let candidate = Candidate {
                candidate_id: format!("{}:{}:{:08}", spec.group_id, member.role, candidate_seq),
                group_id: spec.group_id.clone(),
                source_owner: e.owner,
                lineage_owner: spec.lineage_owner,
                inode: e.inode,
                path: e.path.clone(),
                composed_path: composed_path.clone(),
                file_type: e.file_type.clone(),
                size: e.size,
                extent_count: e.extent_count,
                logical_bytes: e.logical_bytes,
                mapped_bytes: e.mapped_bytes,
                checksum_status: e.checksum_status.clone(),
                readability_status,
                temporal_role: member.role.clone(),
                validation_mode,
                namespace_source: e.namespace_source.clone(),
                source_fs_map: e.source_fs_map.clone(),
                source_snapshot_owner: e.source_snapshot_owner,
                facts,
            };

            let decision = classify_candidate(&candidate, identity_index, path_index);
            match decision {
                Decision::New => {
                    *prov_seq += 1;
                    let prov_id = format!("prov-{prov_seq:08}");
                    provenance.push(ProvenanceRecord {
                        provenance_id: prov_id.clone(),
                        composed_path: composed_path.clone(),
                        owner: e.owner,
                        source_root: None,
                        source_generation: None,
                        source_path: Some(candidate.source_fs_map.clone()),
                        description: format!(
                            "source_group({}): role={} validation_mode={} namespace_source={} source_snapshot_owner={:?} file_type_source={}",
                            spec.group_id, member.role, candidate.validation_mode, candidate.namespace_source, candidate.source_snapshot_owner, e.file_type_source
                        ),
                    });
                    all_entries.push(CatalogEntry {
                        composed_path: composed_path.clone(),
                        logical_root: prefix.to_string(),
                        owner: e.owner,
                        inode: e.inode,
                        file_type: e.file_type.clone(),
                        size: e.size,
                        completeness: candidate.readability_status.clone(),
                        source_root: None,
                        source_generation: None,
                        source_path: Some(e.path.clone()),
                        resolution_method: format!("source_group:{}:{}", spec.group_id, member.role),
                        confidence: "high".to_string(),
                        physical_fingerprint: None,
                        inline_hash: None,
                        synthetic_root: false,
                        synthetic_path_component: false,
                        missing_directory_inode: None,
                        anchor_inode: None,
                        original_directory_name: None,
                        visible_mount_name: "unresolved".to_string(),
                        btrfs_internal_name: spec.group_id.clone(),
                        reference_owner: None,
                        provenance_ids: vec![prov_id],
                        evidence_ids: Vec::new(),
                        conflict_id: None,
                        version_group_id: None,
                        candidate_status: "applied".to_string(),
                    });
                    entry_index_by_path.insert(composed_path.clone(), all_entries.len() - 1);
                    identity_index.insert((candidate.lineage_owner, candidate.inode), candidate.clone());
                    path_index.insert(composed_path.clone(), candidate.clone());
                    stats.new_entries_added += 1;
                    decisions.push(CandidateDecisionRecord {
                        candidate_id: candidate.candidate_id.clone(),
                        group_id: spec.group_id.clone(),
                        composed_path: composed_path.clone(),
                        inode: e.inode,
                        lineage_owner: spec.lineage_owner,
                        classification: "new".to_string(),
                        decision: "added".to_string(),
                        reason: "no_matching_identity_or_path_found".to_string(),
                        matched_entry: None,
                        evidence: candidate.evidence_json(),
                    });
                }
                Decision::Duplicate { matched, reason } => {
                    if let Some(&idx) = entry_index_by_path.get(&matched.composed_path) {
                        *prov_seq += 1;
                        let prov_id = format!("prov-{prov_seq:08}");
                        provenance.push(ProvenanceRecord {
                            provenance_id: prov_id.clone(),
                            composed_path: matched.composed_path.clone(),
                            owner: e.owner,
                            source_root: None,
                            source_generation: None,
                            source_path: Some(candidate.source_fs_map.clone()),
                            description: format!(
                                "source_group({}): duplicate of {} ({reason}), role={}",
                                spec.group_id, matched.composed_path, member.role
                            ),
                        });
                        all_entries[idx].provenance_ids.push(prov_id);
                    }
                    stats.duplicates_folded += 1;
                    duplicates.push(DuplicateRecord {
                        candidate_id: candidate.candidate_id.clone(),
                        group_id: spec.group_id.clone(),
                        folded_into: matched.composed_path.clone(),
                        inode: e.inode,
                        lineage_owner: spec.lineage_owner,
                        reason: reason.to_string(),
                        evidence: candidate.evidence_json(),
                    });
                    skipped.push(SkippedEntryRecord {
                        candidate_id: candidate.candidate_id.clone(),
                        group_id: spec.group_id.clone(),
                        composed_path: composed_path.clone(),
                        classification: "duplicate".to_string(),
                        reason: reason.to_string(),
                    });
                    decisions.push(CandidateDecisionRecord {
                        candidate_id: candidate.candidate_id.clone(),
                        group_id: spec.group_id.clone(),
                        composed_path: composed_path.clone(),
                        inode: e.inode,
                        lineage_owner: spec.lineage_owner,
                        classification: "duplicate".to_string(),
                        decision: "folded".to_string(),
                        reason: reason.to_string(),
                        matched_entry: Some(matched.composed_path.clone()),
                        evidence: candidate.evidence_json(),
                    });
                }
                Decision::Alias { matched, reason } => {
                    *prov_seq += 1;
                    let prov_id = format!("prov-{prov_seq:08}");
                    provenance.push(ProvenanceRecord {
                        provenance_id: prov_id.clone(),
                        composed_path: composed_path.clone(),
                        owner: e.owner,
                        source_root: None,
                        source_generation: None,
                        source_path: Some(candidate.source_fs_map.clone()),
                        description: format!(
                            "source_group({}): alias of {} ({reason}), role={}",
                            spec.group_id, matched.composed_path, member.role
                        ),
                    });
                    all_entries.push(CatalogEntry {
                        composed_path: composed_path.clone(),
                        logical_root: prefix.to_string(),
                        owner: e.owner,
                        inode: e.inode,
                        file_type: e.file_type.clone(),
                        size: e.size,
                        completeness: candidate.readability_status.clone(),
                        source_root: None,
                        source_generation: None,
                        source_path: Some(e.path.clone()),
                        resolution_method: format!("source_group:{}:{}:alias", spec.group_id, member.role),
                        confidence: "high".to_string(),
                        physical_fingerprint: None,
                        inline_hash: None,
                        synthetic_root: false,
                        synthetic_path_component: false,
                        missing_directory_inode: None,
                        anchor_inode: None,
                        original_directory_name: None,
                        visible_mount_name: "unresolved".to_string(),
                        btrfs_internal_name: spec.group_id.clone(),
                        reference_owner: None,
                        provenance_ids: vec![prov_id],
                        evidence_ids: Vec::new(),
                        conflict_id: None,
                        version_group_id: None,
                        candidate_status: "applied".to_string(),
                    });
                    entry_index_by_path.insert(composed_path.clone(), all_entries.len() - 1);
                    identity_index.insert((candidate.lineage_owner, candidate.inode), candidate.clone());
                    path_index.insert(composed_path.clone(), candidate.clone());
                    stats.aliases_added += 1;
                    aliases.push(AliasRecord {
                        candidate_id: candidate.candidate_id.clone(),
                        group_id: spec.group_id.clone(),
                        composed_path: composed_path.clone(),
                        alias_of: matched.composed_path.clone(),
                        inode: e.inode,
                        lineage_owner: spec.lineage_owner,
                        reason: reason.to_string(),
                        evidence: candidate.evidence_json(),
                    });
                    decisions.push(CandidateDecisionRecord {
                        candidate_id: candidate.candidate_id.clone(),
                        group_id: spec.group_id.clone(),
                        composed_path: composed_path.clone(),
                        inode: e.inode,
                        lineage_owner: spec.lineage_owner,
                        classification: "alias".to_string(),
                        decision: "added".to_string(),
                        reason: reason.to_string(),
                        matched_entry: Some(matched.composed_path.clone()),
                        evidence: candidate.evidence_json(),
                    });
                }
                Decision::Version { matched, reason } => {
                    *version_seq += 1;
                    versions.push(VersionRecord {
                        version_group_id: format!("sgver-{version_seq:08}"),
                        path: composed_path.clone(),
                        category: "source_group_content_version".to_string(),
                        versions: serde_json::json!({
                            "kept": {"composed_path": matched.composed_path, "role": matched.temporal_role, "evidence": matched.evidence_json()},
                            "candidate": {"composed_path": composed_path, "role": member.role, "evidence": candidate.evidence_json()},
                            "reason": reason,
                        }),
                    });
                    stats.versions_recorded += 1;
                    skipped.push(SkippedEntryRecord {
                        candidate_id: candidate.candidate_id.clone(),
                        group_id: spec.group_id.clone(),
                        composed_path: composed_path.clone(),
                        classification: "version".to_string(),
                        reason: reason.to_string(),
                    });
                    decisions.push(CandidateDecisionRecord {
                        candidate_id: candidate.candidate_id.clone(),
                        group_id: spec.group_id.clone(),
                        composed_path: composed_path.clone(),
                        inode: e.inode,
                        lineage_owner: spec.lineage_owner,
                        classification: "version".to_string(),
                        decision: "recorded_as_version".to_string(),
                        reason: reason.to_string(),
                        matched_entry: Some(matched.composed_path.clone()),
                        evidence: candidate.evidence_json(),
                    });
                }
                Decision::Conflict { matched, reason } => {
                    // A compose base may contain only an unmapped namespace
                    // reference while a verified lineage member contains the
                    // same inode with readable extents.  Do not let missing
                    // content fingerprints keep the unusable synthetic path
                    // in front of a complete source-group candidate.
                    let candidate_is_readable = candidate.extent_count > 0
                        && candidate.readability_status.contains("complete_readable");
                    let matched_is_unreadable = matches!(matched.readability_status.as_str(), "unreadable" | "failed" | "missing");
                    if candidate_is_readable && matched_is_unreadable
                        && reason == "same_lineage_inode_insufficient_content_evidence"
                    {
                        if let Some(&idx) = entry_index_by_path.get(&matched.composed_path) {
                            let old_path = all_entries[idx].composed_path.clone();
                            *prov_seq += 1;
                            let prov_id = format!("prov-{prov_seq:08}");
                            provenance.push(ProvenanceRecord {
                                provenance_id: prov_id.clone(),
                                composed_path: composed_path.clone(),
                                owner: e.owner,
                                source_root: None,
                                source_generation: None,
                                source_path: Some(old_path.clone()),
                                description: format!(
                                    "source_group({}): superseded unmapped lineage entry {} with complete readable candidate {}",
                                    spec.group_id, old_path, composed_path
                                ),
                            });
                            let entry = &mut all_entries[idx];
                            entry.composed_path = composed_path.clone();
                            entry.logical_root = prefix.to_string();
                            entry.owner = e.owner;
                            entry.inode = e.inode;
                            entry.file_type = e.file_type.clone();
                            entry.size = e.size;
                            entry.completeness = candidate.readability_status.clone();
                            entry.source_path = Some(e.path.clone());
                            entry.resolution_method = format!("source_group:{}:{}:supersede_unmapped", spec.group_id, member.role);
                            entry.confidence = "high".to_string();
                            entry.btrfs_internal_name = spec.group_id.clone();
                            entry.provenance_ids.push(prov_id);
                            entry.candidate_status = "applied".to_string();
                            entry_index_by_path.remove(&old_path);
                            entry_index_by_path.insert(composed_path.clone(), idx);
                            path_index.remove(&old_path);
                            path_index.insert(composed_path.clone(), candidate.clone());
                            identity_index.insert((candidate.lineage_owner, candidate.inode), candidate.clone());
                            skipped.push(SkippedEntryRecord {
                                candidate_id: candidate.candidate_id.clone(),
                                group_id: spec.group_id.clone(),
                                composed_path,
                                classification: "superseded_unmapped".to_string(),
                                reason: reason.to_string(),
                            });
                            decisions.push(CandidateDecisionRecord {
                                candidate_id: candidate.candidate_id.clone(),
                                group_id: spec.group_id.clone(),
                                composed_path: all_entries[idx].composed_path.clone(),
                                inode: e.inode,
                                lineage_owner: spec.lineage_owner,
                                classification: "superseded_unmapped".to_string(),
                                decision: "replaced".to_string(),
                                reason: reason.to_string(),
                                matched_entry: Some(old_path),
                                evidence: candidate.evidence_json(),
                            });
                            continue;
                        }
                    }
                    {
                        *conflict_seq += 1;
                        conflicts.push(ConflictRecord {
                            conflict_id: format!("sgconf-{conflict_seq:08}"),
                            path: composed_path.clone(),
                            kind: format!("source_group_{reason}"),
                            versions: serde_json::json!({
                                "kept": {"composed_path": matched.composed_path, "role": matched.temporal_role, "evidence": matched.evidence_json()},
                                "candidate": {"composed_path": composed_path, "role": member.role, "evidence": candidate.evidence_json()},
                            }),
                        });
                        stats.conflicts_isolated += 1;
                        skipped.push(SkippedEntryRecord {
                            candidate_id: candidate.candidate_id.clone(),
                            group_id: spec.group_id.clone(),
                            composed_path: composed_path.clone(),
                            classification: "conflict".to_string(),
                            reason: reason.to_string(),
                        });
                        decisions.push(CandidateDecisionRecord {
                            candidate_id: candidate.candidate_id.clone(),
                            group_id: spec.group_id.clone(),
                            composed_path: composed_path.clone(),
                            inode: e.inode,
                            lineage_owner: spec.lineage_owner,
                            classification: "conflict".to_string(),
                            decision: "isolated".to_string(),
                            reason: reason.to_string(),
                            matched_entry: Some(matched.composed_path.clone()),
                            evidence: candidate.evidence_json(),
                        });
                    }
                }
            }
        }
    }

    Ok(SourceGroupOutputs {
        stats,
        decisions,
        duplicates,
        aliases,
        skipped,
    })
}
