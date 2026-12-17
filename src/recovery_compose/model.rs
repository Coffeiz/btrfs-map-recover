// SPDX-License-Identifier: GPL-3.0-or-later

//! recovery-compose output/record types: the final catalog entry shape,
//! provenance/evidence/synthetic/version/conflict/unresolved records, the
//! candidate-classification model (`Candidate`, `ContentEquivalenceTier`,
//! `ContentFingerprintFact`), the per-candidate audit record types, and the
//! summary/stats/audit types. No field names, visibility, or serialized
//! shape changed from the pre-split single file.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CatalogEntry {
    pub composed_path: String,
    pub logical_root: String,
    pub owner: u64,
    pub inode: u64,
    pub file_type: String,
    pub size: Option<i64>,
    pub completeness: String,
    pub source_root: Option<i64>,
    pub source_generation: Option<i64>,
    pub source_path: Option<String>,
    pub resolution_method: String,
    pub confidence: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub physical_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inline_hash: Option<String>,
    pub synthetic_root: bool,
    pub synthetic_path_component: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub missing_directory_inode: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anchor_inode: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_directory_name: Option<String>,
    pub visible_mount_name: String,
    pub btrfs_internal_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference_owner: Option<u64>,
    pub provenance_ids: Vec<String>,
    pub evidence_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conflict_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_group_id: Option<String>,
    pub candidate_status: String, // "applied" | "candidate" | "unresolved"
}

#[derive(Debug, Clone, Serialize)]
pub struct ProvenanceRecord {
    pub provenance_id: String,
    pub composed_path: String,
    pub owner: u64,
    pub source_root: Option<i64>,
    pub source_generation: Option<i64>,
    pub source_path: Option<String>,
    pub description: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct EvidenceLink {
    pub evidence_id: String,
    pub composed_path: String,
    pub kind: String, // inode_ref_chain | physical_fingerprint | inline_hash
    pub member_inode: Option<u64>,
    pub matched_reference_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyntheticDirectoryRecord {
    pub owner: u64,
    pub logical_root: String,
    pub synthetic_path: String,
    pub missing_directory_inode: u64,
    pub structure_confidence: String,
    pub member_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionRecord {
    pub version_group_id: String,
    pub path: String,
    pub category: String, // metadata_only | size_change | true_content_version | partial_to_complete | extent_change
    pub versions: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConflictRecord {
    pub conflict_id: String,
    pub path: String,
    pub kind: String, // directory_metadata_conflict | confirmed_content_conflict
    pub versions: serde_json::Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct UnresolvedRecord {
    pub owner: u64,
    pub logical_root: String,
    pub kind: String,
    pub detail: serde_json::Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OwnerAudit {
    pub owner: u64,
    pub base_entries: usize,
    pub chain_reattached_applied: usize,
    pub high_synthetic_dirs_created: usize,
    pub high_synthetic_members_applied: usize,
    pub medium_candidates: usize,
    pub low_candidates: usize,
    pub prefix_high_applied_groups: Option<usize>,
    pub prefix_high_applied_paths: Option<usize>,
    pub prefix_medium_candidates: Option<usize>,
    pub prefix_ambiguous_unresolved: Option<usize>,
    pub prefix_no_evidence_unresolved: Option<usize>,
    pub skipped_base_exists: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryComposeSummary {
    pub base_entries_total: usize,
    pub main_tree_entries_total: usize,
    pub new_paths_added: usize,
    pub provenance_records: usize,
    pub synthetic_roots: usize,
    pub synthetic_directories: usize,
    pub conflicts: usize,
    pub versions: usize,
    pub unresolved: usize,
    pub candidates: usize,
    pub skipped_base_exists_total: usize,
    pub skipped_insufficient_evidence_total: usize,
    pub owner_256: OwnerAudit,
    pub owner_259: OwnerAudit,
    pub owner_81900: OwnerAudit,
    pub validation: BTreeMap<String, bool>,
    /// Zero-valued (all fields 0) for any owner whose spec had no
    /// `snapshot_shared_fs_maps` configured -- chain-stitch is opt-in per
    /// owner, never run speculatively.
    #[serde(default)]
    pub chain_stitch_256: ChainStitchStats,
    #[serde(default)]
    pub chain_stitch_259: ChainStitchStats,
    #[serde(default)]
    pub chain_stitch_81900: ChainStitchStats,
    /// One entry per `source_groups[]` item in the spec, in spec order.
    /// Empty when the spec has no `source_groups`.
    #[serde(default)]
    pub source_groups: Vec<SourceGroupStats>,
}

#[allow(clippy::type_complexity)]
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ChainStitchStats {
    pub anchors_considered: usize,
    pub resolved: usize,
    pub unresolved: usize,
    pub conflict: usize,
    pub entries_moved: usize,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct SourceGroupStats {
    pub group_id: String,
    pub sources_ingested: usize,
    pub sources_reference_only: usize,
    pub candidates_considered: usize,
    pub new_entries_added: usize,
    pub duplicates_folded: usize,
    pub aliases_added: usize,
    pub versions_recorded: usize,
    pub conflicts_isolated: usize,
}

/// A single candidate object seen from one source-group member (or, when
/// seeded from the pre-existing owner=256/259/81900 output, a stand-in for
/// an already-composed entry). Holds every field the classifier needs --
/// identity (lineage_owner+inode), namespace (composed_path), and content
/// evidence (size/extent_count/logical_bytes/mapped_bytes/checksum_status/
/// readability_status) -- so no decision has to fall back to guessing from
/// path or file name.
#[derive(Debug, Clone)]
pub(crate) struct Candidate {
    pub(crate) candidate_id: String,
    pub(crate) group_id: String,
    pub(crate) source_owner: u64,
    pub(crate) lineage_owner: u64,
    pub(crate) inode: u64,
    pub(crate) path: String,
    pub(crate) composed_path: String,
    pub(crate) file_type: String,
    pub(crate) size: Option<i64>,
    pub(crate) extent_count: usize,
    pub(crate) logical_bytes: Option<i64>,
    pub(crate) mapped_bytes: i64,
    pub(crate) checksum_status: String,
    pub(crate) readability_status: String,
    pub(crate) temporal_role: String,
    pub(crate) validation_mode: String,
    pub(crate) namespace_source: String,
    pub(crate) source_fs_map: String,
    pub(crate) source_snapshot_owner: Option<u64>,
    pub(crate) facts: Vec<ContentFingerprintFact>,
}

impl Candidate {
    pub(crate) fn evidence_json(&self) -> serde_json::Value {
        serde_json::json!({
            "size": self.size,
            "extent_count": self.extent_count,
            "logical_bytes": self.logical_bytes,
            "mapped_bytes": self.mapped_bytes,
            "checksum_status": self.checksum_status,
            "readability_status": self.readability_status,
            "validation_mode": self.validation_mode,
            "namespace_source": self.namespace_source,
            "source_owner": self.source_owner,
            "source_fs_map": self.source_fs_map,
            "source_snapshot_owner": self.source_snapshot_owner,
            "content_tier": self.facts.first().map(|f| f.tier.as_str()),
            "content_tier_source": self.facts.first().map(|f| &f.source),
            "content_tier_matched_owner": self.facts.first().map(|f| f.matched_owner),
            "pair_evidence": self.facts.iter().map(|f| (f.matched_owner,f.matched_inode,f.tier.as_str(),&f.source)).collect::<Vec<_>>(),
        })
    }
}

/// How strongly two candidates' content is known to match, per the
/// evidence actually available -- never inferred from path or file name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ContentEquivalenceTier {
    /// checksum matched, or a real extent/inline physical fingerprint
    /// matched (btrfs CoW-shared same physical bytes -- not a guess).
    StrongEqual,
    /// checksum or fingerprint evidence exists and disagrees, or type/size
    /// plainly differ.
    StrongDifferent,
    /// same type+size only, with no fingerprint or checksum backing it --
    /// per the project rule, this is explicitly NOT strong enough alone to
    /// call content equal.
    MetadataOnlyEqual,
}

impl ContentEquivalenceTier {
    fn as_str(self) -> &'static str {
        match self {
            ContentEquivalenceTier::StrongEqual => "strong_equal",
            ContentEquivalenceTier::StrongDifferent => "strong_different",
            ContentEquivalenceTier::MetadataOnlyEqual => "metadata_only_equal",
        }
    }
}

/// A single (owner, inode) -> fingerprint-tier fact, as reused from an
/// existing `compare_snapshots` (strict mode) output directory.
#[derive(Debug, Clone)]
pub(crate) struct ContentFingerprintFact {
    pub(crate) tier: ContentEquivalenceTier,
    pub(crate) matched_owner: u64,
    pub(crate) matched_inode: u64,
    pub(crate) source: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct CandidateDecisionRecord {
    pub(crate) candidate_id: String,
    pub(crate) group_id: String,
    pub(crate) composed_path: String,
    pub(crate) inode: u64,
    pub(crate) lineage_owner: u64,
    pub(crate) classification: String,
    pub(crate) decision: String,
    pub(crate) reason: String,
    pub(crate) matched_entry: Option<String>,
    pub(crate) evidence: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct DuplicateRecord {
    pub(crate) candidate_id: String,
    pub(crate) group_id: String,
    pub(crate) folded_into: String,
    pub(crate) inode: u64,
    pub(crate) lineage_owner: u64,
    pub(crate) reason: String,
    pub(crate) evidence: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct AliasRecord {
    pub(crate) candidate_id: String,
    pub(crate) group_id: String,
    pub(crate) composed_path: String,
    pub(crate) alias_of: String,
    pub(crate) inode: u64,
    pub(crate) lineage_owner: u64,
    pub(crate) reason: String,
    pub(crate) evidence: serde_json::Value,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct SkippedEntryRecord {
    pub(crate) candidate_id: String,
    pub(crate) group_id: String,
    pub(crate) composed_path: String,
    pub(crate) classification: String,
    pub(crate) reason: String,
}

#[allow(clippy::too_many_arguments)]
pub(crate) struct SourceGroupOutputs {
    pub(crate) stats: SourceGroupStats,
    pub(crate) decisions: Vec<CandidateDecisionRecord>,
    pub(crate) duplicates: Vec<DuplicateRecord>,
    pub(crate) aliases: Vec<AliasRecord>,
    pub(crate) skipped: Vec<SkippedEntryRecord>,
}
