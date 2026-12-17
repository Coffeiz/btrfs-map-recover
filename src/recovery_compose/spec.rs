// SPDX-License-Identifier: GPL-3.0-or-later

//! recovery-compose spec types: everything a `recovery-compose-*-spec.json`
//! file deserializes into. Purely data -- no owner numbers, paths, or role
//! names are hard-coded here; every group-specific fact lives in the JSON.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotSharedFsMapSpec {
    pub owner: u64,
    pub fs_map: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryComposeOwnerSpec {
    pub owner: u64,
    pub fs_map: PathBuf,
    pub chain_dir: PathBuf,
    pub logical_root: String,
    pub btrfs_internal_name: String,
    /// Optional: additional fs-maps from the SAME verified btrfs lineage
    /// (this owner's own snapshot descendants) used only to re-attempt
    /// resolving this owner's existing `__missing_dir_inode_*` anchors via
    /// `chain_stitch` (real DIR_ITEM/DIR_INDEX + INODE_REF/INODE_EXTREF
    /// evidence only -- never name/size guessing). Empty by default, so
    /// existing spec files behave exactly as before.
    #[serde(default)]
    pub snapshot_shared_fs_maps: Vec<SnapshotSharedFsMapSpec>,
    /// Real, already-computed evidence for this owner's OWN primary-tree
    /// entries -- shared with `SourceGroupMember` via the same
    /// `EvidenceSourceSpec` type so source-group candidates can be
    /// classified against these entries with real readability/fingerprint
    /// data instead of only the generic `completeness` field. Optional;
    /// absent by default so existing spec files are unaffected.
    #[serde(default, flatten)]
    pub evidence: EvidenceSourceSpec,
}

/// Real, already-computed evidence for one fs-map source -- reused
/// identically by `RecoveryComposeOwnerSpec` (the 3 hard-wired primary
/// owners) and `SourceGroupMember` (generic source-group members), so
/// both sides of a candidate comparison can carry the same kind of
/// evidence without two independently-drifting field sets.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EvidenceSourceSpec {
    /// Per-file "was this actually read" evidence -- inode -> readability
    /// status. Two shapes accepted: `.jsonl` (one JSON object per line,
    /// `inode` + `status`/`readability_status` + optional `readable_bytes`)
    /// or `.json` (a `{"files":[...]}` wrapper of the same per-file shape).
    #[serde(default)]
    pub readability_report: Option<PathBuf>,
    /// Points at a `recovery_audit::compare_snapshots` (strict mode)
    /// output directory -- reused as-is via `load_content_fingerprint_facts`.
    #[serde(default)]
    pub content_fingerprint_report: Option<PathBuf>,
    /// Optional inode -> validation_mode override, purely for audit-trail
    /// display (never branched on for classification).
    #[serde(default)]
    pub validation_report: Option<PathBuf>,
}

/// One generic base namespace: a complete, self-contained "primary tree +
/// chain evidence + recovery policy" input. The Rust core reads this
/// struct only through `recovery_policy`/`correlate` -- it never inspects
/// `owner` to decide behavior. Replaces the old fixed
/// owner_256/owner_259/owner_81900 slots.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaseNamespaceSpec {
    /// Free-text identifier, used only for output file naming
    /// (`candidates/<namespace_id>-medium.jsonl` etc.) and audit records --
    /// never branched on for behavior.
    pub namespace_id: String,
    pub owner: u64,
    pub fs_map: PathBuf,
    pub chain_dir: PathBuf,
    pub logical_root: String,
    pub btrfs_internal_name: String,
    #[serde(default)]
    pub snapshot_shared_fs_maps: Vec<SnapshotSharedFsMapSpec>,
    #[serde(default)]
    pub evidence: EvidenceSourceSpec,
    pub recovery_policy: BaseRecoveryPolicy,
    #[serde(default)]
    pub correlate: Option<CorrelateRecoverySpec>,
}

/// Structured recovery-policy configuration for one base namespace --
/// every behavioral difference between the old owner=256/259/81900
/// pipelines is expressed here as data, never as an `owner == N` branch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaseRecoveryPolicy {
    /// Whether `resolved-paths.jsonl` (high-confidence, `inode_ref_chain`
    /// method) entries are reattached to the base tree.
    pub apply_resolved_chain: bool,
    /// A real, pre-existing textual difference between the old owner=256
    /// pipeline (included a `chain={:?}` debug field in the reattach
    /// provenance description) and the old owner=81900 pipeline (did not)
    /// -- preserved verbatim as an explicit policy flag rather than
    /// silently homogenized. Irrelevant when `apply_resolved_chain` is
    /// false.
    #[serde(default)]
    pub resolved_chain_provenance_includes_chain_field: bool,
    pub break_group_policy: BreakGroupPolicy,
    /// Whether medium/low-confidence break-groups (under
    /// `BreakGroupPolicy::SyntheticByConfidence`) are written to
    /// `candidates/<namespace_id>-medium.jsonl` / `-low.jsonl`. Ignored
    /// under the other two break-group policies.
    #[serde(default)]
    pub emit_medium_candidates: bool,
    #[serde(default)]
    pub emit_low_candidates: bool,
}

/// How this namespace's `break-groups.jsonl` (chain-reconstruction
/// evidence for a missing parent directory) is turned into catalog
/// entries. The two real, pre-existing behaviors are kept as distinct
/// named variants rather than decomposed into independently-toggleable
/// booleans, since they differ in more ways (synthetic-directory naming,
/// path-suffix construction, fixed confidence/resolution_method) than a
/// simple flag combination could safely reproduce.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakGroupPolicy {
    /// Old owner=256 behavior: only `structure_confidence == "high"`
    /// groups become a synthetic directory
    /// (`__missing_dir_inode_<anchor>`), with each member's FULL reversed
    /// evidence chain joined by `/` as the path suffix,
    /// `resolution_method = "shared_unresolved_ancestor_inode_ref_chain"`,
    /// `confidence = "high"`. Medium/low groups are never materialized --
    /// see `emit_medium_candidates`/`emit_low_candidates`.
    SyntheticByConfidence,
    /// Old owner=259 behavior: EVERY group, regardless of confidence,
    /// becomes a synthetic directory
    /// (`__unresolved_anchor_inode_<anchor>__`), with each member's
    /// single deepest real filename (never a multi-level chain) as the
    /// path suffix, `resolution_method = "partial_inode_ref_chain"`,
    /// `confidence = "low"` (fixed, regardless of the group's own
    /// `structure_confidence`).
    AlwaysVisibleSingleFilename,
    /// Old owner=81900 behavior: `break-groups.jsonl` is not read at all.
    Ignore,
}

/// Structured cross-snapshot prefix-recovery configuration -- old
/// owner=81900-only "correlate" step, generalized to any namespace.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorrelateRecoverySpec {
    pub evidence_dir: PathBuf,
    /// The owner whose fs-map supplied the recovered-prefix fingerprint
    /// evidence (old hard-coded `81891`) -- echoed into provenance
    /// descriptions and `CatalogEntry.reference_owner`, never opened by
    /// this step itself.
    pub reference_owner: u64,
    /// Old hard-coded reference fs-map path, currently unused by any
    /// logic (the correlate step never opens it -- prefix evidence comes
    /// entirely from `evidence_dir`'s own JSONL). Kept only so a spec
    /// converted from the legacy format loses no information.
    #[serde(default)]
    pub reference_owner_fs_map: Option<PathBuf>,
    pub min_supporting_members: usize,
    pub required_confidence: String,
    pub reject_competing_prefixes: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryComposeSpec {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Legacy fixed-slot base-namespace input (owner=256/259/81900). Kept
    /// only for backward compatibility with existing v4/v5 spec files --
    /// `normalize_legacy_spec` converts these into `Vec<BaseNamespaceSpec>`
    /// at load time; nothing downstream of that reads these fields.
    /// Mutually exclusive with `base_namespaces` -- a spec with both is a
    /// hard error, never a silent merge.
    #[serde(default)]
    #[deprecated(note = "use base_namespaces instead; kept only for legacy spec compatibility")]
    pub owner_256: Option<RecoveryComposeOwnerSpec>,
    #[serde(default)]
    #[deprecated(note = "use base_namespaces instead; kept only for legacy spec compatibility")]
    pub owner_259: Option<RecoveryComposeOwnerSpec>,
    #[serde(default)]
    #[deprecated(note = "use base_namespaces instead; kept only for legacy spec compatibility")]
    pub owner_81900: Option<RecoveryComposeOwnerSpec>,
    #[serde(default)]
    #[deprecated(note = "use base_namespaces[].correlate instead; kept only for legacy spec compatibility")]
    pub reference_owner_81891_fs_map: Option<PathBuf>,
    #[serde(default)]
    #[deprecated(note = "use base_namespaces[].correlate instead; kept only for legacy spec compatibility")]
    pub correlate_81900_dir: Option<PathBuf>,
    /// Generic, data-driven base namespaces. Each entry is a complete,
    /// self-contained namespace (fs-map + chain evidence + recovery
    /// policy + optional correlate config) -- the Rust core has no
    /// knowledge of which owner numbers or how many namespaces exist.
    #[serde(default)]
    pub base_namespaces: Option<Vec<BaseNamespaceSpec>>,
    #[serde(default)]
    pub historical_dir: Option<PathBuf>,
    /// Generic, data-driven snapshot-shared source groups. The Rust core
    /// knows nothing about "owner=5", "1003", or "owner=256's clusters" --
    /// every group-specific fact (which owners belong to it, how its
    /// members relate, what role each plays, which lineage it shares inode
    /// numbers with) lives entirely in the spec JSON. Core only implements
    /// the generic ingestion/merge mechanics driven by `group_type` and
    /// `merge_policy`; every candidate a source contributes is classified
    /// (duplicate/alias/version/conflict/new) by `classify_candidate`
    /// rather than dropped by a policy switch. Empty by default so existing
    /// v4 specs behave exactly as before.
    #[serde(default)]
    pub source_groups: Vec<SourceGroupSpec>,
}

/// One generic snapshot-shared source group. A group is a set of fs-map
/// `sources`, each tagged with a caller-defined `role` (e.g. "primary",
/// "corroborating", "baseline", "historical" -- any string; the core does
/// not special-case specific role names except where `merge_policy`
/// explicitly compares against them). `lineage_owner` names which existing
/// owner family (256 | 259 | 81900) this group's inode numbers belong to,
/// so cross-source directory dedup can be keyed consistently by
/// (lineage_owner, inode) regardless of which owner id a given source uses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceGroupSpec {
    pub group_id: String,
    /// Free-text label for audit/reporting only; core branches on
    /// `merge_policy`, not on this field.
    pub group_type: String,
    pub lineage_owner: u64,
    pub sources: Vec<SourceGroupMember>,
    /// Default composed-path mount prefix for any source whose role has no
    /// entry in `mount_path_prefix_by_role`.
    pub mount_path_prefix: String,
    #[serde(default)]
    pub mount_path_prefix_by_role: BTreeMap<String, String>,
    /// "primary_only": ingest only sources whose role == "primary"; every
    ///   other source in the group is loaded for reference only (available
    ///   to chain-stitch elsewhere) and contributes zero new candidates here.
    /// "sequential_first_wins": every source is loaded, in spec order; the
    ///   first candidate to claim a given (lineage_owner, inode) identity or
    ///   composed_path wins the "new" slot (so listing current/baseline
    ///   before historical sources means current always wins), every later
    ///   candidate is classified against it (duplicate/alias/version/
    ///   conflict) by `classify_candidate` -- never silently dropped.
    pub merge_policy: String,
    #[serde(default)]
    pub readability_report: Option<PathBuf>,
    /// Free-text, echoed into provenance/description strings only.
    #[serde(default)]
    pub validation_mode: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SourceGroupMember {
    pub owner: u64,
    pub fs_map: PathBuf,
    pub role: String,
    #[serde(default)]
    pub source_snapshot_owner: Option<u64>,
    /// Real, already-computed evidence for this member's own fs-map.
    /// `readability_report` here falls back to the group-level
    /// `SourceGroupSpec::readability_report` when absent (see
    /// `ingest_source_group`). Shared type -- see `EvidenceSourceSpec`.
    #[serde(default, flatten)]
    pub evidence: EvidenceSourceSpec,
}

pub(crate) fn default_schema_version() -> u32 {
    1
}

#[derive(Debug, Clone)]
pub struct RecoveryComposeOptions {
    pub spec: PathBuf,
    pub output_dir: PathBuf,
    pub force: bool,
}

/// The fully-normalized, generic-only view of a spec: whichever input
/// format was used (legacy fixed slots or `base_namespaces[]`), downstream
/// code only ever sees this.
#[derive(Debug, Clone)]
pub struct NormalizedComposeSpec {
    pub base_namespaces: Vec<BaseNamespaceSpec>,
    pub historical_dir: Option<PathBuf>,
    pub source_groups: Vec<SourceGroupSpec>,
}

/// Converts a `RecoveryComposeSpec` (legacy fixed-slot fields, or the
/// generic `base_namespaces[]`, but never both) into a
/// `NormalizedComposeSpec`. This is the ONE place in the whole module
/// where the literal owner numbers 256/259/81900/81891 and the old
/// per-owner behavioral differences may appear -- everything downstream
/// (`compose_base_namespace` and the rest of the pipeline) only ever sees
/// generic `BaseNamespaceSpec`/`BaseRecoveryPolicy` values.
#[allow(deprecated)]
pub(crate) fn normalize_legacy_spec(spec: &RecoveryComposeSpec) -> Result<NormalizedComposeSpec> {
    let legacy_present = spec.owner_256.is_some() || spec.owner_259.is_some() || spec.owner_81900.is_some() || spec.reference_owner_81891_fs_map.is_some() || spec.correlate_81900_dir.is_some();
    let generic_present = spec.base_namespaces.is_some();

    let base_namespaces = match (legacy_present, generic_present) {
        (true, true) => bail!("spec has both legacy owner_256/owner_259/owner_81900/correlate_81900_dir fields AND base_namespaces[] -- ambiguous, provide only one"),
        (false, false) => bail!("spec must provide either the legacy owner_256/owner_259/owner_81900 fields or base_namespaces[]"),
        (false, true) => spec.base_namespaces.clone().unwrap(),
        (true, false) => {
            let owner_256 = spec.owner_256.clone().ok_or_else(|| anyhow::anyhow!("legacy spec is missing owner_256"))?;
            let owner_259 = spec.owner_259.clone().ok_or_else(|| anyhow::anyhow!("legacy spec is missing owner_259"))?;
            let owner_81900 = spec.owner_81900.clone().ok_or_else(|| anyhow::anyhow!("legacy spec is missing owner_81900"))?;
            let correlate_81900_dir = spec.correlate_81900_dir.clone().ok_or_else(|| anyhow::anyhow!("legacy spec is missing correlate_81900_dir"))?;
            let reference_owner_81891_fs_map = spec.reference_owner_81891_fs_map.clone();

            vec![
                BaseNamespaceSpec {
                    namespace_id: format!("owner-{}", owner_256.owner),
                    owner: owner_256.owner,
                    fs_map: owner_256.fs_map,
                    chain_dir: owner_256.chain_dir,
                    logical_root: owner_256.logical_root,
                    btrfs_internal_name: owner_256.btrfs_internal_name,
                    snapshot_shared_fs_maps: owner_256.snapshot_shared_fs_maps,
                    evidence: owner_256.evidence,
                    recovery_policy: BaseRecoveryPolicy {
                        apply_resolved_chain: true,
                        resolved_chain_provenance_includes_chain_field: true,
                        break_group_policy: BreakGroupPolicy::SyntheticByConfidence,
                        emit_medium_candidates: true,
                        emit_low_candidates: true,
                    },
                    correlate: None,
                },
                BaseNamespaceSpec {
                    namespace_id: format!("owner-{}", owner_259.owner),
                    owner: owner_259.owner,
                    fs_map: owner_259.fs_map,
                    chain_dir: owner_259.chain_dir,
                    logical_root: owner_259.logical_root,
                    btrfs_internal_name: owner_259.btrfs_internal_name,
                    snapshot_shared_fs_maps: owner_259.snapshot_shared_fs_maps,
                    evidence: owner_259.evidence,
                    recovery_policy: BaseRecoveryPolicy {
                        apply_resolved_chain: false,
                        resolved_chain_provenance_includes_chain_field: false,
                        break_group_policy: BreakGroupPolicy::AlwaysVisibleSingleFilename,
                        emit_medium_candidates: false,
                        emit_low_candidates: false,
                    },
                    correlate: None,
                },
                BaseNamespaceSpec {
                    namespace_id: format!("owner-{}", owner_81900.owner),
                    owner: owner_81900.owner,
                    fs_map: owner_81900.fs_map,
                    chain_dir: owner_81900.chain_dir,
                    logical_root: owner_81900.logical_root,
                    btrfs_internal_name: owner_81900.btrfs_internal_name,
                    snapshot_shared_fs_maps: owner_81900.snapshot_shared_fs_maps,
                    evidence: owner_81900.evidence,
                    recovery_policy: BaseRecoveryPolicy {
                        apply_resolved_chain: true,
                        resolved_chain_provenance_includes_chain_field: false,
                        break_group_policy: BreakGroupPolicy::Ignore,
                        emit_medium_candidates: false,
                        emit_low_candidates: false,
                    },
                    correlate: Some(CorrelateRecoverySpec {
                        evidence_dir: correlate_81900_dir,
                        reference_owner: 81891,
                        reference_owner_fs_map: reference_owner_81891_fs_map,
                        min_supporting_members: 3,
                        required_confidence: "high".to_string(),
                        reject_competing_prefixes: true,
                    }),
                },
            ]
        }
    };

    Ok(NormalizedComposeSpec {
        base_namespaces,
        historical_dir: spec.historical_dir.clone(),
        source_groups: spec.source_groups.clone(),
    })
}
