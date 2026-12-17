// SPDX-License-Identifier: GPL-3.0-or-later

use crate::block_read::checksum::ChecksumChoice;
use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(name = "btrfs-map-recover")]
#[command(about = "Read-only external metadata map tooling for Btrfs recovery")]
#[command(version)]
pub struct Cli {
    /// Interface language (defaults to BMR_LANG or the system locale).
    #[arg(long, global = true, value_parser = ["en", "zh", "zh-CN"])]
    pub lang: Option<String>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Browse a compose catalog locally without exporting files.
    Browse {
        /// Directory containing entries.jsonl.
        catalog: PathBuf,
        /// Local HTTP port (0 selects an available port).
        #[arg(long, default_value_t = 8899)]
        port: u16,
    },
    /// Group identical regular files by size and SHA-256 without modifying them.
    Duplicates {
        /// Stable, offline export directory. Symlinks are skipped.
        directory: PathBuf,
    },
    /// Print the recovery workflow and safety checks.
    Guide {
        #[arg(long)]
        zh: bool,
    },
    /// Discover and validate explicit recovery pipeline artifacts.
    #[command(visible_alias = "pipeline")]
    RecoveryPipeline {
        #[command(subcommand)]
        command: RecoveryPipelineCommand,
    },
    /// Rank RootFamily members using existing candidate/namespace score components.
    FamilyRank(FamilyRankArgs),
    /// Resolve read-only lineage evidence into an unresolved RootFamily manifest.
    LineageResolve(LineageResolveArgs),
    /// Build and query the external metadata scan index.
    #[command(name = "metadata-index", visible_alias = "scan-index")]
    MetadataIndex {
        #[command(subcommand)]
        command: ScanIndexCommand,
    },
    /// Materialize a deterministic, complete candidate inventory from the metadata index.
    Inventory {
        #[command(subcommand)]
        command: InventoryCommand,
    },
    /// Capture a read-only source/device/execution snapshot.
    SourceSnapshot(SourceSnapshotArgs),

    /// Scan aligned 16 KiB CRC32C Btrfs metadata into a fresh log.
    Scanner(ScannerArgs),

    /// Read and validate one complete Btrfs metadata tree block.
    BlockRead(BlockReadArgs),

    /// Parse one Btrfs metadata tree block into structured text or JSON.
    BlockDump(BlockDumpArgs),

    /// Recursively walk one strict Btrfs tree root through indexed child pointers.
    TreeWalk(TreeWalkArgs),

    /// Build a traceable inode, path, and extent map from a strict tree-walk report.
    FsMap(FsMapArgs),

    /// Restore regular files from an fs-map database through an explicit chunk map.
    FileExport(FileExportArgs),

    /// Build a read-only, auditable snapshot of the old directory namespace
    /// from existing fs-map databases, tree-walk reports, and an existing
    /// orphans manifest. Never rescans disk, never touches ROOT_TREE, never
    /// re-exports file content.
    DirectorySnapshot {
        #[command(subcommand)]
        command: DirectorySnapshotCommand,
    },

    /// Merge already-built directory snapshots into one provenance-preserving catalog.
    /// This never merges Btrfs tree blocks and never writes recovery inputs.
    SnapshotMerge(SnapshotMergeArgs),

    /// Evidence-only namespace reconstruction: `chain` walks real
    /// INODE_REF/DIR_INDEX parent links for one owner; `correlate` builds
    /// cross-source missing-prefix hypotheses from fingerprints (previous
    /// single-command behavior).
    NamespaceReconstruct {
        #[command(subcommand)]
        command: NamespaceReconstructCommand,
    },

    /// Score root candidates for one or more owners and pick a primary.
    RootSelection {
        #[command(subcommand)]
        command: RootSelectionCommand,
    },

    /// Compares fs-map data across snapshot chains discovered via
    /// authoritative ROOT_REF/ROOT_BACKREF mount-relations evidence. Never
    /// infers mount structure from a subvolume's own DIR_ITEM entries.
    RecoveryDelta {
        #[command(subcommand)]
        command: RecoveryDeltaCommand,
    },

    /// Correlates namespace/content evidence between two owners' fs-maps at
    /// large scale (streamed, cached fingerprints). Never mixes inline and
    /// physical-extent fingerprints, never writes to any existing fs-map,
    /// primary-v2, or aggregate output.
    RecoveryCorrelate(RecoveryCorrelateArgs),

    /// Builds a read-only, auditable, revisable final recovery catalog view
    /// from existing base fs-maps, namespace-reconstruct chain/correlate
    /// outputs, and historical-version/conflict evidence. Never rescans,
    /// never writes a block device, never exports file bytes, never
    /// overwrites a base path, never guesses a missing directory or
    /// mount-share name.
    RecoveryCompose(RecoveryComposeArgs),

    /// Cross-owner, same-lineage multi-hop parent-chain resolution for
    /// `__missing_dir_inode_*` anchors: collects real DIR_ITEM/DIR_INDEX
    /// evidence from every supplied fs-map (all must be from the same
    /// btrfs lineage -- the caller is responsible for that) and walks each
    /// anchor upward until it reaches an already-resolved path, runs out
    /// of evidence, or finds a genuine conflict. Never guesses from name
    /// or size; never merges across a real disagreement.
    ChainStitch(ChainStitchArgs),

    /// Generic (not owner/snapshot-specific) namespace/readability/comparison
    /// audit tooling: query an existing fs-map, merge an existing
    /// file-export dry-run report, and compare multiple snapshot views.
    /// Never re-implements object selection, extent mapping, or physical
    /// reads -- that stays in `file-export`.
    RecoveryAudit {
        #[command(subcommand)]
        command: RecoveryAuditCommand,
    },
}

#[derive(Debug, Args)]
pub struct ScannerArgs {
    /// Metadata UUID from the tree headers (normally FSID), hex or UUID.
    #[arg(long)] pub fsid: String,
    /// Raw read-only device, LV, image, or loop source.
    pub device: PathBuf,
    #[arg(long)] pub base_offset: u64,
    #[arg(long)] pub lv_start: u64,
    #[arg(long)] pub lv_end: u64,
    #[arg(long)] pub output: PathBuf,
    #[arg(long)] pub tag: String,
}

#[derive(Debug, Subcommand)]
pub enum RecoveryPipelineCommand {
    /// Discover artifacts and write a candidate pipeline manifest.
    Discover(RecoveryPipelineDiscoverArgs),
    /// Build lineage evidence from an explicit ROOT_TREE artifact.
    Lineage(RecoveryPipelineLineageArgs),
    /// Build cross-owner correlate evidence from explicit inode/extent facts.
    Correlate(RecoveryPipelineCorrelateArgs),
    /// Build cross-owner chain evidence from lineage and correlate records.
    Chain(RecoveryPipelineChainArgs),
    /// Build source-group evidence from explicit lineage/correlate/chain facts.
    SourceGroup(RecoveryPipelineSourceGroupArgs),
    /// Build provenance evidence from explicit source-group/chain relations.
    Provenance(RecoveryPipelineProvenanceArgs),
    /// Run the explicit evidence-builder chain without compose.
    BuildEvidence(RecoveryPipelineBuildEvidenceArgs),
    /// Generate an explicit, auditable compose plan without running compose.
    ComposePlan(RecoveryPipelineComposePlanArgs),
    /// Execute the existing compose engine from an explicit compose spec.
    Compose(RecoveryPipelineComposeArgs),
    /// Convert namespace coverage into an explicit candidate plan.
    NamespacePlan(RecoveryPipelineNamespacePlanArgs),
    /// Materialize compose-ready fs-maps from existing TreeWalkReport artifacts.
    FsMapMaterialize(RecoveryPipelineFsMapMaterializeArgs),
    /// Validate/build fs-map from scan index + tree reports + explicit block source.
    BuildFsMap(RecoveryPipelineBuildFsMapArgs),
    /// Select primary/best-available/historical candidates independently per owner.
    OwnerSelection(RecoveryPipelineOwnerSelectionArgs),
    /// Build an owner-scoped Fast/Full candidate execution plan from inventory.
    SelectionPlan(RecoveryPipelineSelectionPlanArgs),
    /// Unify candidate plan, owner-scoped scoring, and historical-pool planning.
    CandidateSelection(RecoveryPipelineCandidateSelectionArgs),
    /// Validate a manifest and optionally invoke the existing compose engine.
    Run(RecoveryPipelineArgs),
}

#[derive(Debug, Args)]
pub struct RecoveryPipelineOwnerSelectionArgs {
    #[arg(long = "fs-map-dir")] pub fs_map_dir: PathBuf,
    #[arg(long)] pub output: PathBuf,
    #[arg(long = "audit-report")] pub audit_report: PathBuf,
}

#[derive(Debug, Args)]
pub struct RecoveryPipelineSelectionPlanArgs {
    #[arg(long)] pub inventory: PathBuf,
    #[arg(long)] pub output: PathBuf,
    #[arg(long, default_value = "fast")] pub mode: String,
    #[arg(long, default_value_t = 15)] pub large_owner_threshold: usize,
    #[arg(long, default_value_t = 15)] pub large_owner_quota: usize,
}

#[derive(Debug, Args)]
pub struct RecoveryPipelineCandidateSelectionArgs {
    #[arg(long)] pub inventory: PathBuf,
    #[arg(long = "fs-map-dir")] pub fs_map_dir: Option<PathBuf>,
    #[arg(long)] pub output: PathBuf,
    #[arg(long, default_value = "fast")] pub mode: String,
    #[arg(long, default_value_t = 15)] pub large_owner_threshold: usize,
    #[arg(long, default_value_t = 15)] pub large_owner_quota: usize,
    /// Execution policy for candidates after owner-scoped scoring.
    #[arg(long, default_value = "primary=full,best_available=fallback_only,historical=delta_only,alternate=audit_only")]
    pub execution_policy: String,
}

#[derive(Debug, Args)]
pub struct RecoveryPipelineLineageArgs {
    #[arg(long = "root-tree")]
    pub root_tree: PathBuf,
    #[arg(long)]
    pub output: PathBuf,
    #[arg(long)]
    pub audit_report: PathBuf,
}

#[derive(Debug, Args)]
pub struct RecoveryPipelineCorrelateArgs {
    #[arg(long = "fs-map-dir")]
    pub fs_map_dir: PathBuf,
    #[arg(long)]
    pub lineage: PathBuf,
    #[arg(long)]
    pub output: PathBuf,
    #[arg(long)]
    pub audit_report: PathBuf,
}

#[derive(Debug, Args)]
pub struct RecoveryPipelineChainArgs {
    #[arg(long = "fs-map-dir")]
    pub fs_map_dir: PathBuf,
    #[arg(long)]
    pub lineage: PathBuf,
    #[arg(long)]
    pub correlate: PathBuf,
    #[arg(long)]
    pub output: PathBuf,
    #[arg(long)]
    pub audit_report: PathBuf,
}

#[derive(Debug, Args)]
pub struct RecoveryPipelineSourceGroupArgs {
    #[arg(long = "fs-map-dir")]
    pub fs_map_dir: PathBuf,
    #[arg(long)]
    pub lineage: PathBuf,
    #[arg(long)]
    pub correlate: PathBuf,
    #[arg(long)]
    pub chain: PathBuf,
    #[arg(long)]
    pub output: PathBuf,
    #[arg(long)]
    pub audit_report: PathBuf,
}

#[derive(Debug, Args)]
pub struct RecoveryPipelineProvenanceArgs {
    #[arg(long = "fs-map-dir")]
    pub fs_map_dir: PathBuf,
    #[arg(long)]
    pub lineage: PathBuf,
    #[arg(long)]
    pub correlate: PathBuf,
    #[arg(long)]
    pub chain: PathBuf,
    #[arg(long = "source-groups")]
    pub source_groups: PathBuf,
    #[arg(long)]
    pub output: PathBuf,
    #[arg(long)]
    pub audit_report: PathBuf,
}

#[derive(Debug, Args)]
pub struct RecoveryPipelineBuildEvidenceArgs {
    #[arg(long)]
    pub manifest: PathBuf,
    #[arg(long)]
    pub output: PathBuf,
    #[arg(long)]
    pub strict: bool,
    #[arg(long)]
    pub minimal: bool,
}

#[derive(Debug, Args)]
pub struct RecoveryPipelineComposePlanArgs {
    #[arg(long)] pub manifest: PathBuf,
    #[arg(long = "evidence-manifest")] pub evidence_manifest: PathBuf,
    #[arg(long = "compose-policy")] pub compose_policy: PathBuf,
    #[arg(long)] pub output: PathBuf,
    #[arg(long)] pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct RecoveryPipelineComposeArgs {
    #[arg(long)] pub spec: PathBuf,
    #[arg(long)] pub output: PathBuf,
    #[arg(long)] pub force: bool,
    #[arg(long)] pub json: bool,
}

#[derive(Debug, Args)]
pub struct RecoveryPipelineNamespacePlanArgs {
    #[arg(long = "fs-map")] pub fs_map: PathBuf,
    #[arg(long = "coverage-report")] pub coverage_report: PathBuf,
    #[arg(long)] pub output: PathBuf,
}

#[derive(Debug, Args)]
pub struct RecoveryPipelineFsMapMaterializeArgs {
    #[arg(long = "tree-artifacts")] pub tree_artifacts: PathBuf,
    #[arg(long)] pub output: PathBuf,
    #[arg(long)] pub scan_database: Option<PathBuf>,
    #[arg(long)] pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct RecoveryPipelineBuildFsMapArgs {
    #[arg(long, value_parser = ["online", "replay"])] pub mode: String,
    #[arg(long = "scan-index")] pub scan_index: PathBuf,
    #[arg(long = "tree-artifacts")] pub tree_artifacts: PathBuf,
    #[arg(long)] pub selection: Option<PathBuf>,
    #[arg(long = "block-source")] pub block_source: Option<PathBuf>,
    #[arg(long = "device")] pub devices: Vec<String>,
    #[arg(long = "base-offset")] pub base_offsets: Vec<String>,
    #[arg(long)] pub output: PathBuf,
    #[arg(long)] pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct RecoveryPipelineDiscoverArgs {
    /// Recovery workspace to scan.
    #[arg(long)]
    pub workspace: PathBuf,
    /// Output pipeline-manifest.json path.
    #[arg(long)]
    pub output: PathBuf,
}

#[derive(Debug, Args)]
pub struct RecoveryPipelineArgs {
    /// Versioned pipeline manifest JSON.
    #[arg(long)]
    pub manifest: PathBuf,
    /// Independent pipeline run directory.
    #[arg(long)]
    pub output: PathBuf,
    /// Permit missing evidence, while recording it in pipeline-report.json.
    #[arg(long)]
    pub minimal: bool,
    /// Optional already-built compose spec. The coordinator never synthesizes one.
    #[arg(long)]
    pub compose_spec: Option<PathBuf>,
    #[arg(long)]
    pub force: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct FamilyRankArgs {
    #[arg(long)] pub input: PathBuf,
    #[arg(long)] pub output: PathBuf,
    #[arg(long)] pub audit_report: PathBuf,
}

#[derive(Debug, Args)]
pub struct LineageResolveArgs {
    #[arg(long)] pub evidence: PathBuf,
    #[arg(long)] pub owner5_fs_map: PathBuf,
    #[arg(long)] pub owner81909_fs_map: PathBuf,
    #[arg(long)] pub output: PathBuf,
    #[arg(long)] pub audit_report: PathBuf,
}

#[derive(Debug, Subcommand)]
pub enum RecoveryAuditCommand {
    /// Enumerate one fs-map's complete namespace into a queryable view.
    BuildView(BuildViewArgs),
    /// Merge a file-export --dry-run report's real per-file read results
    /// into an existing view.
    MergeReadability(MergeReadabilityArgs),
    /// Compare a primary view against one or more sibling snapshot views.
    CompareSnapshots(CompareSnapshotsArgs),
}

#[derive(Debug, Args)]
pub struct BuildViewArgs {
    #[arg(long)]
    pub owner: u64,

    #[arg(long = "fs-map")]
    pub fs_map: PathBuf,

    #[arg(long)]
    pub output: PathBuf,

    /// Mark every entry's validation_mode as "snapshot_shared" and record
    /// this as source_snapshot_owner. Only pass this when the fs-map was
    /// itself built from a tree-walk that used --snapshot-shared-owner;
    /// never inferred automatically.
    #[arg(long)]
    pub source_snapshot_owner: Option<u64>,

    #[arg(long)]
    pub force: bool,

    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MergeReadabilityArgs {
    /// Path to view.sqlite produced by `build-view`.
    #[arg(long)]
    pub view: PathBuf,

    /// JSON report produced by `file-export --dry-run --report ...`.
    #[arg(long)]
    pub report: PathBuf,

    #[arg(long)]
    pub output: PathBuf,

    #[arg(long)]
    pub force: bool,

    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct CompareSnapshotsArgs {
    /// OWNER=path/to/view.sqlite
    #[arg(long)]
    pub primary: String,

    /// OWNER=path/to/view.sqlite (repeatable)
    #[arg(long = "snapshot")]
    pub snapshots: Vec<String>,

    /// "summary" (aggregate counts only) or "strict" (per-object comparison
    /// including physical/inline fingerprints).
    #[arg(long, default_value = "summary")]
    pub mode: String,

    #[arg(long)]
    pub output: PathBuf,

    #[arg(long)]
    pub force: bool,

    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RecoveryComposeArgs {
    /// JSON specification describing owner base fs-maps, chain output dirs,
    /// the correlate-81900 evidence dir, and the historical-versions dir.
    #[arg(long)]
    #[arg(long, conflicts_with = "root_family", required_unless_present = "root_family")]
    pub spec: Option<PathBuf>,

    /// RootFamily manifest; adapted into the existing compose spec shape.
    #[arg(long, conflicts_with = "spec", required_unless_present = "spec")]
    pub root_family: Option<PathBuf>,

    /// Output directory for catalog.sqlite, entries/provenance/versions/
    /// conflicts JSONL, candidates/, unresolved/, and reports.
    #[arg(long)]
    pub output: PathBuf,

    /// Allow rebuilding by removing an existing non-empty output directory.
    #[arg(long)]
    pub force: bool,

    /// Print the full JSON summary to stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ChainStitchArgs {
    /// One fs-map per owner in the lineage family: OWNER=PATH. All must be
    /// from the same real btrfs subvolume lineage (verified via
    /// ROOT_REF/ROOT_BACKREF mount-relations elsewhere) -- this tool does
    /// not check that itself; passing unrelated owners' fs-maps together
    /// is a caller error.
    #[arg(long = "fs-map", value_name = "OWNER=PATH", required = true)]
    pub fs_maps: Vec<String>,

    /// JSONL file of anchors to resolve, one `{"inode": N}` object per
    /// line (extra fields are ignored, so compose-v1's own
    /// missing_dir_inode records can be used directly).
    #[arg(long)]
    pub anchors: PathBuf,

    /// Output directory for resolved.jsonl / unresolved.jsonl /
    /// conflicts.jsonl / summary.json.
    #[arg(long)]
    pub output: PathBuf,

    /// Replace an existing non-empty output directory.
    #[arg(long)]
    pub force: bool,

    /// Print the full JSON summary to stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RecoveryCorrelateArgs {
    /// fs-map SQLite for the left-hand owner.
    #[arg(long)]
    pub left_fs_map: PathBuf,

    #[arg(long)]
    pub left_owner: u64,

    /// fs-map SQLite for the right-hand owner.
    #[arg(long)]
    pub right_fs_map: PathBuf,

    #[arg(long)]
    pub right_owner: u64,

    /// Output directory for classification JSONL files and the summary.
    #[arg(long)]
    pub output: PathBuf,

    /// Directory for fingerprint sidecar caches (one file per fs-map+owner).
    /// Defaults to alongside each fs-map file.
    #[arg(long)]
    pub cache_dir: Option<PathBuf>,

    /// Cap on how many paths/records one shared fingerprint may contribute
    /// to output -- protects against a degenerate/shared fingerprint
    /// producing a combinatorial-size result. Default 20.
    #[arg(long, default_value_t = 20)]
    pub max_matches_per_fingerprint: usize,

    /// Allow rebuilding by removing an existing non-empty output directory.
    #[arg(long)]
    pub force: bool,

    /// Print the full JSON summary to stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum RecoveryDeltaCommand {
    /// Compare a baseline fs-map against every candidate snapshot directly
    /// mounted under one container owner.
    Compare(RecoveryDeltaArgs),
    /// Cross-snapshot analysis for one mount container: per-snapshot stats,
    /// unique paths, historical versions, path conflicts, shared-extent
    /// groups, and a recommended "latest-known" merged view. Replaces the
    /// ad-hoc Python analysis scripts.
    Aggregate(RecoveryDeltaAggregateArgs),
}

#[derive(Debug, Args)]
pub struct RecoveryDeltaArgs {
    /// fs-map SQLite for the baseline owner.
    #[arg(long)]
    pub baseline: PathBuf,

    /// Owner id the baseline fs-map belongs to.
    #[arg(long)]
    pub baseline_owner: u64,

    /// Every owner this owner directly mounts (per --mount-relations)
    /// becomes a candidate to compare against the baseline.
    #[arg(long)]
    pub candidates_from_owner: u64,

    /// workspace/root-tree/mount-relations.jsonl -- sole authority for
    /// mount structure.
    #[arg(long)]
    pub mount_relations: PathBuf,

    /// Directory containing owner-<id>/*.sqlite fs-map files for candidate owners.
    #[arg(long)]
    pub fs_map_dir: PathBuf,

    /// Output directory for per-candidate delta lists and the summary.
    #[arg(long)]
    pub output: PathBuf,

    /// Allow rebuilding by removing an existing non-empty output directory.
    #[arg(long)]
    pub force: bool,

    /// Print the full JSON summary to stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RecoveryDeltaAggregateArgs {
    /// workspace/root-tree/mount-relations.jsonl -- sole authority for
    /// mount structure.
    #[arg(long)]
    pub mount_relations: PathBuf,

    /// Snapshot container owner (e.g. 268). Every owner it directly mounts
    /// is discovered and analyzed automatically.
    #[arg(long)]
    pub container_owner: u64,

    /// Purely a display label for the report (e.g. "1002"); does not
    /// filter which children are discovered.
    #[arg(long)]
    pub mount_name: Option<String>,

    /// Directory containing owner-<id>/*.sqlite fs-map files for each
    /// candidate snapshot owner. The namespace-best candidate (by real
    /// resolved_path_count, not file size) is picked automatically per owner.
    #[arg(long)]
    pub fs_map_dir: PathBuf,

    /// Output directory for entries.jsonl, tree.json, summary.json/md, and
    /// (when non-empty) historical-versions.jsonl / path-conflicts.jsonl /
    /// fingerprint-groups.jsonl.
    #[arg(long)]
    pub output: PathBuf,

    /// Allow rebuilding by removing an existing non-empty output directory.
    #[arg(long)]
    pub force: bool,

    /// Print the full JSON summary to stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum NamespaceReconstructCommand {
    /// Walk real INODE_REF/DIR_INDEX parent chains for one owner's orphan
    /// inodes. Reattaches orphans that reach an already-resolved ancestor
    /// (confidence=high, verified structure) and groups the rest by their
    /// real (but unnamed) break-chain ancestor inode. Never invents a
    /// missing directory's name.
    Chain(NamespaceReconstructChainArgs),

    /// Build cross-source missing-prefix hypotheses from fingerprints
    /// (previous single-command behavior).
    Correlate(NamespaceReconstructArgs),
}

#[derive(Debug, Args)]
pub struct NamespaceReconstructChainArgs {
    /// Existing fs-map SQLite database. Opened read-only.
    #[arg(long)]
    pub fs_map: PathBuf,

    /// Owner whose root row in the fs-map should be analyzed.
    #[arg(long)]
    pub owner: u64,

    /// Output directory for resolved-paths/break-groups/evidence/reports.
    #[arg(long)]
    pub output: PathBuf,

    /// Allow rebuilding by removing an existing non-empty output directory.
    #[arg(long)]
    pub force: bool,

    /// Minimum distinct relative-path suffixes for a break-group to reach "high".
    #[arg(long, default_value_t = 3)]
    pub min_distinct_suffixes_high: usize,

    /// Minimum distinct reliable fingerprints for a break-group to reach "high".
    #[arg(long, default_value_t = 3)]
    pub min_distinct_fingerprints_high: usize,

    /// Print the full JSON summary to stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct NamespaceReconstructArgs {
    /// JSON specification describing fs-map inputs and mount-relations JSONL.
    #[arg(long)]
    pub spec: PathBuf,

    /// Output directory for mount paths, evidence, hypotheses, and reports.
    #[arg(long)]
    pub output: PathBuf,

    /// Allow rebuilding by removing an existing non-empty output directory.
    #[arg(long)]
    pub force: bool,

    /// Print the full JSON summary to stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct SnapshotMergeArgs {
    /// JSON specification describing snapshot inputs, provenance, and mount relations.
    #[arg(long)]
    pub spec: PathBuf,

    /// Output directory for snapshot_merge.sqlite, JSONL records, and reports.
    #[arg(long)]
    pub output: PathBuf,

    /// Allow rebuilding by removing an existing non-empty output directory.
    #[arg(long)]
    pub force: bool,

    /// Print the full JSON summary to stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum DirectorySnapshotCommand {
    /// Build (or dry-run) the directory snapshot.
    Build(DirectorySnapshotArgs),

    /// Assemble a browsable old-filesystem catalog from an existing directory snapshot.
    Assemble(DirectorySnapshotAssembleArgs),
}

/// Root-candidate scoring/selection, exposed as its own subcommand so batch
/// orchestration scripts call the same logic tests cover instead of
/// reimplementing the ranking formula.
#[derive(Debug, Subcommand)]
pub enum RootSelectionCommand {
    /// Score every candidate for each owner in the input JSON and pick a primary.
    Score(RootSelectionScoreArgs),
}

#[derive(Debug, Args)]
pub struct RootSelectionScoreArgs {
    /// Input JSON: array of {"owner": u64, "candidates": [{"id": string, "metrics": CandidateMetrics}]}.
    #[arg(long)]
    pub input: PathBuf,

    /// Output JSON with per-owner scores, primary, and historical candidates.
    #[arg(long)]
    pub output: PathBuf,

    /// Print the full JSON result to stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct DirectorySnapshotAssembleArgs {
    /// The directory_snapshot.sqlite produced by `directory-snapshot build`.
    #[arg(long)]
    pub snapshot_db: PathBuf,

    /// Optional orphans-manifest.json for owner+inode -> export-path lookup.
    #[arg(long)]
    pub manifest: Option<PathBuf>,

    /// Output directory for the catalog (filesystem/, unresolved/, catalog.sqlite, index.html, ...).
    #[arg(long)]
    pub output: PathBuf,

    /// Allow rebuilding into a non-empty output directory.
    #[arg(long)]
    pub force: bool,

    /// Print the full JSON summary to stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct DirectorySnapshotArgs {
    /// One or more existing fs-map SQLite databases (read-only).
    #[arg(long = "fs-map", value_name = "PATH", required = false)]
    pub fs_map_dbs: Vec<PathBuf>,

    /// Optional existing tree-walk JSON reports for owners without an fs-map yet.
    #[arg(long = "tree-walk", value_name = "PATH")]
    pub tree_walk_reports: Vec<PathBuf>,

    /// Optional existing orphans-manifest.json for owner+inode -> export-path lookup.
    #[arg(long)]
    pub manifest: Option<PathBuf>,

    /// Output directory for the snapshot (SQLite db, tree/, reports). Must not already exist unless --force.
    #[arg(long)]
    pub output: PathBuf,

    /// Print dry-run statistics only; do not write any output files.
    #[arg(long)]
    pub dry_run: bool,

    /// Allow rebuilding into a non-empty output directory.
    #[arg(long)]
    pub force: bool,

    /// Skip per-file tree/ placeholders for an owner above this many resolved paths.
    #[arg(long, default_value_t = 20000)]
    pub max_placeholder_files_per_owner: usize,

    /// Recorded in summary.json for traceability. Purely informational.
    #[arg(long)]
    pub tool_commit: Option<String>,

    /// Print the full JSON summary to stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum ScanIndexCommand {
    /// Import one or more scanner log files into SQLite.
    Import(ImportArgs),
    /// Print index statistics.
    Stats(StatsArgs),
    /// Find all physical candidates for a logical bytenr.
    Find(FindArgs),
    /// List candidate internal/root nodes for an owner.
    Roots(RootsArgs),
}

#[derive(Debug, Subcommand)]
pub enum InventoryCommand {
    /// Export all indexed including level-zero candidates, deduplicated by strict identity.
    Build(InventoryBuildArgs),
}

#[derive(Debug, Args)]
pub struct InventoryBuildArgs {
    /// Existing metadata-index SQLite database.
    #[arg(long)]
    pub index: PathBuf,
    /// Output directory for candidate-inventory.jsonl and manifests.
    #[arg(long)]
    pub output: PathBuf,
    /// Allow writing into an existing output directory.
    #[arg(long)]
    pub force: bool,
    /// Emit machine-readable summary to stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct SourceSnapshotArgs {
    /// Source mappings in NAME=PATH form; may be repeated.
    #[arg(long = "source", value_name = "NAME=PATH", required = true)]
    pub sources: Vec<String>,
    /// Output directory for snapshot artifacts.
    #[arg(long)]
    pub output: PathBuf,
    /// Run read preflight and fail if any source is not readable.
    #[arg(long)]
    pub preflight: bool,
    /// Chunk-map artifact used by catalog-export.
    #[arg(long)]
    pub chunk_map: Option<PathBuf>,
    /// Owner to fs-map mapping, repeatable as OWNER=PATH.
    #[arg(long = "fs-map", value_name = "OWNER=PATH")]
    pub fs_maps: Vec<String>,
    /// Base-offset mapping, repeatable as DEVID[@LABEL]=BYTES.
    #[arg(long = "base-offset", value_name = "SPEC")]
    pub base_offsets: Vec<String>,
}

#[derive(Debug, Args)]
pub struct ImportArgs {
    /// SQLite database path.
    #[arg(long)]
    pub db: PathBuf,

    /// Stop at the first malformed line.
    #[arg(long)]
    pub strict: bool,

    /// Number of parsed records per SQLite transaction.
    #[arg(long, default_value_t = 5000)]
    pub batch_size: usize,

    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,

    /// Scanner log files to import.
    #[arg(required = true)]
    pub logs: Vec<PathBuf>,
}

#[derive(Debug, Args)]
pub struct StatsArgs {
    /// SQLite database path.
    #[arg(long)]
    pub db: PathBuf,

    /// Restrict all statistics to one owner.
    #[arg(long)]
    pub owner: Option<u64>,

    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct FindArgs {
    /// SQLite database path.
    #[arg(long)]
    pub db: PathBuf,

    /// Logical Btrfs bytenr.
    #[arg(long)]
    pub bytenr: u64,

    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RootsArgs {
    /// SQLite database path.
    #[arg(long)]
    pub db: PathBuf,

    /// Btrfs tree owner/root id.
    #[arg(long)]
    pub owner: u64,

    /// Restrict to one exact node level.
    #[arg(long)]
    pub level: Option<u8>,

    /// Exclude generations lower than this value.
    #[arg(long)]
    pub min_generation: Option<u64>,

    /// Maximum rows returned.
    #[arg(long, default_value_t = 100)]
    pub limit: usize,

    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}



#[derive(Debug, Args)]
pub struct BlockDumpArgs {
    /// Parse an existing raw tree block file.
    #[arg(long)]
    pub input: Option<PathBuf>,

    /// SQLite scan index. Use together with --bytenr.
    #[arg(long)]
    pub db: Option<PathBuf>,

    /// Logical Btrfs bytenr to resolve through the scan index.
    #[arg(long)]
    pub bytenr: Option<u64>,

    /// Restrict indexed candidates to one source, or name the source in direct mode.
    #[arg(long)]
    pub source: Option<String>,

    /// Read one LV-relative offset directly instead of querying the index.
    #[arg(long)]
    pub lv_offset: Option<u64>,

    /// Map a scanner source name to a read-only block device, LV, or image.
    #[arg(long = "device", value_name = "SOURCE=PATH")]
    pub devices: Vec<String>,

    /// Add a base byte offset before the indexed LV offset.
    #[arg(long = "base-offset", value_name = "SOURCE=BYTES")]
    pub base_offsets: Vec<String>,

    /// Btrfs metadata node size in bytes.
    #[arg(long, default_value_t = 16_384)]
    pub nodesize: usize,

    /// Checksum algorithm. Auto tries all Btrfs checksum algorithms.
    #[arg(long, value_enum, default_value = "auto")]
    pub checksum: ChecksumChoice,

    /// Expected header bytenr in direct mode.
    #[arg(long)]
    pub expected_bytenr: Option<u64>,

    /// Expected tree owner in direct mode.
    #[arg(long)]
    pub expected_owner: Option<u64>,

    /// Expected generation in direct mode.
    #[arg(long)]
    pub expected_generation: Option<u64>,

    /// Expected tree level in direct mode.
    #[arg(long)]
    pub expected_level: Option<u8>,

    /// Include a raw payload hex preview for recognized items too.
    #[arg(long)]
    pub raw_items: bool,

    /// Only return leaf items of this symbolic or numeric type.
    #[arg(long, value_name = "TYPE")]
    pub item_type: Option<String>,

    /// Only return one leaf item index.
    #[arg(long)]
    pub item_index: Option<usize>,

    /// Maximum payload bytes represented in hexadecimal previews.
    #[arg(long, default_value_t = 128)]
    pub hex_limit: usize,

    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct BlockReadArgs {
    /// SQLite scan index. Use together with --bytenr.
    #[arg(long)]
    pub db: Option<PathBuf>,

    /// Logical Btrfs bytenr to resolve through the scan index.
    #[arg(long)]
    pub bytenr: Option<u64>,

    /// Restrict indexed candidates to one source, or name the source in direct mode.
    #[arg(long)]
    pub source: Option<String>,

    /// Read one LV-relative offset directly instead of querying the index.
    #[arg(long)]
    pub lv_offset: Option<u64>,

    /// Map a scanner source name to a read-only block device, LV, or image.
    /// Repeat as needed: --device sda=/dev/mapper/vol1 --device sdb=/mnt/sdb.img
    /// In direct mode a bare path is accepted when --source is present.
    #[arg(long = "device", value_name = "SOURCE=PATH", required = true)]
    pub devices: Vec<String>,

    /// Add a base byte offset before the indexed LV offset.
    /// Use zero when --device points directly at the LV.
    #[arg(long = "base-offset", value_name = "SOURCE=BYTES")]
    pub base_offsets: Vec<String>,

    /// Btrfs metadata node size in bytes.
    #[arg(long, default_value_t = 16_384)]
    pub nodesize: usize,

    /// Checksum algorithm. Auto tries all Btrfs checksum algorithms.
    #[arg(long, value_enum, default_value = "auto")]
    pub checksum: ChecksumChoice,

    /// Expected header bytenr in direct mode.
    #[arg(long)]
    pub expected_bytenr: Option<u64>,

    /// Expected tree owner in direct mode.
    #[arg(long)]
    pub expected_owner: Option<u64>,

    /// Expected generation in direct mode.
    #[arg(long)]
    pub expected_generation: Option<u64>,

    /// Expected tree level in direct mode.
    #[arg(long)]
    pub expected_level: Option<u8>,

    /// Continue validating remaining copies after the first fully valid candidate.
    #[arg(long)]
    pub all_candidates: bool,

    /// Write the selected fully valid raw tree block to this file.
    #[arg(long)]
    pub output: Option<PathBuf>,

    /// Allow replacing an existing output file. Never affects source devices.
    #[arg(long, requires = "output")]
    pub force: bool,

    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}


#[derive(Debug, Args)]
pub struct TreeWalkArgs {
    /// Optional separate pure-observation instrumentation report.
    #[arg(long)]
    pub instrumentation_report: Option<PathBuf>,
    /// Optional shared verified block cache (opt-in).
    #[arg(long)]
    pub verified_block_cache: Option<PathBuf>,
    /// SQLite scan index.
    #[arg(long)]
    pub db: PathBuf,

    /// Expected Btrfs tree owner/root id.
    #[arg(long)]
    pub owner: u64,

    /// Logical bytenr of the candidate root block.
    #[arg(long)]
    pub root_bytenr: u64,

    /// Restrict the root to one exact generation.
    #[arg(long)]
    pub root_generation: Option<u64>,

    /// Restrict the root to one exact level.
    #[arg(long)]
    pub root_level: Option<u8>,

    /// Map scanner source names to read-only block devices, LVs, or images.
    #[arg(long = "device", value_name = "SOURCE=PATH", required = true)]
    pub devices: Vec<String>,

    /// Add a base byte offset before each indexed LV offset.
    #[arg(long = "base-offset", value_name = "SOURCE=BYTES")]
    pub base_offsets: Vec<String>,

    /// Btrfs metadata node size in bytes.
    #[arg(long, default_value_t = 16_384)]
    pub nodesize: usize,

    /// Checksum algorithm. Auto tries all supported Btrfs checksum algorithms.
    #[arg(long, value_enum, default_value = "auto")]
    pub checksum: ChecksumChoice,

    /// Stop before reading more than this many distinct strict node identities.
    #[arg(long, default_value_t = 1_000_000)]
    pub max_blocks: usize,

    /// Maximum traversal depth below the supplied root.
    #[arg(long, default_value_t = 7)]
    pub max_depth: usize,

    /// Stop at the first missing or invalid child branch.
    #[arg(long)]
    pub fail_on_missing: bool,

    /// Emit periodic traversal progress to stderr.
    #[arg(long)]
    pub progress: bool,

    /// Opt-in, constrained: also accept a block whose on-disk header.owner
    /// equals this value (and only this value) when every other strict
    /// check -- bytenr, generation, level, checksum, structural parse --
    /// still holds exactly. For reading a Btrfs snapshot's CoW-shared,
    /// unmodified blocks, whose header still carries the origin subvolume's
    /// owner stamp. Must be supplied together with --lineage-evidence.
    #[arg(long, requires = "lineage_evidence")]
    pub snapshot_shared_owner: Option<u64>,

    /// Required together with --snapshot-shared-owner: a free-text record of
    /// how the caller independently verified that --owner is really part of
    /// --snapshot-shared-owner's snapshot lineage (e.g. a ROOT_REF/ROOT_BACKREF
    /// mount-relations citation). Stored on every block accepted this way.
    #[arg(long, requires = "snapshot_shared_owner")]
    pub lineage_evidence: Option<String>,

    /// JSON report path. Defaults to trees/owner-OWNER-gen-GENERATION.json.
    #[arg(long)]
    pub output: Option<PathBuf>,

    /// Replace an existing JSON report file.
    #[arg(long)]
    pub force: bool,

    /// Print the full JSON report to stdout instead of the human summary.
    #[arg(long)]
    pub json: bool,
}


#[derive(Debug, Args)]
pub struct FsMapArgs {
    /// Optional separate pure-observation instrumentation report.
    #[arg(long)]
    pub instrumentation_report: Option<PathBuf>,
    /// Optional shared verified block cache (opt-in).
    #[arg(long)]
    pub verified_block_cache: Option<PathBuf>,
    /// JSON report produced by tree-walk.
    #[arg(long)]
    pub tree: PathBuf,

    /// SQLite scan index. Defaults to the database path recorded in the tree report.
    #[arg(long)]
    pub db: Option<PathBuf>,

    /// Map scanner source names to read-only block devices, LVs, or images.
    #[arg(long = "device", value_name = "SOURCE=PATH", required = true)]
    pub devices: Vec<String>,

    /// Add a base byte offset before each indexed LV offset.
    #[arg(long = "base-offset", value_name = "SOURCE=BYTES")]
    pub base_offsets: Vec<String>,

    /// Output SQLite filesystem map. Defaults to maps/owner-OWNER-gen-GENERATION.sqlite.
    #[arg(long)]
    pub output: Option<PathBuf>,

    /// Output JSON build report. Defaults beside the map database.
    #[arg(long)]
    pub report: Option<PathBuf>,

    /// Stop at the first untrusted, unreadable, or malformed reachable leaf.
    #[arg(long)]
    pub strict: bool,

    /// Emit periodic mapping progress to stderr.
    #[arg(long)]
    pub progress: bool,

    /// Replace existing map and report files. Never affects source devices.
    #[arg(long)]
    pub force: bool,

    /// Print the full JSON build report to stdout.
    #[arg(long)]
    pub json: bool,
}


#[derive(Debug, Args)]
pub struct FileExportArgs {
    /// SQLite filesystem map produced by fs-map.
    #[arg(long = "map")]
    pub map_database: PathBuf,


    /// Chunk mapping JSON or btrfs-progs chunk-tree text dump.
    #[arg(long)]
    pub chunk_map: PathBuf,

    /// Export one exact map path, or a directory together with --recursive.
    #[arg(long, conflicts_with_all = ["inode", "selection"])]
    pub path: Option<String>,

    /// Export one inode using its best non-synthetic path.
    #[arg(long, conflicts_with_all = ["path", "selection"])]
    pub inode: Option<u64>,

    /// Catalog-driven object selection: a JSONL file (e.g.
    /// `recovery-audit merge-readability`'s `export-ready.jsonl`) whose
    /// (owner, inode) pairs pick the source object directly -- the path
    /// carried in each line only decides where the file is written, never
    /// which object is read. Mutually exclusive with --path/--inode.
    #[arg(long, conflicts_with_all = ["path", "inode"])]
    pub selection: Option<PathBuf>,

    /// Repeated inode: first (skip selection aliases), duplicate, or hardlink (same root only).
    #[arg(long, default_value = "first")]
    pub alias_policy: String,

    /// Recursively export a selected directory.
    #[arg(long, requires = "path")]
    pub recursive: bool,

    /// Map Btrfs devids to read-only LVs, devices, or images.
    /// Multiple copies of one devid may be supplied as 1@sda=PATH and 1@sdb=PATH.
    #[arg(long = "device", value_name = "DEVID[@LABEL]=PATH", required = true)]
    pub devices: Vec<String>,

    /// Add a byte offset before physical chunk offsets.
    #[arg(long = "base-offset", value_name = "DEVID[@LABEL]=BYTES")]
    pub base_offsets: Vec<String>,

    /// Destination directory. Original map paths are preserved below it.
    #[arg(long)]
    pub output: PathBuf,

    /// JSON recovery report. Defaults to OUTPUT/file-export.report.json.
    #[arg(long)]
    pub report: Option<PathBuf>,

    /// Permit exporting /.orphans and other synthetic fs-map paths.
    #[arg(long)]
    pub include_synthetic: bool,

    /// Write incomplete files with a .partial suffix and sparse unreadable ranges.
    #[arg(long)]
    pub allow_partial: bool,

    /// Read all available physical copies and report content mismatches.
    #[arg(long)]
    pub verify_copies: bool,

    /// Do not calculate SHA-256 for completed output files.
    #[arg(long)]
    pub no_hash: bool,

    /// Resolve and validate recovery work without creating files.
    #[arg(long)]
    pub dry_run: bool,

    /// Stop after the first failed file.
    #[arg(long)]
    pub strict: bool,

    /// Emit periodic recovery progress to stderr.
    #[arg(long)]
    pub progress: bool,

    /// Limit selected map entries for calibration runs.
    #[arg(long)]
    pub max_files: Option<usize>,

    /// Safety cap for one logical or compressed extent allocation.
    #[arg(long, default_value_t = 1_073_741_824)]
    pub max_extent_bytes: u64,

    /// Replace existing recovered files and report. Never writes source devices.
    #[arg(long)]
    pub force: bool,

    /// Btrfs metadata node size in bytes, used only by the base-offset
    /// probe to re-read one known-good tree block.
    #[arg(long, default_value_t = 16_384)]
    pub nodesize: usize,

    /// Override a failed or unavailable base-offset guard instead of
    /// refusing to run. The affected source is always marked
    /// offset_verified=false in the report -- this is not a silent
    /// override. Use only when you are certain the configured
    /// --base-offset is correct despite the guard's disagreement.
    #[arg(long)]
    pub force_base_offset: bool,

    /// Print the full JSON report to stdout.
    #[arg(long)]
    pub json: bool,

    /// Write a low-invasion phase-timing breakdown of the read path
    /// (pread/checksum/decompress/candidate_attempts/buffer_copy/
    /// allocation/fallback) to this JSON path. Purely observational --
    /// never affects the recovery report.
    #[arg(long)]
    pub phase_timing_report: Option<PathBuf>,

    /// Governs whether a candidate physical read gets a content SHA-256
    /// fingerprint computed (DataCandidateAttempt.content_sha256):
    /// `copies` (default -- only fingerprints a candidate when
    /// --verify-copies is also set, i.e. only when a comparison is
    /// actually being requested; ~30% faster than `full` on real data
    /// with no loss of copy-mismatch detection, see docs/CHANGELOG.md),
    /// `full` (every successful candidate is fingerprinted
    /// unconditionally -- for full content-fingerprint audit trails,
    /// forensic work, or provenance requirements), or `none` (never --
    /// refused in combination with --verify-copies, since that would make
    /// a real mismatch silently undetectable). Never affects which
    /// candidate is read or selected, and never affects
    /// output_sha256/--no-hash (the separate whole-file hash).
    #[arg(long, default_value = "copies")]
    pub content_hash_policy: crate::file_export::ContentHashPolicy,
}
