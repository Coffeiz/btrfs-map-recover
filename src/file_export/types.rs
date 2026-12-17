// SPDX-License-Identifier: GPL-3.0-or-later

use clap::ValueEnum;
use serde::{Deserialize, Serialize};

/// v2 adds `ExportedFile.content_hash_status` (additive only -- every v1
/// field keeps its exact old meaning and no field was renamed or
/// removed). See `ContentHashStatus` doc comment for what the new field
/// does and does not mean.
/// v3 adds `ExportRequestSummary.content_hash_policy` (additive only,
/// same rule) -- echoes back which of the Full/Copies/None policies this
/// run used.
pub const FILE_EXPORT_SCHEMA_VERSION: u32 = 3;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileExportReport {
    pub schema_version: u32,
    pub map_database: String,
    pub chunk_map: String,
    pub output_root: String,
    pub root: ExportRoot,
    pub request: ExportRequestSummary,
    pub summary: FileExportSummary,
    pub files: Vec<ExportedFile>,
    pub completed: bool,
    pub stats: ExportStats,
    /// One entry per configured `--device`/`--base-offset` source. Always
    /// populated -- the base-offset guard runs unconditionally, including
    /// in `--dry-run` mode, because a wrong offset produces
    /// structurally-successful-looking reads there too.
    #[serde(default)]
    pub offset_verification: Vec<OffsetVerification>,
}

/// Result of the base-offset misuse guard (see `offset_probe`) for one
/// data source. Never a substitute for `readability_status` on individual
/// files -- this is about whether the *device/offset combination itself*
/// was independently confirmed before any file content was read.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OffsetVerification {
    pub source_label: String,
    pub devid: u64,
    pub configured_base_offset: u64,
    pub expected_base_offset: Option<u64>,
    /// Where `expected_base_offset` came from: `"fs_map_source_blocks"` or
    /// `"unavailable"` (no single trusted value found in the fs-map).
    pub offset_source: String,
    /// True only when both the metadata cross-check (or its absence) and
    /// the live probe agree the configured offset is correct. False
    /// whenever `--force-base-offset` was needed to proceed past a
    /// mismatch or a failed/unavailable probe -- this is the "high risk"
    /// flag callers must check before trusting any file read under this
    /// run.
    pub offset_verified: bool,
    pub probe_block_bytenr: Option<u64>,
    pub probe_result: String,
    pub force_used: bool,
}

/// Scheduling-layer observability only. Nothing here feeds back into
/// fs-map, chunk-map, extent validation, or inode parsing -- it exists so
/// physical-order scheduling and extent merging can be measured against
/// real exports instead of assumed.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExportStats {
    pub total_files: u64,
    pub completed_files: u64,
    pub failed_files: u64,
    pub total_logical_bytes: u64,
    pub total_read_bytes: u64,
    pub io: IoScheduleStats,
    pub elapsed_seconds: f64,
    pub read_throughput_mbps: f64,
    pub write_throughput_mbps: f64,
    pub physical_order_enabled: bool,
    pub extent_merge_enabled: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IoScheduleStats {
    /// Every extent seen in pass 1, including zero-length, inline, prealloc,
    /// sparse, and rejected ones.
    pub extent_count: u64,
    /// Extents that passed validation and needed a physical read -- i.e. how
    /// many separate read calls would happen with merging disabled.
    pub original_read_operations: u64,
    /// Physical read calls actually issued (a merged batch counts once,
    /// regardless of how many extents it covers).
    pub merged_read_operations: u64,
    /// Extents that ended up inside a >1-extent merged batch.
    pub merged_extent_count: u64,
    /// Bytes read via successful merged batches.
    pub merged_bytes: u64,
    /// Times a merged batch's combined read failed and fell back to reading
    /// each of its extents individually.
    pub fallback_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportRoot {
    pub root_id: i64,
    pub owner: u64,
    pub generation: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportRequestSummary {
    pub path: Option<String>,
    pub inode: Option<u64>,
    pub recursive: bool,
    pub include_synthetic: bool,
    pub allow_partial: bool,
    pub verify_copies: bool,
    pub dry_run: bool,
    #[serde(default)]
    pub content_hash_policy: ContentHashPolicy,
}

/// Which candidate-level content-fingerprint policy this run used. Governs
/// only *whether* `DataCandidateAttempt.content_sha256` gets computed --
/// never which physical candidate is read or selected, never
/// `--verify-copies`'s own read-plan semantics, and never `output_sha256`/
/// `--no-hash` (the whole-file hash, computed by a completely separate
/// code path after write).
///
/// Default is `Copies` (as of Phase 3A's default-policy change): on the
/// real 43.66GB/2,314-file benchmark this cut wall time by ~30% (662.99s
/// -> 461.36s) with zero difference in recovery correctness -- identical
/// `files_complete`, per-file status/readable_bytes/coverage, and
/// real-export output SHA-256 sums versus `Full`. A dedicated 30-file
/// multi-candidate fixture confirmed `Copies` with `--verify-copies`
/// retains full copy-mismatch detection: 15/15 real mismatches found
/// exactly, no false positives on the 15 consistent files. See
/// `docs/CHANGELOG.md` for the full evidence.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum ContentHashPolicy {
    /// Every successful candidate read gets a content fingerprint,
    /// unconditionally -- the most expensive option, and no longer the
    /// default. Use this for full content-fingerprint audit trails,
    /// forensic work, or provenance requirements that need every
    /// candidate's digest on record even when no comparison was needed.
    Full,
    /// Only fingerprint a candidate when `--verify-copies` is also set
    /// (i.e. only when a multi-copy comparison is actually being
    /// requested). With `--verify-copies` off, every candidate is skipped
    /// (`content_hash_status` = `SkippedByPolicy`) -- this is the normal,
    /// expected, and by far the common case (most reads only ever have
    /// one candidate attempted at all). **Default as of Phase 3A.**
    #[default]
    Copies,
    /// Never fingerprint any candidate, for maximum speed. Refused at
    /// options-validation time when combined with `--verify-copies`,
    /// since that would make multi-copy comparison silently unable to
    /// detect a real mismatch -- `content_hash_status` must never be able
    /// to read as "verified consistent" when nothing was actually
    /// compared.
    None,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileExportSummary {
    pub selected_paths: u64,
    pub directories_created: u64,
    pub files_attempted: u64,
    pub files_complete: u64,
    pub files_partial: u64,
    pub files_failed: u64,
    pub files_skipped: u64,
    pub logical_bytes: u64,
    pub readable_bytes: u64,
    pub bytes_written: u64,
    pub copy_mismatches: u64,
    /// Catalog-mode-only counters. Always 0 for ordinary --path/--inode
    /// exports.
    #[serde(default)]
    pub source_missing: u64,
    #[serde(default)]
    pub source_mismatch: u64,
    #[serde(default)]
    pub path_conflicts: u64,
    #[serde(default)]
    pub aliases_skipped: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedFile {
    pub path: String,
    pub inode: u64,
    pub inode_status: String,
    pub mode: u32,
    pub size: u64,
    pub output: Option<String>,
    pub status: ExportStatus,
    pub extent_count: usize,
    pub readable_extents: usize,
    pub readable_bytes: u64,
    pub coverage: f64,
    pub output_sha256: Option<String>,
    pub btrfs_data_checksum: DataChecksumStatus,
    /// Whether a candidate content fingerprint
    /// (`DataCandidateAttempt.content_sha256`) exists anywhere among this
    /// file's extents. Deliberately separate from three other, easily
    /// confused concepts:
    /// - `btrfs_data_checksum`: intended to mean "verified against
    ///   Btrfs's own on-disk data-checksum tree" -- this version never
    ///   actually performs that verification, so it is always
    ///   `NotAvailable`/`NotChecked`. `content_hash_status` must never be
    ///   read as if it answered that question.
    /// - `ExtentExportResult.candidate_attempts[].content_sha256` /
    ///   the per-extent `copy_mismatch` issue: a *comparison* between
    ///   multiple physical copies of the same range, when more than one
    ///   was actually read. `content_hash_status` says nothing about
    ///   whether copies agreed -- only whether at least one was
    ///   fingerprinted at all.
    /// - `output_sha256`: the hash of the whole *finished output file* on
    ///   disk, computed by re-reading it after write -- always `None` for
    ///   `--dry-run`, `--no-hash`, or a failed/unwritten file.
    #[serde(default)]
    pub content_hash_status: ContentHashStatus,
    pub extents: Vec<ExtentExportResult>,
    pub issues: Vec<ExportIssue>,
    /// Only populated when this file came from `--selection` (catalog
    /// mode). `None` for ordinary `--path`/`--inode` exports -- old
    /// reports and old consumers never see this field change shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog: Option<CatalogFields>,
}

/// Object-identity provenance for a catalog-mode (`--selection`) entry.
/// Carried through untouched from the selection JSONL line into the
/// per-file report entry -- this is what lets `merge-readability` and
/// future compose-v2 tooling trust *why* an object was read, not just
/// *that* it was read.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogFields {
    pub entry_id: String,
    pub owner: u64,
    pub requested_owner: Option<u64>,
    pub header_owner: Option<u64>,
    pub source_snapshot_owner: Option<u64>,
    pub namespace_source: String,
    pub validation_mode: String,
    pub source_fs_map: String,
    pub provenance: Option<String>,
    pub extent_fingerprint_expected: Option<String>,
}

/// One line of a `--selection` JSONL file. Deliberately a superset-tolerant
/// parse (unknown fields ignored, most fields optional) so that
/// `recovery-audit merge-readability`'s `export-ready.jsonl` -- which
/// already carries `owner`/`inode`/`path`/`namespace_source`/
/// `validation_mode`/`source_fs_map`/`provenance` per the `AuditEntry`
/// schema -- can be fed to `file-export --selection` directly, with no
/// separate "emit selection" conversion step required.
#[derive(Debug, Clone, Deserialize)]
pub struct CatalogSelectionEntry {
    pub owner: u64,
    pub inode: u64,
    pub path: String,
    #[serde(default)]
    pub entry_id: Option<String>,
    #[serde(default)]
    pub file_type: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub namespace_source: Option<String>,
    #[serde(default)]
    pub validation_mode: Option<String>,
    #[serde(default)]
    pub requested_owner: Option<u64>,
    #[serde(default)]
    pub header_owner: Option<u64>,
    #[serde(default)]
    pub source_snapshot_owner: Option<u64>,
    #[serde(default)]
    pub source_fs_map: Option<String>,
    /// `AuditEntry.provenance` (the `recovery-audit` schema this is meant
    /// to interoperate with) is a JSON object, not a string -- accept
    /// either shape and stringify it for `CatalogFields.provenance`.
    #[serde(default)]
    pub provenance: Option<serde_json::Value>,
    #[serde(default)]
    pub extent_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExportStatus {
    Complete,
    Partial,
    Failed,
    Skipped,
    Directory,
    DryRun,
    /// Catalog mode only: the selection referenced an owner/inode that
    /// does not exist in the opened map database at all.
    SourceMissing,
    /// Catalog mode only: the object exists, but a field the selection
    /// asserted (size, file_type, ...) does not match -- never silently
    /// read on a mismatch.
    SourceMismatch,
    /// Catalog mode only: two different source objects in the same
    /// selection claim the same normalized export path.
    PathConflict,
}

/// This field's name and both its variants have always meant "was this
/// file's content verified against Btrfs's own on-disk data-checksum tree
/// (the csum tree)". No version of this codebase has ever actually
/// performed that verification -- there is no code path anywhere that
/// reads the Btrfs checksum tree and compares it against read bytes. This
/// field therefore only ever reports one of the two "we didn't check"
/// states below, never a real verified/mismatch outcome. Do not confuse
/// this with `ExportedFile.content_hash_status`, which tracks a
/// completely different thing (see that field's doc comment).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DataChecksumStatus {
    NotAvailable,
    NotChecked,
}

/// See `ExportedFile.content_hash_status` for the full three-way
/// distinction from `DataChecksumStatus`, per-extent `copy_mismatch`, and
/// `output_sha256`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ContentHashStatus {
    /// At least one extent had a successful candidate read with a
    /// computed `content_sha256`.
    Computed,
    /// A candidate was successfully read (pread succeeded) but
    /// `content_hash_policy` (see `ContentHashPolicy`) chose not to
    /// fingerprint it -- `Copies` with `--verify-copies` off, or `None`.
    /// Never means "compared and found consistent"; only
    /// `copy_mismatch`/the `copy_mismatch` issue speaks to that, and only
    /// when a comparison actually happened.
    SkippedByPolicy,
    /// No content fingerprint exists for this file: either no extent was
    /// ever physically read (inline-only, sparse-only, prealloc-only,
    /// empty, a directory, or the file failed/was skipped/mismatched
    /// before any read was attempted), or every read attempt failed.
    #[default]
    Unavailable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtentExportResult {
    pub file_offset: u64,
    pub logical_length: u64,
    pub extent_type: String,
    pub compression: String,
    pub disk_bytenr: Option<u64>,
    pub status: ExtentExportStatus,
    pub bytes_written: u64,
    pub selected_segments: Vec<SelectedDataSegment>,
    pub candidate_attempts: Vec<DataCandidateAttempt>,
    pub issue: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExtentExportStatus {
    Readable,
    Sparse,
    Prealloc,
    Inline,
    MissingChunk,
    ReadFailed,
    DecompressionFailed,
    Unsupported,
    Invalid,
    DryRun,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelectedDataSegment {
    pub logical_start: u64,
    pub length: u64,
    pub devid: u64,
    pub source_label: String,
    pub device: String,
    pub physical_offset: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataCandidateAttempt {
    pub logical_start: u64,
    pub length: u64,
    pub devid: u64,
    pub source_label: String,
    pub device: String,
    pub physical_offset: u64,
    pub readable: bool,
    pub selected: bool,
    pub content_sha256: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportIssue {
    pub code: String,
    pub message: String,
    pub file_offset: Option<u64>,
    pub length: Option<u64>,
}

impl ExportIssue {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            file_offset: None,
            length: None,
        }
    }

    pub fn at_range(mut self, file_offset: u64, length: u64) -> Self {
        self.file_offset = Some(file_offset);
        self.length = Some(length);
        self
    }
}
