// SPDX-License-Identifier: GPL-3.0-or-later

use crate::block_dump::{BlockKind, DiskKey, StructuralIssue};
use crate::block_read::checksum::{ChecksumAlgorithm, ChecksumChoice};
use crate::block_read::header::TreeHeader;
use crate::block_read::reader::CandidateAttempt;
use crate::model::RecordType;
use serde::{Deserialize, Serialize};

pub const TREE_WALK_SCHEMA_VERSION: u32 = 1;

fn default_validation_mode() -> String {
    "exact".to_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TreeWalkReport {
    pub schema_version: u32,
    pub request: TreeWalkRequestSummary,
    pub root: RootWalkStatus,
    pub summary: TreeWalkSummary,
    pub blocks: Vec<WalkedBlock>,
    pub edges: Vec<TreeEdge>,
    pub missing_branches: Vec<MissingBranch>,
    pub conflicts: Vec<BytenrConflict>,
    pub key_range_coverage: KeyRangeCoverage,
    pub completed: bool,
    pub aborted_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TreeWalkRequestSummary {
    pub database: String,
    pub owner: u64,
    pub root_bytenr: u64,
    pub root_generation: Option<u64>,
    pub root_level: Option<u8>,
    pub nodesize: usize,
    pub checksum: ChecksumChoice,
    pub max_blocks: usize,
    pub max_depth: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootWalkStatus {
    pub readable: bool,
    pub block_index: Option<usize>,
    pub actual_generation: Option<u64>,
    pub actual_level: Option<u8>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TreeWalkSummary {
    pub blocks_referenced: usize,
    pub blocks_readable: usize,
    pub internal_referenced: usize,
    pub internal_readable: usize,
    pub leaf_referenced: usize,
    pub leaf_readable: usize,
    pub checksum_failures: usize,
    pub generation_mismatches: usize,
    pub owner_mismatches: usize,
    pub level_mismatches: usize,
    pub missing_branches: usize,
    pub structural_failures: usize,
    pub cycle_references: usize,
    pub repeated_references: usize,
    pub conflict_bytenrs: usize,
    pub maximum_depth_reached: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalkedBlock {
    pub index: usize,
    pub bytenr: u64,
    pub depth: usize,
    pub expected: ExpectedNode,
    pub actual: TreeHeader,
    pub kind: BlockKind,
    pub readable: bool,
    pub structural_valid: bool,
    pub trusted: bool,
    pub selected_candidate: SelectedCandidate,
    pub candidate_count: usize,
    pub key_min: Option<DiskKey>,
    pub key_max: Option<DiskKey>,
    pub issue_count: usize,
    pub issues: Vec<StructuralIssue>,
    /// "exact" when actual.owner == expected.owner; "snapshot_shared" when
    /// it was only accepted because actual.owner matched expected.alt_owner
    /// (every other header field, checksum, and structural check still
    /// passed exactly). Always "exact" unless the caller opted into
    /// snapshot-shared-owner validation for this walk.
    #[serde(default = "default_validation_mode")]
    pub validation_mode: String,
    /// Set only on validation_mode="snapshot_shared" blocks: the caller-supplied
    /// note recording how the requested owner's snapshot lineage back to
    /// alt_owner was independently verified (e.g. via ROOT_REF/ROOT_BACKREF
    /// mount-relations evidence). tree-walk does not derive this itself.
    pub lineage_evidence: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct ExpectedNode {
    pub owner: u64,
    /// See `block_read::reader::ExpectedHeader::alt_owner`. Only set when
    /// the caller explicitly opted into constrained snapshot-shared-owner
    /// validation for this whole walk.
    pub alt_owner: Option<u64>,
    pub generation: Option<u64>,
    pub level: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelectedCandidate {
    pub attempt_index: usize,
    pub source: String,
    pub device: String,
    pub lv_offset: u64,
    pub base_offset: u64,
    pub file_offset: Option<u64>,
    pub database_id: Option<i64>,
    pub record_type: Option<RecordType>,
    pub checksum_valid: bool,
    pub checksum_algorithm: Option<ChecksumAlgorithm>,
    pub content_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TreeEdge {
    pub index: usize,
    pub parent_block_index: usize,
    pub parent_bytenr: u64,
    pub pointer_index: usize,
    pub child_bytenr: u64,
    pub key_start: DiskKey,
    pub key_end_exclusive: Option<DiskKey>,
    pub expected: ExpectedNode,
    pub status: EdgeStatus,
    pub child_block_index: Option<usize>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EdgeStatus {
    Pending,
    Readable,
    Missing,
    ChecksumFailure,
    GenerationMismatch,
    OwnerMismatch,
    LevelMismatch,
    HeaderMismatch,
    ReadFailure,
    StructuralFailure,
    Cycle,
    AlreadyVisited,
    BlockLimitReached,
    DepthLimitReached,
}

impl EdgeStatus {
    pub fn is_missing(self) -> bool {
        !matches!(self, Self::Readable | Self::AlreadyVisited | Self::Pending)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MissingBranch {
    pub edge_index: usize,
    pub parent_bytenr: u64,
    pub child_bytenr: u64,
    pub key_start: DiskKey,
    pub key_end_exclusive: Option<DiskKey>,
    pub expected: ExpectedNode,
    pub status: EdgeStatus,
    pub reason: String,
    pub attempts: Vec<CandidateAttempt>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BytenrConflict {
    pub bytenr: u64,
    pub physical_candidates: usize,
    pub variants: Vec<IndexedVariant>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IndexedVariant {
    pub owner: u64,
    pub generation: u64,
    pub level: u8,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KeyRangeCoverage {
    pub root_min: Option<DiskKey>,
    pub root_max: Option<DiskKey>,
    pub referenced_ranges: usize,
    pub readable_ranges: usize,
    pub missing_ranges: usize,
    pub incomplete_ranges: Vec<IncompleteKeyRange>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncompleteKeyRange {
    pub edge_index: usize,
    pub parent_bytenr: u64,
    pub child_bytenr: u64,
    pub start: DiskKey,
    pub end_exclusive: Option<DiskKey>,
    pub status: EdgeStatus,
}
