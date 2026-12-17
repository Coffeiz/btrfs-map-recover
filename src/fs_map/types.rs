// SPDX-License-Identifier: GPL-3.0-or-later

use crate::block_dump::DiskKey;
use serde::{Deserialize, Serialize};

pub const FS_MAP_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsMapReport {
    pub schema_version: u32,
    pub tree_report: String,
    pub scan_database: String,
    pub map_database: String,
    pub root: FsMapRoot,
    pub summary: FsMapSummary,
    pub issues: Vec<FsMapIssue>,
    pub issues_truncated: bool,
    pub completed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsMapRoot {
    pub owner: u64,
    pub bytenr: u64,
    pub generation: Option<u64>,
    pub level: Option<u8>,
    pub root_inode: Option<u64>,
    pub tree_completed: bool,
    pub tree_missing_branches: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FsMapSummary {
    pub leaf_blocks_referenced: usize,
    pub leaf_blocks_mapped: usize,
    pub leaf_blocks_failed: usize,
    pub items_seen: u64,
    pub inode_items: u64,
    pub unique_inodes: u64,
    pub inode_refs: u64,
    pub directory_entries: u64,
    pub extent_items: u64,
    pub malformed_items: u64,
    pub unknown_items: u64,
    pub paths: u64,
    pub synthetic_orphan_paths: u64,
    pub missing_ranges: u64,
    pub conflicts: u64,
    pub files_complete: u64,
    pub files_metadata_only: u64,
    pub files_missing_extent: u64,
    pub files_partial: u64,
    pub files_conflict: u64,
    pub files_historical: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsMapIssue {
    pub severity: FsMapIssueSeverity,
    pub code: String,
    pub message: String,
    pub leaf_bytenr: Option<u64>,
    pub item_index: Option<usize>,
    pub inode: Option<u64>,
}

impl FsMapIssue {
    pub fn warning(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            severity: FsMapIssueSeverity::Warning,
            code: code.into(),
            message: message.into(),
            leaf_bytenr: None,
            item_index: None,
            inode: None,
        }
    }

    pub fn error(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            severity: FsMapIssueSeverity::Error,
            code: code.into(),
            message: message.into(),
            leaf_bytenr: None,
            item_index: None,
            inode: None,
        }
    }

    pub fn at_leaf(mut self, bytenr: u64) -> Self {
        self.leaf_bytenr = Some(bytenr);
        self
    }

    pub fn at_item(mut self, index: usize) -> Self {
        self.item_index = Some(index);
        self
    }

    pub fn for_inode(mut self, inode: u64) -> Self {
        self.inode = Some(inode);
        self
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FsMapIssueSeverity {
    Warning,
    Error,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum FileStatus {
    Complete,
    MetadataOnly,
    MissingExtent,
    Partial,
    Conflict,
    Historical,
}

impl FileStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::MetadataOnly => "metadata_only",
            Self::MissingExtent => "missing_extent",
            Self::Partial => "partial",
            Self::Conflict => "conflict",
            Self::Historical => "historical",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MissingKeyRange {
    pub start: DiskKey,
    pub end_exclusive: Option<DiskKey>,
    pub parent_bytenr: u64,
    pub child_bytenr: u64,
    pub status: String,
    pub reason: String,
}
