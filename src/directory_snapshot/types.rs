// SPDX-License-Identifier: GPL-3.0-or-later

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const DIRECTORY_SNAPSHOT_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectorySnapshotOptions {
    /// One or more existing fs-map SQLite databases (already built by the
    /// `fs-map` command). Read-only; never modified.
    pub fs_map_dbs: Vec<PathBuf>,
    /// Optional existing tree-walk JSON reports for owners that don't have
    /// an fs-map database yet (e.g. owner=81900 in this recovery). These
    /// only contribute coarse block/edge structural info, not parsed
    /// inode/directory content.
    pub tree_walk_reports: Vec<PathBuf>,
    /// Optional `orphans-manifest.json` produced by a prior file-export
    /// pass, used only to cross-reference owner+inode with a
    /// currently-exported location.
    pub manifest: Option<PathBuf>,
    pub output_dir: PathBuf,
    pub dry_run: bool,
    pub force: bool,
    /// Above this many resolved (non-orphan, non-invalid) paths for one
    /// owner, skip writing individual `tree/` placeholder files for that
    /// owner (still recorded in the SQLite database and entries.jsonl).
    pub max_placeholder_files_per_owner: usize,
    /// Operator-supplied commit id, recorded in the manifest for
    /// traceability. Purely informational.
    pub tool_commit: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NamespaceStatus {
    Complete,
    Uncertain,
    Orphan,
    Conflict,
    Invalid,
}

impl NamespaceStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Uncertain => "uncertain",
            Self::Orphan => "orphan",
            Self::Conflict => "conflict",
            Self::Invalid => "invalid",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentStatus {
    Complete,
    Partial,
    Missing,
    Unknown,
}

impl ContentStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Missing => "missing",
            Self::Unknown => "unknown",
        }
    }

    pub fn from_fs_map_inode_status(status: &str) -> Self {
        match status {
            "complete" => Self::Complete,
            "partial" => Self::Partial,
            "missing_extent" => Self::Missing,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceInputRecord {
    pub path: String,
    pub sha256: String,
    pub modified_unix: Option<i64>,
    pub byte_len: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OwnerSummary {
    pub owner: u64,
    pub has_fs_map: bool,
    pub inode_count: u64,
    pub directory_count: u64,
    pub file_count: u64,
    pub resolved_path_count: u64,
    pub orphan_count: u64,
    pub broken_link_count: u64,
    pub multi_parent_count: u64,
    pub conflict_count: u64,
    pub invalid_entry_count: u64,
    pub max_directory_depth: u64,
    pub content_complete_count: u64,
    pub content_partial_count: u64,
    pub content_missing_count: u64,
    pub content_unknown_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectorySnapshotSummary {
    pub schema_version: u32,
    pub tool_version: String,
    pub tool_commit: Option<String>,
    pub generated_at_unix: i64,
    pub inputs: Vec<SourceInputRecord>,
    pub dry_run: bool,
    pub owners: Vec<OwnerSummary>,
    pub total_nodes: u64,
    pub total_edges: u64,
    pub total_paths: u64,
    pub total_conflicts: u64,
}
