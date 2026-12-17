// SPDX-License-Identifier: GPL-3.0-or-later

use crate::block_dump::{
    parse_tree_block, BlockKind, DiskKey, DumpOptions, DumpSource, DumpSourceMode, InodeItem,
    ItemPayload, LeafItem, BTRFS_DIR_INDEX_KEY, BTRFS_EXTENT_DATA_KEY,
    BTRFS_INODE_ITEM_KEY,
};
use crate::block_read::reader::{execute_indexed_rows_with_block, ExpectedHeader};
use crate::block_read::source::SourceSpec;
use crate::db::Database;
use crate::fs_map::types::*;
use crate::tree_walk::{TreeWalkReport, WalkedBlock};
use crate::verified_block_cache;
use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection};
use serde_json::json;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{create_dir_all, remove_file, OpenOptions};
use std::io::Write;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

pub const FS_MAP_INSTRUMENTATION_SCHEMA_VERSION: u32 = 1;

fn peak_rss_bytes() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    let kb = text.lines().find_map(|l| l.strip_prefix("VmHWM:")?.split_whitespace().next()?.parse::<u64>().ok())?;
    Some(kb * 1024)
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct FsMapInstrumentation {
    pub command: String,
    pub schema_version: u32,
    pub total_ms: u128,
    pub tree_json_parse_ms: u128,
    pub device_reads_ms: u128,
    pub block_decode_ms: u128,
    pub inode_build_ms: u128,
    pub dir_entry_build_ms: u128,
    pub path_resolution_ms: u128,
    pub extent_build_ms: u128,
    pub conflict_build_ms: u128,
    pub sqlite_write_ms: u128,
    pub report_write_ms: u128,
    pub cache_hit: u64,
    pub cache_miss: u64,
    pub cache_write: u64,
    pub cache_existing: u64,
    pub cache_invalid: u64,
    pub device_read_calls: u64,
    pub device_read_bytes: u64,
    pub cache_read_calls: u64,
    pub cache_read_bytes: u64,
    pub fallback_to_device: u64,
    pub tree_blocks: u64,
    pub leaf_blocks: u64,
    pub sqlite_rows_written: u64,
    pub sqlite_output_bytes: u64,
    pub peak_rss_bytes: Option<u64>,
    pub cache_lookup: u64,
    pub cache_store_attempts: u64,
    pub cache_write_failed: u64,
}

const MAP_SCHEMA: &str = r#"
PRAGMA foreign_keys = ON;

CREATE TABLE schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE roots (
    id INTEGER PRIMARY KEY,
    owner INTEGER NOT NULL,
    root_bytenr INTEGER NOT NULL,
    root_generation INTEGER,
    root_level INTEGER,
    root_inode INTEGER,
    tree_report TEXT NOT NULL,
    tree_schema_version INTEGER NOT NULL,
    tree_completed INTEGER NOT NULL,
    tree_missing_branches INTEGER NOT NULL
);

CREATE TABLE source_blocks (
    id INTEGER PRIMARY KEY,
    root_id INTEGER NOT NULL REFERENCES roots(id),
    tree_block_index INTEGER NOT NULL,
    leaf_bytenr INTEGER NOT NULL,
    owner INTEGER NOT NULL,
    generation INTEGER NOT NULL,
    level INTEGER NOT NULL,
    source TEXT NOT NULL,
    device TEXT NOT NULL,
    lv_offset INTEGER NOT NULL,
    base_offset INTEGER NOT NULL,
    file_offset INTEGER,
    database_id INTEGER,
    record_type TEXT,
    checksum_valid INTEGER NOT NULL,
    checksum_algorithm TEXT,
    content_sha256 TEXT,
    structural_valid INTEGER NOT NULL,
    trusted INTEGER NOT NULL,
    UNIQUE(root_id, tree_block_index)
);

CREATE TABLE inodes (
    root_id INTEGER NOT NULL REFERENCES roots(id),
    inode INTEGER NOT NULL,
    generation INTEGER NOT NULL,
    transid INTEGER NOT NULL,
    size INTEGER NOT NULL,
    nbytes INTEGER NOT NULL,
    block_group INTEGER NOT NULL,
    nlink INTEGER NOT NULL,
    uid INTEGER NOT NULL,
    gid INTEGER NOT NULL,
    mode INTEGER NOT NULL,
    rdev INTEGER NOT NULL,
    flags INTEGER NOT NULL,
    sequence INTEGER NOT NULL,
    atime_seconds INTEGER NOT NULL,
    atime_nanoseconds INTEGER NOT NULL,
    ctime_seconds INTEGER NOT NULL,
    ctime_nanoseconds INTEGER NOT NULL,
    mtime_seconds INTEGER NOT NULL,
    mtime_nanoseconds INTEGER NOT NULL,
    otime_seconds INTEGER NOT NULL,
    otime_nanoseconds INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'metadata_only',
    extent_count INTEGER NOT NULL DEFAULT 0,
    path_count INTEGER NOT NULL DEFAULT 0,
    missing_extent_risk INTEGER NOT NULL DEFAULT 0,
    source_block_id INTEGER NOT NULL REFERENCES source_blocks(id),
    item_index INTEGER NOT NULL,
    PRIMARY KEY(root_id, inode)
);

CREATE TABLE directory_entries (
    id INTEGER PRIMARY KEY,
    root_id INTEGER NOT NULL REFERENCES roots(id),
    parent_inode INTEGER NOT NULL,
    target_inode INTEGER NOT NULL,
    target_key_type INTEGER NOT NULL,
    target_key_offset INTEGER NOT NULL,
    name TEXT NOT NULL,
    name_hex TEXT NOT NULL,
    entry_type INTEGER NOT NULL,
    entry_type_name TEXT NOT NULL,
    transid INTEGER NOT NULL,
    source_kind TEXT NOT NULL,
    source_block_id INTEGER NOT NULL REFERENCES source_blocks(id),
    item_index INTEGER NOT NULL
);

CREATE TABLE inode_refs (
    id INTEGER PRIMARY KEY,
    root_id INTEGER NOT NULL REFERENCES roots(id),
    inode INTEGER NOT NULL,
    parent_inode INTEGER NOT NULL,
    name TEXT NOT NULL,
    name_hex TEXT NOT NULL,
    directory_index INTEGER NOT NULL,
    source_block_id INTEGER NOT NULL REFERENCES source_blocks(id),
    item_index INTEGER NOT NULL
);

CREATE TABLE paths (
    id INTEGER PRIMARY KEY,
    root_id INTEGER NOT NULL REFERENCES roots(id),
    path TEXT NOT NULL,
    inode INTEGER NOT NULL,
    parent_inode INTEGER,
    name TEXT NOT NULL,
    name_hex TEXT NOT NULL,
    source_kind TEXT NOT NULL,
    path_status TEXT NOT NULL,
    synthetic INTEGER NOT NULL,
    source_block_id INTEGER,
    item_index INTEGER,
    UNIQUE(root_id, path, inode)
);

CREATE TABLE extents (
    id INTEGER PRIMARY KEY,
    root_id INTEGER NOT NULL REFERENCES roots(id),
    inode INTEGER NOT NULL,
    file_offset INTEGER NOT NULL,
    generation INTEGER NOT NULL,
    ram_bytes INTEGER NOT NULL,
    compression INTEGER NOT NULL,
    compression_name TEXT NOT NULL,
    encryption INTEGER NOT NULL,
    other_encoding INTEGER NOT NULL,
    extent_type INTEGER NOT NULL,
    extent_type_name TEXT NOT NULL,
    disk_bytenr INTEGER,
    disk_num_bytes INTEGER,
    extent_offset INTEGER,
    num_bytes INTEGER,
    inline_data BLOB,
    is_canonical INTEGER NOT NULL,
    source_block_id INTEGER NOT NULL REFERENCES source_blocks(id),
    item_index INTEGER NOT NULL
);

CREATE TABLE missing_ranges (
    id INTEGER PRIMARY KEY,
    root_id INTEGER NOT NULL REFERENCES roots(id),
    parent_bytenr INTEGER NOT NULL,
    child_bytenr INTEGER NOT NULL,
    start_objectid INTEGER NOT NULL,
    start_type INTEGER NOT NULL,
    start_offset INTEGER NOT NULL,
    end_objectid INTEGER,
    end_type INTEGER,
    end_offset INTEGER,
    status TEXT NOT NULL,
    reason TEXT NOT NULL
);

CREATE TABLE conflicts (
    id INTEGER PRIMARY KEY,
    root_id INTEGER NOT NULL REFERENCES roots(id),
    kind TEXT NOT NULL,
    conflict_key TEXT NOT NULL,
    details_json TEXT NOT NULL,
    leaf_bytenr INTEGER,
    item_index INTEGER,
    inode INTEGER
);

CREATE INDEX idx_source_blocks_leaf ON source_blocks(root_id, leaf_bytenr);
CREATE INDEX idx_inodes_status ON inodes(root_id, status);
CREATE INDEX idx_paths_path ON paths(root_id, path);
CREATE INDEX idx_paths_inode ON paths(root_id, inode);
CREATE INDEX idx_extents_inode_offset ON extents(root_id, inode, file_offset);
CREATE INDEX idx_directory_entries_parent ON directory_entries(root_id, parent_inode);
CREATE INDEX idx_inode_refs_inode ON inode_refs(root_id, inode);
CREATE INDEX idx_conflicts_inode ON conflicts(root_id, inode);
"#;

#[derive(Debug, Clone)]
pub struct FsMapOptions {
    pub tree_report: PathBuf,
    pub scan_database: Option<PathBuf>,
    pub map_database: PathBuf,
    pub report_output: PathBuf,
    pub sources: HashMap<String, SourceSpec>,
    pub strict: bool,
    pub progress: bool,
    pub force: bool,
    pub verified_block_cache: Option<PathBuf>,
    pub instrumentation_report: Option<PathBuf>,
}

#[derive(Debug, Clone)]
struct SourceTrace {
    source_block_id: i64,
    leaf_bytenr: u64,
    item_index: usize,
}

#[derive(Debug, Clone)]
struct InodeObservation {
    item: InodeItem,
    trace: SourceTrace,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExtentSignature {
    generation: u64,
    ram_bytes: u64,
    compression: u8,
    encryption: u8,
    other_encoding: u16,
    extent_type: u8,
    disk_bytenr: Option<u64>,
    disk_num_bytes: Option<u64>,
    extent_offset: Option<u64>,
    num_bytes: Option<u64>,
    inline_data: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
struct Relation {
    parent_inode: u64,
    target_inode: u64,
    name: String,
    name_hex: String,
    source_kind: RelationSource,
    trace: Option<SourceTrace>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RelationSource {
    DirItem,
    DirIndex,
    InodeRef,
    Multiple,
}

impl RelationSource {
    fn as_str(self) -> &'static str {
        match self {
            Self::DirItem => "dir_item",
            Self::DirIndex => "dir_index",
            Self::InodeRef => "inode_ref",
            Self::Multiple => "multiple",
        }
    }

    fn merge(self, other: Self) -> Self {
        if self == other {
            self
        } else {
            Self::Multiple
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct RelationKey {
    parent_inode: u64,
    target_inode: u64,
    name_hex: String,
}

struct BuildState {
    root_id: i64,
    summary: FsMapSummary,
    issues: Vec<FsMapIssue>,
    issues_truncated: bool,
    inodes: HashMap<u64, InodeObservation>,
    inode_conflicts: HashSet<u64>,
    extent_conflicts: HashSet<u64>,
    malformed_extent_inodes: HashSet<u64>,
    extent_counts: HashMap<u64, u64>,
    relations: BTreeMap<RelationKey, Relation>,
    missing_ranges: Vec<MissingKeyRange>,
}

const MAX_REPORT_ISSUES: usize = 1_000;

pub fn build_fs_map(options: &FsMapOptions) -> Result<FsMapReport> {
    let started = Instant::now();
    let mut instrumentation = if options.instrumentation_report.is_some() {
        Some(FsMapInstrumentation { schema_version: FS_MAP_INSTRUMENTATION_SCHEMA_VERSION, command: "fs-map".into(), ..Default::default() })
    } else { None };
    let mut cache_stats = instrumentation.as_ref().map(|_| verified_block_cache::CacheStats::default());
    let parse_started = Instant::now();
    validate_options(options)?;
    let tree: TreeWalkReport = read_json(&options.tree_report)
        .with_context(|| format!("failed to read tree report {}", options.tree_report.display()))?;
    if tree.schema_version != crate::tree_walk::TREE_WALK_SCHEMA_VERSION {
        bail!(
            "unsupported tree-walk schema {}; expected {}",
            tree.schema_version,
            crate::tree_walk::TREE_WALK_SCHEMA_VERSION
        );
    }
    if !tree.root.readable {
        bail!("tree report root is not readable; fs-map requires a readable strict root");
    }
    if let Some(i) = instrumentation.as_mut() { i.tree_json_parse_ms = parse_started.elapsed().as_millis(); i.tree_blocks = tree.blocks.len() as u64; i.leaf_blocks = tree.blocks.iter().filter(|b| b.kind == BlockKind::Leaf).count() as u64; }

    let scan_database = options
        .scan_database
        .clone()
        .unwrap_or_else(|| PathBuf::from(&tree.request.database));
    let map_absolute = absolute_path(&options.map_database)?;
    let report_absolute = absolute_path(&options.report_output)?;
    let tree_absolute = absolute_path(&options.tree_report)?;
    let scan_absolute = absolute_path(&scan_database)?;
    if map_absolute == tree_absolute || map_absolute == scan_absolute {
        bail!("refusing to replace the tree report or scan database with fs-map output");
    }
    if report_absolute == tree_absolute || report_absolute == scan_absolute {
        bail!("refusing to replace the tree report or scan database with fs-map report");
    }
    ensure_output_safe(&options.map_database, &options.sources, options.force)?;
    ensure_report_safe(&options.report_output, &options.sources, options.force)?;
    if let Some(parent) = options.map_database.parent() {
        if !parent.as_os_str().is_empty() {
            create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
    }

    let scan_db = Database::open_read_only(&scan_database)?;
    let mut map_db = MapDatabase::create(&options.map_database)?;
    let root_generation = tree.root.actual_generation.or(tree.request.root_generation);
    let root_level = tree.root.actual_level.or(tree.request.root_level);
    let root_id = map_db.insert_root(
        &tree,
        &options.tree_report,
        root_generation,
        root_level,
    )?;

    let mut state = BuildState {
        root_id,
        summary: FsMapSummary {
            leaf_blocks_referenced: tree.summary.leaf_referenced,
            missing_ranges: tree.missing_branches.len() as u64,
            ..FsMapSummary::default()
        },
        issues: Vec::new(),
        issues_truncated: false,
        inodes: HashMap::new(),
        inode_conflicts: HashSet::new(),
        extent_conflicts: HashSet::new(),
        malformed_extent_inodes: HashSet::new(),
        extent_counts: HashMap::new(),
        relations: BTreeMap::new(),
        missing_ranges: Vec::new(),
    };

    import_missing_ranges(&mut map_db, &mut state, &tree)?;
    let leaf_blocks: Vec<&WalkedBlock> = tree
        .blocks
        .iter()
        .filter(|block| block.kind == BlockKind::Leaf)
        .collect();

    for (position, walked) in leaf_blocks.iter().enumerate() {
        if options.progress && (position == 0 || (position + 1) % 250 == 0) {
            eprintln!(
                "fs-map: leaf {}/{} bytenr={} mapped={}",
                position + 1,
                leaf_blocks.len(),
                walked.bytenr,
                state.summary.leaf_blocks_mapped
            );
        }
        if !walked.readable || !walked.trusted || !walked.structural_valid {
            state.summary.leaf_blocks_failed += 1;
            push_issue(
                &mut state,
                FsMapIssue::warning(
                    "untrusted_leaf_skipped",
                    format!(
                        "tree-walk leaf {} is not readable, trusted, and structurally valid",
                        walked.bytenr
                    ),
                )
                .at_leaf(walked.bytenr),
            );
            if options.strict {
                bail!("strict fs-map stopped at untrusted leaf {}", walked.bytenr);
            }
            continue;
        }

        let leaf_started = Instant::now();
        match map_one_leaf(
            &scan_db,
            &mut map_db,
            &mut state,
            &tree,
            walked,
            options,
            &mut cache_stats,
        ) {
            Ok(()) => state.summary.leaf_blocks_mapped += 1,
            Err(error) => {
                state.summary.leaf_blocks_failed += 1;
                push_issue(
                    &mut state,
                    FsMapIssue::error(
                        "leaf_map_failed",
                        format!("failed to map leaf {}: {error:#}", walked.bytenr),
                    )
                    .at_leaf(walked.bytenr),
                );
                if options.strict {
                    return Err(error).with_context(|| {
                        format!("strict fs-map stopped at leaf {}", walked.bytenr)
                    });
                }
            }
        }
        if let Some(i) = instrumentation.as_mut() { i.device_reads_ms += leaf_started.elapsed().as_millis(); }
    }

    state.summary.unique_inodes = state.inodes.len() as u64;
    record_unresolved_metadata(&mut map_db, &mut state)?;
    let root_inode = choose_root_inode(&state);
    build_paths(&mut map_db, &mut state, root_inode)?;
    finalize_inode_statuses(&mut map_db, &mut state)?;
    map_db.set_root_inode(root_id, root_inode)?;
    let sqlite_started = Instant::now();
    map_db.commit()?;
    if let Some(i) = instrumentation.as_mut() { i.sqlite_write_ms += sqlite_started.elapsed().as_millis(); }

    let report = FsMapReport {
        schema_version: FS_MAP_SCHEMA_VERSION,
        tree_report: options.tree_report.display().to_string(),
        scan_database: scan_database.display().to_string(),
        map_database: options.map_database.display().to_string(),
        root: FsMapRoot {
            owner: tree.request.owner,
            bytenr: tree.request.root_bytenr,
            generation: root_generation,
            level: root_level,
            root_inode,
            tree_completed: tree.completed,
            tree_missing_branches: tree.missing_branches.len(),
        },
        summary: state.summary,
        issues: state.issues,
        issues_truncated: state.issues_truncated,
        completed: true,
    };
    let report_started = Instant::now();
    write_json(&options.report_output, &report, options.force)?;
    if let Some(mut i) = instrumentation {
        if let Some(c) = cache_stats { apply_cache_stats(&mut i, &c); }
        i.report_write_ms = report_started.elapsed().as_millis();
        i.peak_rss_bytes = peak_rss_bytes();
        i.total_ms = started.elapsed().as_millis();
        i.sqlite_output_bytes = std::fs::metadata(&options.map_database).map(|m| m.len()).unwrap_or(0);
        if let Some(path) = options.instrumentation_report.as_ref() { write_json(path, &i, true)?; }
    }
    Ok(report)
}

fn apply_cache_stats(i: &mut FsMapInstrumentation, c: &verified_block_cache::CacheStats) {
    i.cache_hit = c.cache_hit;
    i.cache_miss = c.cache_miss;
    i.cache_write = c.cache_write;
    i.cache_existing = c.cache_existing;
    i.cache_invalid = c.cache_invalid;
    i.cache_read_calls = c.cache_read_calls;
    i.cache_read_bytes = c.cache_read_bytes;
    i.device_read_calls = c.device_read_calls;
    i.device_read_bytes = c.device_read_bytes;
    i.fallback_to_device = c.fallback_to_device;
    i.cache_lookup = c.cache_hit + c.cache_miss + c.cache_invalid;
    i.cache_store_attempts = c.cache_write + c.cache_existing + c.cache_write_failed;
    i.cache_write_failed = c.cache_write_failed;
}

#[cfg(test)]
mod instrumentation_tests {
    use super::{apply_cache_stats, FsMapInstrumentation};
    use crate::verified_block_cache::CacheStats;

    #[test]
    fn invalid_cache_fallback_copies_real_device_read_counters() {
        let mut stats = CacheStats { command: "fs-map".into(), ..Default::default() };
        stats.cache_read_calls = 1;
        stats.cache_invalid = 1;
        stats.fallback_to_device = 1;
        stats.device_read_calls = 1;
        stats.device_read_bytes = 16_384;
        let mut report = FsMapInstrumentation { command: "fs-map".into(), ..Default::default() };
        apply_cache_stats(&mut report, &stats);
        assert_eq!(report.cache_invalid, 1);
        assert_eq!(report.fallback_to_device, 1);
        assert_eq!(report.device_read_calls, 1);
        assert!(report.device_read_bytes > 0);
    }
}

fn validate_options(options: &FsMapOptions) -> Result<()> {
    if options.sources.is_empty() {
        bail!("fs-map requires at least one --device SOURCE=PATH mapping");
    }
    if options.map_database == options.report_output {
        bail!("map database and JSON report paths must be different");
    }
    Ok(())
}

fn map_one_leaf(
    scan_db: &Database,
    map_db: &mut MapDatabase,
    state: &mut BuildState,
    tree: &TreeWalkReport,
    walked: &WalkedBlock,
    options: &FsMapOptions,
    cache_stats: &mut Option<verified_block_cache::CacheStats>,
) -> Result<()> {
    let rows = scan_db.find_bytenr(walked.bytenr)?;
    let expected = ExpectedHeader {
        bytenr: Some(walked.actual.bytenr),
        owner: Some(walked.actual.owner),
        alt_owner: None,
        generation: Some(walked.actual.generation),
        level: Some(0),
    };
    let cached = options.verified_block_cache.as_ref().and_then(|dir| {
        if let Some(stats) = cache_stats.as_mut() { verified_block_cache::load_counted(dir, &walked.selected_candidate.source, &walked.actual, tree.request.nodesize, tree.request.checksum, stats).ok().flatten() }
        else { verified_block_cache::load(dir, &walked.selected_candidate.source, &walked.actual, tree.request.nodesize, tree.request.checksum).ok().flatten() }
    });
    if cached.is_none() { if let Some(stats) = cache_stats.as_mut() { stats.fallback_to_device += 1; } }
    let (owned_bytes, selected, read_report): (Vec<u8>, _, _) = if let Some(b) = cached.as_ref() {
        let checksum = crate::block_read::checksum::verify_tree_block(b, tree.request.checksum)?;
        let selected = crate::block_read::reader::CandidateAttempt {
            source: walked.selected_candidate.source.clone(), device: walked.selected_candidate.device.clone(),
            lv_offset: walked.selected_candidate.lv_offset, base_offset: walked.selected_candidate.base_offset,
            file_offset: walked.selected_candidate.file_offset, database_id: walked.selected_candidate.database_id,
            record_type: walked.selected_candidate.record_type, expected: expected.clone(), read_ok: true,
            checksum: Some(checksum), header: Some(walked.actual.clone()), checks: Vec::new(),
            nritems_plausible: Some(true), content_sha256: walked.selected_candidate.content_sha256.clone(), valid: true, error: None,
        };
        (b.clone(), selected, None)
    } else {
        let read = execute_indexed_rows_with_block(rows, walked.bytenr, expected, tree.request.nodesize, tree.request.checksum, &options.sources, false)?;
        if let Some(stats) = cache_stats.as_mut() { if read.selected_block.is_some() { stats.device_read_calls += 1; stats.device_read_bytes += read.selected_block.as_ref().map(|b| b.len()).unwrap_or(0) as u64; } }
        let selected_index = read.report.selected_attempt.context("block-read did not select a fully valid leaf candidate")?;
        let selected = read.report.attempts.get(selected_index).context("selected block-read attempt index is out of bounds")?.clone();
        let bytes = read.selected_block.context("block-read selected an attempt but returned no bytes")?;
        (bytes, selected, Some(read.report))
    };
    let bytes: &[u8] = &owned_bytes;
    let dump = parse_tree_block(
        bytes,
        DumpSource {
            mode: DumpSourceMode::BlockRead,
            input: None,
            requested_bytenr: Some(walked.bytenr),
            block_read: read_report.clone(),
        },
        &DumpOptions {
            nodesize: tree.request.nodesize,
            checksum: tree.request.checksum,
            raw_items: false,
            hex_limit: tree.request.nodesize,
            item_type: None,
            item_type_label: None,
            item_index: None,
        },
    )?;
    if dump.block_kind != BlockKind::Leaf || dump.header.level != 0 {
        bail!("strict leaf {} parsed as non-leaf", walked.bytenr);
    }
    if !dump.trusted || !dump.structural_valid {
        bail!(
            "leaf {} failed block-dump trust/structural checks",
            walked.bytenr
        );
    }

    let source_block_id = map_db.insert_source_block(state.root_id, walked, &selected)?;
    for item in &dump.items {
        state.summary.items_seen += 1;
        let trace = SourceTrace {
            source_block_id,
            leaf_bytenr: walked.bytenr,
            item_index: item.index,
        };
        map_leaf_item(map_db, state, item, trace)?;
    }
    Ok(())
}

fn map_leaf_item(
    map_db: &mut MapDatabase,
    state: &mut BuildState,
    item: &LeafItem,
    trace: SourceTrace,
) -> Result<()> {
    match &item.payload {
        ItemPayload::InodeItem(inode) => {
            state.summary.inode_items += 1;
            observe_inode(map_db, state, item.key.objectid, inode.clone(), trace)?;
        }
        ItemPayload::InodeRef(entries) => {
            state.summary.inode_refs += entries.len() as u64;
            for entry in entries {
                map_db.insert_inode_ref(
                    state.root_id,
                    item.key.objectid,
                    item.key.offset,
                    &entry.name,
                    &entry.name_hex,
                    entry.index,
                    &trace,
                )?;
                add_relation(
                    state,
                    Relation {
                        parent_inode: item.key.offset,
                        target_inode: item.key.objectid,
                        name: entry.name.clone(),
                        name_hex: entry.name_hex.clone(),
                        source_kind: RelationSource::InodeRef,
                        trace: Some(trace.clone()),
                    },
                );
            }
        }
        ItemPayload::DirItem(entries) | ItemPayload::DirIndex(entries) => {
            let kind = if item.key.item_type == BTRFS_DIR_INDEX_KEY {
                RelationSource::DirIndex
            } else {
                RelationSource::DirItem
            };
            state.summary.directory_entries += entries.len() as u64;
            for entry in entries {
                map_db.insert_directory_entry(
                    state.root_id,
                    item.key.objectid,
                    entry.location.objectid,
                    entry.location.item_type,
                    entry.location.offset,
                    &entry.name,
                    &entry.name_hex,
                    entry.entry_type,
                    &entry.entry_type_name,
                    entry.transid,
                    kind.as_str(),
                    &trace,
                )?;
                if entry.location.item_type == BTRFS_INODE_ITEM_KEY {
                    add_relation(
                        state,
                        Relation {
                            parent_inode: item.key.objectid,
                            target_inode: entry.location.objectid,
                            name: entry.name.clone(),
                            name_hex: entry.name_hex.clone(),
                            source_kind: kind,
                            trace: Some(trace.clone()),
                        },
                    );
                } else {
                    push_issue(
                        state,
                        FsMapIssue::warning(
                            "non_inode_directory_target",
                            format!(
                                "directory entry {:?} points to key type {} objectid {}; kept as metadata but not treated as an inode path",
                                entry.name, entry.location.item_type, entry.location.objectid
                            ),
                        )
                        .at_leaf(trace.leaf_bytenr)
                        .at_item(trace.item_index),
                    );
                }
            }
        }
        ItemPayload::ExtentData(extent) => {
            state.summary.extent_items += 1;
            let inline_data = extent
                .inline_data
                .as_ref()
                .map(|raw| {
                    if raw.truncated {
                        bail!(
                            "inline extent payload was truncated at {} displayed bytes",
                            raw.hex.len() / 2
                        );
                    }
                    decode_hex(&raw.hex)
                })
                .transpose()
                .context("failed to decode full inline extent payload")?;
            let signature = ExtentSignature {
                generation: extent.generation,
                ram_bytes: extent.ram_bytes,
                compression: extent.compression,
                encryption: extent.encryption,
                other_encoding: extent.other_encoding,
                extent_type: extent.extent_type,
                disk_bytenr: extent.disk_bytenr,
                disk_num_bytes: extent.disk_num_bytes,
                extent_offset: extent.extent_offset,
                num_bytes: extent.num_bytes,
                inline_data,
            };
            observe_extent(
                map_db,
                state,
                item.key.objectid,
                item.key.offset,
                signature,
                &extent.compression_name,
                &extent.extent_type_name,
                trace,
            )?;
        }
        ItemPayload::Malformed(malformed) => {
            state.summary.malformed_items += 1;
            if item.key.item_type == BTRFS_EXTENT_DATA_KEY {
                state.malformed_extent_inodes.insert(item.key.objectid);
            }
            push_issue(
                state,
                FsMapIssue::error(
                    "malformed_payload",
                    format!("{}: {}", malformed.item_type_name, malformed.error),
                )
                .at_leaf(trace.leaf_bytenr)
                .at_item(trace.item_index)
                .for_inode(item.key.objectid),
            );
            map_db.insert_conflict(
                state.root_id,
                "malformed_payload",
                &format!(
                    "{}:{}:{}",
                    item.key.objectid, item.key.item_type, item.key.offset
                ),
                &json!({
                    "item_type": malformed.item_type_name,
                    "error": malformed.error,
                    "raw": malformed.raw,
                }),
                Some(&trace),
                Some(item.key.objectid),
            )?;
            state.summary.conflicts += 1;
        }
        ItemPayload::Unknown(_) => state.summary.unknown_items += 1,
        ItemPayload::NotParsed => {
            state.summary.malformed_items += 1;
            push_issue(
                state,
                FsMapIssue::error("payload_not_parsed", "leaf item payload was not parsed")
                    .at_leaf(trace.leaf_bytenr)
                    .at_item(trace.item_index)
                    .for_inode(item.key.objectid),
            );
        }
        ItemPayload::RootItem(_) => {}
        // ROOT_REF/ROOT_BACKREF only ever live in ROOT_TREE (owner=1), which
        // fs-map never walks (it walks one subvolume tree at a time) -- same
        // no-op treatment as RootItem above.
        ItemPayload::RootRef(_) => {}
    }
    Ok(())
}

fn observe_inode(
    map_db: &mut MapDatabase,
    state: &mut BuildState,
    inode_number: u64,
    inode: InodeItem,
    trace: SourceTrace,
) -> Result<()> {
    if let Some(existing) = state.inodes.get(&inode_number) {
        if !inode_items_equal(&existing.item, &inode) {
            state.inode_conflicts.insert(inode_number);
            state.summary.conflicts += 1;
            map_db.insert_conflict(
                state.root_id,
                "inode_item",
                &inode_number.to_string(),
                &json!({
                    "canonical": &existing.item,
                    "canonical_leaf": existing.trace.leaf_bytenr,
                    "candidate": &inode,
                    "candidate_leaf": trace.leaf_bytenr,
                }),
                Some(&trace),
                Some(inode_number),
            )?;
            push_issue(
                state,
                FsMapIssue::warning(
                    "inode_conflict",
                    format!("inode {inode_number} has conflicting INODE_ITEM observations"),
                )
                .at_leaf(trace.leaf_bytenr)
                .at_item(trace.item_index)
                .for_inode(inode_number),
            );
        }
        return Ok(());
    }

    map_db.insert_inode(state.root_id, inode_number, &inode, &trace)?;
    state.inodes.insert(
        inode_number,
        InodeObservation {
            item: inode,
            trace,
        },
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn observe_extent(
    map_db: &mut MapDatabase,
    state: &mut BuildState,
    inode: u64,
    file_offset: u64,
    signature: ExtentSignature,
    compression_name: &str,
    extent_type_name: &str,
    trace: SourceTrace,
) -> Result<()> {
    let existing = map_db.find_extent_signature(state.root_id, inode, file_offset)?;
    let canonical = match existing {
        None => true,
        Some(existing_signature) if existing_signature == signature => false,
        Some(existing_signature) => {
            state.extent_conflicts.insert(inode);
            state.summary.conflicts += 1;
            map_db.insert_conflict(
                state.root_id,
                "extent_data",
                &format!("{inode}:{file_offset}"),
                &json!({
                    "canonical": extent_signature_json(&existing_signature),
                    "candidate": extent_signature_json(&signature),
                }),
                Some(&trace),
                Some(inode),
            )?;
            push_issue(
                state,
                FsMapIssue::warning(
                    "extent_conflict",
                    format!("inode {inode} has conflicting EXTENT_DATA at offset {file_offset}"),
                )
                .at_leaf(trace.leaf_bytenr)
                .at_item(trace.item_index)
                .for_inode(inode),
            );
            false
        }
    };

    map_db.insert_extent(
        state.root_id,
        inode,
        file_offset,
        &signature,
        compression_name,
        extent_type_name,
        canonical,
        &trace,
    )?;
    if canonical {
        *state.extent_counts.entry(inode).or_default() += 1;
    }
    Ok(())
}

fn add_relation(state: &mut BuildState, relation: Relation) {
    let key = RelationKey {
        parent_inode: relation.parent_inode,
        target_inode: relation.target_inode,
        name_hex: relation.name_hex.clone(),
    };
    if let Some(existing) = state.relations.get_mut(&key) {
        existing.source_kind = existing.source_kind.merge(relation.source_kind);
        if existing.trace.is_none() {
            existing.trace = relation.trace;
        }
    } else {
        state.relations.insert(key, relation);
    }
}

fn import_missing_ranges(
    map_db: &mut MapDatabase,
    state: &mut BuildState,
    tree: &TreeWalkReport,
) -> Result<()> {
    for branch in &tree.missing_branches {
        let range = MissingKeyRange {
            start: branch.key_start,
            end_exclusive: branch.key_end_exclusive,
            parent_bytenr: branch.parent_bytenr,
            child_bytenr: branch.child_bytenr,
            status: serde_json::to_value(branch.status)?
                .as_str()
                .unwrap_or("unknown")
                .to_owned(),
            reason: branch.reason.clone(),
        };
        map_db.insert_missing_range(state.root_id, &range)?;
        state.missing_ranges.push(range);
    }
    Ok(())
}


fn record_unresolved_metadata(map_db: &mut MapDatabase, state: &mut BuildState) -> Result<()> {
    let unresolved_extents: Vec<u64> = state
        .extent_counts
        .keys()
        .filter_map(|inode| (!state.inodes.contains_key(inode)).then_some(*inode))
        .collect();
    for inode in unresolved_extents {
        state.summary.conflicts += 1;
        map_db.insert_conflict(
            state.root_id,
            "extent_without_inode",
            &inode.to_string(),
            &json!({"inode": inode, "extent_count": state.extent_counts.get(&inode)}),
            None,
            Some(inode),
        )?;
        push_issue(
            state,
            FsMapIssue::warning(
                "extent_without_inode",
                format!("inode {inode} has EXTENT_DATA but no reachable INODE_ITEM"),
            )
            .for_inode(inode),
        );
    }

    let unresolved_targets: BTreeSet<u64> = state
        .relations
        .values()
        .filter_map(|relation| {
            (!state.inodes.contains_key(&relation.target_inode))
                .then_some(relation.target_inode)
        })
        .collect();
    for inode in unresolved_targets {
        state.summary.conflicts += 1;
        map_db.insert_conflict(
            state.root_id,
            "path_target_without_inode",
            &inode.to_string(),
            &json!({"inode": inode}),
            None,
            Some(inode),
        )?;
        push_issue(
            state,
            FsMapIssue::warning(
                "path_target_without_inode",
                format!("directory metadata references inode {inode} without a reachable INODE_ITEM"),
            )
            .for_inode(inode),
        );
    }
    Ok(())
}

fn choose_root_inode(state: &BuildState) -> Option<u64> {
    if state
        .inodes
        .get(&256)
        .map(|inode| is_directory(inode.item.mode))
        .unwrap_or(false)
    {
        return Some(256);
    }

    let referenced_children: HashSet<u64> = state
        .relations
        .values()
        .map(|relation| relation.target_inode)
        .collect();
    state
        .inodes
        .iter()
        .filter_map(|(inode, observation)| {
            (is_directory(observation.item.mode) && !referenced_children.contains(inode))
                .then_some(*inode)
        })
        .min()
        .or_else(|| {
            state
                .inodes
                .iter()
                .filter_map(|(inode, observation)| {
                    is_directory(observation.item.mode).then_some(*inode)
                })
                .min()
        })
}

fn build_paths(
    map_db: &mut MapDatabase,
    state: &mut BuildState,
    root_inode: Option<u64>,
) -> Result<()> {
    let mut relations_by_parent = HashMap::<u64, Vec<Relation>>::new();
    let mut name_targets = HashMap::<(u64, String), BTreeSet<u64>>::new();
    for relation in state.relations.values() {
        relations_by_parent
            .entry(relation.parent_inode)
            .or_default()
            .push(relation.clone());
        name_targets
            .entry((relation.parent_inode, relation.name_hex.clone()))
            .or_default()
            .insert(relation.target_inode);
    }
    for relations in relations_by_parent.values_mut() {
        relations.sort_by(|left, right| {
            left.name_hex
                .cmp(&right.name_hex)
                .then_with(|| left.target_inode.cmp(&right.target_inode))
        });
    }

    let mut conflicted_path_inodes = HashSet::<u64>::new();
    for ((parent, name_hex), targets) in &name_targets {
        if targets.len() > 1 {
            state.summary.conflicts += 1;
            conflicted_path_inodes.extend(targets.iter().copied());
            map_db.insert_conflict(
                state.root_id,
                "directory_name_collision",
                &format!("{parent}:{name_hex}"),
                &json!({"parent_inode": parent, "name_hex": name_hex, "targets": targets}),
                None,
                None,
            )?;
        }
    }

    let mut path_counts = HashMap::<u64, u64>::new();
    let mut reached_inodes = HashSet::<u64>::new();
    let mut expanded_directories = HashSet::<u64>::new();
    let mut path_owners = HashMap::<String, BTreeSet<u64>>::new();

    if let Some(root_inode) = root_inode {
        map_db.insert_path(
            state.root_id,
            "/",
            root_inode,
            None,
            "",
            "",
            "root",
            "resolved",
            false,
            None,
        )?;
        state.summary.paths += 1;
        *path_counts.entry(root_inode).or_default() += 1;
        reached_inodes.insert(root_inode);
        path_owners
            .entry("/".to_owned())
            .or_default()
            .insert(root_inode);

        let mut queue = VecDeque::from([(root_inode, "/".to_owned())]);
        expanded_directories.insert(root_inode);
        while let Some((parent_inode, parent_path)) = queue.pop_front() {
            let Some(children) = relations_by_parent.get(&parent_inode) else {
                continue;
            };
            for child in children {
                let component = path_component(&child.name, &child.name_hex);
                let child_path = join_path(&parent_path, &component);
                let status = if conflicted_path_inodes.contains(&child.target_inode) {
                    "conflict"
                } else {
                    "resolved"
                };
                map_db.insert_path(
                    state.root_id,
                    &child_path,
                    child.target_inode,
                    Some(parent_inode),
                    &child.name,
                    &child.name_hex,
                    child.source_kind.as_str(),
                    status,
                    false,
                    child.trace.as_ref(),
                )?;
                state.summary.paths += 1;
                *path_counts.entry(child.target_inode).or_default() += 1;
                reached_inodes.insert(child.target_inode);
                let owners = path_owners.entry(child_path.clone()).or_default();
                owners.insert(child.target_inode);
                if owners.len() > 1 {
                    conflicted_path_inodes.extend(owners.iter().copied());
                }

                if state
                    .inodes
                    .get(&child.target_inode)
                    .map(|inode| is_directory(inode.item.mode))
                    .unwrap_or(false)
                    && expanded_directories.insert(child.target_inode)
                {
                    queue.push_back((child.target_inode, child_path));
                }
            }
        }
    } else {
        push_issue(
            state,
            FsMapIssue::error(
                "root_inode_missing",
                "no directory inode could be selected as the map root",
            ),
        );
    }

    for (path, owners) in &path_owners {
        if owners.len() > 1 {
            state.summary.conflicts += 1;
            map_db.insert_conflict(
                state.root_id,
                "path_collision",
                path,
                &json!({"path": path, "inodes": owners}),
                None,
                None,
            )?;
        }
    }

    let mut orphan_inodes: Vec<u64> = state
        .inodes
        .keys()
        .filter_map(|inode| (!reached_inodes.contains(inode)).then_some(*inode))
        .collect();
    orphan_inodes.sort_unstable();
    for inode in orphan_inodes {
        let path = format!("/.orphans/{inode}");
        map_db.insert_path(
            state.root_id,
            &path,
            inode,
            None,
            &inode.to_string(),
            "",
            "synthetic",
            "orphan",
            true,
            None,
        )?;
        state.summary.paths += 1;
        state.summary.synthetic_orphan_paths += 1;
        *path_counts.entry(inode).or_default() += 1;
    }

    for inode in conflicted_path_inodes {
        state.inode_conflicts.insert(inode);
    }
    for (inode, count) in path_counts {
        map_db.set_path_count(state.root_id, inode, count)?;
    }
    Ok(())
}

fn finalize_inode_statuses(map_db: &mut MapDatabase, state: &mut BuildState) -> Result<()> {
    let mut inode_numbers: Vec<u64> = state.inodes.keys().copied().collect();
    inode_numbers.sort_unstable();
    for inode in inode_numbers {
        let observation = state
            .inodes
            .get(&inode)
            .context("inode disappeared during status finalization")?;
        let extent_count = state.extent_counts.get(&inode).copied().unwrap_or(0);
        let missing_extent_risk = state
            .missing_ranges
            .iter()
            .any(|range| range_intersects_item_prefix(range, inode, BTRFS_EXTENT_DATA_KEY));
        let conflict = state.inode_conflicts.contains(&inode)
            || state.extent_conflicts.contains(&inode)
            || state.malformed_extent_inodes.contains(&inode);
        let regular_like = is_regular(observation.item.mode) || is_symlink(observation.item.mode);
        let status = if conflict {
            FileStatus::Conflict
        } else if missing_extent_risk && extent_count > 0 {
            FileStatus::Partial
        } else if missing_extent_risk {
            FileStatus::MissingExtent
        } else if regular_like && observation.item.size > 0 && extent_count == 0 {
            FileStatus::MetadataOnly
        } else {
            FileStatus::Complete
        };
        map_db.set_inode_status(
            state.root_id,
            inode,
            status,
            extent_count,
            missing_extent_risk,
        )?;
        match status {
            FileStatus::Complete => state.summary.files_complete += 1,
            FileStatus::MetadataOnly => state.summary.files_metadata_only += 1,
            FileStatus::MissingExtent => state.summary.files_missing_extent += 1,
            FileStatus::Partial => state.summary.files_partial += 1,
            FileStatus::Conflict => state.summary.files_conflict += 1,
            FileStatus::Historical => state.summary.files_historical += 1,
        }
    }
    Ok(())
}

fn range_intersects_item_prefix(range: &MissingKeyRange, objectid: u64, item_type: u8) -> bool {
    let prefix_start = DiskKey {
        objectid,
        item_type,
        offset: 0,
    };
    let prefix_end = if item_type == u8::MAX {
        DiskKey {
            objectid: objectid.saturating_add(1),
            item_type: 0,
            offset: 0,
        }
    } else {
        DiskKey {
            objectid,
            item_type: item_type + 1,
            offset: 0,
        }
    };
    range.start < prefix_end
        && range
            .end_exclusive
            .map(|end| end > prefix_start)
            .unwrap_or(true)
}

fn path_component(name: &str, name_hex: &str) -> String {
    if name.is_empty() {
        return format!("$hex{{{name_hex}}}");
    }
    let encoded = name
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    if encoded == name_hex.to_ascii_lowercase() && !name.contains('/') && !name.contains('\0') {
        name.to_owned()
    } else {
        format!("$hex{{{name_hex}}}")
    }
}

fn join_path(parent: &str, component: &str) -> String {
    if parent == "/" {
        format!("/{component}")
    } else {
        format!("{parent}/{component}")
    }
}

fn is_directory(mode: u32) -> bool {
    mode & 0o170000 == 0o040000
}

fn is_regular(mode: u32) -> bool {
    mode & 0o170000 == 0o100000
}

fn is_symlink(mode: u32) -> bool {
    mode & 0o170000 == 0o120000
}

fn inode_items_equal(left: &InodeItem, right: &InodeItem) -> bool {
    serde_json::to_vec(left).ok() == serde_json::to_vec(right).ok()
}

fn extent_signature_json(signature: &ExtentSignature) -> serde_json::Value {
    json!({
        "generation": signature.generation,
        "ram_bytes": signature.ram_bytes,
        "compression": signature.compression,
        "encryption": signature.encryption,
        "other_encoding": signature.other_encoding,
        "extent_type": signature.extent_type,
        "disk_bytenr": signature.disk_bytenr,
        "disk_num_bytes": signature.disk_num_bytes,
        "extent_offset": signature.extent_offset,
        "num_bytes": signature.num_bytes,
        "inline_size": signature.inline_data.as_ref().map(Vec::len),
    })
}

fn decode_hex(value: &str) -> Result<Vec<u8>> {
    if value.len() % 2 != 0 {
        bail!("hex payload has odd length {}", value.len());
    }
    let mut bytes = Vec::with_capacity(value.len() / 2);
    for pair in value.as_bytes().chunks_exact(2) {
        let text = std::str::from_utf8(pair).context("hex payload is not ASCII")?;
        bytes.push(u8::from_str_radix(text, 16).with_context(|| format!("invalid hex byte {text}"))?);
    }
    Ok(bytes)
}

fn push_issue(state: &mut BuildState, issue: FsMapIssue) {
    if state.issues.len() < MAX_REPORT_ISSUES {
        state.issues.push(issue);
    } else {
        state.issues_truncated = true;
    }
}

struct MapDatabase {
    connection: Connection,
    committed: bool,
}

impl MapDatabase {
    fn create(path: &Path) -> Result<Self> {
        let connection = Connection::open(path)
            .with_context(|| format!("failed to create map database {}", path.display()))?;
        connection.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")?;
        connection.execute_batch(MAP_SCHEMA)?;
        connection.execute(
            "INSERT INTO schema_meta(key, value) VALUES ('schema_version', ?1)",
            params![FS_MAP_SCHEMA_VERSION.to_string()],
        )?;
        connection.execute_batch("BEGIN IMMEDIATE")?;
        Ok(Self {
            connection,
            committed: false,
        })
    }

    fn insert_root(
        &mut self,
        tree: &TreeWalkReport,
        tree_path: &Path,
        generation: Option<u64>,
        level: Option<u8>,
    ) -> Result<i64> {
        self.connection.execute(
            r#"
INSERT INTO roots(
    owner, root_bytenr, root_generation, root_level, root_inode,
    tree_report, tree_schema_version, tree_completed, tree_missing_branches
) VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?6, ?7, ?8)
"#,
            params![
                to_i64(tree.request.owner, "root owner")?,
                to_i64(tree.request.root_bytenr, "root bytenr")?,
                optional_to_i64(generation, "root generation")?,
                level.map(i64::from),
                tree_path.display().to_string(),
                i64::from(tree.schema_version),
                bool_i64(tree.completed),
                usize_to_i64(tree.missing_branches.len(), "missing branch count")?,
            ],
        )?;
        Ok(self.connection.last_insert_rowid())
    }

    fn set_root_inode(&mut self, root_id: i64, inode: Option<u64>) -> Result<()> {
        self.connection.execute(
            "UPDATE roots SET root_inode=?1 WHERE id=?2",
            params![optional_to_i64(inode, "root inode")?, root_id],
        )?;
        Ok(())
    }

    fn insert_source_block(
        &mut self,
        root_id: i64,
        walked: &WalkedBlock,
        selected: &crate::block_read::reader::CandidateAttempt,
    ) -> Result<i64> {
        let checksum_valid = selected
            .checksum
            .as_ref()
            .map(|checksum| checksum.valid)
            .unwrap_or(false);
        let checksum_algorithm = selected
            .checksum
            .as_ref()
            .and_then(|checksum| checksum.algorithm)
            .map(|algorithm| algorithm.to_string());
        self.connection.execute(
            r#"
INSERT INTO source_blocks(
    root_id, tree_block_index, leaf_bytenr, owner, generation, level,
    source, device, lv_offset, base_offset, file_offset, database_id,
    record_type, checksum_valid, checksum_algorithm, content_sha256,
    structural_valid, trusted
) VALUES (
    ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12,
    ?13, ?14, ?15, ?16, ?17, ?18
)
"#,
            params![
                root_id,
                usize_to_i64(walked.index, "tree block index")?,
                to_i64(walked.bytenr, "leaf bytenr")?,
                to_i64(walked.actual.owner, "leaf owner")?,
                to_i64(walked.actual.generation, "leaf generation")?,
                i64::from(walked.actual.level),
                selected.source.as_str(),
                selected.device.as_str(),
                to_i64(selected.lv_offset, "lv offset")?,
                to_i64(selected.base_offset, "base offset")?,
                optional_to_i64(selected.file_offset, "file offset")?,
                selected.database_id,
                selected.record_type.map(|value| value.to_string()),
                bool_i64(checksum_valid),
                checksum_algorithm,
                selected.content_sha256.as_deref(),
                bool_i64(walked.structural_valid),
                bool_i64(walked.trusted),
            ],
        )?;
        Ok(self.connection.last_insert_rowid())
    }

    fn insert_inode(
        &mut self,
        root_id: i64,
        inode_number: u64,
        inode: &InodeItem,
        trace: &SourceTrace,
    ) -> Result<()> {
        self.connection.execute(
            r#"
INSERT INTO inodes(
    root_id, inode, generation, transid, size, nbytes, block_group,
    nlink, uid, gid, mode, rdev, flags, sequence,
    atime_seconds, atime_nanoseconds, ctime_seconds, ctime_nanoseconds,
    mtime_seconds, mtime_nanoseconds, otime_seconds, otime_nanoseconds,
    source_block_id, item_index
) VALUES (
    ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
    ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24
)
"#,
            params![
                root_id,
                to_i64(inode_number, "inode")?,
                to_i64(inode.generation, "inode generation")?,
                to_i64(inode.transid, "inode transid")?,
                to_i64(inode.size, "inode size")?,
                to_i64(inode.nbytes, "inode nbytes")?,
                to_i64(inode.block_group, "inode block_group")?,
                i64::from(inode.nlink),
                i64::from(inode.uid),
                i64::from(inode.gid),
                i64::from(inode.mode),
                to_i64(inode.rdev, "inode rdev")?,
                to_i64(inode.flags, "inode flags")?,
                to_i64(inode.sequence, "inode sequence")?,
                inode.atime.seconds,
                i64::from(inode.atime.nanoseconds),
                inode.ctime.seconds,
                i64::from(inode.ctime.nanoseconds),
                inode.mtime.seconds,
                i64::from(inode.mtime.nanoseconds),
                inode.otime.seconds,
                i64::from(inode.otime.nanoseconds),
                trace.source_block_id,
                usize_to_i64(trace.item_index, "item index")?,
            ],
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_directory_entry(
        &mut self,
        root_id: i64,
        parent_inode: u64,
        target_inode: u64,
        target_key_type: u8,
        target_key_offset: u64,
        name: &str,
        name_hex: &str,
        entry_type: u8,
        entry_type_name: &str,
        transid: u64,
        source_kind: &str,
        trace: &SourceTrace,
    ) -> Result<()> {
        self.connection.execute(
            r#"
INSERT INTO directory_entries(
    root_id, parent_inode, target_inode, target_key_type, target_key_offset,
    name, name_hex, entry_type, entry_type_name, transid, source_kind,
    source_block_id, item_index
) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
"#,
            params![
                root_id,
                to_i64(parent_inode, "parent inode")?,
                to_i64(target_inode, "target inode")?,
                i64::from(target_key_type),
                key_offset_to_i64(target_key_offset),
                name,
                name_hex,
                i64::from(entry_type),
                entry_type_name,
                to_i64(transid, "directory transid")?,
                source_kind,
                trace.source_block_id,
                usize_to_i64(trace.item_index, "item index")?,
            ],
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_inode_ref(
        &mut self,
        root_id: i64,
        inode: u64,
        parent_inode: u64,
        name: &str,
        name_hex: &str,
        directory_index: u64,
        trace: &SourceTrace,
    ) -> Result<()> {
        self.connection.execute(
            r#"
INSERT INTO inode_refs(
    root_id, inode, parent_inode, name, name_hex, directory_index,
    source_block_id, item_index
) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
"#,
            params![
                root_id,
                to_i64(inode, "inode ref inode")?,
                to_i64(parent_inode, "inode ref parent")?,
                name,
                name_hex,
                to_i64(directory_index, "directory index")?,
                trace.source_block_id,
                usize_to_i64(trace.item_index, "item index")?,
            ],
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_path(
        &mut self,
        root_id: i64,
        path: &str,
        inode: u64,
        parent_inode: Option<u64>,
        name: &str,
        name_hex: &str,
        source_kind: &str,
        path_status: &str,
        synthetic: bool,
        trace: Option<&SourceTrace>,
    ) -> Result<()> {
        self.connection.execute(
            r#"
INSERT OR IGNORE INTO paths(
    root_id, path, inode, parent_inode, name, name_hex, source_kind,
    path_status, synthetic, source_block_id, item_index
) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
"#,
            params![
                root_id,
                path,
                to_i64(inode, "path inode")?,
                optional_to_i64(parent_inode, "path parent inode")?,
                name,
                name_hex,
                source_kind,
                path_status,
                bool_i64(synthetic),
                trace.map(|value| value.source_block_id),
                trace
                    .map(|value| usize_to_i64(value.item_index, "item index"))
                    .transpose()?,
            ],
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_extent(
        &mut self,
        root_id: i64,
        inode: u64,
        file_offset: u64,
        signature: &ExtentSignature,
        compression_name: &str,
        extent_type_name: &str,
        canonical: bool,
        trace: &SourceTrace,
    ) -> Result<()> {
        self.connection.execute(
            r#"
INSERT INTO extents(
    root_id, inode, file_offset, generation, ram_bytes, compression,
    compression_name, encryption, other_encoding, extent_type,
    extent_type_name, disk_bytenr, disk_num_bytes, extent_offset, num_bytes,
    inline_data, is_canonical, source_block_id, item_index
) VALUES (
    ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
    ?16, ?17, ?18, ?19
)
"#,
            params![
                root_id,
                to_i64(inode, "extent inode")?,
                to_i64(file_offset, "file offset")?,
                to_i64(signature.generation, "extent generation")?,
                to_i64(signature.ram_bytes, "ram bytes")?,
                i64::from(signature.compression),
                compression_name,
                i64::from(signature.encryption),
                i64::from(signature.other_encoding),
                i64::from(signature.extent_type),
                extent_type_name,
                optional_to_i64(signature.disk_bytenr, "disk bytenr")?,
                optional_to_i64(signature.disk_num_bytes, "disk num bytes")?,
                optional_to_i64(signature.extent_offset, "extent offset")?,
                optional_to_i64(signature.num_bytes, "num bytes")?,
                signature.inline_data.as_deref(),
                bool_i64(canonical),
                trace.source_block_id,
                usize_to_i64(trace.item_index, "item index")?,
            ],
        )?;
        Ok(())
    }

    fn find_extent_signature(
        &mut self,
        root_id: i64,
        inode: u64,
        file_offset: u64,
    ) -> Result<Option<ExtentSignature>> {
        let mut statement = self.connection.prepare(
            r#"
SELECT generation, ram_bytes, compression, encryption, other_encoding,
       extent_type, disk_bytenr, disk_num_bytes, extent_offset, num_bytes,
       inline_data
FROM extents
WHERE root_id=?1 AND inode=?2 AND file_offset=?3 AND is_canonical=1
LIMIT 1
"#,
        )?;
        let mut rows = statement.query(params![
            root_id,
            to_i64(inode, "extent inode")?,
            to_i64(file_offset, "file offset")?,
        ])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        Ok(Some(ExtentSignature {
            generation: sql_u64(row.get::<_, i64>(0)?, "extent generation")?,
            ram_bytes: sql_u64(row.get::<_, i64>(1)?, "ram bytes")?,
            compression: sql_u8(row.get::<_, i64>(2)?, "compression")?,
            encryption: sql_u8(row.get::<_, i64>(3)?, "encryption")?,
            other_encoding: sql_u16(row.get::<_, i64>(4)?, "other encoding")?,
            extent_type: sql_u8(row.get::<_, i64>(5)?, "extent type")?,
            disk_bytenr: sql_optional_u64(row.get::<_, Option<i64>>(6)?, "disk bytenr")?,
            disk_num_bytes: sql_optional_u64(
                row.get::<_, Option<i64>>(7)?,
                "disk num bytes",
            )?,
            extent_offset: sql_optional_u64(
                row.get::<_, Option<i64>>(8)?,
                "extent offset",
            )?,
            num_bytes: sql_optional_u64(row.get::<_, Option<i64>>(9)?, "num bytes")?,
            inline_data: row.get(10)?,
        }))
    }

    fn insert_missing_range(&mut self, root_id: i64, range: &MissingKeyRange) -> Result<()> {
        self.connection.execute(
            r#"
INSERT INTO missing_ranges(
    root_id, parent_bytenr, child_bytenr,
    start_objectid, start_type, start_offset,
    end_objectid, end_type, end_offset,
    status, reason
) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
"#,
            params![
                root_id,
                to_i64(range.parent_bytenr, "missing parent bytenr")?,
                to_i64(range.child_bytenr, "missing child bytenr")?,
                to_i64(range.start.objectid, "missing start objectid")?,
                i64::from(range.start.item_type),
                key_offset_to_i64(range.start.offset),
                range
                    .end_exclusive
                    .map(|key| to_i64(key.objectid, "missing end objectid"))
                    .transpose()?,
                range.end_exclusive.map(|key| i64::from(key.item_type)),
                range.end_exclusive.map(|key| key_offset_to_i64(key.offset)),
                range.status.as_str(),
                range.reason.as_str(),
            ],
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_conflict(
        &mut self,
        root_id: i64,
        kind: &str,
        conflict_key: &str,
        details: &serde_json::Value,
        trace: Option<&SourceTrace>,
        inode: Option<u64>,
    ) -> Result<()> {
        self.connection.execute(
            r#"
INSERT INTO conflicts(
    root_id, kind, conflict_key, details_json, leaf_bytenr, item_index, inode
) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
"#,
            params![
                root_id,
                kind,
                conflict_key,
                serde_json::to_string(details)?,
                trace
                    .map(|value| to_i64(value.leaf_bytenr, "conflict leaf bytenr"))
                    .transpose()?,
                trace
                    .map(|value| usize_to_i64(value.item_index, "conflict item index"))
                    .transpose()?,
                optional_to_i64(inode, "conflict inode")?,
            ],
        )?;
        Ok(())
    }

    fn set_path_count(&mut self, root_id: i64, inode: u64, count: u64) -> Result<()> {
        self.connection.execute(
            "UPDATE inodes SET path_count=?1 WHERE root_id=?2 AND inode=?3",
            params![
                to_i64(count, "path count")?,
                root_id,
                to_i64(inode, "inode")?
            ],
        )?;
        Ok(())
    }

    fn set_inode_status(
        &mut self,
        root_id: i64,
        inode: u64,
        status: FileStatus,
        extent_count: u64,
        missing_extent_risk: bool,
    ) -> Result<()> {
        self.connection.execute(
            r#"
UPDATE inodes
SET status=?1, extent_count=?2, missing_extent_risk=?3
WHERE root_id=?4 AND inode=?5
"#,
            params![
                status.as_str(),
                to_i64(extent_count, "extent count")?,
                bool_i64(missing_extent_risk),
                root_id,
                to_i64(inode, "inode")?,
            ],
        )?;
        Ok(())
    }

    fn commit(&mut self) -> Result<()> {
        self.connection.execute_batch("COMMIT")?;
        self.connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for MapDatabase {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.connection.execute_batch("ROLLBACK");
        }
    }
}

fn ensure_output_safe(
    output: &Path,
    sources: &HashMap<String, SourceSpec>,
    force: bool,
) -> Result<()> {
    ensure_not_source(output, sources)?;
    if output.exists() {
        let file_type = output
            .metadata()
            .with_context(|| format!("failed to inspect {}", output.display()))?
            .file_type();
        if file_type.is_block_device()
            || file_type.is_char_device()
            || file_type.is_fifo()
            || file_type.is_socket()
        {
            bail!("refusing to replace special file {}", output.display());
        }
        if !force {
            bail!(
                "map database {} already exists; use --force to replace it",
                output.display()
            );
        }
        remove_file(output)
            .with_context(|| format!("failed to remove existing {}", output.display()))?;
        let wal = PathBuf::from(format!("{}-wal", output.display()));
        let shm = PathBuf::from(format!("{}-shm", output.display()));
        if wal.exists() {
            let _ = remove_file(wal);
        }
        if shm.exists() {
            let _ = remove_file(shm);
        }
    }
    Ok(())
}

fn ensure_report_safe(
    output: &Path,
    sources: &HashMap<String, SourceSpec>,
    force: bool,
) -> Result<()> {
    ensure_not_source(output, sources)?;
    if output.exists() {
        let file_type = output
            .metadata()
            .with_context(|| format!("failed to inspect {}", output.display()))?
            .file_type();
        if file_type.is_block_device()
            || file_type.is_char_device()
            || file_type.is_fifo()
            || file_type.is_socket()
        {
            bail!("refusing to replace special file {}", output.display());
        }
        if !force {
            bail!(
                "map report {} already exists; use --force to replace it",
                output.display()
            );
        }
        remove_file(output)
            .with_context(|| format!("failed to remove existing {}", output.display()))?;
    }
    Ok(())
}

fn ensure_not_source(output: &Path, sources: &HashMap<String, SourceSpec>) -> Result<()> {
    let output = absolute_path(output)?;
    for source in sources.values() {
        if output == absolute_path(&source.path)? {
            bail!(
                "refusing to write fs-map output over source device/image {}",
                source.path.display()
            );
        }
    }
    Ok(())
}

fn absolute_path(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()
            .context("failed to determine current directory")?
            .join(path))
    }
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let file = std::fs::File::open(path)
        .with_context(|| format!("failed to open {}", path.display()))?;
    serde_json::from_reader(file).with_context(|| format!("invalid JSON in {}", path.display()))
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T, force: bool) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
    }
    let mut open = OpenOptions::new();
    open.write(true);
    if force {
        open.create(true).truncate(true);
    } else {
        open.create_new(true);
    }
    let mut file = open.open(path).with_context(|| {
        if force {
            format!("failed to create or replace {}", path.display())
        } else {
            format!(
                "failed to create {}; use --force to replace it",
                path.display()
            )
        }
    })?;
    serde_json::to_writer_pretty(&mut file, value)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

fn bool_i64(value: bool) -> i64 {
    if value { 1 } else { 0 }
}

fn to_i64(value: u64, field: &str) -> Result<i64> {
    i64::try_from(value).with_context(|| format!("{field}={value} exceeds SQLite INTEGER range"))
}

/// Store a raw Btrfs on-disk key `offset` field as SQLite INTEGER by
/// reinterpreting its bits rather than rejecting values above `i64::MAX`.
/// Unlike inode numbers, sizes, or generations -- which never legitimately
/// approach `u64::MAX` and so are deliberately kept on the strict `to_i64`
/// path as a sanity check -- a key's `offset` is a raw 64-bit field that
/// Btrfs itself sometimes sets to `u64::MAX` by convention (for example, a
/// `DIR_ITEM`/`DIR_INDEX` entry whose target is a `ROOT_ITEM` -- a nested
/// subvolume mount point -- conventionally has `location.offset ==
/// u64::MAX`). SQLite's INTEGER column is 64 bits regardless of
/// signedness, so this round-trips exactly; no reader in this codebase
/// currently interprets these columns back into a `u64`, but if one is
/// added later it must reverse this with `value as u64`.
fn key_offset_to_i64(value: u64) -> i64 {
    value as i64
}

#[cfg(test)]
mod key_offset_tests {
    use super::key_offset_to_i64;

    #[test]
    fn round_trips_the_root_item_sentinel_offset() {
        // The real-world case this exists for: a DIR_ITEM/DIR_INDEX entry
        // whose target is a nested subvolume (ROOT_ITEM) conventionally has
        // location.offset == u64::MAX. The old strict `to_i64` rejected
        // this outright and aborted the whole fs-map build.
        let stored = key_offset_to_i64(u64::MAX);
        assert_eq!(stored as u64, u64::MAX);
    }

    #[test]
    fn round_trips_ordinary_small_offsets() {
        for value in [0_u64, 1, 4096, u32::MAX as u64] {
            assert_eq!(key_offset_to_i64(value) as u64, value);
        }
    }

    #[test]
    fn round_trips_every_value_with_the_high_bit_set() {
        // Anything above i64::MAX is exactly what the strict conversion
        // used to reject; spot-check a spread of such values.
        for value in [
            (i64::MAX as u64) + 1,
            u64::MAX / 2 + 1,
            u64::MAX - 1,
            u64::MAX,
        ] {
            assert_eq!(key_offset_to_i64(value) as u64, value);
        }
    }
}

fn optional_to_i64(value: Option<u64>, field: &str) -> Result<Option<i64>> {
    value.map(|item| to_i64(item, field)).transpose()
}

fn usize_to_i64(value: usize, field: &str) -> Result<i64> {
    i64::try_from(value).with_context(|| format!("{field}={value} exceeds SQLite INTEGER range"))
}

fn sql_u64(value: i64, field: &str) -> Result<u64> {
    u64::try_from(value).with_context(|| format!("{field} contains negative value {value}"))
}

fn sql_optional_u64(value: Option<i64>, field: &str) -> Result<Option<u64>> {
    value.map(|item| sql_u64(item, field)).transpose()
}

fn sql_u8(value: i64, field: &str) -> Result<u8> {
    u8::try_from(value).with_context(|| format!("{field}={value} is outside u8"))
}

fn sql_u16(value: i64, field: &str) -> Result<u16> {
    u16::try_from(value).with_context(|| format!("{field}={value} is outside u16"))
}
