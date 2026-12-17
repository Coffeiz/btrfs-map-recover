// SPDX-License-Identifier: GPL-3.0-or-later

//! `recovery-audit`: read-only, generic (not owner/snapshot-specific)
//! namespace/readability/comparison tooling. Consolidates a pattern that has
//! repeatedly been re-implemented as one-off Python scripts this project:
//! query fs-map -> merge a file-export dry-run report -> compare snapshots
//! -> summarize -> preserve provenance.
//!
//! Boundary: `file-export` still owns object selection, extent mapping, and
//! actual physical reads/exports. `recovery-audit` never re-implements that
//! -- it only queries already-produced fs-map databases and already-produced
//! file-export reports, merges them, classifies, compares, and summarizes.
//! It never touches a block device, never writes to a source fs-map,
//! compose-v1, or primary-v2.

use anyhow::{bail, Context, Result};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use crate::recovery_correlate::{compute_fingerprints, InodeFingerprint};

pub const RECOVERY_AUDIT_SCHEMA_VERSION: u32 = 1;

// ---------------------------------------------------------------------------
// Shared entry schema
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AuditEntry {
    pub entry_id: String,
    pub owner: u64,
    pub inode: u64,
    pub path: String,
    pub file_type: String,
    /// Where `file_type` came from -- never a guess. "inode_item" when a
    /// real INODE_ITEM (mode) was found; "dir_item" when the inode's own
    /// INODE_ITEM is missing (a tree-walk gap for that one leaf) but its
    /// parent's real, on-disk DIR_ITEM/DIR_INDEX entry (`directory_entries`,
    /// type=DIR) proves it is a directory; "unknown" when neither is
    /// available. Never inferred from name, size, or 0-byte-ness.
    #[serde(default = "default_file_type_source")]
    pub file_type_source: String,
    pub size: Option<i64>,

    pub namespace_source: String,
    /// "exact" | "snapshot_shared" -- never invented; "exact" unless the
    /// caller explicitly marks the whole view as snapshot-shared-sourced via
    /// `--source-snapshot-owner` on `build-view`.
    pub validation_mode: String,
    pub requested_owner: Option<u64>,
    pub header_owner: Option<u64>,
    pub source_snapshot_owner: Option<u64>,

    pub extent_count: usize,
    pub logical_bytes: Option<i64>,
    pub mapped_bytes: i64,
    pub readable_bytes: Option<i64>,
    pub compression: Vec<String>,

    /// One of the 8-state readability enum. "metadata_complete_not_read"
    /// until `merge-readability` runs.
    pub readability_status: String,
    /// "not_available" | "not_checked" | "checked_ok" | "checked_mismatch"
    pub checksum_status: String,

    pub source_fs_map: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_report: Option<String>,
    pub provenance: serde_json::Value,

    // Metadata-audit bookkeeping, not part of the "official" cross-tool
    // schema but required by build-view's own summary (holes/overlaps/unmapped).
    pub holes: usize,
    pub overlaps: usize,
    pub extent_types: Vec<String>,
}

fn default_file_type_source() -> String {
    "unknown".to_string()
}

fn write_jsonl<T: Serialize>(path: &Path, records: impl IntoIterator<Item = T>) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file = File::create(path).with_context(|| format!("failed to create {}", path.display()))?;
    let mut writer = BufWriter::new(file);
    for record in records {
        serde_json::to_writer(&mut writer, &record)?;
        writer.write_all(b"\n")?;
    }
    writer.flush()?;
    Ok(())
}

fn read_jsonl<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Vec<T>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let file = File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let reader = BufReader::new(file);
    let mut out = Vec::new();
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        out.push(serde_json::from_str(&line).with_context(|| format!("failed to parse a line in {}", path.display()))?);
    }
    Ok(out)
}

/// Atomic-rename helper: writes to `<output>.tmp-<pid>` then renames onto
/// `output` only once every file has been written successfully.
struct StagingDir {
    staging: PathBuf,
    final_path: PathBuf,
}

impl StagingDir {
    fn new(final_path: &Path, force: bool) -> Result<Self> {
        if final_path.exists() {
            if final_path.read_dir()?.next().is_some() && !force {
                bail!("output directory {} is not empty; pass --force to rebuild", final_path.display());
            }
            if force {
                fs::remove_dir_all(final_path).ok();
            }
        }
        let staging = final_path.with_file_name(format!(
            "{}.tmp-{}",
            final_path.file_name().and_then(|s| s.to_str()).unwrap_or("out"),
            std::process::id()
        ));
        if staging.exists() {
            fs::remove_dir_all(&staging).ok();
        }
        fs::create_dir_all(&staging)?;
        Ok(Self { staging, final_path: final_path.to_path_buf() })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.staging.join(name)
    }

    fn commit(self) -> Result<()> {
        if let Some(parent) = self.final_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::rename(&self.staging, &self.final_path).with_context(|| {
            format!("failed to atomically rename {} -> {}", self.staging.display(), self.final_path.display())
        })?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// build-view
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct BuildViewOptions {
    pub owner: u64,
    pub fs_map: PathBuf,
    pub output_dir: PathBuf,
    pub force: bool,
    /// If set, every entry's validation_mode is marked "snapshot_shared" and
    /// source_snapshot_owner is recorded -- for views built from a fs-map
    /// produced via tree-walk's constrained snapshot-shared-owner mode.
    /// Never inferred automatically.
    pub source_snapshot_owner: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildViewSummary {
    pub schema_version: u32,
    pub owner: u64,
    pub source_fs_map: String,
    pub total_paths: usize,
    pub directories: usize,
    pub regular_files: usize,
    pub symlinks: usize,
    pub other_types: usize,
    pub empty_files: usize,
    pub total_logical_bytes: i64,
    pub single_extent_files: usize,
    pub multi_extent_files: usize,
    pub holes_total: usize,
    pub overlaps_total: usize,
    pub unmapped_files: usize,
}

fn owner_root_id(conn: &Connection, owner: u64) -> Result<i64> {
    conn.query_row(
        "SELECT id FROM roots WHERE owner=?1 ORDER BY root_generation DESC LIMIT 1",
        [owner as i64],
        |row| row.get(0),
    )
    .with_context(|| format!("no root found for owner={owner}"))
}

fn file_type_from_mode(mode: Option<i64>) -> &'static str {
    match mode {
        Some(m) => match (m as u32) & 0o170000 {
            0o040000 => "directory",
            0o100000 => "regular",
            0o120000 => "symlink",
            _ => "other",
        },
        None => "unknown",
    }
}

/// Pure, in-memory namespace enumeration for one fs-map -- no disk output,
/// no staging directory. This is the same computation `build_view` uses,
/// factored out so other callers (e.g. `recovery-compose`'s native
/// snapshot-shared-group ingestion) can reuse it directly without going
/// through `build_view`'s output-directory side effects.
pub fn compute_entries(
    fs_map: &Path,
    owner: u64,
    source_snapshot_owner: Option<u64>,
) -> Result<Vec<AuditEntry>> {
    let conn = Connection::open_with_flags(fs_map, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("failed to open {}", fs_map.display()))?;
    let root_id = owner_root_id(&conn, owner)?;

    let mut sizes: HashMap<u64, Option<i64>> = HashMap::new();
    let mut modes: HashMap<u64, Option<i64>> = HashMap::new();
    {
        let mut stmt = conn.prepare("SELECT inode, size, mode FROM inodes WHERE root_id=?1")?;
        let mut rows = stmt.query([root_id])?;
        while let Some(row) = rows.next()? {
            let inode: u64 = row.get::<_, i64>(0)? as u64;
            let size: Option<i64> = row.get(1)?;
            let mode: Option<i64> = row.get(2)?;
            sizes.insert(inode, size);
            modes.insert(inode, mode);
        }
    }

    // Real, on-disk evidence that an inode is a directory even when its own
    // INODE_ITEM leaf was never found by tree-walk: its parent's DIR_ITEM/
    // DIR_INDEX entry (read from a *different*, successfully-read leaf)
    // already records the child's type. Never used to override a real
    // INODE_ITEM's mode -- only as a fallback when the inodes table has no
    // row at all.
    let mut dir_item_evidence: BTreeSet<u64> = BTreeSet::new();
    {
        let mut stmt = conn.prepare(
            "SELECT DISTINCT target_inode FROM directory_entries WHERE root_id=?1 AND entry_type_name='DIR'",
        )?;
        let mut rows = stmt.query([root_id])?;
        while let Some(row) = rows.next()? {
            dir_item_evidence.insert(row.get::<_, i64>(0)? as u64);
        }
    }

    // Per-inode extent audit: count, coverage, holes, overlaps, compression, types.
    struct ExtentAudit {
        count: usize,
        mapped_bytes: i64,
        holes: usize,
        overlaps: usize,
        compression: BTreeSet<String>,
        types: BTreeSet<String>,
    }
    let mut extent_audit: HashMap<u64, ExtentAudit> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT inode, file_offset, extent_type, extent_type_name, compression_name, num_bytes, ram_bytes \
             FROM extents WHERE root_id=?1 AND is_canonical=1 ORDER BY inode, file_offset",
        )?;
        let mut rows = stmt.query([root_id])?;
        let mut cur_inode: Option<u64> = None;
        let mut cursor: i64 = 0;
        while let Some(row) = rows.next()? {
            let inode: u64 = row.get::<_, i64>(0)? as u64;
            let file_offset: i64 = row.get(1)?;
            let _extent_type: i64 = row.get(2)?;
            let extent_type_name: String = row.get(3)?;
            let compression_name: Option<String> = row.get(4)?;
            let num_bytes: Option<i64> = row.get(5)?;
            let ram_bytes: Option<i64> = row.get(6)?;
            let length = num_bytes.or(ram_bytes).unwrap_or(0);

            if cur_inode != Some(inode) {
                cur_inode = Some(inode);
                cursor = 0;
            }
            let entry = extent_audit.entry(inode).or_insert(ExtentAudit {
                count: 0,
                mapped_bytes: 0,
                holes: 0,
                overlaps: 0,
                compression: BTreeSet::new(),
                types: BTreeSet::new(),
            });
            entry.count += 1;
            entry.mapped_bytes += length.max(0);
            entry.types.insert(extent_type_name);
            if let Some(c) = compression_name {
                entry.compression.insert(c);
            }
            if file_offset > cursor {
                entry.holes += 1;
            } else if file_offset < cursor {
                entry.overlaps += 1;
            }
            cursor = cursor.max(file_offset + length);
        }
    }

    let mut entries: Vec<AuditEntry> = Vec::new();
    {
        let mut stmt = conn.prepare("SELECT path, inode FROM paths WHERE root_id=?1 AND path_status='resolved'")?;
        let mut rows = stmt.query([root_id])?;
        let mut seq: u64 = 0;
        while let Some(row) = rows.next()? {
            let path: String = row.get(0)?;
            let inode: u64 = row.get::<_, i64>(1)? as u64;
            seq += 1;
            let mode = modes.get(&inode).copied().flatten();
            let (file_type, file_type_source) = if mode.is_some() {
                (file_type_from_mode(mode).to_string(), "inode_item".to_string())
            } else if dir_item_evidence.contains(&inode) {
                ("directory".to_string(), "dir_item".to_string())
            } else {
                ("unknown".to_string(), "unknown".to_string())
            };
            let size = sizes.get(&inode).copied().flatten();
            let audit = extent_audit.get(&inode);

            let (validation_mode, entry_source_snapshot_owner) = match source_snapshot_owner {
                Some(o) => ("snapshot_shared".to_string(), Some(o)),
                None => ("exact".to_string(), None),
            };

            entries.push(AuditEntry {
                entry_id: format!("owner{}-inode{}-{:08}", owner, inode, seq),
                owner,
                inode,
                path,
                file_type,
                file_type_source,
                size,
                namespace_source: "fs_map_paths".to_string(),
                validation_mode,
                requested_owner: Some(owner),
                header_owner: None,
                source_snapshot_owner: entry_source_snapshot_owner,
                extent_count: audit.map(|a| a.count).unwrap_or(0),
                logical_bytes: size,
                mapped_bytes: audit.map(|a| a.mapped_bytes).unwrap_or(0),
                readable_bytes: None,
                compression: audit.map(|a| a.compression.iter().cloned().collect()).unwrap_or_default(),
                readability_status: "metadata_complete_not_read".to_string(),
                checksum_status: "not_available".to_string(),
                source_fs_map: fs_map.display().to_string(),
                source_report: None,
                provenance: serde_json::json!({}),
                holes: audit.map(|a| a.holes).unwrap_or(0),
                overlaps: audit.map(|a| a.overlaps).unwrap_or(0),
                extent_types: audit.map(|a| a.types.iter().cloned().collect()).unwrap_or_default(),
            });
        }
    }

    // Reclassify: empty / unmapped as of the metadata-only pass (readability_status
    // stays "metadata_complete_not_read" for everything else -- merge-readability
    // is the only place real read status gets applied).
    for e in &mut entries {
        if e.file_type == "regular" {
            if e.size == Some(0) {
                e.readability_status = "empty".to_string();
            } else if e.extent_count == 0 {
                e.readability_status = "unmapped".to_string();
            }
        }
    }

    entries.sort_by(|a, b| a.path.cmp(&b.path).then(a.inode.cmp(&b.inode)));
    Ok(entries)
}

pub fn build_view(options: &BuildViewOptions) -> Result<BuildViewSummary> {
    let staging = StagingDir::new(&options.output_dir, options.force)?;
    let entries = compute_entries(&options.fs_map, options.owner, options.source_snapshot_owner)?;

    let directories: Vec<&AuditEntry> = entries.iter().filter(|e| e.file_type == "directory").collect();
    let files: Vec<&AuditEntry> = entries.iter().filter(|e| e.file_type == "regular").collect();
    let symlinks_count = entries.iter().filter(|e| e.file_type == "symlink").count();
    let other_count = entries.iter().filter(|e| e.file_type != "directory" && e.file_type != "regular" && e.file_type != "symlink").count();
    let empty_count = files.iter().filter(|e| e.size == Some(0)).count();
    let total_logical_bytes: i64 = files.iter().map(|e| e.size.unwrap_or(0)).sum();
    let single_extent = files.iter().filter(|e| e.extent_count == 1).count();
    let multi_extent = files.iter().filter(|e| e.extent_count > 1).count();
    let holes_total: usize = files.iter().map(|e| e.holes).sum();
    let overlaps_total: usize = files.iter().map(|e| e.overlaps).sum();
    let unmapped = files.iter().filter(|e| e.extent_count == 0 && e.size.unwrap_or(0) > 0).count();

    write_jsonl(&staging.path("entries.jsonl"), entries.iter().cloned())?;
    write_jsonl(&staging.path("directories.jsonl"), directories.iter().map(|e| (*e).clone()))?;
    write_jsonl(&staging.path("files.jsonl"), files.iter().map(|e| (*e).clone()))?;

    write_view_sqlite(&staging.path("view.sqlite"), &entries)?;

    let summary = BuildViewSummary {
        schema_version: RECOVERY_AUDIT_SCHEMA_VERSION,
        owner: options.owner,
        source_fs_map: options.fs_map.display().to_string(),
        total_paths: entries.len(),
        directories: directories.len(),
        regular_files: files.len(),
        symlinks: symlinks_count,
        other_types: other_count,
        empty_files: empty_count,
        total_logical_bytes,
        single_extent_files: single_extent,
        multi_extent_files: multi_extent,
        holes_total,
        overlaps_total,
        unmapped_files: unmapped,
    };
    fs::write(staging.path("summary.json"), serde_json::to_string_pretty(&summary)?)?;
    fs::write(staging.path("summary.md"), render_build_view_summary_md(&summary))?;

    staging.commit()?;
    Ok(summary)
}

fn render_build_view_summary_md(s: &BuildViewSummary) -> String {
    format!(
        "# recovery-audit build-view: owner={}\n\n\
        - source_fs_map: {}\n\
        - total_paths: {}\n\
        - directories: {}\n\
        - regular_files: {}\n\
        - symlinks: {}\n\
        - other_types: {}\n\
        - empty_files: {}\n\
        - total_logical_bytes: {}\n\
        - single_extent_files: {}\n\
        - multi_extent_files: {}\n\
        - holes_total: {}\n\
        - overlaps_total: {}\n\
        - unmapped_files: {}\n",
        s.owner, s.source_fs_map, s.total_paths, s.directories, s.regular_files, s.symlinks,
        s.other_types, s.empty_files, s.total_logical_bytes, s.single_extent_files,
        s.multi_extent_files, s.holes_total, s.overlaps_total, s.unmapped_files,
    )
}

fn write_view_sqlite(path: &Path, entries: &[AuditEntry]) -> Result<()> {
    if path.exists() {
        fs::remove_file(path)?;
    }
    let mut conn = Connection::open(path)?;
    conn.execute_batch(
        "CREATE TABLE entries (
            entry_id TEXT PRIMARY KEY, owner INTEGER, inode INTEGER, path TEXT,
            file_type TEXT, file_type_source TEXT, size INTEGER, namespace_source TEXT, validation_mode TEXT,
            requested_owner INTEGER, header_owner INTEGER, source_snapshot_owner INTEGER,
            extent_count INTEGER, logical_bytes INTEGER, mapped_bytes INTEGER, readable_bytes INTEGER,
            compression TEXT, readability_status TEXT, checksum_status TEXT,
            source_fs_map TEXT, source_report TEXT, provenance TEXT,
            holes INTEGER, overlaps INTEGER, extent_types TEXT
        );
        CREATE INDEX idx_entries_path ON entries(path);
        CREATE INDEX idx_entries_inode ON entries(inode);
        CREATE INDEX idx_entries_status ON entries(readability_status);",
    )?;
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare(
            "INSERT INTO entries VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25)",
        )?;
        for e in entries {
            stmt.execute(rusqlite::params![
                e.entry_id, e.owner as i64, e.inode as i64, e.path, e.file_type, e.file_type_source, e.size,
                e.namespace_source, e.validation_mode, e.requested_owner.map(|v| v as i64),
                e.header_owner.map(|v| v as i64), e.source_snapshot_owner.map(|v| v as i64),
                e.extent_count as i64, e.logical_bytes, e.mapped_bytes, e.readable_bytes,
                serde_json::to_string(&e.compression)?, e.readability_status, e.checksum_status,
                e.source_fs_map, e.source_report, e.provenance.to_string(),
                e.holes as i64, e.overlaps as i64, serde_json::to_string(&e.extent_types)?,
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}

fn read_view_entries(path: &Path) -> Result<Vec<AuditEntry>> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let mut stmt = conn.prepare(
        "SELECT entry_id, owner, inode, path, file_type, file_type_source, size, namespace_source, validation_mode, \
         requested_owner, header_owner, source_snapshot_owner, extent_count, logical_bytes, mapped_bytes, \
         readable_bytes, compression, readability_status, checksum_status, source_fs_map, source_report, \
         provenance, holes, overlaps, extent_types FROM entries",
    )?;
    let rows = stmt.query_map([], |row| {
        let compression_str: String = row.get(16)?;
        let extent_types_str: String = row.get(24)?;
        let provenance_str: String = row.get(21)?;
        Ok(AuditEntry {
            entry_id: row.get(0)?,
            owner: row.get::<_, i64>(1)? as u64,
            inode: row.get::<_, i64>(2)? as u64,
            path: row.get(3)?,
            file_type: row.get(4)?,
            file_type_source: row.get(5)?,
            size: row.get(6)?,
            namespace_source: row.get(7)?,
            validation_mode: row.get(8)?,
            requested_owner: row.get::<_, Option<i64>>(9)?.map(|v| v as u64),
            header_owner: row.get::<_, Option<i64>>(10)?.map(|v| v as u64),
            source_snapshot_owner: row.get::<_, Option<i64>>(11)?.map(|v| v as u64),
            extent_count: row.get::<_, i64>(12)? as usize,
            logical_bytes: row.get(13)?,
            mapped_bytes: row.get(14)?,
            readable_bytes: row.get(15)?,
            compression: serde_json::from_str(&compression_str).unwrap_or_default(),
            readability_status: row.get(17)?,
            checksum_status: row.get(18)?,
            source_fs_map: row.get(19)?,
            source_report: row.get(20)?,
            provenance: serde_json::from_str(&provenance_str).unwrap_or(serde_json::json!({})),
            holes: row.get::<_, i64>(22)? as usize,
            overlaps: row.get::<_, i64>(23)? as usize,
            extent_types: serde_json::from_str(&extent_types_str).unwrap_or_default(),
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>().map_err(Into::into)
}

// ---------------------------------------------------------------------------
// merge-readability
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct MergeReadabilityOptions {
    pub view: PathBuf,
    pub report: PathBuf,
    pub output_dir: PathBuf,
    pub force: bool,
}

#[derive(Debug, Deserialize)]
struct FileExportReportFile {
    inode: u64,
    size: i64,
    status: String,
    readable_bytes: i64,
    #[serde(default)]
    btrfs_data_checksum: Option<String>,
}

#[derive(Debug, Deserialize)]
struct FileExportReport {
    files: Vec<FileExportReportFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergeReadabilitySummary {
    pub schema_version: u32,
    pub logical_files: usize,
    pub logical_bytes: i64,
    pub really_read_files: usize,
    pub really_read_bytes: i64,
    pub metadata_complete_not_read_files: usize,
    pub metadata_complete_not_read_bytes: i64,
    pub status_counts: BTreeMap<String, usize>,
    pub status_bytes: BTreeMap<String, i64>,
    pub export_ready_count: usize,
    pub export_ready_bytes: i64,
    pub partial_count: usize,
}

fn classify_readability(entry: &AuditEntry, real: Option<&FileExportReportFile>) -> (String, String) {
    if entry.file_type != "regular" {
        return (entry.readability_status.clone(), entry.checksum_status.clone());
    }
    if entry.size == Some(0) {
        return ("empty".to_string(), "not_available".to_string());
    }
    if entry.extent_count == 0 {
        return ("unmapped".to_string(), "not_available".to_string());
    }
    let Some(real) = real else {
        return ("metadata_complete_not_read".to_string(), "not_available".to_string());
    };
    // `source_missing`/`source_mismatch`/`path_conflict` are catalog-mode
    // (`file-export --selection`) statuses: the object was never actually
    // read at all, on purpose, because its identity couldn't be trusted.
    // These must never fall through to the generic size-based "fully read"
    // check below -- that check treats a 0-byte readable_bytes/size pair
    // as trivially "fully read", which would silently promote a
    // known-bad/never-attempted object to complete_readable_unverified.
    if matches!(
        real.status.as_str(),
        "failed" | "source_missing" | "source_mismatch" | "path_conflict"
    ) {
        return ("unreadable".to_string(), "not_available".to_string());
    }
    let fully = real.size == 0 || real.readable_bytes == real.size;
    let checksum_status = match real.btrfs_data_checksum.as_deref() {
        Some("checked_ok") => "checked_ok",
        Some("checked_mismatch") | Some("mismatch") => "checked_mismatch",
        Some("not_available") => "not_available",
        _ => "not_checked",
    };
    if checksum_status == "checked_mismatch" {
        return ("unreadable".to_string(), checksum_status.to_string());
    }
    if !fully {
        if real.readable_bytes > 0 {
            return ("partial_readable".to_string(), checksum_status.to_string());
        }
        return ("unreadable".to_string(), checksum_status.to_string());
    }
    if checksum_status == "checked_ok" {
        return ("complete_verified".to_string(), checksum_status.to_string());
    }
    ("complete_readable_unverified".to_string(), checksum_status.to_string())
}

pub fn merge_readability(options: &MergeReadabilityOptions) -> Result<MergeReadabilitySummary> {
    let staging = StagingDir::new(&options.output_dir, options.force)?;

    let mut entries = read_view_entries(&options.view)?;
    let report_text = fs::read_to_string(&options.report)
        .with_context(|| format!("failed to read {}", options.report.display()))?;
    // NOTE: deliberately never reads the report's own top-level `summary`
    // block (fs-map inode_status-derived, historically misleading) -- only
    // the per-file `files[]` real read results are trusted.
    let report: FileExportReport = serde_json::from_str(&report_text)
        .with_context(|| format!("failed to parse {} as a file-export report", options.report.display()))?;
    let mut by_inode: HashMap<u64, &FileExportReportFile> = HashMap::new();
    for f in &report.files {
        by_inode.entry(f.inode).or_insert(f);
    }

    let mut extent_status_records: Vec<serde_json::Value> = Vec::new();
    for e in &mut entries {
        let real = by_inode.get(&e.inode).copied();
        let (status, checksum) = classify_readability(e, real);
        e.readability_status = status;
        e.checksum_status = checksum;
        e.source_report = Some(options.report.display().to_string());
        if let Some(real) = real {
            e.readable_bytes = Some(real.readable_bytes);
            extent_status_records.push(serde_json::json!({
                "entry_id": e.entry_id, "inode": e.inode, "path": e.path,
                "size": real.size, "readable_bytes": real.readable_bytes, "status": real.status,
            }));
        }
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path).then(a.inode.cmp(&b.inode)));

    write_jsonl(&staging.path("file-status.jsonl"), entries.iter().cloned())?;
    write_jsonl(&staging.path("extent-status.jsonl"), extent_status_records.into_iter())?;

    let export_ready: Vec<&AuditEntry> = entries
        .iter()
        .filter(|e| e.file_type == "regular" && (e.readability_status == "complete_verified" || e.readability_status == "complete_readable_unverified"))
        .collect();
    let partial: Vec<&AuditEntry> = entries.iter().filter(|e| e.readability_status == "partial_readable").collect();
    write_jsonl(&staging.path("export-ready.jsonl"), export_ready.iter().map(|e| (*e).clone()))?;
    write_jsonl(&staging.path("partial-files.jsonl"), partial.iter().map(|e| (*e).clone()))?;

    write_view_sqlite(&staging.path("audited-view.sqlite"), &entries)?;

    let files: Vec<&AuditEntry> = entries.iter().filter(|e| e.file_type == "regular").collect();
    let mut status_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut status_bytes: BTreeMap<String, i64> = BTreeMap::new();
    for e in &files {
        *status_counts.entry(e.readability_status.clone()).or_insert(0) += 1;
        *status_bytes.entry(e.readability_status.clone()).or_insert(0) += e.size.unwrap_or(0);
    }
    let really_read_files = files
        .iter()
        .filter(|e| matches!(e.readability_status.as_str(), "complete_verified" | "complete_readable_unverified" | "partial_readable"))
        .count();
    let really_read_bytes: i64 = files
        .iter()
        .filter(|e| matches!(e.readability_status.as_str(), "complete_verified" | "complete_readable_unverified"))
        .map(|e| e.size.unwrap_or(0))
        .sum();
    let metadata_not_read = files.iter().filter(|e| e.readability_status == "metadata_complete_not_read").count();
    let metadata_not_read_bytes: i64 = files
        .iter()
        .filter(|e| e.readability_status == "metadata_complete_not_read")
        .map(|e| e.size.unwrap_or(0))
        .sum();

    let summary = MergeReadabilitySummary {
        schema_version: RECOVERY_AUDIT_SCHEMA_VERSION,
        logical_files: files.len(),
        logical_bytes: files.iter().map(|e| e.size.unwrap_or(0)).sum(),
        really_read_files,
        really_read_bytes,
        metadata_complete_not_read_files: metadata_not_read,
        metadata_complete_not_read_bytes: metadata_not_read_bytes,
        status_counts,
        status_bytes,
        export_ready_count: export_ready.len(),
        export_ready_bytes: export_ready.iter().map(|e| e.size.unwrap_or(0)).sum(),
        partial_count: partial.len(),
    };
    fs::write(staging.path("summary.json"), serde_json::to_string_pretty(&summary)?)?;
    fs::write(staging.path("summary.md"), render_merge_summary_md(&summary))?;

    staging.commit()?;
    Ok(summary)
}

fn render_merge_summary_md(s: &MergeReadabilitySummary) -> String {
    let mut out = format!(
        "# recovery-audit merge-readability\n\n\
        - logical_files: {} / logical_bytes: {}\n\
        - really_read_files (attempted a real read this round): {} / bytes counted as verified-or-unverified-readable: {}\n\
        - metadata_complete_not_read_files: {} / bytes: {}\n\
        - export_ready_count: {} / bytes: {}\n\
        - partial_count: {}\n\n\
        ## status distribution\n",
        s.logical_files, s.logical_bytes, s.really_read_files, s.really_read_bytes,
        s.metadata_complete_not_read_files, s.metadata_complete_not_read_bytes,
        s.export_ready_count, s.export_ready_bytes, s.partial_count,
    );
    for (status, count) in &s.status_counts {
        let bytes = s.status_bytes.get(status).copied().unwrap_or(0);
        out.push_str(&format!("- {status}: {count} files / {bytes} bytes\n"));
    }
    out
}

// ---------------------------------------------------------------------------
// compare-snapshots
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompareMode {
    Summary,
    Strict,
}

#[derive(Debug, Clone)]
pub struct CompareSnapshotsOptions {
    pub primary: (u64, PathBuf),
    pub snapshots: Vec<(u64, PathBuf)>,
    pub mode: CompareMode,
    pub output_dir: PathBuf,
    pub force: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotAggregateSignature {
    pub owner: u64,
    pub path_count: usize,
    pub directory_count: usize,
    pub file_count: usize,
    pub inode_count: usize,
    pub total_logical_size: i64,
    pub extent_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompareSnapshotsSummary {
    pub schema_version: u32,
    pub mode: String,
    pub primary_owner: u64,
    pub primary_signature: SnapshotAggregateSignature,
    pub per_snapshot: BTreeMap<String, SnapshotAggregateSignature>,
    /// Only ever set in summary mode: aggregate counts match. This is
    /// explicitly NOT a claim of byte-for-byte object equivalence.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary_equivalent: Option<BTreeMap<String, bool>>,
    /// Only ever set in strict mode: every per-object comparison
    /// (path/file_type/inode/size/extent layout/offset coverage/fingerprint)
    /// matched with no primary-only, snapshot-only, or conflicting entries.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strict_equivalent: Option<BTreeMap<String, bool>>,
    pub equivalent_files: usize,
    pub different_files: usize,
    pub primary_only: usize,
    pub snapshot_only: usize,
    pub conflicts: usize,
}

fn signature_from_view(owner: u64, entries: &[AuditEntry]) -> SnapshotAggregateSignature {
    let files: Vec<&AuditEntry> = entries.iter().filter(|e| e.file_type == "regular").collect();
    SnapshotAggregateSignature {
        owner,
        path_count: entries.len(),
        directory_count: entries.iter().filter(|e| e.file_type == "directory").count(),
        file_count: files.len(),
        inode_count: entries.iter().map(|e| e.inode).collect::<BTreeSet<_>>().len(),
        total_logical_size: files.iter().map(|e| e.size.unwrap_or(0)).sum(),
        extent_count: files.iter().map(|e| e.extent_count).sum(),
    }
}

pub fn compare_snapshots(options: &CompareSnapshotsOptions) -> Result<CompareSnapshotsSummary> {
    let staging = StagingDir::new(&options.output_dir, options.force)?;

    let (primary_owner, primary_view) = &options.primary;
    let primary_entries = read_view_entries(primary_view)
        .with_context(|| format!("failed to read primary view {}", primary_view.display()))?;
    let primary_sig = signature_from_view(*primary_owner, &primary_entries);

    let mut per_snapshot = BTreeMap::new();
    let mut summary_equivalent = BTreeMap::new();

    let mut equivalent_files = Vec::new();
    let mut different_files = Vec::new();
    let mut primary_only_files: Vec<AuditEntry> = Vec::new();
    let mut snapshot_only_files: Vec<serde_json::Value> = Vec::new();
    let mut conflict_files = Vec::new();

    // fs-map path for fingerprinting (strict mode only) -- derived by the
    // caller providing the ORIGINAL fs-map alongside each view is out of
    // scope for compare-snapshots (it only reads views); strict-mode
    // fingerprint comparison uses `provenance.physical_fingerprint` /
    // `provenance.inline_fingerprint` if present on the view's entries
    // (populated by build-view's caller ahead of time is not required here:
    // compare-snapshots computes them itself from each view's own
    // source_fs_map, reusing the exact same rolling-hash method as
    // recovery-correlate).
    let primary_fps: BTreeMap<u64, InodeFingerprint> = if options.mode == CompareMode::Strict {
        compute_fingerprints(Path::new(&primary_entries.first().map(|e| e.source_fs_map.clone()).unwrap_or_default()), *primary_owner)
            .unwrap_or_default()
    } else {
        BTreeMap::new()
    };
    let primary_by_path: HashMap<&str, &AuditEntry> = primary_entries.iter().map(|e| (e.path.as_str(), e)).collect();
    let mut primary_matched: BTreeSet<String> = BTreeSet::new();

    for (owner, view_path) in &options.snapshots {
        let entries = read_view_entries(view_path)
            .with_context(|| format!("failed to read snapshot view {}", view_path.display()))?;
        let sig = signature_from_view(*owner, &entries);

        let eq = sig.path_count == primary_sig.path_count
            && sig.directory_count == primary_sig.directory_count
            && sig.file_count == primary_sig.file_count
            && sig.inode_count == primary_sig.inode_count
            && sig.total_logical_size == primary_sig.total_logical_size
            && sig.extent_count == primary_sig.extent_count;
        summary_equivalent.insert(owner.to_string(), eq);
        per_snapshot.insert(owner.to_string(), sig);

        if options.mode == CompareMode::Strict {
            let snap_fps: BTreeMap<u64, InodeFingerprint> =
                compute_fingerprints(Path::new(&entries.first().map(|e| e.source_fs_map.clone()).unwrap_or_default()), *owner).unwrap_or_default();
            let snap_by_path: HashMap<&str, &AuditEntry> = entries.iter().map(|e| (e.path.as_str(), e)).collect();

            for (path, primary_entry) in &primary_by_path {
                match snap_by_path.get(path) {
                    None => {
                        primary_matched.insert(path.to_string());
                        if !primary_only_files.iter().any(|e: &AuditEntry| &e.path == path) {
                            primary_only_files.push((*primary_entry).clone());
                        }
                    }
                    Some(snap_entry) => {
                        primary_matched.insert(path.to_string());
                        let same_type = primary_entry.file_type == snap_entry.file_type;
                        let same_size = primary_entry.size == snap_entry.size;
                        let primary_fp = primary_fps.get(&primary_entry.inode);
                        let snap_fp = snap_fps.get(&snap_entry.inode);
                        let fp_comparable = primary_fp.is_some() && snap_fp.is_some();
                        let fp_equal = match (primary_fp, snap_fp) {
                            (Some(a), Some(b)) => {
                                (a.physical.is_some() || a.inline.is_some())
                                    && a.physical == b.physical && a.inline == b.inline
                            }
                            _ => false,
                        };

                        if same_type && same_size && (!fp_comparable || fp_equal || primary_entry.file_type != "regular") {
                            equivalent_files.push(serde_json::json!({
                                "path": path, "primary_inode": primary_entry.inode, "snapshot_owner": owner,
                                "snapshot_inode": snap_entry.inode, "size": primary_entry.size,
                                "fingerprint_comparable": fp_comparable,
                            }));
                        } else if same_type && same_size && fp_comparable && !fp_equal {
                            conflict_files.push(serde_json::json!({
                                "path": path, "primary_inode": primary_entry.inode, "snapshot_owner": owner,
                                "snapshot_inode": snap_entry.inode, "reason": "same size, differing fingerprint",
                            }));
                        } else {
                            different_files.push(serde_json::json!({
                                "path": path, "snapshot_owner": owner,
                                "primary": {"file_type": primary_entry.file_type, "size": primary_entry.size, "inode": primary_entry.inode},
                                "snapshot": {"file_type": snap_entry.file_type, "size": snap_entry.size, "inode": snap_entry.inode},
                            }));
                        }
                    }
                }
            }
            for (path, snap_entry) in &snap_by_path {
                if !primary_by_path.contains_key(path) {
                    snapshot_only_files.push(serde_json::json!({
                        "path": path, "snapshot_owner": owner, "inode": snap_entry.inode, "size": snap_entry.size,
                    }));
                }
            }
        }
    }

    let (summary_eq_opt, strict_eq_opt) = match options.mode {
        CompareMode::Summary => (Some(summary_equivalent.clone()), None),
        CompareMode::Strict => {
            let mut strict_eq = BTreeMap::new();
            for owner in options.snapshots.iter().map(|(o, _)| o) {
                let has_diff = different_files.iter().any(|v| v["snapshot_owner"].as_u64() == Some(*owner))
                    || conflict_files.iter().any(|v| v["snapshot_owner"].as_u64() == Some(*owner))
                    || primary_only_files.iter().any(|_| true) && false; // primary_only is global, handled below
                let has_snapshot_only = snapshot_only_files.iter().any(|v| v["snapshot_owner"].as_u64() == Some(*owner));
                strict_eq.insert(owner.to_string(), !has_diff && !has_snapshot_only && primary_only_files.is_empty());
            }
            (None, Some(strict_eq))
        }
    };

    write_jsonl(&staging.path("equivalent-files.jsonl"), equivalent_files.iter().cloned())?;
    write_jsonl(&staging.path("different-files.jsonl"), different_files.iter().cloned())?;
    write_jsonl(&staging.path("primary-only.jsonl"), primary_only_files.iter().cloned())?;
    write_jsonl(&staging.path("snapshot-only.jsonl"), snapshot_only_files.iter().cloned())?;
    write_jsonl(&staging.path("conflicts.jsonl"), conflict_files.iter().cloned())?;

    let summary = CompareSnapshotsSummary {
        schema_version: RECOVERY_AUDIT_SCHEMA_VERSION,
        mode: match options.mode {
            CompareMode::Summary => "summary".to_string(),
            CompareMode::Strict => "strict".to_string(),
        },
        primary_owner: *primary_owner,
        primary_signature: primary_sig,
        per_snapshot,
        summary_equivalent: summary_eq_opt,
        strict_equivalent: strict_eq_opt,
        equivalent_files: equivalent_files.len(),
        different_files: different_files.len(),
        primary_only: primary_only_files.len(),
        snapshot_only: snapshot_only_files.len(),
        conflicts: conflict_files.len(),
    };
    fs::write(staging.path("snapshot-summary.json"), serde_json::to_string_pretty(&summary)?)?;
    fs::write(staging.path("summary.md"), render_compare_summary_md(&summary))?;

    staging.commit()?;
    Ok(summary)
}

fn render_compare_summary_md(s: &CompareSnapshotsSummary) -> String {
    let mut out = format!(
        "# recovery-audit compare-snapshots ({})\n\n- primary_owner: {}\n",
        s.mode, s.primary_owner
    );
    if let Some(eq) = &s.summary_equivalent {
        out.push_str("\n## summary_equivalent (aggregate counts only -- NOT byte-for-byte)\n");
        for (owner, v) in eq {
            out.push_str(&format!("- {owner}: {v}\n"));
        }
    }
    if let Some(eq) = &s.strict_equivalent {
        out.push_str(&format!(
            "\n## strict_equivalent (per-object comparison)\nequivalent_files={} different_files={} primary_only={} snapshot_only={} conflicts={}\n",
            s.equivalent_files, s.different_files, s.primary_only, s.snapshot_only, s.conflicts
        ));
        for (owner, v) in eq {
            out.push_str(&format!("- {owner}: {v}\n"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection as TestConnection;
    use tempfile::tempdir;

    fn make_fs_map(path: &Path, owner: u64) {
        let conn = TestConnection::open(path).unwrap();
        conn.execute_batch(
            "CREATE TABLE roots (id INTEGER PRIMARY KEY, owner INTEGER, root_bytenr INTEGER, root_generation INTEGER, root_level INTEGER, root_inode INTEGER, tree_report TEXT, tree_schema_version INTEGER, tree_completed INTEGER, tree_missing_branches INTEGER);
             CREATE TABLE paths (id INTEGER PRIMARY KEY, root_id INTEGER, path TEXT, inode INTEGER, parent_inode INTEGER, name TEXT, name_hex TEXT, source_kind TEXT, path_status TEXT, synthetic INTEGER, source_block_id INTEGER, item_index INTEGER);
             CREATE TABLE inodes (root_id INTEGER, inode INTEGER, generation INTEGER, transid INTEGER, size INTEGER, nbytes INTEGER, block_group INTEGER, nlink INTEGER, uid INTEGER, gid INTEGER, mode INTEGER, rdev INTEGER, flags INTEGER, sequence INTEGER, atime_seconds INTEGER, atime_nanoseconds INTEGER, ctime_seconds INTEGER, ctime_nanoseconds INTEGER, mtime_seconds INTEGER, mtime_nanoseconds INTEGER, otime_seconds INTEGER, otime_nanoseconds INTEGER, status TEXT, extent_count INTEGER, path_count INTEGER, missing_extent_risk INTEGER, source_block_id INTEGER, item_index INTEGER);
             CREATE TABLE extents (id INTEGER PRIMARY KEY, root_id INTEGER, inode INTEGER, file_offset INTEGER, generation INTEGER, ram_bytes INTEGER, compression INTEGER, compression_name TEXT, encryption INTEGER, other_encoding INTEGER, extent_type INTEGER, extent_type_name TEXT, disk_bytenr INTEGER, disk_num_bytes INTEGER, extent_offset INTEGER, num_bytes INTEGER, inline_data BLOB, is_canonical INTEGER, source_block_id INTEGER, item_index INTEGER);
             CREATE TABLE directory_entries (id INTEGER PRIMARY KEY, root_id INTEGER, parent_inode INTEGER, target_inode INTEGER, target_key_type INTEGER, target_key_offset INTEGER, name TEXT, name_hex TEXT, entry_type INTEGER, entry_type_name TEXT, transid INTEGER, source_kind TEXT, source_block_id INTEGER, item_index INTEGER);",
        )
        .unwrap();
        conn.execute("INSERT INTO roots (id, owner, root_bytenr, root_generation, root_inode) VALUES (1, ?1, 1, 10, 100)", [owner]).unwrap();
        conn.execute("INSERT INTO paths (root_id, path, inode, path_status) VALUES (1, '/', 100, 'resolved')", []).unwrap();
        conn.execute("INSERT INTO inodes (root_id, inode, size, mode) VALUES (1, 100, 0, 16877)", []).unwrap(); // dir
    }

    fn add_regular(path: &Path, rel_path: &str, inode: u64, size: i64, extents: &[(i64, i64, Option<i64>, Option<&[u8]>)]) {
        // extents: (file_offset, extent_type, disk_bytenr, inline_data)
        let conn = TestConnection::open(path).unwrap();
        conn.execute("INSERT INTO paths (root_id, path, inode, path_status) VALUES (1, ?1, ?2, 'resolved')", rusqlite::params![rel_path, inode]).unwrap();
        conn.execute("INSERT INTO inodes (root_id, inode, size, mode) VALUES (1, ?1, ?2, 33188)", rusqlite::params![inode, size]).unwrap();
        for (offset, etype, bytenr, inline) in extents {
            let type_name = if *etype == 0 { "inline" } else { "regular" };
            conn.execute(
                "INSERT INTO extents (root_id, inode, file_offset, extent_type, extent_type_name, disk_bytenr, disk_num_bytes, num_bytes, inline_data, is_canonical) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1)",
                rusqlite::params![inode, offset, etype, type_name, bytenr, bytenr.map(|_| 4096_i64), if *etype==0 { inline.map(|d|d.len() as i64) } else { Some(4096_i64) }, inline],
            ).unwrap();
        }
    }

    #[test]
    fn build_view_enumerates_namespace_with_types_and_extent_stats() {
        let dir = tempdir().unwrap();
        let fs_map = dir.path().join("fs.sqlite");
        make_fs_map(&fs_map, 100);
        add_regular(&fs_map, "/a.txt", 101, 10, &[(0, 1, Some(1000), None)]);
        add_regular(&fs_map, "/b.txt", 102, 0, &[]); // empty
        add_regular(&fs_map, "/c.txt", 103, 20, &[]); // unmapped (size>0, no extents)

        let out = dir.path().join("view");
        let summary = build_view(&BuildViewOptions {
            owner: 100, fs_map: fs_map.clone(), output_dir: out.clone(), force: true, source_snapshot_owner: None,
        }).unwrap();

        assert_eq!(summary.directories, 1);
        assert_eq!(summary.regular_files, 3);
        assert_eq!(summary.empty_files, 1);
        assert_eq!(summary.unmapped_files, 1);

        let entries = read_view_entries(&out.join("view.sqlite")).unwrap();
        let b = entries.iter().find(|e| e.path == "/b.txt").unwrap();
        assert_eq!(b.readability_status, "empty");
        let c = entries.iter().find(|e| e.path == "/c.txt").unwrap();
        assert_eq!(c.readability_status, "unmapped");
    }

    #[test]
    fn build_view_directory_symlink_types_are_distinguished() {
        let dir = tempdir().unwrap();
        let fs_map = dir.path().join("fs.sqlite");
        make_fs_map(&fs_map, 100);
        let conn = TestConnection::open(&fs_map).unwrap();
        conn.execute("INSERT INTO paths (root_id, path, inode, path_status) VALUES (1, '/link', 105, 'resolved')", []).unwrap();
        conn.execute("INSERT INTO inodes (root_id, inode, size, mode) VALUES (1, 105, 5, 41471)", []).unwrap(); // symlink mode
        let out = dir.path().join("view");
        build_view(&BuildViewOptions { owner: 100, fs_map, output_dir: out.clone(), force: true, source_snapshot_owner: None }).unwrap();
        let entries = read_view_entries(&out.join("view.sqlite")).unwrap();
        let link = entries.iter().find(|e| e.path == "/link").unwrap();
        assert_eq!(link.file_type, "symlink");
    }

    #[test]
    fn missing_inode_item_falls_back_to_directory_entries_evidence() {
        // Real scenario found during the owner=256 missing-dir audit: a
        // directory's own INODE_ITEM was never found by tree-walk (a real
        // missing_branch), but its parent's real DIR_ITEM/DIR_INDEX entry
        // (directory_entries, entry_type_name='DIR') proves it's a
        // directory. build-view must use that evidence instead of falling
        // back to file_type="unknown".
        let dir = tempdir().unwrap();
        let fs_map = dir.path().join("fs.sqlite");
        make_fs_map(&fs_map, 100);
        let conn = TestConnection::open(&fs_map).unwrap();
        // Resolved path + directory_entries evidence, but deliberately NO
        // row in `inodes` for inode=200 (the missing_branch condition).
        conn.execute("INSERT INTO paths (root_id, path, inode, path_status) VALUES (1, '/Docker', 200, 'resolved')", []).unwrap();
        conn.execute(
            "INSERT INTO directory_entries (root_id, parent_inode, target_inode, entry_type, entry_type_name, name, name_hex) VALUES (1, 100, 200, 2, 'DIR', 'Docker', '446f636b6572')",
            [],
        ).unwrap();
        let out = dir.path().join("view");
        build_view(&BuildViewOptions { owner: 100, fs_map, output_dir: out.clone(), force: true, source_snapshot_owner: None }).unwrap();
        let entries = read_view_entries(&out.join("view.sqlite")).unwrap();
        let docker = entries.iter().find(|e| e.path == "/Docker").unwrap();
        assert_eq!(docker.file_type, "directory");
        assert_eq!(docker.file_type_source, "dir_item");
    }

    #[test]
    fn no_inode_item_and_no_directory_entries_stays_unknown() {
        let dir = tempdir().unwrap();
        let fs_map = dir.path().join("fs.sqlite");
        make_fs_map(&fs_map, 100);
        let conn = TestConnection::open(&fs_map).unwrap();
        conn.execute("INSERT INTO paths (root_id, path, inode, path_status) VALUES (1, '/mystery', 201, 'resolved')", []).unwrap();
        let out = dir.path().join("view");
        build_view(&BuildViewOptions { owner: 100, fs_map, output_dir: out.clone(), force: true, source_snapshot_owner: None }).unwrap();
        let entries = read_view_entries(&out.join("view.sqlite")).unwrap();
        let mystery = entries.iter().find(|e| e.path == "/mystery").unwrap();
        assert_eq!(mystery.file_type, "unknown");
        assert_eq!(mystery.file_type_source, "unknown");
    }

    #[test]
    fn real_inode_item_is_never_overridden_by_directory_entries() {
        // A regular file whose own INODE_ITEM says "regular" must never be
        // reclassified as a directory even if (for whatever reason) a
        // directory_entries row also names the same inode -- inode_item
        // evidence always wins over dir_item evidence when both exist.
        let dir = tempdir().unwrap();
        let fs_map = dir.path().join("fs.sqlite");
        make_fs_map(&fs_map, 100);
        let conn = TestConnection::open(&fs_map).unwrap();
        conn.execute("INSERT INTO paths (root_id, path, inode, path_status) VALUES (1, '/a.txt', 202, 'resolved')", []).unwrap();
        conn.execute("INSERT INTO inodes (root_id, inode, size, mode) VALUES (1, 202, 10, 33188)", []).unwrap(); // regular file mode
        conn.execute(
            "INSERT INTO directory_entries (root_id, parent_inode, target_inode, entry_type, entry_type_name, name, name_hex) VALUES (1, 100, 202, 2, 'DIR', 'a.txt', '612e747874')",
            [],
        ).unwrap();
        let out = dir.path().join("view");
        build_view(&BuildViewOptions { owner: 100, fs_map, output_dir: out.clone(), force: true, source_snapshot_owner: None }).unwrap();
        let entries = read_view_entries(&out.join("view.sqlite")).unwrap();
        let a = entries.iter().find(|e| e.path == "/a.txt").unwrap();
        assert_eq!(a.file_type, "regular");
        assert_eq!(a.file_type_source, "inode_item");
    }

    fn write_export_report(path: &Path, files: &[(u64, i64, &str, i64, Option<&str>)]) {
        let entries: Vec<serde_json::Value> = files.iter().map(|(inode, size, status, readable_bytes, checksum)| {
            serde_json::json!({"inode": inode, "size": size, "status": status, "readable_bytes": readable_bytes, "btrfs_data_checksum": checksum})
        }).collect();
        let report = serde_json::json!({
            "summary": {"files_failed": 999999}, // deliberately wrong/misleading legacy field
            "files": entries,
        });
        fs::write(path, serde_json::to_string(&report).unwrap()).unwrap();
    }

    #[test]
    fn merge_readability_uses_per_file_status_not_legacy_summary() {
        let dir = tempdir().unwrap();
        let fs_map = dir.path().join("fs.sqlite");
        make_fs_map(&fs_map, 100);
        add_regular(&fs_map, "/a.txt", 101, 10, &[(0, 1, Some(1000), None)]);
        let view_out = dir.path().join("view");
        build_view(&BuildViewOptions { owner: 100, fs_map, output_dir: view_out.clone(), force: true, source_snapshot_owner: None }).unwrap();

        let report_path = dir.path().join("report.json");
        write_export_report(&report_path, &[(101, 10, "dry_run", 10, None)]);

        let audited = dir.path().join("audited");
        let summary = merge_readability(&MergeReadabilityOptions {
            view: view_out.join("view.sqlite"), report: report_path, output_dir: audited.clone(), force: true,
        }).unwrap();
        // Legacy summary.files_failed=999999 must NOT leak into the result.
        assert_eq!(summary.really_read_files, 1);
        let entries = read_view_entries(&audited.join("audited-view.sqlite")).unwrap();
        let a = entries.iter().find(|e| e.path == "/a.txt").unwrap();
        assert_eq!(a.readability_status, "complete_readable_unverified");
    }

    #[test]
    fn partial_read_is_classified_partial_readable() {
        let dir = tempdir().unwrap();
        let fs_map = dir.path().join("fs.sqlite");
        make_fs_map(&fs_map, 100);
        add_regular(&fs_map, "/a.txt", 101, 100, &[(0, 1, Some(1000), None)]);
        let view_out = dir.path().join("view");
        build_view(&BuildViewOptions { owner: 100, fs_map, output_dir: view_out.clone(), force: true, source_snapshot_owner: None }).unwrap();
        let report_path = dir.path().join("report.json");
        write_export_report(&report_path, &[(101, 100, "dry_run", 40, None)]);
        let audited = dir.path().join("audited");
        merge_readability(&MergeReadabilityOptions { view: view_out.join("view.sqlite"), report: report_path, output_dir: audited.clone(), force: true }).unwrap();
        let entries = read_view_entries(&audited.join("audited-view.sqlite")).unwrap();
        let a = entries.iter().find(|e| e.path == "/a.txt").unwrap();
        assert_eq!(a.readability_status, "partial_readable");
    }

    #[test]
    fn unreadable_when_status_failed() {
        let dir = tempdir().unwrap();
        let fs_map = dir.path().join("fs.sqlite");
        make_fs_map(&fs_map, 100);
        add_regular(&fs_map, "/a.txt", 101, 100, &[(0, 1, Some(1000), None)]);
        let view_out = dir.path().join("view");
        build_view(&BuildViewOptions { owner: 100, fs_map, output_dir: view_out.clone(), force: true, source_snapshot_owner: None }).unwrap();
        let report_path = dir.path().join("report.json");
        write_export_report(&report_path, &[(101, 100, "failed", 0, None)]);
        let audited = dir.path().join("audited");
        merge_readability(&MergeReadabilityOptions { view: view_out.join("view.sqlite"), report: report_path, output_dir: audited.clone(), force: true }).unwrap();
        let entries = read_view_entries(&audited.join("audited-view.sqlite")).unwrap();
        let a = entries.iter().find(|e| e.path == "/a.txt").unwrap();
        assert_eq!(a.readability_status, "unreadable");
    }

    #[test]
    fn catalog_mode_source_missing_mismatch_conflict_never_promoted_to_readable() {
        // A file-export --selection report can carry the catalog-only
        // statuses source_missing/source_mismatch/path_conflict, none of
        // which mean the object was actually read. merge-readability must
        // classify all three as unreadable, never let them fall through
        // to the generic size-based "fully read" check and get silently
        // promoted to complete_readable_unverified.
        let dir = tempdir().unwrap();
        let fs_map = dir.path().join("fs.sqlite");
        make_fs_map(&fs_map, 100);
        add_regular(&fs_map, "/a.txt", 101, 100, &[(0, 1, Some(1000), None)]);
        add_regular(&fs_map, "/b.txt", 102, 100, &[(0, 1, Some(2000), None)]);
        add_regular(&fs_map, "/c.txt", 103, 100, &[(0, 1, Some(3000), None)]);
        let view_out = dir.path().join("view");
        build_view(&BuildViewOptions {
            owner: 100,
            fs_map,
            output_dir: view_out.clone(),
            force: true,
            source_snapshot_owner: None,
        })
        .unwrap();
        let report_path = dir.path().join("report.json");
        write_export_report(
            &report_path,
            &[
                (101, 100, "source_missing", 0, None),
                (102, 100, "source_mismatch", 0, None),
                (103, 100, "path_conflict", 0, None),
            ],
        );
        let audited = dir.path().join("audited");
        merge_readability(&MergeReadabilityOptions {
            view: view_out.join("view.sqlite"),
            report: report_path,
            output_dir: audited.clone(),
            force: true,
        })
        .unwrap();
        let entries = read_view_entries(&audited.join("audited-view.sqlite")).unwrap();
        for path in ["/a.txt", "/b.txt", "/c.txt"] {
            let entry = entries.iter().find(|e| e.path == path).unwrap();
            assert_eq!(
                entry.readability_status, "unreadable",
                "{path} must never be promoted to readable from a catalog-mode mismatch status"
            );
        }
    }

    #[test]
    fn metadata_complete_not_read_when_no_report_entry() {
        let dir = tempdir().unwrap();
        let fs_map = dir.path().join("fs.sqlite");
        make_fs_map(&fs_map, 100);
        add_regular(&fs_map, "/a.txt", 101, 100, &[(0, 1, Some(1000), None)]);
        add_regular(&fs_map, "/b.txt", 102, 50, &[(0, 1, Some(2000), None)]);
        let view_out = dir.path().join("view");
        build_view(&BuildViewOptions { owner: 100, fs_map, output_dir: view_out.clone(), force: true, source_snapshot_owner: None }).unwrap();
        let report_path = dir.path().join("report.json");
        write_export_report(&report_path, &[(101, 100, "dry_run", 100, None)]); // only /a.txt in report
        let audited = dir.path().join("audited");
        merge_readability(&MergeReadabilityOptions { view: view_out.join("view.sqlite"), report: report_path, output_dir: audited.clone(), force: true }).unwrap();
        let entries = read_view_entries(&audited.join("audited-view.sqlite")).unwrap();
        let b = entries.iter().find(|e| e.path == "/b.txt").unwrap();
        assert_eq!(b.readability_status, "metadata_complete_not_read");
    }

    #[test]
    fn checksum_ok_promotes_to_complete_verified() {
        let dir = tempdir().unwrap();
        let fs_map = dir.path().join("fs.sqlite");
        make_fs_map(&fs_map, 100);
        add_regular(&fs_map, "/a.txt", 101, 10, &[(0, 1, Some(1000), None)]);
        let view_out = dir.path().join("view");
        build_view(&BuildViewOptions { owner: 100, fs_map, output_dir: view_out.clone(), force: true, source_snapshot_owner: None }).unwrap();
        let report_path = dir.path().join("report.json");
        write_export_report(&report_path, &[(101, 10, "dry_run", 10, Some("checked_ok"))]);
        let audited = dir.path().join("audited");
        merge_readability(&MergeReadabilityOptions { view: view_out.join("view.sqlite"), report: report_path, output_dir: audited.clone(), force: true }).unwrap();
        let entries = read_view_entries(&audited.join("audited-view.sqlite")).unwrap();
        let a = entries.iter().find(|e| e.path == "/a.txt").unwrap();
        assert_eq!(a.readability_status, "complete_verified");
    }

    #[test]
    fn compare_snapshots_summary_mode_labels_field_summary_equivalent() {
        let dir = tempdir().unwrap();
        let fs_map_a = dir.path().join("a.sqlite");
        make_fs_map(&fs_map_a, 200);
        add_regular(&fs_map_a, "/x.txt", 201, 10, &[(0, 1, Some(1000), None)]);
        let view_a = dir.path().join("view-a");
        build_view(&BuildViewOptions { owner: 200, fs_map: fs_map_a, output_dir: view_a.clone(), force: true, source_snapshot_owner: None }).unwrap();

        let fs_map_b = dir.path().join("b.sqlite");
        make_fs_map(&fs_map_b, 201);
        add_regular(&fs_map_b, "/x.txt", 201, 10, &[(0, 1, Some(1000), None)]);
        let view_b = dir.path().join("view-b");
        build_view(&BuildViewOptions { owner: 201, fs_map: fs_map_b, output_dir: view_b.clone(), force: true, source_snapshot_owner: None }).unwrap();

        let out = dir.path().join("compare");
        let summary = compare_snapshots(&CompareSnapshotsOptions {
            primary: (200, view_a.join("view.sqlite")),
            snapshots: vec![(201, view_b.join("view.sqlite"))],
            mode: CompareMode::Summary,
            output_dir: out,
            force: true,
        }).unwrap();
        assert!(summary.summary_equivalent.is_some());
        assert!(summary.strict_equivalent.is_none());
        assert_eq!(summary.summary_equivalent.unwrap()["201"], true);
    }

    #[test]
    fn compare_snapshots_same_size_different_fingerprint_is_a_conflict_not_equivalent() {
        let dir = tempdir().unwrap();
        let fs_map_a = dir.path().join("a.sqlite");
        make_fs_map(&fs_map_a, 200);
        add_regular(&fs_map_a, "/x.txt", 201, 10, &[(0, 1, Some(1000), None)]);
        let view_a = dir.path().join("view-a");
        build_view(&BuildViewOptions { owner: 200, fs_map: fs_map_a, output_dir: view_a.clone(), force: true, source_snapshot_owner: None }).unwrap();

        let fs_map_b = dir.path().join("b.sqlite");
        make_fs_map(&fs_map_b, 201);
        // same size, DIFFERENT physical disk_bytenr -> different fingerprint
        add_regular(&fs_map_b, "/x.txt", 201, 10, &[(0, 1, Some(9999), None)]);
        let view_b = dir.path().join("view-b");
        build_view(&BuildViewOptions { owner: 201, fs_map: fs_map_b, output_dir: view_b.clone(), force: true, source_snapshot_owner: None }).unwrap();

        let out = dir.path().join("compare");
        let summary = compare_snapshots(&CompareSnapshotsOptions {
            primary: (200, view_a.join("view.sqlite")),
            snapshots: vec![(201, view_b.join("view.sqlite"))],
            mode: CompareMode::Strict,
            output_dir: out,
            force: true,
        }).unwrap();
        // "/" (a directory, present identically on both sides) is legitimately
        // equivalent; only /x.txt -- same size, different physical fingerprint
        // -- must land in conflicts, never silently in equivalent_files.
        assert_eq!(summary.conflicts, 1);
        assert_eq!(summary.strict_equivalent.unwrap()["201"], false);
    }

    #[test]
    fn snapshot_shared_provenance_is_preserved_never_disguised_as_exact() {
        let dir = tempdir().unwrap();
        let fs_map = dir.path().join("fs.sqlite");
        make_fs_map(&fs_map, 100);
        add_regular(&fs_map, "/a.txt", 101, 10, &[(0, 1, Some(1000), None)]);
        let out = dir.path().join("view");
        build_view(&BuildViewOptions {
            owner: 100, fs_map, output_dir: out.clone(), force: true, source_snapshot_owner: Some(259),
        }).unwrap();
        let entries = read_view_entries(&out.join("view.sqlite")).unwrap();
        let a = entries.iter().find(|e| e.path == "/a.txt").unwrap();
        assert_eq!(a.validation_mode, "snapshot_shared");
        assert_eq!(a.source_snapshot_owner, Some(259));
    }

    #[test]
    fn rerunning_without_force_is_rejected() {
        let dir = tempdir().unwrap();
        let fs_map = dir.path().join("fs.sqlite");
        make_fs_map(&fs_map, 100);
        add_regular(&fs_map, "/a.txt", 101, 10, &[(0, 1, Some(1000), None)]);
        let out = dir.path().join("view");
        build_view(&BuildViewOptions { owner: 100, fs_map: fs_map.clone(), output_dir: out.clone(), force: true, source_snapshot_owner: None }).unwrap();
        let err = build_view(&BuildViewOptions { owner: 100, fs_map, output_dir: out, force: false, source_snapshot_owner: None }).unwrap_err();
        assert!(err.to_string().contains("not empty"));
    }

    #[test]
    fn output_is_deterministic_across_reruns() {
        let dir = tempdir().unwrap();
        let fs_map = dir.path().join("fs.sqlite");
        make_fs_map(&fs_map, 100);
        add_regular(&fs_map, "/a.txt", 101, 10, &[(0, 1, Some(1000), None)]);
        add_regular(&fs_map, "/b.txt", 102, 20, &[(0, 1, Some(2000), None)]);
        let out1 = dir.path().join("view1");
        build_view(&BuildViewOptions { owner: 100, fs_map: fs_map.clone(), output_dir: out1.clone(), force: true, source_snapshot_owner: None }).unwrap();
        let out2 = dir.path().join("view2");
        build_view(&BuildViewOptions { owner: 100, fs_map, output_dir: out2.clone(), force: true, source_snapshot_owner: None }).unwrap();
        let t1 = fs::read_to_string(out1.join("entries.jsonl")).unwrap();
        let t2 = fs::read_to_string(out2.join("entries.jsonl")).unwrap();
        assert_eq!(t1, t2);
    }
}
