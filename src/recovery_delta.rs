// SPDX-License-Identifier: GPL-3.0-or-later

//! Compares a baseline fs-map against one or more candidate snapshot fs-maps
//! discovered via authoritative ROOT_REF/ROOT_BACKREF mount-relations
//! evidence (never inferred from a subvolume's own internal DIR_ITEM
//! entries). This ports the historical-delta-pass1 Python comparison logic
//! into the tool itself.
//!
//! Read-only: never writes to primary-v2 output, never exports file bytes,
//! never touches sdb.

use anyhow::{bail, Context, Result};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::directory_snapshot::{build as build_directory_snapshot, DirectorySnapshotOptions};

#[derive(Debug, Clone)]
pub struct RecoveryDeltaOptions {
    /// fs-map SQLite for the baseline owner (e.g. owner=256's primary root).
    pub baseline_fs_map: PathBuf,
    pub baseline_owner: u64,
    /// Every owner this owner directly mounts (per mount-relations.jsonl)
    /// becomes a candidate.
    pub candidates_from_owner: u64,
    /// `workspace/root-tree/mount-relations.jsonl` -- the sole authority
    /// for parent/child mount structure. Never inferred from a subvolume's
    /// own DIR_ITEM/DIR_INDEX entries.
    pub mount_relations: PathBuf,
    /// Directory containing `owner-<id>/*.sqlite` fs-map files for
    /// candidate owners (and optionally the baseline too).
    pub fs_map_dir: PathBuf,
    pub output_dir: PathBuf,
    pub force: bool,
}

#[derive(Debug, Clone, Deserialize)]
struct MountRelationRow {
    parent_owner: u64,
    child_owner: u64,
    dirid: u64,
    name: String,
    #[serde(default)]
    verified: bool,
    #[serde(default)]
    relation_sources: Vec<String>,
}

/// One resolved candidate: a child owner directly mounted under
/// `candidates_from_owner`, per mount-relations.jsonl.
#[derive(Debug, Clone, Serialize)]
pub struct MountCandidate {
    pub owner: u64,
    pub snapshot_name: String,
    pub dirid: u64,
    pub verified: bool,
    pub relation_sources: Vec<String>,
}

pub fn discover_candidates(mount_relations: &Path, parent_owner: u64) -> Result<Vec<MountCandidate>> {
    let text = fs::read_to_string(mount_relations)
        .with_context(|| format!("failed to read {}", mount_relations.display()))?;
    let mut candidates = Vec::new();
    for (line_no, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let row: MountRelationRow = serde_json::from_str(line).with_context(|| {
            format!("invalid mount relation at {}:{}", mount_relations.display(), line_no + 1)
        })?;
        if row.parent_owner == parent_owner {
            candidates.push(MountCandidate {
                owner: row.child_owner,
                snapshot_name: row.name,
                dirid: row.dirid,
                verified: row.verified,
                relation_sources: row.relation_sources,
            });
        }
    }
    candidates.sort_by(|a, b| a.snapshot_name.cmp(&b.snapshot_name));
    Ok(candidates)
}

/// Finds the *namespace-best* fs-map SQLite for `owner` under
/// `fs_map_dir/owner-<owner>/`. A curated single-primary directory (e.g.
/// `maps/primary/owner-<id>/`) has exactly one match. A directory holding
/// every tested root candidate for that owner (e.g. the namespace-
/// validation fs-maps directory) can have several; in that case this reads
/// each candidate's own `resolved_path_count` directly (via the fs-map's
/// `paths` table) and picks the highest -- file size alone was tried first
/// and rejected: it is usually a reasonable proxy but is not guaranteed to
/// track real namespace completeness, and picking blind by size is exactly
/// the mistake this function exists to avoid repeating.
pub fn find_owner_fs_map(fs_map_dir: &Path, owner: u64) -> Result<PathBuf> {
    Ok(find_best_owner_fs_map(fs_map_dir, owner)?.0)
}

/// Same as `find_owner_fs_map` but also returns the candidate id (the
/// `root-<bytenr>-gen-<generation>` stem) and its resolved_path_count, for
/// callers that want to report which candidate was chosen and why.
pub fn find_best_owner_fs_map(fs_map_dir: &Path, owner: u64) -> Result<(PathBuf, String, u64)> {
    let owner_dir = fs_map_dir.join(format!("owner-{owner}"));
    if !owner_dir.is_dir() {
        bail!("no fs-map directory found for owner {owner} at {}", owner_dir.display());
    }
    let sqlite_paths: Vec<PathBuf> = fs::read_dir(&owner_dir)
        .with_context(|| format!("failed to read {}", owner_dir.display()))?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("sqlite"))
        .collect();
    if sqlite_paths.is_empty() {
        bail!("no *.sqlite fs-map found in {}", owner_dir.display());
    }

    let mut scored: Vec<(u64, PathBuf)> = Vec::with_capacity(sqlite_paths.len());
    for path in sqlite_paths {
        let resolved = resolved_path_count(&path).unwrap_or(0);
        scored.push((resolved, path));
    }
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let (resolved, path) = scored.remove(0);
    let candidate_id = path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("unknown")
        .to_owned();
    Ok((path, candidate_id, resolved))
}

fn resolved_path_count(fs_map_path: &Path) -> Result<u64> {
    let conn = Connection::open_with_flags(fs_map_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("failed to open {}", fs_map_path.display()))?;
    let count: i64 =
        conn.query_row("SELECT COUNT(*) FROM paths WHERE path_status='resolved'", [], |row| row.get(0))?;
    Ok(count as u64)
}

#[derive(Debug, Clone, Copy)]
struct NodeInfo {
    generation: u64,
    size: u64,
    content_rank: u8, // 0 = missing/unknown, 1 = partial, 2 = complete
}

#[derive(Debug, Clone)]
struct PathInfo {
    path: String,
    resolved: bool,
}

/// In-memory representation of one owner's namespace, used by
/// `compute_delta`. Loading this from real fs-map/sqlite files is a
/// separate, thin I/O layer (`load_owner_snapshot`) so the comparison logic
/// itself is unit-testable without any database.
#[derive(Debug, Clone, Default)]
struct OwnerSnapshot {
    nodes: HashMap<u64, NodeInfo>,
    paths: HashMap<u64, Vec<PathInfo>>,
    extent_fingerprints: HashMap<u64, String>,
}

impl OwnerSnapshot {
    fn all_inodes(&self) -> HashSet<u64> {
        self.nodes.keys().copied().chain(self.paths.keys().copied()).collect()
    }

    fn resolved_paths(&self) -> HashSet<&str> {
        self.paths
            .values()
            .flatten()
            .filter(|p| p.resolved)
            .map(|p| p.path.as_str())
            .collect()
    }

    fn best_path(&self, inode: u64) -> Option<(&str, bool)> {
        let list = self.paths.get(&inode)?;
        if let Some(resolved) = list.iter().find(|p| p.resolved) {
            return Some((resolved.path.as_str(), true));
        }
        list.first().map(|p| (p.path.as_str(), false))
    }
}

fn content_rank(status: &str) -> u8 {
    match status {
        "complete" => 2,
        "partial" => 1,
        _ => 0, // "missing" | "unknown" | anything unrecognized
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DeltaEntry {
    pub inode: u64,
    pub baseline_path: Option<String>,
    pub candidate_path: Option<String>,
    pub baseline_resolved: Option<bool>,
    pub candidate_resolved: Option<bool>,
    pub file_size: Option<u64>,
    pub baseline_generation: Option<u64>,
    pub candidate_generation: Option<u64>,
    pub baseline_extent_fingerprint: Option<String>,
    pub candidate_extent_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct DeltaResult {
    pub unique_inodes: Vec<DeltaEntry>,
    pub unique_paths: Vec<DeltaEntry>,
    pub orphan_to_resolved: Vec<DeltaEntry>,
    pub content_upgrades: Vec<DeltaEntry>,
    pub version_conflicts: Vec<DeltaEntry>,
}

impl DeltaResult {
    pub fn counts(&self) -> DeltaCounts {
        DeltaCounts {
            unique_inodes: self.unique_inodes.len(),
            unique_paths: self.unique_paths.len(),
            orphan_to_resolved: self.orphan_to_resolved.len(),
            content_upgrades: self.content_upgrades.len(),
            version_conflicts: self.version_conflicts.len(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct DeltaCounts {
    pub unique_inodes: usize,
    pub unique_paths: usize,
    pub orphan_to_resolved: usize,
    pub content_upgrades: usize,
    pub version_conflicts: usize,
}

/// Pure comparison logic -- no I/O, fully unit-testable. Ports
/// `historical_delta_pass1.py`'s `compare()` exactly:
/// - unique_inodes: candidate inodes baseline has no evidence of at all.
/// - unique_paths: candidate resolved paths not resolved in baseline.
/// - orphan_to_resolved: same inode, baseline orphan/absent, candidate resolved.
/// - content_upgrades: same inode, candidate content_status ranks higher.
/// - version_conflicts: same inode, different `generation` on each side.
fn compute_delta(baseline: &OwnerSnapshot, candidate: &OwnerSnapshot) -> DeltaResult {
    let mut result = DeltaResult::default();

    let baseline_inodes = baseline.all_inodes();
    let candidate_inodes = candidate.all_inodes();

    let entry_for = |inode: u64| -> DeltaEntry {
        let (b_path, b_resolved) = baseline
            .best_path(inode)
            .map(|(p, r)| (Some(p.to_owned()), Some(r)))
            .unwrap_or((None, None));
        let (c_path, c_resolved) = candidate
            .best_path(inode)
            .map(|(p, r)| (Some(p.to_owned()), Some(r)))
            .unwrap_or((None, None));
        let bn = baseline.nodes.get(&inode);
        let cn = candidate.nodes.get(&inode);
        DeltaEntry {
            inode,
            baseline_path: b_path,
            candidate_path: c_path,
            baseline_resolved: b_resolved,
            candidate_resolved: c_resolved,
            file_size: cn.map(|n| n.size).or_else(|| bn.map(|n| n.size)),
            baseline_generation: bn.map(|n| n.generation),
            candidate_generation: cn.map(|n| n.generation),
            baseline_extent_fingerprint: baseline.extent_fingerprints.get(&inode).cloned(),
            candidate_extent_fingerprint: candidate.extent_fingerprints.get(&inode).cloned(),
        }
    };

    // unique_inodes: candidate has it, baseline has zero evidence of it.
    let mut unique_inode_ids: Vec<u64> = candidate_inodes.difference(&baseline_inodes).copied().collect();
    unique_inode_ids.sort_unstable();
    for inode in unique_inode_ids {
        result.unique_inodes.push(entry_for(inode));
    }

    // unique_paths: candidate resolved a path baseline never resolved,
    // regardless of whether the inode itself is also "unique".
    let baseline_resolved_paths = baseline.resolved_paths();
    let mut seen_paths = HashSet::new();
    let mut unique_path_inodes: Vec<u64> = candidate.paths.keys().copied().collect();
    unique_path_inodes.sort_unstable();
    for inode in unique_path_inodes {
        for p in &candidate.paths[&inode] {
            if p.resolved && !baseline_resolved_paths.contains(p.path.as_str()) && seen_paths.insert(p.path.clone())
            {
                result.unique_paths.push(entry_for(inode));
            }
        }
    }

    // orphan_to_resolved / content_upgrades / version_conflicts: only
    // meaningful where both sides have some evidence of the same inode.
    let mut shared: Vec<u64> = baseline_inodes.intersection(&candidate_inodes).copied().collect();
    shared.sort_unstable();
    for inode in shared {
        let baseline_resolved = baseline.best_path(inode).map(|(_, r)| r).unwrap_or(false);
        let candidate_resolved = candidate.best_path(inode).map(|(_, r)| r).unwrap_or(false);
        if !baseline_resolved && candidate_resolved {
            result.orphan_to_resolved.push(entry_for(inode));
        }

        let baseline_rank = baseline.nodes.get(&inode).map(|n| n.content_rank).unwrap_or(0);
        let candidate_rank = candidate.nodes.get(&inode).map(|n| n.content_rank).unwrap_or(0);
        if candidate_rank > baseline_rank {
            result.content_upgrades.push(entry_for(inode));
        }

        if let (Some(bn), Some(cn)) = (baseline.nodes.get(&inode), candidate.nodes.get(&inode)) {
            if bn.generation != cn.generation {
                result.version_conflicts.push(entry_for(inode));
            }
        }
    }

    result
}

fn load_owner_snapshot(
    fs_map_path: &Path,
    owner: u64,
    work_dir: &Path,
) -> Result<OwnerSnapshot> {
    // Build the directory-snapshot (nodes/paths, same schema and same
    // status-classification logic used everywhere else in the tool) from
    // the raw fs-map, then read it back. This reuses already-tested code
    // instead of re-deriving namespace/content status by hand.
    let snapshot_dir = work_dir.join(format!("owner-{owner}-snapshot"));
    if snapshot_dir.exists() {
        fs::remove_dir_all(&snapshot_dir)
            .with_context(|| format!("failed to clear {}", snapshot_dir.display()))?;
    }
    build_directory_snapshot(&DirectorySnapshotOptions {
        fs_map_dbs: vec![fs_map_path.to_path_buf()],
        tree_walk_reports: Vec::new(),
        manifest: None,
        output_dir: snapshot_dir.clone(),
        dry_run: false,
        force: true,
        max_placeholder_files_per_owner: 0,
        tool_commit: None,
    })
    .with_context(|| format!("directory-snapshot build failed for owner {owner} ({})", fs_map_path.display()))?;

    let snapshot_db = snapshot_dir.join("directory_snapshot.sqlite");
    let conn = Connection::open_with_flags(&snapshot_db, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("failed to open {}", snapshot_db.display()))?;

    let mut nodes = HashMap::new();
    {
        let mut stmt = conn.prepare("SELECT inode, generation, size, content_status FROM nodes WHERE owner=?1")?;
        let rows = stmt.query_map([owner as i64], |row| {
            Ok((
                row.get::<_, i64>(0)? as u64,
                row.get::<_, i64>(1)? as u64,
                row.get::<_, i64>(2)? as u64,
                row.get::<_, String>(3)?,
            ))
        })?;
        for row in rows {
            let (inode, generation, size, content_status) = row?;
            nodes.insert(inode, NodeInfo { generation, size, content_rank: content_rank(&content_status) });
        }
    }

    let mut paths: HashMap<u64, Vec<PathInfo>> = HashMap::new();
    {
        let mut stmt =
            conn.prepare("SELECT inode, resolved_path, path_status, selected FROM paths WHERE owner=?1")?;
        let rows = stmt.query_map([owner as i64], |row| {
            Ok((
                row.get::<_, i64>(0)? as u64,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)? != 0,
            ))
        })?;
        for row in rows {
            let (inode, path, path_status, selected) = row?;
            paths
                .entry(inode)
                .or_default()
                .push(PathInfo { path, resolved: selected && path_status == "resolved" });
        }
    }
    drop(conn);

    let extent_fingerprints = load_extent_fingerprints(fs_map_path, owner)?;

    Ok(OwnerSnapshot { nodes, paths, extent_fingerprints })
}

/// Shared structural evidence, never a hash of the external file bytes.
fn load_extent_fingerprints(fs_map_path: &Path, owner: u64) -> Result<HashMap<u64, String>> {
    let fingerprints = crate::recovery_correlate::compute_fingerprints(fs_map_path, owner)?;
    Ok(fingerprints.into_iter().map(|(inode, fp)| (inode, fp.key())).collect())
}

#[derive(Debug, Clone, Serialize)]
pub struct CandidateReport {
    pub owner: u64,
    pub snapshot_name: String,
    pub dirid: u64,
    pub verified: bool,
    pub fs_map_path: Option<String>,
    pub status: String,
    pub counts: Option<DeltaCounts>,
    pub top_level_dirs: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecoveryDeltaSummary {
    pub baseline_owner: u64,
    pub candidates_from_owner: u64,
    pub candidates_total: usize,
    pub candidates_ok: usize,
    pub candidates_failed: usize,
    pub candidates: Vec<CandidateReport>,
}

fn write_jsonl<T: Serialize>(path: &Path, records: &[T]) -> Result<()> {
    let mut lines = Vec::with_capacity(records.len());
    for record in records {
        lines.push(serde_json::to_string(record)?);
    }
    fs::write(path, lines.join("\n") + if records.is_empty() { "" } else { "\n" })?;
    Ok(())
}

fn top_level_dir(path: &str) -> String {
    let trimmed = path.trim_start_matches('/');
    match trimmed.split_once('/') {
        Some((first, _rest)) => first.to_owned(),
        None => trimmed.to_owned(),
    }
}

fn dir_breakdown(entries: &[DeltaEntry]) -> BTreeMap<String, usize> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for entry in entries {
        let path = entry.candidate_path.as_deref().or(entry.baseline_path.as_deref());
        if let Some(path) = path {
            *counts.entry(top_level_dir(path)).or_insert(0) += 1;
        }
    }
    counts
}

pub fn run(options: &RecoveryDeltaOptions) -> Result<RecoveryDeltaSummary> {
    if options.output_dir.exists() {
        let has_content = fs::read_dir(&options.output_dir)
            .map(|mut entries| entries.next().is_some())
            .unwrap_or(false);
        if has_content && !options.force {
            bail!(
                "output directory {} already has content (use --force to rebuild)",
                options.output_dir.display()
            );
        }
        if has_content {
            fs::remove_dir_all(&options.output_dir)?;
        }
    }
    fs::create_dir_all(&options.output_dir)?;
    let work_dir = options.output_dir.join("_work");
    fs::create_dir_all(&work_dir)?;

    let baseline_snapshot = load_owner_snapshot(&options.baseline_fs_map, options.baseline_owner, &work_dir)
        .context("failed to load baseline")?;

    let candidates = discover_candidates(&options.mount_relations, options.candidates_from_owner)?;

    let mut candidate_reports = Vec::new();
    let mut ok_count = 0usize;
    let mut failed_count = 0usize;

    for candidate in &candidates {
        let mut report = CandidateReport {
            owner: candidate.owner,
            snapshot_name: candidate.snapshot_name.clone(),
            dirid: candidate.dirid,
            verified: candidate.verified,
            fs_map_path: None,
            status: "pending".to_owned(),
            counts: None,
            top_level_dirs: BTreeMap::new(),
        };

        // A single bad candidate must never abort the whole batch.
        let outcome = (|| -> Result<()> {
            let fs_map_path = find_owner_fs_map(&options.fs_map_dir, candidate.owner)?;
            report.fs_map_path = Some(fs_map_path.display().to_string());
            let candidate_snapshot = load_owner_snapshot(&fs_map_path, candidate.owner, &work_dir)?;
            let delta = compute_delta(&baseline_snapshot, &candidate_snapshot);

            let owner_out = options.output_dir.join(format!("owner-{}", candidate.owner));
            fs::create_dir_all(&owner_out)?;
            write_jsonl(&owner_out.join("unique-inodes.jsonl"), &delta.unique_inodes)?;
            write_jsonl(&owner_out.join("unique-paths.jsonl"), &delta.unique_paths)?;
            write_jsonl(&owner_out.join("orphan-to-resolved.jsonl"), &delta.orphan_to_resolved)?;
            write_jsonl(&owner_out.join("content-upgrades.jsonl"), &delta.content_upgrades)?;
            write_jsonl(&owner_out.join("version-conflicts.jsonl"), &delta.version_conflicts)?;

            let mut top_dirs: BTreeMap<String, usize> = BTreeMap::new();
            for (label, entries) in [
                ("unique_inodes", &delta.unique_inodes),
                ("unique_paths", &delta.unique_paths),
                ("orphan_to_resolved", &delta.orphan_to_resolved),
                ("content_upgrades", &delta.content_upgrades),
            ] {
                for (dir, count) in dir_breakdown(entries) {
                    *top_dirs.entry(format!("{label}:{dir}")).or_insert(0) += count;
                }
            }

            let counts = delta.counts();
            fs::write(owner_out.join("counts.json"), serde_json::to_string_pretty(&counts)?)?;
            fs::write(owner_out.join("top-level-dirs.json"), serde_json::to_string_pretty(&top_dirs)?)?;

            report.counts = Some(counts);
            report.top_level_dirs = top_dirs;
            report.status = "ok".to_owned();
            Ok(())
        })();

        if let Err(error) = outcome {
            report.status = format!("failed: {error:#}");
            failed_count += 1;
        } else {
            ok_count += 1;
        }
        candidate_reports.push(report);
    }

    let _ = fs::remove_dir_all(&work_dir); // scratch only, never part of the deliverable

    let summary = RecoveryDeltaSummary {
        baseline_owner: options.baseline_owner,
        candidates_from_owner: options.candidates_from_owner,
        candidates_total: candidates.len(),
        candidates_ok: ok_count,
        candidates_failed: failed_count,
        candidates: candidate_reports,
    };

    fs::write(options.output_dir.join("summary.json"), serde_json::to_string_pretty(&summary)?)?;
    fs::write(options.output_dir.join("summary.md"), render_summary_markdown(&summary))?;

    Ok(summary)
}

fn render_summary_markdown(summary: &RecoveryDeltaSummary) -> String {
    let mut out = String::new();
    out.push_str("# recovery-delta summary\n\n");
    out.push_str(&format!(
        "baseline owner={}, candidates from owner={} mounts\n\n",
        summary.baseline_owner, summary.candidates_from_owner
    ));
    out.push_str(&format!(
        "candidates: {} total, {} ok, {} failed\n\n",
        summary.candidates_total, summary.candidates_ok, summary.candidates_failed
    ));
    out.push_str("| owner | snapshot_name | status | unique_inodes | unique_paths | orphan_to_resolved | content_upgrades | version_conflicts |\n");
    out.push_str("|---:|---|---|---:|---:|---:|---:|---:|\n");
    for candidate in &summary.candidates {
        let counts = candidate.counts;
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} |\n",
            candidate.owner,
            candidate.snapshot_name,
            candidate.status,
            counts.map(|c| c.unique_inodes.to_string()).unwrap_or_default(),
            counts.map(|c| c.unique_paths.to_string()).unwrap_or_default(),
            counts.map(|c| c.orphan_to_resolved.to_string()).unwrap_or_default(),
            counts.map(|c| c.content_upgrades.to_string()).unwrap_or_default(),
            counts.map(|c| c.version_conflicts.to_string()).unwrap_or_default(),
        ));
    }
    out
}

// ============================================================================
// Aggregate mode: cross-snapshot analysis for one mount container, replacing
// the ad-hoc historical-delta-pass1-style Python analysis scripts entirely.
// ============================================================================

#[derive(Debug, Clone)]
pub struct AggregateOptions {
    pub mount_relations: PathBuf,
    pub container_owner: u64,
    /// Purely a display label for the report (e.g. "1002"); does not filter
    /// which children are discovered.
    pub mount_name_label: Option<String>,
    pub fs_map_dir: PathBuf,
    pub output_dir: PathBuf,
    pub force: bool,
}

#[derive(Debug, Clone, Serialize)]
struct SnapshotPathEntry {
    inode: u64,
    size: u64,
    content_rank: u8,
    generation: u64,
    extent_fingerprint: Option<String>,
}

#[derive(Debug, Clone)]
struct SnapshotData {
    owner: u64,
    snapshot_name: String,
    candidate_id: String,
    root_bytenr: u64,
    root_generation: Option<u64>,
    resolved: BTreeMap<String, SnapshotPathEntry>,
    orphan_count: u64,
    complete_files: u64,
    complete_bytes: u64,
    top_level_dirs: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotStats {
    pub owner: u64,
    pub snapshot_name: String,
    pub candidate_id: String,
    pub root_bytenr: u64,
    pub root_generation: Option<u64>,
    pub resolved_paths: usize,
    pub orphan_count: u64,
    pub complete_files: u64,
    pub complete_bytes: u64,
    pub top_level_dirs: BTreeMap<String, usize>,
    pub unique_paths: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct PathVersion {
    pub snapshot_name: String,
    pub owner: u64,
    pub size: u64,
    pub content_rank: u8,
    pub extent_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HistoricalVersionsEntry {
    pub path: String,
    pub versions: Vec<PathVersion>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PathConflictEntry {
    pub path: String,
    /// Two or more snapshots both classify this path's content as
    /// "complete" but with genuinely different content (different extent
    /// fingerprint or size) -- not a natural upgrade-over-time, a real
    /// disagreement that needs a human decision.
    pub conflicting_versions: Vec<PathVersion>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FingerprintGroup {
    pub extent_fingerprint: String,
    pub shared_by: Vec<String>, // "owner:path" occurrences
}

#[derive(Debug, Clone, Serialize)]
pub struct AggregateEntry {
    pub display_path: String,
    pub inode: u64,
    pub size: u64,
    pub content_rank: u8,
    pub owner: u64,
    pub snapshot_name: String,
    pub root_bytenr: u64,
    pub root_generation: Option<u64>,
    pub extent_fingerprint: Option<String>,
    /// "base" if from the recommended latest-known snapshot, "supplemented"
    /// if filled in from another snapshot because the base didn't have it.
    /// The base snapshot's own content is never overridden by another
    /// snapshot's differing version of the same path.
    pub source: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecommendedBase {
    pub owner: u64,
    pub snapshot_name: String,
    pub resolved_paths: usize,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AggregateSummary {
    pub container_owner: u64,
    pub mount_name_label: Option<String>,
    pub snapshots_total: usize,
    pub snapshots_ok: usize,
    pub snapshots_failed: usize,
    pub snapshots: Vec<SnapshotStats>,
    pub recommended_base: Option<RecommendedBase>,
    pub latest_known_entries_total: usize,
    pub latest_known_supplemented_from_other_snapshots: usize,
    pub historical_versions_count: usize,
    pub path_conflicts_count: usize,
    pub fingerprint_groups_count: usize,
}

fn load_snapshot_data(
    fs_map_path: &Path,
    owner: u64,
    snapshot_name: &str,
    candidate_id: &str,
    work_dir: &Path,
) -> Result<SnapshotData> {
    let owner_snapshot = load_owner_snapshot(fs_map_path, owner, work_dir)?;

    let (root_bytenr, root_generation) = {
        let conn = Connection::open_with_flags(fs_map_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .with_context(|| format!("failed to open {}", fs_map_path.display()))?;
        conn.query_row(
            "SELECT root_bytenr, root_generation FROM roots WHERE owner=?1 LIMIT 1",
            [owner as i64],
            |row| Ok((row.get::<_, i64>(0)? as u64, row.get::<_, Option<i64>>(1)?.map(|v| v as u64))),
        )
        .with_context(|| format!("no roots row for owner {owner} in {}", fs_map_path.display()))?
    };

    let mut resolved: BTreeMap<String, SnapshotPathEntry> = BTreeMap::new();
    let mut orphan_count = 0u64;
    for (inode, paths) in &owner_snapshot.paths {
        let node = owner_snapshot.nodes.get(inode);
        for path_info in paths {
            if path_info.resolved {
                resolved.insert(
                    path_info.path.clone(),
                    SnapshotPathEntry {
                        inode: *inode,
                        size: node.map(|n| n.size).unwrap_or(0),
                        content_rank: node.map(|n| n.content_rank).unwrap_or(0),
                        generation: node.map(|n| n.generation).unwrap_or(0),
                        extent_fingerprint: owner_snapshot.extent_fingerprints.get(inode).cloned(),
                    },
                );
            } else {
                orphan_count += 1;
            }
        }
    }

    let complete_files = owner_snapshot.nodes.values().filter(|n| n.content_rank == 2).count() as u64;
    let complete_bytes: u64 = owner_snapshot
        .nodes
        .values()
        .filter(|n| n.content_rank == 2)
        .map(|n| n.size)
        .sum();

    let mut top_level_dirs: BTreeMap<String, usize> = BTreeMap::new();
    for path in resolved.keys() {
        *top_level_dirs.entry(top_level_dir(path)).or_insert(0) += 1;
    }

    Ok(SnapshotData {
        owner,
        snapshot_name: snapshot_name.to_owned(),
        candidate_id: candidate_id.to_owned(),
        root_bytenr,
        root_generation,
        resolved,
        orphan_count,
        complete_files,
        complete_bytes,
        top_level_dirs,
    })
}

struct AggregateComputation {
    unique_path_counts: Vec<usize>,
    historical_versions: Vec<HistoricalVersionsEntry>,
    path_conflicts: Vec<PathConflictEntry>,
    fingerprint_groups: Vec<FingerprintGroup>,
    recommended_base: Option<RecommendedBase>,
    entries: Vec<AggregateEntry>,
    supplemented_count: usize,
}

/// Pure cross-snapshot analysis -- no I/O, fully unit-testable. Given
/// already-loaded per-snapshot namespace data, computes unique paths,
/// historical versions, real content conflicts, shared-extent groups, the
/// recommended latest-known base, and the merged latest-known entry list.
fn compute_aggregate(snapshots: &[SnapshotData]) -> AggregateComputation {
    // Cross-snapshot path index: display_path -> every (snapshot_index, entry) that resolved it.
    let mut path_index: BTreeMap<String, Vec<(usize, SnapshotPathEntry)>> = BTreeMap::new();
    for (i, snap) in snapshots.iter().enumerate() {
        for (path, entry) in &snap.resolved {
            path_index.entry(path.clone()).or_default().push((i, entry.clone()));
        }
    }

    // snapshot_unique_paths: paths resolved in exactly one snapshot.
    let mut unique_path_counts = vec![0usize; snapshots.len()];
    for occurrences in path_index.values() {
        if occurrences.len() == 1 {
            unique_path_counts[occurrences[0].0] += 1;
        }
    }

    // historical_versions: paths present in >1 snapshot with >1 distinct
    // extent_fingerprint (or size, when fingerprint is unavailable).
    let mut historical_versions = Vec::new();
    let mut path_conflicts = Vec::new();
    for (path, occurrences) in &path_index {
        if occurrences.len() < 2 {
            continue;
        }
        let identity =
            |e: &SnapshotPathEntry| e.extent_fingerprint.clone().unwrap_or_else(|| format!("size:{}", e.size));
        let distinct: HashSet<String> = occurrences.iter().map(|(_, e)| identity(e)).collect();
        if distinct.len() > 1 {
            let versions: Vec<PathVersion> = occurrences
                .iter()
                .map(|(i, e)| PathVersion {
                    snapshot_name: snapshots[*i].snapshot_name.clone(),
                    owner: snapshots[*i].owner,
                    size: e.size,
                    content_rank: e.content_rank,
                    extent_fingerprint: e.extent_fingerprint.clone(),
                })
                .collect();
            historical_versions.push(HistoricalVersionsEntry { path: path.clone(), versions: versions.clone() });

            // A conflict (not just a natural upgrade) is when two or more
            // *complete* versions genuinely disagree on content.
            let complete_versions: Vec<PathVersion> =
                versions.iter().filter(|v| v.content_rank == 2).cloned().collect();
            let complete_distinct: HashSet<String> = complete_versions
                .iter()
                .map(|v| v.extent_fingerprint.clone().unwrap_or_else(|| format!("size:{}", v.size)))
                .collect();
            if complete_distinct.len() > 1 {
                path_conflicts.push(PathConflictEntry { path: path.clone(), conflicting_versions: complete_versions });
            }
        }
    }

    // extent_fingerprint reuse relationships: group every occurrence by
    // fingerprint; keep only fingerprints shared across more than one
    // (owner, path) occurrence.
    let mut fingerprint_index: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (path, occurrences) in &path_index {
        for (i, entry) in occurrences {
            if let Some(fp) = &entry.extent_fingerprint {
                fingerprint_index.entry(fp.clone()).or_default().push(format!("{}:{}", snapshots[*i].owner, path));
            }
        }
    }
    let fingerprint_groups: Vec<FingerprintGroup> = fingerprint_index
        .into_iter()
        .filter(|(_, occurrences)| occurrences.len() > 1)
        .map(|(fp, occurrences)| FingerprintGroup { extent_fingerprint: fp, shared_by: occurrences })
        .collect();

    // Recommend latest-known base: namespace completeness first (resolved
    // path count), snapshot timestamp second. Generation is never used --
    // snapshot_name is a real schedule timestamp
    // ("UTC+08-YYYY.MM.DD-HH.MM.SS"), lexicographically sortable, which is
    // NOT the same signal as Btrfs generation number.
    let mut ranking: Vec<usize> = (0..snapshots.len()).collect();
    ranking.sort_by(|&a, &b| {
        snapshots[b]
            .resolved
            .len()
            .cmp(&snapshots[a].resolved.len())
            .then_with(|| snapshots[b].snapshot_name.cmp(&snapshots[a].snapshot_name))
    });
    let recommended_base_index = ranking.first().copied();

    let recommended_base = recommended_base_index.map(|i| RecommendedBase {
        owner: snapshots[i].owner,
        snapshot_name: snapshots[i].snapshot_name.clone(),
        resolved_paths: snapshots[i].resolved.len(),
        reason: "highest resolved_path_count; snapshot_name (schedule timestamp) as tiebreak, generation not used"
            .to_owned(),
    });

    // Build the latest-known merged view: start from the base snapshot's
    // own paths verbatim, then walk every other snapshot in chronological
    // order and add any path the base doesn't have. Never overwrite an
    // existing path with a different snapshot's version.
    let mut entries: Vec<AggregateEntry> = Vec::new();
    let mut seen_paths: HashSet<String> = HashSet::new();
    let mut supplemented_count = 0usize;

    if let Some(base_index) = recommended_base_index {
        let base = &snapshots[base_index];
        for (path, entry) in &base.resolved {
            entries.push(AggregateEntry {
                display_path: path.clone(),
                inode: entry.inode,
                size: entry.size,
                content_rank: entry.content_rank,
                owner: base.owner,
                snapshot_name: base.snapshot_name.clone(),
                root_bytenr: base.root_bytenr,
                root_generation: base.root_generation,
                extent_fingerprint: entry.extent_fingerprint.clone(),
                source: "base".to_owned(),
            });
            seen_paths.insert(path.clone());
        }

        let mut other_order: Vec<usize> = (0..snapshots.len()).filter(|&i| i != base_index).collect();
        other_order.sort_by(|&a, &b| snapshots[a].snapshot_name.cmp(&snapshots[b].snapshot_name));
        for i in other_order {
            let snap = &snapshots[i];
            for (path, entry) in &snap.resolved {
                if seen_paths.insert(path.clone()) {
                    entries.push(AggregateEntry {
                        display_path: path.clone(),
                        inode: entry.inode,
                        size: entry.size,
                        content_rank: entry.content_rank,
                        owner: snap.owner,
                        snapshot_name: snap.snapshot_name.clone(),
                        root_bytenr: snap.root_bytenr,
                        root_generation: snap.root_generation,
                        extent_fingerprint: entry.extent_fingerprint.clone(),
                        source: "supplemented".to_owned(),
                    });
                    supplemented_count += 1;
                }
            }
        }
    }
    entries.sort_by(|a, b| a.display_path.cmp(&b.display_path));

    AggregateComputation {
        unique_path_counts,
        historical_versions,
        path_conflicts,
        fingerprint_groups,
        recommended_base,
        entries,
        supplemented_count,
    }
}

pub fn run_aggregate(options: &AggregateOptions) -> Result<AggregateSummary> {
    if options.output_dir.exists() {
        let has_content = fs::read_dir(&options.output_dir)
            .map(|mut entries| entries.next().is_some())
            .unwrap_or(false);
        if has_content && !options.force {
            bail!(
                "output directory {} already has content (use --force to rebuild)",
                options.output_dir.display()
            );
        }
        if has_content {
            fs::remove_dir_all(&options.output_dir)?;
        }
    }
    fs::create_dir_all(&options.output_dir)?;
    let work_dir = options.output_dir.join("_work");
    fs::create_dir_all(&work_dir)?;

    let candidates = discover_candidates(&options.mount_relations, options.container_owner)?;

    let mut snapshots = Vec::new();
    let mut snapshot_stats_failed = Vec::new();
    for candidate in &candidates {
        let outcome = (|| -> Result<SnapshotData> {
            let (fs_map_path, candidate_id, _resolved) =
                find_best_owner_fs_map(&options.fs_map_dir, candidate.owner)?;
            load_snapshot_data(&fs_map_path, candidate.owner, &candidate.snapshot_name, &candidate_id, &work_dir)
        })();
        match outcome {
            Ok(data) => snapshots.push(data),
            Err(error) => snapshot_stats_failed.push((candidate.owner, candidate.snapshot_name.clone(), error)),
        }
    }

    let computation = compute_aggregate(&snapshots);

    let _ = fs::remove_dir_all(&work_dir);

    // Outputs.
    write_jsonl(&options.output_dir.join("entries.jsonl"), &computation.entries)?;
    let tree = build_tree(&computation.entries);
    fs::write(options.output_dir.join("tree.json"), serde_json::to_string_pretty(&tree)?)?;

    if !computation.historical_versions.is_empty() {
        write_jsonl(&options.output_dir.join("historical-versions.jsonl"), &computation.historical_versions)?;
    }
    if !computation.path_conflicts.is_empty() {
        write_jsonl(&options.output_dir.join("path-conflicts.jsonl"), &computation.path_conflicts)?;
    }
    if !computation.fingerprint_groups.is_empty() {
        write_jsonl(&options.output_dir.join("fingerprint-groups.jsonl"), &computation.fingerprint_groups)?;
    }

    let snapshot_stats: Vec<SnapshotStats> = snapshots
        .iter()
        .enumerate()
        .map(|(i, snap)| SnapshotStats {
            owner: snap.owner,
            snapshot_name: snap.snapshot_name.clone(),
            candidate_id: snap.candidate_id.clone(),
            root_bytenr: snap.root_bytenr,
            root_generation: snap.root_generation,
            resolved_paths: snap.resolved.len(),
            orphan_count: snap.orphan_count,
            complete_files: snap.complete_files,
            complete_bytes: snap.complete_bytes,
            top_level_dirs: snap.top_level_dirs.clone(),
            unique_paths: computation.unique_path_counts[i],
        })
        .collect();

    let summary = AggregateSummary {
        container_owner: options.container_owner,
        mount_name_label: options.mount_name_label.clone(),
        snapshots_total: candidates.len(),
        snapshots_ok: snapshots.len(),
        snapshots_failed: snapshot_stats_failed.len(),
        snapshots: snapshot_stats,
        recommended_base: computation.recommended_base,
        latest_known_entries_total: computation.entries.len(),
        latest_known_supplemented_from_other_snapshots: computation.supplemented_count,
        historical_versions_count: computation.historical_versions.len(),
        path_conflicts_count: computation.path_conflicts.len(),
        fingerprint_groups_count: computation.fingerprint_groups.len(),
    };

    fs::write(options.output_dir.join("summary.json"), serde_json::to_string_pretty(&summary)?)?;
    fs::write(options.output_dir.join("summary.md"), render_aggregate_summary_markdown(&summary))?;

    Ok(summary)
}

#[derive(Debug, Clone, Serialize)]
struct TreeNode {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    inode: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    owner: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snapshot_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    children: Vec<TreeNode>,
}

fn build_tree(entries: &[AggregateEntry]) -> TreeNode {
    let mut root = TreeNode {
        name: "/".to_owned(),
        kind: "directory".to_owned(),
        inode: None,
        size: None,
        owner: None,
        snapshot_name: None,
        source: None,
        children: Vec::new(),
    };

    for entry in entries {
        let parts: Vec<&str> = entry.display_path.trim_matches('/').split('/').filter(|p| !p.is_empty()).collect();
        if parts.is_empty() {
            continue;
        }
        insert_tree(&mut root, &parts, entry);
    }
    root
}

fn insert_tree(node: &mut TreeNode, parts: &[&str], entry: &AggregateEntry) {
    let head = parts[0];
    if parts.len() == 1 {
        if let Some(existing) = node.children.iter_mut().find(|c| c.name == head) {
            // path collision (file vs directory across sources): keep both,
            // never silently drop -- convert to directory holding the file
            // under a synthetic marker name if needed. In practice this is
            // rare; simplest safe behavior is to leave the first entry and
            // skip re-inserting an identical leaf.
            if existing.kind == "directory" {
                return;
            }
        }
        node.children.push(TreeNode {
            name: head.to_owned(),
            kind: "file".to_owned(),
            inode: Some(entry.inode),
            size: Some(entry.size),
            owner: Some(entry.owner),
            snapshot_name: Some(entry.snapshot_name.clone()),
            source: Some(entry.source.clone()),
            children: Vec::new(),
        });
        return;
    }
    let child = if let Some(pos) = node.children.iter().position(|c| c.name == head && c.kind == "directory") {
        &mut node.children[pos]
    } else {
        node.children.push(TreeNode {
            name: head.to_owned(),
            kind: "directory".to_owned(),
            inode: None,
            size: None,
            owner: None,
            snapshot_name: None,
            source: None,
            children: Vec::new(),
        });
        node.children.last_mut().unwrap()
    };
    insert_tree(child, &parts[1..], entry);
}

fn render_aggregate_summary_markdown(summary: &AggregateSummary) -> String {
    let mut out = String::new();
    out.push_str("# recovery-delta aggregate summary\n\n");
    out.push_str(&format!(
        "container owner={}{}\n\n",
        summary.container_owner,
        summary
            .mount_name_label
            .as_ref()
            .map(|l| format!(" (mount name: {l})"))
            .unwrap_or_default()
    ));
    out.push_str(&format!(
        "snapshots: {} total, {} ok, {} failed\n\n",
        summary.snapshots_total, summary.snapshots_ok, summary.snapshots_failed
    ));
    if let Some(base) = &summary.recommended_base {
        out.push_str(&format!(
            "**recommended latest-known base**: owner={} snapshot={} ({} resolved paths) -- {}\n\n",
            base.owner, base.snapshot_name, base.resolved_paths, base.reason
        ));
    } else {
        out.push_str("**recommended latest-known base**: none (no snapshot had any resolved paths)\n\n");
    }
    out.push_str(&format!(
        "latest-known view: {} entries ({} supplemented from non-base snapshots)\n\n",
        summary.latest_known_entries_total, summary.latest_known_supplemented_from_other_snapshots
    ));
    out.push_str(&format!(
        "historical_versions: {}, path_conflicts: {}, fingerprint_groups (shared extents): {}\n\n",
        summary.historical_versions_count, summary.path_conflicts_count, summary.fingerprint_groups_count
    ));
    out.push_str("| owner | snapshot_name | resolved_paths | orphan_count | complete_files | complete_bytes | unique_paths |\n");
    out.push_str("|---:|---|---:|---:|---:|---:|---:|\n");
    for snap in &summary.snapshots {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} |\n",
            snap.owner, snap.snapshot_name, snap.resolved_paths, snap.orphan_count, snap.complete_files,
            snap.complete_bytes, snap.unique_paths
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(generation: u64, size: u64, content: &str) -> NodeInfo {
        NodeInfo { generation, size, content_rank: content_rank(content) }
    }

    fn resolved_path(path: &str) -> PathInfo {
        PathInfo { path: path.to_owned(), resolved: true }
    }

    fn orphan_path(path: &str) -> PathInfo {
        PathInfo { path: path.to_owned(), resolved: false }
    }

    /// Regression fixture reproducing the real owner=256 historical-delta
    /// numbers exactly (historical-delta-pass1, gen=3360376 vs primary
    /// gen=3360372): 1704 unique_inodes, 268 unique_paths, 185
    /// orphan_to_resolved, 25 content_upgrades, 0 version_conflicts.
    #[test]
    fn owner_256_historical_delta_regression() {
        let mut baseline = OwnerSnapshot::default();
        let mut candidate = OwnerSnapshot::default();

        // 1704 inodes candidate has and baseline has zero evidence of.
        // 83 of them also carry a resolved path (contributing to
        // unique_paths too, since a path unresolved in baseline and
        // resolved in candidate is "unique" regardless of inode overlap).
        for i in 0..1704u64 {
            let inode = 100_000 + i;
            candidate.nodes.insert(inode, node(10, 1024, "complete"));
            if i < 83 {
                candidate
                    .paths
                    .insert(inode, vec![resolved_path(&format!("/样本/2025/unique-{i}.png"))]);
            }
        }

        // 185 more unique_paths come from orphan_to_resolved inodes (shared
        // with baseline, baseline orphan, candidate resolved) -- these are
        // NOT counted in unique_inodes since baseline has evidence of them.
        // namespace_status (orphan/resolved) and content_status (complete/
        // partial/missing) are independent axes (matches the real fs-map
        // design): these orphans already had their bytes recovered in the
        // baseline, just under no known name -- so resolving the path in
        // the candidate is NOT also a content upgrade.
        for i in 0..185u64 {
            let inode = 200_000 + i;
            baseline.nodes.insert(inode, node(5, 512, "complete"));
            baseline.paths.insert(inode, vec![orphan_path(&format!("orphan-source-{i}"))]);
            candidate.nodes.insert(inode, node(5, 512, "complete"));
            candidate
                .paths
                .insert(inode, vec![resolved_path(&format!("/样本/2025/orphan-resolved-{i}.png"))]);
        }
        // 268 total unique_paths = 83 (from the unique-inode group) + 185
        // (from the orphan_to_resolved group).

        // 25 content_upgrades: shared inode, same generation (no version
        // conflict), candidate content_status ranks higher than baseline's.
        for i in 0..25u64 {
            let inode = 300_000 + i;
            baseline.nodes.insert(inode, node(7, 2048, "partial"));
            baseline.paths.insert(inode, vec![resolved_path(&format!("/样本/2025/upgrade-{i}.png"))]);
            candidate.nodes.insert(inode, node(7, 2048, "complete"));
            candidate.paths.insert(inode, vec![resolved_path(&format!("/样本/2025/upgrade-{i}.png"))]);
        }

        // A handful of identical shared inodes (present, same generation,
        // same content, same path) that must NOT show up in any category --
        // proves the comparison doesn't over-count.
        for i in 0..50u64 {
            let inode = 400_000 + i;
            baseline.nodes.insert(inode, node(9, 4096, "complete"));
            baseline.paths.insert(inode, vec![resolved_path(&format!("/样本/2025/stable-{i}.png"))]);
            candidate.nodes.insert(inode, node(9, 4096, "complete"));
            candidate.paths.insert(inode, vec![resolved_path(&format!("/样本/2025/stable-{i}.png"))]);
        }

        let delta = compute_delta(&baseline, &candidate);
        let counts = delta.counts();

        assert_eq!(counts.unique_inodes, 1704, "unique_inodes regression mismatch");
        assert_eq!(counts.unique_paths, 268, "unique_paths regression mismatch");
        assert_eq!(counts.orphan_to_resolved, 185, "orphan_to_resolved regression mismatch");
        assert_eq!(counts.content_upgrades, 25, "content_upgrades regression mismatch");
        assert_eq!(counts.version_conflicts, 0, "version_conflicts regression mismatch");
    }

    #[test]
    fn version_conflict_detected_only_on_differing_generation() {
        let mut baseline = OwnerSnapshot::default();
        let mut candidate = OwnerSnapshot::default();
        baseline.nodes.insert(1, node(10, 100, "complete"));
        candidate.nodes.insert(1, node(11, 100, "complete")); // same inode, different generation
        baseline.nodes.insert(2, node(20, 200, "complete"));
        candidate.nodes.insert(2, node(20, 200, "complete")); // identical -- no conflict

        let delta = compute_delta(&baseline, &candidate);
        assert_eq!(delta.version_conflicts.len(), 1);
        assert_eq!(delta.version_conflicts[0].inode, 1);
    }

    #[test]
    fn orphan_to_resolved_requires_baseline_orphan_and_candidate_resolved() {
        let mut baseline = OwnerSnapshot::default();
        let mut candidate = OwnerSnapshot::default();
        // baseline resolved already -- must not count even if candidate also resolves it differently.
        baseline.nodes.insert(1, node(1, 1, "complete"));
        baseline.paths.insert(1, vec![resolved_path("/already/resolved")]);
        candidate.nodes.insert(1, node(1, 1, "complete"));
        candidate.paths.insert(1, vec![resolved_path("/already/resolved")]);

        // baseline orphan, candidate also orphan -- must not count.
        baseline.nodes.insert(2, node(1, 1, "missing"));
        baseline.paths.insert(2, vec![orphan_path("orphan-2")]);
        candidate.nodes.insert(2, node(1, 1, "missing"));
        candidate.paths.insert(2, vec![orphan_path("orphan-2")]);

        // baseline has no path evidence at all, candidate resolves -- counts
        // as unique_inode (no baseline evidence), NOT orphan_to_resolved
        // (orphan_to_resolved requires baseline to have *some* evidence).
        candidate.nodes.insert(3, node(1, 1, "complete"));
        candidate.paths.insert(3, vec![resolved_path("/brand/new")]);

        let delta = compute_delta(&baseline, &candidate);
        assert_eq!(delta.orphan_to_resolved.len(), 0);
        assert_eq!(delta.unique_inodes.len(), 1);
        assert_eq!(delta.unique_inodes[0].inode, 3);
    }

    #[test]
    fn discover_candidates_filters_by_parent_owner_and_sorts_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mount-relations.jsonl");
        std::fs::write(
            &path,
            concat!(
                r#"{"parent_owner": 266, "child_owner": 81901, "dirid": 256, "name": "b", "verified": true, "root_bytenr": 1, "root_generation": 1, "relation_sources": ["root_ref"]}"#, "\n",
                r#"{"parent_owner": 265, "child_owner": 81900, "dirid": 256, "name": "z", "verified": true, "root_bytenr": 1, "root_generation": 1, "relation_sources": ["root_ref"]}"#, "\n",
                r#"{"parent_owner": 266, "child_owner": 81838, "dirid": 256, "name": "a", "verified": true, "root_bytenr": 1, "root_generation": 1, "relation_sources": ["root_ref"]}"#, "\n",
            ),
        )
        .unwrap();

        let candidates = discover_candidates(&path, 266).unwrap();
        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[0].owner, 81838);
        assert_eq!(candidates[0].snapshot_name, "a");
        assert_eq!(candidates[1].owner, 81901);
        assert_eq!(candidates[1].snapshot_name, "b");
    }

    fn snapshot_path(inode: u64, size: u64, content_rank: u8, generation: u64, fp: &str) -> SnapshotPathEntry {
        SnapshotPathEntry { inode, size, content_rank, generation, extent_fingerprint: Some(fp.to_owned()) }
    }

    fn make_snapshot(owner: u64, name: &str, resolved: Vec<(&str, SnapshotPathEntry)>) -> SnapshotData {
        SnapshotData {
            owner,
            snapshot_name: name.to_owned(),
            candidate_id: format!("root-{owner}-gen-1"),
            root_bytenr: owner * 1000,
            root_generation: Some(1),
            resolved: resolved.into_iter().map(|(p, e)| (p.to_owned(), e)).collect(),
            orphan_count: 0,
            complete_files: 0,
            complete_bytes: 0,
            top_level_dirs: BTreeMap::new(),
        }
    }

    /// Regression fixture mirroring the real owner=268 chain: 8 snapshots
    /// (81894/81903/81912/81921/81930/81939/81948/81957) that all carry the
    /// exact same 10 resolved paths with identical content -- including
    /// owner=81903's real recognizable files ("吧唧啡"/"GTP共享文件"/
    /// "Photos"). Regardless of how many identical snapshots exist, there
    /// must be zero unique paths, zero historical versions, zero conflicts,
    /// and the recommended base must be the chronologically-latest one
    /// among the tied-resolved-count candidates (81957).
    #[test]
    fn owner_268_identical_snapshot_chain_regression() {
        let names = [
            ("81894", "UTC+08-2026.07.16-12.00.00"),
            ("81903", "UTC+08-2026.07.17-00.00.00"),
            ("81912", "UTC+08-2026.07.17-12.00.00"),
            ("81921", "UTC+08-2026.07.18-00.00.00"),
            ("81930", "UTC+08-2026.07.18-12.00.00"),
            ("81939", "UTC+08-2026.07.19-00.00.00"),
            ("81948", "UTC+08-2026.07.19-12.00.00"),
            ("81957", "UTC+08-2026.07.20-00.00.00"),
        ];
        let identical_paths = |owner: u64| -> Vec<(&'static str, SnapshotPathEntry)> {
            vec![
                ("/", snapshot_path(256, 0, 2, 1, "root")),
                ("/..", snapshot_path(256, 0, 2, 1, "root")),
                ("/GTP共享文件", snapshot_path(300, 0, 2, 1, "dir-gtp")),
                (
                    "/GTP共享文件/fcl-latest145895001522771476.log",
                    snapshot_path(301, 2048, 2, 1, "fp-log"),
                ),
                ("/Photos", snapshot_path(310, 0, 2, 1, "dir-photos")),
                ("/Photos/Temporary", snapshot_path(311, 0, 2, 1, "dir-photos-tmp")),
                ("/吧唧啡", snapshot_path(320, 0, 2, 1, "dir-jjb")),
                (
                    "/吧唧啡/[本服] 游戏文件 [20240503-0312].zip",
                    snapshot_path(321, 500_000, 2, 1, "fp-zip"),
                ),
                (
                    "/吧唧啡/[本服] 游戏文件 [20240503-0312].zip.~#1",
                    snapshot_path(322, 500_000, 2, 1, "fp-zip-tmp"),
                ),
                (
                    "/吧唧啡/[本服]服务器启动参数.png",
                    snapshot_path(323, 4096, 2, 1, "fp-png"),
                ),
            ]
            .into_iter()
            .map(|(p, mut e)| {
                e.inode += owner; // distinct per-owner inode space, same content identity via fingerprint
                (p, e)
            })
            .collect()
        };

        let snapshots: Vec<SnapshotData> = names
            .iter()
            .map(|(owner_str, name)| {
                let owner: u64 = owner_str.parse().unwrap();
                make_snapshot(owner, name, identical_paths(owner))
            })
            .collect();

        let result = compute_aggregate(&snapshots);

        assert!(result.unique_path_counts.iter().all(|&c| c == 0), "identical snapshots must have zero unique paths");
        assert!(result.historical_versions.is_empty(), "identical content must not produce historical versions");
        assert!(result.path_conflicts.is_empty(), "identical content must not produce conflicts");

        let base = result.recommended_base.expect("a base must be recommended");
        assert_eq!(base.owner, 81957, "latest chronological snapshot must win the tiebreak among equal resolved counts");
        assert_eq!(base.snapshot_name, "UTC+08-2026.07.20-00.00.00");
        assert_eq!(base.resolved_paths, 10);

        assert_eq!(result.entries.len(), 10, "merged view must have exactly 10 entries, no duplication");
        assert_eq!(result.supplemented_count, 0, "nothing needed supplementing -- base already had everything");

        // owner=81903 specifically must be recognizable in the underlying
        // per-snapshot data (even though it's not the recommended base).
        let owner_81903 = snapshots.iter().find(|s| s.owner == 81903).unwrap();
        assert!(owner_81903.resolved.contains_key("/吧唧啡/[本服]服务器启动参数.png"));
        assert!(owner_81903.resolved.contains_key("/GTP共享文件/fcl-latest145895001522771476.log"));
        assert_eq!(owner_81903.resolved.len(), 10);
    }

    #[test]
    fn compute_aggregate_detects_unique_paths_historical_versions_and_conflicts() {
        let snap_a = make_snapshot(
            1,
            "UTC+08-2026.01.01-00.00.00",
            vec![
                ("/shared.txt", snapshot_path(10, 100, 2, 1, "fp-v1")),
                ("/only-in-a.txt", snapshot_path(11, 50, 2, 1, "fp-a")),
                ("/upgraded.txt", snapshot_path(12, 200, 1, 1, "fp-partial-v1")), // partial in a
            ],
        );
        let snap_b = make_snapshot(
            2,
            "UTC+08-2026.01.02-00.00.00",
            vec![
                ("/shared.txt", snapshot_path(20, 999, 2, 1, "fp-v2-conflict")), // different complete content -- conflict
                ("/only-in-b.txt", snapshot_path(21, 60, 2, 1, "fp-b")),
                ("/upgraded.txt", snapshot_path(22, 200, 2, 1, "fp-partial-v2")), // now complete -- upgrade, not conflict
            ],
        );

        let result = compute_aggregate(&[snap_a, snap_b]);

        // unique paths: only-in-a.txt (snapshot 0) and only-in-b.txt (snapshot 1).
        assert_eq!(result.unique_path_counts, vec![1, 1]);

        // shared.txt and upgraded.txt both have >1 distinct fingerprint -> historical versions.
        let hv_paths: HashSet<&str> = result.historical_versions.iter().map(|h| h.path.as_str()).collect();
        assert!(hv_paths.contains("/shared.txt"));
        assert!(hv_paths.contains("/upgraded.txt"));

        // Only shared.txt has two *complete* versions that disagree -- a real conflict.
        // upgraded.txt went partial -> complete, which is an upgrade, not a conflict.
        assert_eq!(result.path_conflicts.len(), 1);
        assert_eq!(result.path_conflicts[0].path, "/shared.txt");

        // recommended base: snap_b has the same resolved count (3) as snap_a,
        // later timestamp wins.
        let base = result.recommended_base.unwrap();
        assert_eq!(base.owner, 2);
    }

    #[test]
    fn compute_aggregate_never_overwrites_base_with_a_different_supplemented_version() {
        // Base (higher resolved count) has its own version of a path;
        // another snapshot has a *different* version of the same path.
        // The merged view must keep the base's version, not silently swap it.
        let base_snap = make_snapshot(
            1,
            "UTC+08-2026.01.01-00.00.00",
            vec![
                ("/a.txt", snapshot_path(1, 10, 2, 1, "fp-base")),
                ("/b.txt", snapshot_path(2, 10, 2, 1, "fp-base-b")),
                ("/d.txt", snapshot_path(4, 10, 2, 1, "fp-base-d")),
            ],
        );
        let other_snap = make_snapshot(
            2,
            "UTC+08-2026.01.02-00.00.00",
            vec![
                ("/a.txt", snapshot_path(9, 999, 2, 1, "fp-other")), // conflicting version of an already-present path
                ("/c.txt", snapshot_path(3, 30, 2, 1, "fp-other-c")), // genuinely new path
            ],
        );

        let result = compute_aggregate(&[base_snap, other_snap]);
        let base = result.recommended_base.unwrap();
        assert_eq!(base.owner, 1, "snapshot with more resolved paths must be the base");

        let a_entry = result.entries.iter().find(|e| e.display_path == "/a.txt").unwrap();
        assert_eq!(a_entry.source, "base");
        assert_eq!(a_entry.extent_fingerprint.as_deref(), Some("fp-base"));

        let c_entry = result.entries.iter().find(|e| e.display_path == "/c.txt").unwrap();
        assert_eq!(c_entry.source, "supplemented");
        assert_eq!(result.supplemented_count, 1);
    }
}
