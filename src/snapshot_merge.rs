// SPDX-License-Identifier: GPL-3.0-or-later

//! Provenance-preserving snapshot/catalog merge.
//!
//! This module deliberately merges already-parsed directory-snapshot evidence.
//! It never combines Btrfs tree blocks, never borrows missing branches from a
//! different root, and never attempts to manufacture a transaction-consistent
//! filesystem. Every emitted entry retains its source device, owner, inode,
//! root bytenr, root generation, and root role.

use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const SNAPSHOT_MERGE_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RootRole {
    Primary,
    #[serde(rename = "provisional_primary", alias = "provisional")]
    ProvisionalPrimary,
    Historical,
    #[serde(rename = "best_available_root", alias = "fragmented")]
    BestAvailableRoot,
}

impl RootRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::ProvisionalPrimary => "provisional_primary",
            Self::Historical => "historical",
            Self::BestAvailableRoot => "best_available_root",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotMergeInput {
    /// Stable identifier used by mount relations. It must be unique inside
    /// one merge specification and does not need to match a filesystem path.
    pub id: String,
    /// Existing `directory_snapshot.sqlite`, opened read-only.
    pub snapshot_db: PathBuf,
    pub source_device: String,
    pub source_owner: u64,
    pub source_root_bytenr: u64,
    pub source_root_generation: Option<u64>,
    pub root_role: RootRole,
    #[serde(default)]
    pub selection_confidence: Option<String>,
    #[serde(default)]
    pub recovery_quality: Option<String>,
    #[serde(default)]
    pub candidate_pool_exhausted: Option<bool>,
    /// Optional display anchor such as `primary/主快照根`. Inputs with no
    /// incoming mount get a deterministic role/owner anchor automatically.
    pub display_prefix: Option<String>,
    /// Must be set explicitly for an input to be accepted with zero nodes
    /// and zero paths. Default `false` protects against an operator mistake
    /// (wrong snapshot_db path, wrong source_owner) silently producing an
    /// empty source; a genuinely empty root (e.g. `root_known_blocks_missing`,
    /// where the ROOT_TREE pointer itself is known but none of its blocks
    /// were ever found in the scan index) sets this to `true` on purpose.
    #[serde(default)]
    pub allow_empty_source: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotMergeMount {
    /// Input id containing the parent namespace.
    pub parent_input: String,
    /// Directory inode within the parent input. `None` mounts at the input
    /// display root.
    pub parent_inode: Option<u64>,
    /// Input id containing the mounted child namespace.
    pub child_input: String,
    pub mount_name: String,
    /// Evidence source, for example `root_ref`, `root_backref`,
    /// `directory_entry`, or `operator_override`.
    pub relation_source: String,
    /// The real `dirid` from ROOT_REF/ROOT_BACKREF evidence, kept purely for
    /// audit -- it is never read by resolution logic. When `dirid` equals
    /// the parent's own subvolume root inode (the common case: btrfs's
    /// well-known top-level directory inode, not a guess), `parent_inode`
    /// should be left `None` (mount_resolution_mode="parent_root" in the
    /// output) rather than requiring a `paths` row for that inode to exist
    /// -- a subvolume's own root normally has no such row, since nothing
    /// inside its own tree points at it.
    #[serde(default)]
    pub source_dirid: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotMergeSpec {
    #[serde(default = "default_spec_version")]
    pub schema_version: u32,
    pub inputs: Vec<SnapshotMergeInput>,
    #[serde(default)]
    pub mounts: Vec<SnapshotMergeMount>,
}

fn default_spec_version() -> u32 {
    SNAPSHOT_MERGE_SCHEMA_VERSION
}

#[derive(Debug, Clone)]
pub struct SnapshotMergeOptions {
    pub spec: PathBuf,
    pub output_dir: PathBuf,
    pub force: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergeSourceSummary {
    pub id: String,
    pub snapshot_db: String,
    pub snapshot_sha256: String,
    pub source_device: String,
    pub source_owner: u64,
    pub source_root_bytenr: u64,
    pub source_root_generation: Option<u64>,
    pub root_role: RootRole,
    pub selection_confidence: Option<String>,
    pub recovery_quality: Option<String>,
    pub candidate_pool_exhausted: Option<bool>,
    pub nodes_loaded: u64,
    pub source_paths_loaded: u64,
    pub placements: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotMergeSummary {
    pub schema_version: u32,
    pub generated_at_unix: i64,
    pub spec_path: String,
    pub inputs_total: u64,
    pub mounts_total: u64,
    pub mounts_resolved: u64,
    pub mounts_unresolved: u64,
    pub entries_total: u64,
    pub files_total: u64,
    pub directories_total: u64,
    pub synthetic_orphan_entries: u64,
    pub dangling_path_entries: u64,
    pub invalid_path_entries: u64,
    pub display_path_collisions: u64,
    pub source_conflicts: u64,
    pub role_counts: BTreeMap<String, u64>,
    pub sources: Vec<MergeSourceSummary>,
}

#[derive(Debug, Clone)]
struct NodeRow {
    inode: u64,
    file_type: String,
    generation: u64,
    size: u64,
    namespace_status: String,
    content_status: String,
}

#[derive(Debug, Clone)]
struct PathRow {
    inode: u64,
    path: String,
    path_status: String,
    selected: bool,
}

#[derive(Debug, Clone, Serialize)]
struct MergeEntry {
    display_path: String,
    source_path: String,
    source_id: String,
    source_device: String,
    source_owner: u64,
    source_inode: u64,
    source_root_bytenr: u64,
    source_root_generation: Option<u64>,
    root_role: RootRole,
    selection_confidence: Option<String>,
    recovery_quality: Option<String>,
    candidate_pool_exhausted: Option<bool>,
    file_type: String,
    size: u64,
    inode_generation: u64,
    namespace_status: String,
    content_status: String,
    path_status: String,
    merge_status: String,
    display_parent_owner: Option<u64>,
    mounted_from_owner: Option<u64>,
    mount_relation_source: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct MergeMountRecord {
    parent_input: String,
    parent_owner: u64,
    parent_inode: Option<u64>,
    /// "parent_root" when parent_inode is None (mounted at the parent's own
    /// display root), "specific_inode" otherwise. Derived, not spec input --
    /// keeps this in sync with parent_inode automatically.
    mount_resolution_mode: &'static str,
    /// Real dirid evidence from ROOT_REF/ROOT_BACKREF, carried through for
    /// audit only.
    source_dirid: Option<u64>,
    child_input: String,
    child_owner: u64,
    mount_name: String,
    relation_source: String,
    target_resolved: bool,
    parent_path_resolved: bool,
    display_path: Option<String>,
    status: String,
}

fn mount_resolution_mode(parent_inode: Option<u64>) -> &'static str {
    if parent_inode.is_none() {
        "parent_root"
    } else {
        "specific_inode"
    }
}

#[derive(Debug, Clone, Serialize)]
struct MergeConflict {
    conflict_type: String,
    source_id: Option<String>,
    source_owner: Option<u64>,
    source_inode: Option<u64>,
    display_path: Option<String>,
    details: String,
}

#[derive(Debug, Clone)]
struct Placement {
    base_path: String,
    display_parent_owner: Option<u64>,
    mounted_from_owner: Option<u64>,
    relation_source: Option<String>,
}

#[derive(Debug)]
struct SourceData {
    spec: SnapshotMergeInput,
    snapshot_sha256: String,
    nodes: HashMap<u64, NodeRow>,
    paths_by_inode: HashMap<u64, Vec<PathRow>>,
    source_conflicts: Vec<MergeConflict>,
}

pub fn merge_snapshots(options: &SnapshotMergeOptions) -> Result<SnapshotMergeSummary> {
    let spec_text = fs::read_to_string(&options.spec)
        .with_context(|| format!("failed to read merge spec {}", options.spec.display()))?;
    let mut spec: SnapshotMergeSpec = serde_json::from_str(&spec_text)
        .with_context(|| format!("invalid merge spec JSON in {}", options.spec.display()))?;
    validate_and_resolve_spec(&mut spec, &options.spec)?;

    let mut sources: HashMap<String, SourceData> = HashMap::new();
    for input in spec.inputs.iter().cloned() {
        let input_id = input.id.clone();
        let source = load_source(input)
            .with_context(|| format!("failed to load merge input {input_id:?}"))?;
        sources.insert(source.spec.id.clone(), source);
    }

    validate_output_safety(options, &spec)?;
    prepare_output_dir(&options.output_dir, options.force)?;

    let (placements, mount_records) = build_placements(&spec, &sources)?;
    let mut conflicts = Vec::new();
    for source in sources.values() {
        conflicts.extend(source.source_conflicts.iter().cloned());
    }

    conflicts.sort_by(|a, b| {
        a.conflict_type
            .cmp(&b.conflict_type)
            .then_with(|| a.source_id.cmp(&b.source_id))
            .then_with(|| a.source_owner.cmp(&b.source_owner))
            .then_with(|| a.source_inode.cmp(&b.source_inode))
            .then_with(|| a.details.cmp(&b.details))
    });

    let mut entries = build_entries(&sources, &placements);
    let dangling_path_entries = entries
        .iter()
        .filter(|entry| entry.merge_status == "dangling_path_without_inode")
        .count() as u64;
    let synthetic_orphan_entries = entries
        .iter()
        .filter(|entry| entry.path_status == "synthetic_orphan")
        .count() as u64;
    let invalid_path_entries = entries
        .iter()
        .filter(|entry| entry.merge_status == "invalid_source_path")
        .count() as u64;

    let display_path_collisions = mark_display_path_collisions(&mut entries, &mut conflicts);
    conflicts.sort_by(|a, b| {
        a.conflict_type
            .cmp(&b.conflict_type)
            .then_with(|| a.source_id.cmp(&b.source_id))
            .then_with(|| a.source_owner.cmp(&b.source_owner))
            .then_with(|| a.source_inode.cmp(&b.source_inode))
            .then_with(|| a.display_path.cmp(&b.display_path))
            .then_with(|| a.details.cmp(&b.details))
    });

    entries.sort_by(|a, b| {
        a.display_path
            .cmp(&b.display_path)
            .then_with(|| a.source_id.cmp(&b.source_id))
            .then_with(|| a.source_inode.cmp(&b.source_inode))
    });

    let resolved_mounts = mount_records
        .iter()
        .filter(|mount| mount.status == "resolved")
        .count() as u64;
    let unresolved_mounts = mount_records.len() as u64 - resolved_mounts;

    write_jsonl(&options.output_dir.join("entries.jsonl"), &entries)?;
    write_jsonl(&options.output_dir.join("mounts.jsonl"), &mount_records)?;
    write_jsonl(&options.output_dir.join("conflicts.jsonl"), &conflicts)?;
    write_sqlite(
        &options.output_dir.join("snapshot_merge.sqlite"),
        &sources,
        &entries,
        &mount_records,
        &conflicts,
    )?;

    let mut role_counts = BTreeMap::new();
    for source in sources.values() {
        *role_counts
            .entry(source.spec.root_role.as_str().to_owned())
            .or_insert(0) += 1;
    }

    let mut source_summaries: Vec<MergeSourceSummary> = sources
        .values()
        .map(|source| MergeSourceSummary {
            id: source.spec.id.clone(),
            snapshot_db: source.spec.snapshot_db.display().to_string(),
            snapshot_sha256: source.snapshot_sha256.clone(),
            source_device: source.spec.source_device.clone(),
            source_owner: source.spec.source_owner,
            source_root_bytenr: source.spec.source_root_bytenr,
            source_root_generation: source.spec.source_root_generation,
            root_role: source.spec.root_role,
            selection_confidence: source.spec.selection_confidence.clone(),
            recovery_quality: source.spec.recovery_quality.clone(),
            candidate_pool_exhausted: source.spec.candidate_pool_exhausted,
            nodes_loaded: source.nodes.len() as u64,
            source_paths_loaded: source.paths_by_inode.values().map(Vec::len).sum::<usize>() as u64,
            placements: placements.get(&source.spec.id).map(Vec::len).unwrap_or(0) as u64,
        })
        .collect();
    source_summaries.sort_by(|a, b| a.id.cmp(&b.id));

    let summary = SnapshotMergeSummary {
        schema_version: SNAPSHOT_MERGE_SCHEMA_VERSION,
        generated_at_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64,
        spec_path: options.spec.display().to_string(),
        inputs_total: sources.len() as u64,
        mounts_total: mount_records.len() as u64,
        mounts_resolved: resolved_mounts,
        mounts_unresolved: unresolved_mounts,
        entries_total: entries.len() as u64,
        files_total: entries
            .iter()
            .filter(|entry| entry.file_type != "directory")
            .count() as u64,
        directories_total: entries
            .iter()
            .filter(|entry| entry.file_type == "directory")
            .count() as u64,
        synthetic_orphan_entries,
        dangling_path_entries,
        invalid_path_entries,
        display_path_collisions,
        source_conflicts: conflicts
            .iter()
            .filter(|conflict| conflict.conflict_type != "display_path_collision")
            .count() as u64,
        role_counts,
        sources: source_summaries,
    };

    fs::write(
        options.output_dir.join("summary.json"),
        serde_json::to_string_pretty(&summary)?,
    )?;
    fs::write(
        options.output_dir.join("summary.md"),
        render_summary_markdown(&summary),
    )?;
    fs::write(
        options.output_dir.join("merge-spec.resolved.json"),
        serde_json::to_string_pretty(&spec)?,
    )?;

    Ok(summary)
}

fn validate_output_safety(options: &SnapshotMergeOptions, spec: &SnapshotMergeSpec) -> Result<()> {
    if !options.output_dir.exists() {
        return Ok(());
    }
    let output = options
        .output_dir
        .canonicalize()
        .with_context(|| format!("failed to canonicalize output {}", options.output_dir.display()))?;
    let spec_path = options
        .spec
        .canonicalize()
        .with_context(|| format!("failed to canonicalize spec {}", options.spec.display()))?;
    if spec_path.starts_with(&output) {
        bail!(
            "refusing to use output directory {} because it contains the merge spec {}",
            output.display(),
            spec_path.display()
        );
    }
    for input in &spec.inputs {
        if input.snapshot_db.starts_with(&output) {
            bail!(
                "refusing to use output directory {} because it contains input database {}",
                output.display(),
                input.snapshot_db.display()
            );
        }
    }
    Ok(())
}

fn prepare_output_dir(path: &Path, force: bool) -> Result<()> {
    if path.exists() {
        let has_content = fs::read_dir(path)
            .map(|mut entries| entries.next().is_some())
            .unwrap_or(false);
        if has_content && !force {
            bail!(
                "output directory {} already has content (use --force to rebuild)",
                path.display()
            );
        }
        if has_content && force {
            fs::remove_dir_all(path)
                .with_context(|| format!("failed to clear output directory {}", path.display()))?;
        }
    }
    fs::create_dir_all(path)?;
    Ok(())
}

fn validate_and_resolve_spec(spec: &mut SnapshotMergeSpec, spec_path: &Path) -> Result<()> {
    if spec.schema_version != SNAPSHOT_MERGE_SCHEMA_VERSION {
        bail!(
            "unsupported merge spec schema_version {} (expected {})",
            spec.schema_version,
            SNAPSHOT_MERGE_SCHEMA_VERSION
        );
    }
    if spec.inputs.is_empty() {
        bail!("merge spec must contain at least one input");
    }

    let base = spec_path.parent().unwrap_or_else(|| Path::new("."));
    let mut ids = HashSet::new();
    for input in &mut spec.inputs {
        if input.id.trim().is_empty() {
            bail!("merge input id must not be empty");
        }
        if !ids.insert(input.id.clone()) {
            bail!("duplicate merge input id {:?}", input.id);
        }
        if input.source_device.trim().is_empty() {
            bail!("input {:?} has an empty source_device", input.id);
        }
        if input.snapshot_db.is_relative() {
            input.snapshot_db = base.join(&input.snapshot_db);
        }
        input.snapshot_db = input
            .snapshot_db
            .canonicalize()
            .with_context(|| format!("snapshot db for input {:?} does not exist", input.id))?;
        if let Some(prefix) = &input.display_prefix {
            normalize_display_path(prefix).with_context(|| {
                format!("input {:?} has invalid display_prefix {:?}", input.id, prefix)
            })?;
        }
    }

    for mount in &spec.mounts {
        if !ids.contains(&mount.parent_input) {
            bail!("mount references unknown parent_input {:?}", mount.parent_input);
        }
        if !ids.contains(&mount.child_input) {
            bail!("mount references unknown child_input {:?}", mount.child_input);
        }
        if mount.parent_input == mount.child_input {
            bail!(
                "self-mount is not allowed in v1: input {:?}",
                mount.parent_input
            );
        }
        normalize_single_component(&mount.mount_name).with_context(|| {
            format!(
                "invalid mount_name {:?} for {} -> {}",
                mount.mount_name, mount.parent_input, mount.child_input
            )
        })?;
        if mount.relation_source.trim().is_empty() {
            bail!(
                "mount {} -> {} has an empty relation_source",
                mount.parent_input,
                mount.child_input
            );
        }
    }
    ensure_mount_graph_acyclic(spec)?;
    Ok(())
}

fn ensure_mount_graph_acyclic(spec: &SnapshotMergeSpec) -> Result<()> {
    let mut indegree: HashMap<&str, usize> = spec
        .inputs
        .iter()
        .map(|input| (input.id.as_str(), 0_usize))
        .collect();
    let mut children: HashMap<&str, Vec<&str>> = HashMap::new();
    for mount in &spec.mounts {
        *indegree
            .get_mut(mount.child_input.as_str())
            .expect("mount child was validated") += 1;
        children
            .entry(mount.parent_input.as_str())
            .or_default()
            .push(mount.child_input.as_str());
    }
    let mut ready: Vec<&str> = indegree
        .iter()
        .filter_map(|(id, count)| (*count == 0).then_some(*id))
        .collect();
    let mut visited = 0_usize;
    while let Some(id) = ready.pop() {
        visited += 1;
        for child in children.get(id).into_iter().flatten() {
            let count = indegree
                .get_mut(*child)
                .expect("mount child was validated");
            *count -= 1;
            if *count == 0 {
                ready.push(*child);
            }
        }
    }
    if visited != spec.inputs.len() {
        bail!("mount graph contains a cycle; v1 requires an acyclic mount graph");
    }
    Ok(())
}

fn load_source(input: SnapshotMergeInput) -> Result<SourceData> {
    let snapshot_sha256 = sha256_file(&input.snapshot_db)?;
    let conn = Connection::open_with_flags(&input.snapshot_db, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("failed to open {} read-only", input.snapshot_db.display()))?;

    let mut nodes = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT inode, file_type, generation, size, namespace_status, content_status
             FROM nodes WHERE owner=?1",
        )?;
        let rows = stmt.query_map(params![input.source_owner as i64], |row| {
            Ok(NodeRow {
                inode: row.get::<_, i64>(0)? as u64,
                file_type: row.get(1)?,
                generation: row.get::<_, i64>(2)? as u64,
                size: row.get::<_, i64>(3)? as u64,
                namespace_status: row.get(4)?,
                content_status: row.get(5)?,
            })
        })?;
        for row in rows {
            let node = row?;
            nodes.insert(node.inode, node);
        }
    }

    let mut paths_by_inode: HashMap<u64, Vec<PathRow>> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT inode, resolved_path, path_status, selected
             FROM paths WHERE owner=?1",
        )?;
        let rows = stmt.query_map(params![input.source_owner as i64], |row| {
            Ok(PathRow {
                inode: row.get::<_, i64>(0)? as u64,
                path: row.get(1)?,
                path_status: row.get(2)?,
                selected: row.get::<_, i64>(3)? != 0,
            })
        })?;
        for row in rows {
            let path = row?;
            paths_by_inode.entry(path.inode).or_default().push(path);
        }
        for paths in paths_by_inode.values_mut() {
            paths.sort_by(|a, b| {
                b.selected
                    .cmp(&a.selected)
                    .then_with(|| a.path_status.cmp(&b.path_status))
                    .then_with(|| a.path.cmp(&b.path))
            });
        }
    }

    let mut source_conflicts = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT inode, conflict_type, details FROM conflicts WHERE owner=?1",
        )?;
        let rows = stmt.query_map(params![input.source_owner as i64], |row| {
            Ok((
                row.get::<_, Option<i64>>(0)?.map(|value| value as u64),
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (inode, conflict_type, details) = row?;
            source_conflicts.push(MergeConflict {
                conflict_type,
                source_id: Some(input.id.clone()),
                source_owner: Some(input.source_owner),
                source_inode: inode,
                display_path: None,
                details,
            });
        }
    }

    if nodes.is_empty() && paths_by_inode.is_empty() && !input.allow_empty_source {
        bail!(
            "input {:?} contains no nodes or paths for owner {} (set allow_empty_source=true if this is a genuinely empty root, e.g. root_known_blocks_missing)",
            input.id,
            input.source_owner
        );
    }

    Ok(SourceData {
        spec: input,
        snapshot_sha256,
        nodes,
        paths_by_inode,
        source_conflicts,
    })
}

fn build_placements(
    spec: &SnapshotMergeSpec,
    sources: &HashMap<String, SourceData>,
) -> Result<(HashMap<String, Vec<Placement>>, Vec<MergeMountRecord>)> {
    let mut incoming: HashMap<&str, usize> = HashMap::new();
    for mount in &spec.mounts {
        *incoming.entry(mount.child_input.as_str()).or_insert(0) += 1;
    }

    let mut placements: HashMap<String, Vec<Placement>> = HashMap::new();
    for input in &spec.inputs {
        if input.display_prefix.is_some() || incoming.get(input.id.as_str()).copied().unwrap_or(0) == 0 {
            let base = match &input.display_prefix {
                Some(prefix) => normalize_display_path(prefix)?,
                None => default_input_prefix(input),
            };
            placements.entry(input.id.clone()).or_default().push(Placement {
                base_path: base,
                display_parent_owner: None,
                mounted_from_owner: None,
                relation_source: None,
            });
        }
    }

    // Propagate mount placements. Dedupe keeps cycles or repeated evidence
    // from exploding the path set. A bounded pass makes malformed cyclic
    // specs terminate deterministically; unresolved children receive a
    // clearly labeled fallback below.
    let max_rounds = spec.inputs.len().saturating_mul(spec.mounts.len().max(1)) + 1;
    for _ in 0..max_rounds {
        let mut changed = false;
        for mount in &spec.mounts {
            let Some(parent_source) = sources.get(&mount.parent_input) else {
                continue;
            };
            let Some(parent_placements) = placements.get(&mount.parent_input).cloned() else {
                continue;
            };
            let parent_relative_paths = mount_parent_paths(parent_source, mount.parent_inode);
            if parent_relative_paths.is_empty() {
                continue;
            }
            let child_placements = placements.entry(mount.child_input.clone()).or_default();
            for parent_placement in &parent_placements {
                for parent_path in &parent_relative_paths {
                    let base = join_display_paths(&[
                        parent_placement.base_path.as_str(),
                        parent_path.as_str(),
                        mount.mount_name.as_str(),
                    ])?;
                    let candidate = Placement {
                        base_path: base,
                        display_parent_owner: Some(parent_source.spec.source_owner),
                        mounted_from_owner: Some(parent_source.spec.source_owner),
                        relation_source: Some(mount.relation_source.clone()),
                    };
                    if !child_placements.iter().any(|existing| {
                        existing.base_path == candidate.base_path
                            && existing.display_parent_owner == candidate.display_parent_owner
                            && existing.mounted_from_owner == candidate.mounted_from_owner
                            && existing.relation_source == candidate.relation_source
                    }) {
                        child_placements.push(candidate);
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    for input in &spec.inputs {
        if placements.get(&input.id).map(Vec::is_empty).unwrap_or(true) {
            placements.insert(
                input.id.clone(),
                vec![Placement {
                    base_path: format!("unresolved/unmounted/{}", default_input_prefix(input)),
                    display_parent_owner: None,
                    mounted_from_owner: None,
                    relation_source: Some("unresolved_mount".to_owned()),
                }],
            );
        }
    }

    let mut mount_records = Vec::new();
    for mount in &spec.mounts {
        let parent_source = sources
            .get(&mount.parent_input)
            .expect("validated parent input exists");
        let child_source = sources
            .get(&mount.child_input)
            .expect("validated child input exists");
        let parent_paths = mount_parent_paths(parent_source, mount.parent_inode);
        let parent_placements = placements
            .get(&mount.parent_input)
            .cloned()
            .unwrap_or_default();
        if parent_paths.is_empty() || parent_placements.is_empty() {
            mount_records.push(MergeMountRecord {
                parent_input: mount.parent_input.clone(),
                parent_owner: parent_source.spec.source_owner,
                parent_inode: mount.parent_inode,
                mount_resolution_mode: mount_resolution_mode(mount.parent_inode),
                source_dirid: mount.source_dirid,
                child_input: mount.child_input.clone(),
                child_owner: child_source.spec.source_owner,
                mount_name: mount.mount_name.clone(),
                relation_source: mount.relation_source.clone(),
                target_resolved: true,
                parent_path_resolved: false,
                display_path: None,
                status: "parent_path_unresolved".to_owned(),
            });
            continue;
        }
        for parent_placement in &parent_placements {
            for parent_path in &parent_paths {
                mount_records.push(MergeMountRecord {
                    parent_input: mount.parent_input.clone(),
                    parent_owner: parent_source.spec.source_owner,
                    parent_inode: mount.parent_inode,
                    mount_resolution_mode: mount_resolution_mode(mount.parent_inode),
                    source_dirid: mount.source_dirid,
                    child_input: mount.child_input.clone(),
                    child_owner: child_source.spec.source_owner,
                    mount_name: mount.mount_name.clone(),
                    relation_source: mount.relation_source.clone(),
                    target_resolved: true,
                    parent_path_resolved: true,
                    display_path: Some(join_display_paths(&[
                        parent_placement.base_path.as_str(),
                        parent_path.as_str(),
                        mount.mount_name.as_str(),
                    ])?),
                    status: "resolved".to_owned(),
                });
            }
        }
    }

    for values in placements.values_mut() {
        values.sort_by(|a, b| a.base_path.cmp(&b.base_path));
    }
    mount_records.sort_by(|a, b| {
        a.parent_input
            .cmp(&b.parent_input)
            .then_with(|| a.child_input.cmp(&b.child_input))
            .then_with(|| a.display_path.cmp(&b.display_path))
    });

    Ok((placements, mount_records))
}

fn default_input_prefix(input: &SnapshotMergeInput) -> String {
    let generation = input
        .source_root_generation
        .map(|value| value.to_string())
        .unwrap_or_else(|| "unknown".to_owned());
    format!(
        "{}/owner-{}/root-{}-gen-{}",
        input.root_role.as_str(),
        input.source_owner,
        input.source_root_bytenr,
        generation
    )
}

fn mount_parent_paths(source: &SourceData, parent_inode: Option<u64>) -> Vec<String> {
    let Some(inode) = parent_inode else {
        return vec![String::new()];
    };
    let mut paths: Vec<String> = source
        .paths_by_inode
        .get(&inode)
        .into_iter()
        .flatten()
        .filter(|path| path.selected && path.path_status == "resolved")
        .filter_map(|path| normalize_source_relative_path(&path.path).ok())
        .collect();
    paths.sort();
    paths.dedup();
    paths
}

fn build_entries(
    sources: &HashMap<String, SourceData>,
    placements: &HashMap<String, Vec<Placement>>,
) -> Vec<MergeEntry> {
    let mut entries = Vec::new();
    let mut seen = HashSet::new();

    let mut source_ids: Vec<&String> = sources.keys().collect();
    source_ids.sort();
    for source_id in source_ids {
        let source = sources.get(source_id).expect("source id came from map keys");
        let source_placements = placements
            .get(source_id)
            .cloned()
            .unwrap_or_default();

        let mut inodes: HashSet<u64> = source.nodes.keys().copied().collect();
        inodes.extend(source.paths_by_inode.keys().copied());
        let mut inodes: Vec<u64> = inodes.into_iter().collect();
        inodes.sort_unstable();

        for inode in inodes {
            let node = source.nodes.get(&inode);
            let source_paths = source.paths_by_inode.get(&inode);
            let mut path_variants: Vec<(String, String, String)> = Vec::new();
            if let Some(paths) = source_paths {
                for path in paths {
                    let merge_status = if node.is_none() {
                        "dangling_path_without_inode"
                    } else if path.selected {
                        "ok"
                    } else {
                        "unselected_source_path"
                    };
                    if path.path_status == "resolved" {
                        match normalize_source_relative_path(&path.path) {
                            Ok(relative) => path_variants.push((
                                relative,
                                path.path.clone(),
                                merge_status.to_owned(),
                            )),
                            Err(_) => path_variants.push((
                                format!("unresolved/invalid-paths/{}/inode-{}", source_id, inode),
                                path.path.clone(),
                                "invalid_source_path".to_owned(),
                            )),
                        }
                    } else {
                        path_variants.push((
                            format!(".orphans/inode-{inode}"),
                            path.path.clone(),
                            merge_status.to_owned(),
                        ));
                    }
                }
            }
            if path_variants.is_empty() {
                path_variants.push((
                    format!(".orphans/inode-{inode}"),
                    String::new(),
                    "ok".to_owned(),
                ));
            }

            for placement in &source_placements {
                for (relative_path, source_path, merge_status) in &path_variants {
                    let display_path = match join_display_paths(&[
                        placement.base_path.as_str(),
                        relative_path.as_str(),
                    ]) {
                        Ok(path) => path,
                        Err(_) => format!(
                            "unresolved/invalid-paths/{}/inode-{}",
                            source_id, inode
                        ),
                    };
                    let key = (display_path.clone(), source_id.to_owned(), inode);
                    if !seen.insert(key) {
                        continue;
                    }
                    entries.push(MergeEntry {
                        display_path,
                        source_path: source_path.clone(),
                        source_id: source_id.to_owned(),
                        source_device: source.spec.source_device.clone(),
                        source_owner: source.spec.source_owner,
                        source_inode: inode,
                        source_root_bytenr: source.spec.source_root_bytenr,
                        source_root_generation: source.spec.source_root_generation,
                        root_role: source.spec.root_role,
                        selection_confidence: source.spec.selection_confidence.clone(),
                        recovery_quality: source.spec.recovery_quality.clone(),
                        candidate_pool_exhausted: source.spec.candidate_pool_exhausted,
                        file_type: node
                            .map(|row| row.file_type.clone())
                            .unwrap_or_else(|| "unknown".to_owned()),
                        size: node.map(|row| row.size).unwrap_or(0),
                        inode_generation: node.map(|row| row.generation).unwrap_or(0),
                        namespace_status: node
                            .map(|row| row.namespace_status.clone())
                            .unwrap_or_else(|| "conflict".to_owned()),
                        content_status: node
                            .map(|row| row.content_status.clone())
                            .unwrap_or_else(|| "unknown".to_owned()),
                        path_status: if source_path.is_empty() {
                            "synthetic_orphan".to_owned()
                        } else {
                            source_paths
                                .and_then(|paths| paths.iter().find(|path| path.path == source_path.as_str()))
                                .map(|path| path.path_status.clone())
                                .unwrap_or_else(|| "unknown".to_owned())
                        },
                        merge_status: merge_status.clone(),
                        display_parent_owner: placement.display_parent_owner,
                        mounted_from_owner: placement.mounted_from_owner,
                        mount_relation_source: placement.relation_source.clone(),
                    });
                }
            }
        }
    }

    entries
}

fn mark_display_path_collisions(
    entries: &mut [MergeEntry],
    conflicts: &mut Vec<MergeConflict>,
) -> u64 {
    let mut by_path: HashMap<String, Vec<usize>> = HashMap::new();
    for (index, entry) in entries.iter().enumerate() {
        by_path.entry(entry.display_path.clone()).or_default().push(index);
    }

    let mut collision_count = 0_u64;
    for (path, indices) in by_path {
        let identities: HashSet<(&str, u64)> = indices
            .iter()
            .map(|index| (entries[*index].source_id.as_str(), entries[*index].source_inode))
            .collect();
        if identities.len() <= 1 {
            continue;
        }
        collision_count += 1;
        let sources = indices
            .iter()
            .map(|index| {
                format!(
                    "{}:{}:{}",
                    entries[*index].source_id,
                    entries[*index].source_owner,
                    entries[*index].source_inode
                )
            })
            .collect::<Vec<_>>();
        for index in &indices {
            entries[*index].merge_status = "display_path_collision".to_owned();
        }
        conflicts.push(MergeConflict {
            conflict_type: "display_path_collision".to_owned(),
            source_id: None,
            source_owner: None,
            source_inode: None,
            display_path: Some(path),
            details: format!("multiple source identities share this display path: {}", sources.join(", ")),
        });
    }
    collision_count
}

fn write_sqlite(
    path: &Path,
    sources: &HashMap<String, SourceData>,
    entries: &[MergeEntry],
    mounts: &[MergeMountRecord],
    conflicts: &[MergeConflict],
) -> Result<()> {
    if path.exists() {
        fs::remove_file(path)?;
    }
    let mut conn = Connection::open(path)?;
    conn.execute_batch(
        r#"
CREATE TABLE sources (
    id TEXT PRIMARY KEY,
    snapshot_db TEXT NOT NULL,
    snapshot_sha256 TEXT NOT NULL,
    source_device TEXT NOT NULL,
    source_owner INTEGER NOT NULL,
    source_root_bytenr INTEGER NOT NULL,
    source_root_generation INTEGER,
    root_role TEXT NOT NULL,
    selection_confidence TEXT,
    recovery_quality TEXT,
    candidate_pool_exhausted INTEGER,
    display_prefix TEXT
);
CREATE TABLE entries (
    id INTEGER PRIMARY KEY,
    display_path TEXT NOT NULL,
    source_path TEXT NOT NULL,
    source_id TEXT NOT NULL,
    source_device TEXT NOT NULL,
    source_owner INTEGER NOT NULL,
    source_inode INTEGER NOT NULL,
    source_root_bytenr INTEGER NOT NULL,
    source_root_generation INTEGER,
    root_role TEXT NOT NULL,
    selection_confidence TEXT,
    recovery_quality TEXT,
    candidate_pool_exhausted INTEGER,
    file_type TEXT NOT NULL,
    size INTEGER NOT NULL,
    inode_generation INTEGER NOT NULL,
    namespace_status TEXT NOT NULL,
    content_status TEXT NOT NULL,
    path_status TEXT NOT NULL,
    merge_status TEXT NOT NULL,
    display_parent_owner INTEGER,
    mounted_from_owner INTEGER,
    mount_relation_source TEXT,
    FOREIGN KEY(source_id) REFERENCES sources(id)
);
CREATE TABLE mounts (
    id INTEGER PRIMARY KEY,
    parent_input TEXT NOT NULL,
    parent_owner INTEGER NOT NULL,
    parent_inode INTEGER,
    mount_resolution_mode TEXT NOT NULL,
    source_dirid INTEGER,
    child_input TEXT NOT NULL,
    child_owner INTEGER NOT NULL,
    mount_name TEXT NOT NULL,
    relation_source TEXT NOT NULL,
    target_resolved INTEGER NOT NULL,
    parent_path_resolved INTEGER NOT NULL,
    display_path TEXT,
    status TEXT NOT NULL
);
CREATE TABLE conflicts (
    id INTEGER PRIMARY KEY,
    conflict_type TEXT NOT NULL,
    source_id TEXT,
    source_owner INTEGER,
    source_inode INTEGER,
    display_path TEXT,
    details TEXT NOT NULL
);
CREATE INDEX idx_entries_display_path ON entries(display_path);
CREATE INDEX idx_entries_source_identity ON entries(source_id, source_inode);
CREATE INDEX idx_entries_owner_inode ON entries(source_owner, source_inode);
CREATE INDEX idx_entries_role ON entries(root_role);
CREATE INDEX idx_entries_merge_status ON entries(merge_status);
CREATE INDEX idx_mounts_parent ON mounts(parent_input, parent_inode);
CREATE INDEX idx_mounts_child ON mounts(child_input);
CREATE VIEW files AS SELECT * FROM entries WHERE file_type != 'directory';
CREATE VIEW directories AS SELECT * FROM entries WHERE file_type = 'directory';
"#,
    )?;

    let tx = conn.transaction()?;
    let mut source_ids: Vec<&String> = sources.keys().collect();
    source_ids.sort();
    for source_id in source_ids {
        let source = sources.get(source_id).expect("source id came from map keys");
        tx.execute(
            "INSERT INTO sources(id, snapshot_db, snapshot_sha256, source_device, source_owner,
                                 source_root_bytenr, source_root_generation, root_role,
                                 selection_confidence, recovery_quality, candidate_pool_exhausted,
                                 display_prefix)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                &source.spec.id,
                source.spec.snapshot_db.display().to_string(),
                &source.snapshot_sha256,
                &source.spec.source_device,
                source.spec.source_owner as i64,
                source.spec.source_root_bytenr as i64,
                source.spec.source_root_generation.map(|value| value as i64),
                source.spec.root_role.as_str(),
                source.spec.selection_confidence.as_deref(),
                source.spec.recovery_quality.as_deref(),
                source.spec.candidate_pool_exhausted.map(|value| value as i64),
                source.spec.display_prefix.as_deref(),
            ],
        )?;
    }

    for entry in entries {
        tx.execute(
            "INSERT INTO entries(display_path, source_path, source_id, source_device, source_owner,
                                 source_inode, source_root_bytenr, source_root_generation, root_role,
                                 selection_confidence, recovery_quality, candidate_pool_exhausted,
                                 file_type, size, inode_generation, namespace_status, content_status,
                                 path_status, merge_status, display_parent_owner, mounted_from_owner,
                                 mount_relation_source)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)",
            params![
                &entry.display_path,
                &entry.source_path,
                &entry.source_id,
                &entry.source_device,
                entry.source_owner as i64,
                entry.source_inode as i64,
                entry.source_root_bytenr as i64,
                entry.source_root_generation.map(|value| value as i64),
                entry.root_role.as_str(),
                entry.selection_confidence.as_deref(),
                entry.recovery_quality.as_deref(),
                entry.candidate_pool_exhausted.map(|value| value as i64),
                &entry.file_type,
                entry.size as i64,
                entry.inode_generation as i64,
                &entry.namespace_status,
                &entry.content_status,
                &entry.path_status,
                &entry.merge_status,
                entry.display_parent_owner.map(|value| value as i64),
                entry.mounted_from_owner.map(|value| value as i64),
                entry.mount_relation_source.as_deref(),
            ],
        )?;
    }

    for mount in mounts {
        tx.execute(
            "INSERT INTO mounts(parent_input, parent_owner, parent_inode, mount_resolution_mode,
                                source_dirid, child_input, child_owner,
                                mount_name, relation_source, target_resolved, parent_path_resolved,
                                display_path, status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                &mount.parent_input,
                mount.parent_owner as i64,
                mount.parent_inode.map(|value| value as i64),
                mount.mount_resolution_mode,
                mount.source_dirid.map(|value| value as i64),
                &mount.child_input,
                mount.child_owner as i64,
                &mount.mount_name,
                &mount.relation_source,
                mount.target_resolved as i64,
                mount.parent_path_resolved as i64,
                mount.display_path.as_deref(),
                &mount.status,
            ],
        )?;
    }

    for conflict in conflicts {
        tx.execute(
            "INSERT INTO conflicts(conflict_type, source_id, source_owner, source_inode, display_path, details)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                &conflict.conflict_type,
                conflict.source_id.as_deref(),
                conflict.source_owner.map(|value| value as i64),
                conflict.source_inode.map(|value| value as i64),
                conflict.display_path.as_deref(),
                &conflict.details,
            ],
        )?;
    }
    tx.commit()?;
    Ok(())
}

fn write_jsonl<T: Serialize>(path: &Path, records: &[T]) -> Result<()> {
    let mut writer = BufWriter::new(File::create(path)?);
    for record in records {
        writeln!(writer, "{}", serde_json::to_string(record)?)?;
    }
    writer.flush()?;
    Ok(())
}

fn normalize_source_relative_path(path: &str) -> Result<String> {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    normalize_display_path(trimmed)
}

fn normalize_display_path(path: &str) -> Result<String> {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        bail!("path must not be empty");
    }
    let mut components = Vec::new();
    for component in trimmed.split('/') {
        if component.is_empty() || component == "." || component == ".." || component.contains('\0') {
            bail!("unsafe path component {:?}", component);
        }
        components.push(component);
    }
    Ok(components.join("/"))
}

fn normalize_single_component(value: &str) -> Result<&str> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.contains('/')
        || value.contains('\0')
    {
        bail!("unsafe single path component {:?}", value);
    }
    Ok(value)
}

fn join_display_paths(parts: &[&str]) -> Result<String> {
    let mut components = Vec::new();
    for part in parts {
        let trimmed = part.trim_matches('/');
        if trimmed.is_empty() {
            continue;
        }
        for component in trimmed.split('/') {
            if component.is_empty() || component == "." || component == ".." || component.contains('\0') {
                bail!("unsafe path component {:?}", component);
            }
            components.push(component);
        }
    }
    if components.is_empty() {
        bail!("joined display path is empty");
    }
    Ok(components.join("/"))
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 1 << 20];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn render_summary_markdown(summary: &SnapshotMergeSummary) -> String {
    let mut out = String::new();
    out.push_str("# Snapshot Merge v1 Summary\n\n");
    out.push_str(
        "> This is a provenance-preserving catalog merge. It does not merge Btrfs tree blocks and is not a mountable filesystem image.\n\n",
    );
    out.push_str(&format!("- schema_version: {}\n", summary.schema_version));
    out.push_str(&format!("- inputs: {}\n", summary.inputs_total));
    out.push_str(&format!(
        "- mounts: {} (resolved: {}, unresolved: {})\n",
        summary.mounts_total, summary.mounts_resolved, summary.mounts_unresolved
    ));
    out.push_str(&format!(
        "- entries: {} (files: {}, directories: {})\n",
        summary.entries_total, summary.files_total, summary.directories_total
    ));
    out.push_str(&format!(
        "- synthetic orphan entries: {}\n",
        summary.synthetic_orphan_entries
    ));
    out.push_str(&format!(
        "- dangling path entries: {}\n",
        summary.dangling_path_entries
    ));
    out.push_str(&format!("- invalid path entries: {}\n", summary.invalid_path_entries));
    out.push_str(&format!(
        "- display path collisions: {}\n\n",
        summary.display_path_collisions
    ));
    out.push_str("## Inputs\n\n");
    out.push_str("| id | device | owner | root | generation | role | confidence | quality | nodes | paths | placements |\n");
    out.push_str("|---|---|---:|---:|---:|---|---|---|---:|---:|---:|\n");
    for source in &summary.sources {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
            source.id,
            source.source_device,
            source.source_owner,
            source.source_root_bytenr,
            source
                .source_root_generation
                .map(|value| value.to_string())
                .unwrap_or_else(|| "unknown".to_owned()),
            source.root_role.as_str(),
            source.selection_confidence.as_deref().unwrap_or("unknown"),
            source.recovery_quality.as_deref().unwrap_or("unknown"),
            source.nodes_loaded,
            source.source_paths_loaded,
            source.placements,
        ));
    }
    out
}
