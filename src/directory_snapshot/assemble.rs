// SPDX-License-Identifier: GPL-3.0-or-later

use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::PathBuf;

pub const CATALOG_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone)]
pub struct AssembleOptions {
    pub snapshot_db: PathBuf,
    pub manifest: Option<PathBuf>,
    pub output_dir: PathBuf,
    pub force: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopLevelSummary {
    pub name: String,
    pub kind: String, // "known" | "snapshot-aggregate" | "unresolved"
    pub owners: Vec<u64>,
    pub file_count: u64,
    pub directory_count: u64,
    pub total_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssembleSummary {
    pub schema_version: u32,
    pub source_snapshot_db: String,
    pub owners_total: u64,
    pub mounts_total: u64,
    pub mounts_resolved: u64,
    pub mounts_target_missing: u64,
    pub directories_total: u64,
    pub files_total: u64,
    pub resolved_path_count: u64,
    pub unresolved_count: u64,
    pub orphan_count: u64,
    pub conflict_count: u64,
    pub invalid_count: u64,
    pub content_complete: u64,
    pub content_partial: u64,
    pub content_missing: u64,
    pub content_unknown: u64,
    pub exported_file_count: u64,
    pub exported_total_size: u64,
    pub top_level: Vec<TopLevelSummary>,
}

struct NodeRow {
    file_type: String,
    generation: i64,
    size: i64,
    namespace_status: String,
    content_status: String,
}

struct MountEdge {
    owner: u64,
    #[allow(dead_code)]
    parent_inode: u64,
    child_owner: u64,
    mount_name: String,
}

/// Owners with a documented real-world identity (see OWNER_INVENTORY.md) get
/// a fixed, named top-level slot instead of being placed wherever a mount
/// edge happens to reference them -- a schedule directory's "latest" dated
/// slot can incidentally point straight at a live subvolume like this one,
/// but that is supplementary evidence, not its primary location.
fn known_top_level_name(owner: u64) -> Option<&'static str> {
    match owner {
        256 => Some("主数据卷"),
        259 => Some("应用共享"),
        81891 => Some("系统根"),
        81900 => Some("主快照根"),
        _ => None,
    }
}

/// The snapshot-schedule directory owners: pure organizational containers
/// whose directory entries mount other subvolumes by timestamped name (see
/// OWNER_INVENTORY.md section 4.1). Their own entries are never shown
/// as their own top-level folder; every non-known-identity mount target
/// they reference is aggregated into one merged "快照" folder instead.
const SNAPSHOT_SCHEDULE_OWNERS: [u64; 6] = [265, 266, 267, 268, 269, 272];

pub fn assemble(options: &AssembleOptions) -> Result<AssembleSummary> {
    if options.output_dir.exists() && !options.force {
        let has_content = fs::read_dir(&options.output_dir)
            .map(|mut entries| entries.next().is_some())
            .unwrap_or(false);
        if has_content {
            bail!(
                "output directory {} already has content (use --force to rebuild)",
                options.output_dir.display()
            );
        }
    }
    fs::create_dir_all(&options.output_dir)?;
    fs::create_dir_all(options.output_dir.join("filesystem"))?;
    fs::create_dir_all(options.output_dir.join("unresolved/subvolumes"))?;
    fs::create_dir_all(options.output_dir.join("conflicts"))?;
    fs::create_dir_all(options.output_dir.join("shards"))?;
    fs::write(
        options.output_dir.join("filesystem/README.txt"),
        "This directory is intentionally empty on disk -- with hundreds of thousands \
         of catalog entries, writing one placeholder file per entry here was avoided \
         on purpose. Browse the actual catalog via ../index.html (open in a browser), \
         or query ../catalog.sqlite / ../files.jsonl / ../directories.jsonl directly.\n",
    )?;
    fs::write(
        options.output_dir.join("unresolved/README.txt"),
        "Orphan inodes, unconfirmed subvolume mounts, and other unresolved evidence \
         live in files.jsonl/directories.jsonl (display_path starting with \
         \"unresolved/\") and catalog.sqlite, not as individual files here. \
         Browse via ../index.html.\n",
    )?;
    fs::write(
        options.output_dir.join("conflicts/README.txt"),
        "See conflicts.jsonl in this directory for every conflict record, or query \
         catalog.sqlite / files.jsonl (namespace_status='conflict') for conflicted files.\n",
    )?;

    let conn = Connection::open_with_flags(&options.snapshot_db, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("failed to open snapshot db {}", options.snapshot_db.display()))?;

    // --- load nodes ---
    let mut nodes: HashMap<(u64, u64), NodeRow> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT owner, inode, file_type, generation, size, namespace_status, content_status FROM nodes",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)? as u64,
                row.get::<_, i64>(1)? as u64,
                NodeRow {
                    file_type: row.get(2)?,
                    generation: row.get(3)?,
                    size: row.get(4)?,
                    namespace_status: row.get(5)?,
                    content_status: row.get(6)?,
                },
            ))
        })?;
        for row in rows {
            let (owner, inode, node) = row?;
            nodes.insert((owner, inode), node);
        }
    }
    let owners_total: HashSet<u64> = nodes.keys().map(|(owner, _)| *owner).collect();

    // --- load resolved paths, grouping every hardlink path per (owner,inode) ---
    let mut paths_by_owner_inode: HashMap<(u64, u64), Vec<String>> = HashMap::new();
    let mut orphan_count = 0_u64;
    {
        let mut stmt = conn.prepare("SELECT owner, inode, resolved_path, path_status FROM paths")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)? as u64,
                row.get::<_, i64>(1)? as u64,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        for row in rows {
            let (owner, inode, path, status) = row?;
            if status == "resolved" {
                paths_by_owner_inode.entry((owner, inode)).or_default().push(path);
            } else {
                orphan_count += 1;
            }
        }
    }

    // --- load subvolume mount edges ---
    let mut mount_edges: Vec<MountEdge> = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT owner, parent_inode, child_inode, name_display FROM edges WHERE item_type = 'subvolume_mount'",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(MountEdge {
                owner: row.get::<_, i64>(0)? as u64,
                parent_inode: row.get::<_, i64>(1)? as u64,
                child_owner: row.get::<_, i64>(2)? as u64,
                mount_name: row.get(3)?,
            })
        })?;
        for row in rows {
            mount_edges.push(row?);
        }
    }

    let mut mounts_resolved = 0_u64;
    let mut mounts_target_missing = 0_u64;
    let mut mount_records: Vec<Value> = Vec::new();
    let mut mounted_owners: HashSet<u64> = HashSet::new();

    // Snapshot-schedule aggregation: every mount target from a schedule
    // owner that is NOT itself a known top-level identity gets merged into
    // one "快照" folder, keyed by mount name (deduplicated across the six
    // schedule owners, since the same date can appear in more than one).
    let mut snapshot_slots: HashMap<String, u64> = HashMap::new(); // name -> target owner
    for edge in &mount_edges {
        let target_exists = owners_total.contains(&edge.child_owner);
        if target_exists {
            mounts_resolved += 1;
        } else {
            mounts_target_missing += 1;
        }
        if SNAPSHOT_SCHEDULE_OWNERS.contains(&edge.owner)
            && known_top_level_name(edge.child_owner).is_none()
            && target_exists
        {
            snapshot_slots.entry(edge.mount_name.clone()).or_insert(edge.child_owner);
            mounted_owners.insert(edge.child_owner);
        }
        mount_records.push(json!({
            "parent_owner": edge.owner,
            "parent_inode": edge.parent_inode,
            "child_owner": edge.child_owner,
            "mount_name": edge.mount_name,
            "target_resolved": target_exists,
        }));
    }

    // --- assemble the catalog: three phases (known top-level, snapshot
    // aggregate, then everything else falls to unresolved/subvolumes) ---
    let manifest_index = if let Some(manifest_path) = &options.manifest {
        load_manifest(manifest_path)?
    } else {
        HashMap::new()
    };

    let mut directories: Vec<Value> = Vec::new();
    let mut files: Vec<Value> = Vec::new();
    let mut top_level_stats: HashMap<String, TopLevelSummary> = HashMap::new();

    let mut placed_owners: HashSet<u64> = HashSet::new();

    // Phase 1: known top-level identities.
    for owner in owners_total.iter().copied() {
        if let Some(name) = known_top_level_name(owner) {
            emit_owner_subtree(
                owner,
                name,
                "known",
                &nodes,
                &paths_by_owner_inode,
                &manifest_index,
                &mut directories,
                &mut files,
                &mut top_level_stats,
            );
            placed_owners.insert(owner);
        }
    }

    // Phase 2: snapshot-schedule aggregate, one merged "快照" folder.
    let mut slot_names: Vec<&String> = snapshot_slots.keys().collect();
    slot_names.sort();
    for slot_name in slot_names {
        let owner = snapshot_slots[slot_name];
        if placed_owners.contains(&owner) {
            continue; // already placed as a known top-level identity
        }
        let prefix = format!("快照/{slot_name}");
        emit_owner_subtree(
            owner,
            &prefix,
            "snapshot-aggregate",
            &nodes,
            &paths_by_owner_inode,
            &manifest_index,
            &mut directories,
            &mut files,
            &mut top_level_stats,
        );
        placed_owners.insert(owner);
    }

    // Phase 3: anything left (including the schedule-directory owners
    // themselves, and any owner never referenced by a mount edge at all)
    // goes to unresolved/subvolumes/owner-<id> -- never guessed.
    let mut leftover: Vec<u64> = owners_total.difference(&placed_owners).copied().collect();
    leftover.sort_unstable();
    for owner in leftover {
        let prefix = format!("unresolved/subvolumes/owner-{owner}");
        emit_owner_subtree(
            owner,
            &prefix,
            "unresolved",
            &nodes,
            &paths_by_owner_inode,
            &manifest_index,
            &mut directories,
            &mut files,
            &mut top_level_stats,
        );
    }

    // --- conflicts: copy the snapshot's own conflict records straight through ---
    let mut conflicts: Vec<Value> = Vec::new();
    {
        let mut stmt = conn.prepare("SELECT owner, inode, conflict_type, details FROM conflicts")?;
        let rows = stmt.query_map([], |row| {
            Ok(json!({
                "owner": row.get::<_, i64>(0)? as u64,
                "inode": row.get::<_, Option<i64>>(1)?,
                "conflict_type": row.get::<_, String>(2)?,
                "details": row.get::<_, String>(3)?,
            }))
        })?;
        for row in rows {
            conflicts.push(row?);
        }
    }

    // --- write outputs ---
    write_jsonl(&options.output_dir.join("directories.jsonl"), &directories)?;
    write_jsonl(&options.output_dir.join("files.jsonl"), &files)?;
    write_jsonl(&options.output_dir.join("mounts.jsonl"), &mount_records)?;
    write_jsonl(&options.output_dir.join("conflicts/conflicts.jsonl"), &conflicts)?;

    write_catalog_sqlite(&options.output_dir.join("catalog.sqlite"), &directories, &files, &mount_records)?;
    let mut browsable: Vec<&Value> = Vec::with_capacity(files.len() + directories.len());
    browsable.extend(directories.iter());
    browsable.extend(files.iter());
    write_search_shards(&options.output_dir.join("shards"), &browsable)?;
    write_index_html(&options.output_dir)?;

    let mut invalid_count = 0_u64;
    let mut conflict_count = 0_u64;
    let mut content_complete = 0_u64;
    let mut content_partial = 0_u64;
    let mut content_missing = 0_u64;
    let mut content_unknown = 0_u64;
    let mut resolved_path_count = 0_u64;
    let mut exported_file_count = 0_u64;
    let mut exported_total_size = 0_u64;
    for f in &files {
        match f["namespace_status"].as_str().unwrap_or("") {
            "invalid" => invalid_count += 1,
            "conflict" => conflict_count += 1,
            _ => {}
        }
        match f["content_status"].as_str().unwrap_or("") {
            "complete" => content_complete += 1,
            "partial" => content_partial += 1,
            "missing" => content_missing += 1,
            _ => content_unknown += 1,
        }
        resolved_path_count += 1;
        if f["exported"].as_bool().unwrap_or(false) {
            exported_file_count += 1;
            exported_total_size += f["size"].as_u64().unwrap_or(0);
        }
    }

    let mut top_level: Vec<TopLevelSummary> = top_level_stats.into_values().collect();
    top_level.sort_by(|a, b| a.name.cmp(&b.name));

    let summary = AssembleSummary {
        schema_version: CATALOG_SCHEMA_VERSION,
        source_snapshot_db: options.snapshot_db.display().to_string(),
        owners_total: owners_total.len() as u64,
        mounts_total: mount_edges.len() as u64,
        mounts_resolved,
        mounts_target_missing,
        directories_total: directories.len() as u64,
        files_total: files.len() as u64,
        resolved_path_count,
        unresolved_count: leftover_count(&top_level),
        orphan_count,
        conflict_count,
        invalid_count,
        content_complete,
        content_partial,
        content_missing,
        content_unknown,
        exported_file_count,
        exported_total_size,
        top_level,
    };

    fs::write(options.output_dir.join("summary.json"), serde_json::to_string_pretty(&summary)?)?;
    fs::write(options.output_dir.join("summary.md"), render_summary_markdown(&summary))?;

    Ok(summary)
}

fn leftover_count(top_level: &[TopLevelSummary]) -> u64 {
    top_level
        .iter()
        .filter(|t| t.kind == "unresolved")
        .map(|t| t.file_count + t.directory_count)
        .sum()
}

/// Every inode belonging to `owner` is emitted exactly once, regardless of
/// whether it has a resolved path -- an inode with only an orphan/synthetic
/// path (or no path row at all) still gets a real, findable catalog entry,
/// just under a fixed `unresolved/orphan-inodes/owner-<id>/inode-<n>`
/// location instead of the assembled `prefix`. Earlier this only iterated
/// resolved paths, which silently dropped every orphan inode from the
/// catalog entirely (e.g. owner=81900 is ~126k inodes, only 1 resolved --
/// the other 126,173 never appeared anywhere in files.jsonl/directories.jsonl).
#[allow(clippy::too_many_arguments)]
fn emit_owner_subtree(
    owner: u64,
    prefix: &str,
    kind: &str,
    nodes: &HashMap<(u64, u64), NodeRow>,
    paths_by_owner_inode: &HashMap<(u64, u64), Vec<String>>,
    manifest_index: &HashMap<(u64, u64), Vec<String>>,
    directories: &mut Vec<Value>,
    files: &mut Vec<Value>,
    top_level_stats: &mut HashMap<String, TopLevelSummary>,
) {
    let top_name = prefix.split('/').next().unwrap_or(prefix).to_owned();
    ensure_stat_owner(top_level_stats, &top_name, kind, owner);

    // Union of every inode with a `nodes` row AND every inode a resolved
    // path points at -- a path can reference an inode that has no
    // INODE_ITEM at all (fs-map's own "path_target_without_inode" conflict
    // kind). Driving this off `nodes` alone silently dropped those from the
    // catalog entirely instead of surfacing them with synthesized metadata.
    let mut inode_set: HashSet<u64> = nodes.keys().filter(|(o, _)| *o == owner).map(|(_, inode)| *inode).collect();
    inode_set.extend(paths_by_owner_inode.keys().filter(|(o, _)| *o == owner).map(|(_, inode)| *inode));
    let mut inodes: Vec<u64> = inode_set.into_iter().collect();
    inodes.sort_unstable();

    let orphan_stat_name = "unresolved".to_owned();

    for inode in inodes {
        let key = (owner, inode);
        let default_node = NodeRow {
            file_type: "unknown".to_owned(),
            generation: 0,
            size: 0,
            namespace_status: "uncertain".to_owned(),
            content_status: "unknown".to_owned(),
        };
        let node = nodes.get(&key).unwrap_or(&default_node);
        let (file_type, generation, size, namespace_status, content_status) =
            (node.file_type.as_str(), node.generation, node.size, node.namespace_status.as_str(), node.content_status.as_str());
        let export_paths = manifest_index.get(&key).cloned().unwrap_or_default();
        let exported = !export_paths.is_empty();

        let resolved_paths = paths_by_owner_inode.get(&key);
        let (display_paths, target_stat_name, resolved_from) = match resolved_paths {
            Some(paths) if !paths.is_empty() => {
                let mapped: Vec<String> = paths
                    .iter()
                    .map(|p| format!("{prefix}{}", if p == "/" { String::new() } else { p.clone() }))
                    .collect();
                (mapped, top_name.clone(), kind.to_owned())
            }
            _ => (
                vec![format!("unresolved/orphan-inodes/owner-{owner}/inode-{inode}")],
                orphan_stat_name.clone(),
                "orphan-inode".to_owned(),
            ),
        };
        let display_path = display_paths.first().cloned().unwrap_or_else(|| prefix.to_owned());

        let record = json!({
            "display_path": display_path,
            "all_paths": display_paths,
            "owner": owner,
            "inode": inode,
            "file_type": file_type,
            "size": size,
            "generation": generation,
            "namespace_status": namespace_status,
            "content_status": content_status,
            "source_root": owner,
            "resolved_from": resolved_from,
            "exported": exported,
            "export_paths": export_paths,
        });

        let stat_kind = if target_stat_name == top_name { kind } else { "unresolved" };
        ensure_stat_owner(top_level_stats, &target_stat_name, stat_kind, owner);
        let target_stat = top_level_stats.get_mut(&target_stat_name).expect("just inserted above");

        if file_type == "directory" {
            target_stat.directory_count += 1;
            directories.push(record);
        } else {
            target_stat.file_count += 1;
            target_stat.total_size += size.max(0) as u64;
            files.push(record);
        }
    }
}

fn ensure_stat_owner(top_level_stats: &mut HashMap<String, TopLevelSummary>, name: &str, kind: &str, owner: u64) {
    let entry = top_level_stats.entry(name.to_owned()).or_insert_with(|| TopLevelSummary {
        name: name.to_owned(),
        kind: kind.to_owned(),
        owners: Vec::new(),
        file_count: 0,
        directory_count: 0,
        total_size: 0,
    });
    if !entry.owners.contains(&owner) {
        entry.owners.push(owner);
    }
}

fn load_manifest(path: &std::path::Path) -> Result<HashMap<(u64, u64), Vec<String>>> {
    let text = fs::read_to_string(path)?;
    let value: Value = serde_json::from_str(&text)?;
    let mut index: HashMap<(u64, u64), Vec<String>> = HashMap::new();
    if let Some(entries) = value.get("entries").and_then(Value::as_array) {
        for entry in entries {
            let owner = entry.get("owner").and_then(Value::as_u64);
            let inode = entry.get("inode").and_then(Value::as_u64);
            let output = entry.get("output").and_then(Value::as_str);
            if let (Some(owner), Some(inode), Some(output)) = (owner, inode, output) {
                index.entry((owner, inode)).or_default().push(output.to_owned());
            }
        }
    }
    Ok(index)
}

fn write_jsonl(path: &std::path::Path, records: &[Value]) -> Result<()> {
    let mut out = BufWriter::new(File::create(path)?);
    for record in records {
        writeln!(out, "{record}")?;
    }
    Ok(())
}

fn write_catalog_sqlite(path: &std::path::Path, directories: &[Value], files: &[Value], mounts: &[Value]) -> Result<()> {
    if path.exists() {
        fs::remove_file(path)?;
    }
    let mut conn = Connection::open(path)?;
    conn.execute_batch(
        r#"
CREATE TABLE directories (
    id INTEGER PRIMARY KEY, display_path TEXT NOT NULL, owner INTEGER NOT NULL, inode INTEGER NOT NULL,
    generation INTEGER NOT NULL, namespace_status TEXT NOT NULL, content_status TEXT NOT NULL, resolved_from TEXT NOT NULL
);
CREATE TABLE files (
    id INTEGER PRIMARY KEY, display_path TEXT NOT NULL, owner INTEGER NOT NULL, inode INTEGER NOT NULL,
    file_type TEXT NOT NULL, size INTEGER NOT NULL, generation INTEGER NOT NULL,
    namespace_status TEXT NOT NULL, content_status TEXT NOT NULL, resolved_from TEXT NOT NULL,
    all_paths TEXT NOT NULL, exported INTEGER NOT NULL, export_paths TEXT NOT NULL
);
CREATE TABLE mounts (
    id INTEGER PRIMARY KEY, parent_owner INTEGER NOT NULL, parent_inode INTEGER NOT NULL,
    child_owner INTEGER NOT NULL, mount_name TEXT NOT NULL, target_resolved INTEGER NOT NULL
);
CREATE INDEX idx_files_owner_inode ON files(owner, inode);
CREATE INDEX idx_files_path ON files(display_path);
CREATE INDEX idx_directories_owner_inode ON directories(owner, inode);
"#,
    )?;
    let tx = conn.transaction()?;
    for d in directories {
        tx.execute(
            "INSERT INTO directories(display_path, owner, inode, generation, namespace_status, content_status, resolved_from)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                d["display_path"].as_str().unwrap_or_default(),
                d["owner"].as_i64().unwrap_or_default(),
                d["inode"].as_i64().unwrap_or_default(),
                d["generation"].as_i64().unwrap_or_default(),
                d["namespace_status"].as_str().unwrap_or_default(),
                d["content_status"].as_str().unwrap_or_default(),
                d["resolved_from"].as_str().unwrap_or_default(),
            ],
        )?;
    }
    for f in files {
        tx.execute(
            "INSERT INTO files(display_path, owner, inode, file_type, size, generation, namespace_status, content_status,
                                resolved_from, all_paths, exported, export_paths)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                f["display_path"].as_str().unwrap_or_default(),
                f["owner"].as_i64().unwrap_or_default(),
                f["inode"].as_i64().unwrap_or_default(),
                f["file_type"].as_str().unwrap_or_default(),
                f["size"].as_i64().unwrap_or_default(),
                f["generation"].as_i64().unwrap_or_default(),
                f["namespace_status"].as_str().unwrap_or_default(),
                f["content_status"].as_str().unwrap_or_default(),
                f["resolved_from"].as_str().unwrap_or_default(),
                f["all_paths"].to_string(),
                f["exported"].as_bool().unwrap_or(false) as i64,
                f["export_paths"].to_string(),
            ],
        )?;
    }
    for m in mounts {
        tx.execute(
            "INSERT INTO mounts(parent_owner, parent_inode, child_owner, mount_name, target_resolved)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                m["parent_owner"].as_i64().unwrap_or_default(),
                m["parent_inode"].as_i64().unwrap_or_default(),
                m["child_owner"].as_i64().unwrap_or_default(),
                m["mount_name"].as_str().unwrap_or_default(),
                m["target_resolved"].as_bool().unwrap_or(false) as i64,
            ],
        )?;
    }
    tx.commit()?;
    Ok(())
}

const SHARD_SIZE: usize = 2000;

/// Writes the browsable file listing as numbered `.js` shards
/// (`window.CATALOG_SHARDS[n] = [...]`) instead of one giant JSON blob, so
/// `index.html` can load them progressively via `<script src>` tags -- this
/// works from a plain `file://` URL with no local server and no CORS issues,
/// and never requires generating one placeholder file per catalog entry.
fn write_search_shards(dir: &std::path::Path, files: &[&Value]) -> Result<u32> {
    let mut shard_count = 0_u32;
    for (index, chunk) in files.chunks(SHARD_SIZE).enumerate() {
        let compact: Vec<Value> = chunk
            .iter()
            .map(|f| {
                json!({
                    "p": f["display_path"], "o": f["owner"], "i": f["inode"], "t": f["file_type"],
                    "s": f["size"], "n": f["namespace_status"], "c": f["content_status"], "e": f["exported"],
                })
            })
            .collect();
        let body = format!(
            "window.CATALOG_SHARDS = window.CATALOG_SHARDS || []; window.CATALOG_SHARDS[{index}] = {};\n",
            serde_json::to_string(&compact)?
        );
        fs::write(dir.join(format!("shard-{index}.js")), body)?;
        shard_count = (index + 1) as u32;
    }
    fs::write(
        dir.join("manifest.js"),
        format!("window.CATALOG_SHARD_COUNT = {shard_count};\n"),
    )?;
    Ok(shard_count)
}

fn render_summary_markdown(summary: &AssembleSummary) -> String {
    let mut out = String::new();
    out.push_str("# Old Filesystem Catalog Summary\n\n");
    out.push_str(&format!("- schema_version: {}\n", summary.schema_version));
    out.push_str(&format!("- source snapshot db: `{}`\n", summary.source_snapshot_db));
    out.push_str(&format!("- owners: {}\n", summary.owners_total));
    out.push_str(&format!(
        "- mounts: {} (resolved: {}, target missing: {})\n",
        summary.mounts_total, summary.mounts_resolved, summary.mounts_target_missing
    ));
    out.push_str(&format!(
        "- directories: {}, files: {}\n",
        summary.directories_total, summary.files_total
    ));
    out.push_str(&format!(
        "- orphan: {}, conflict: {}, invalid: {}\n",
        summary.orphan_count, summary.conflict_count, summary.invalid_count
    ));
    out.push_str(&format!(
        "- content complete/partial/missing/unknown: {}/{}/{}/{}\n",
        summary.content_complete, summary.content_partial, summary.content_missing, summary.content_unknown
    ));
    out.push_str(&format!(
        "- exported files: {} ({:.2} GB)\n\n",
        summary.exported_file_count,
        summary.exported_total_size as f64 / 1e9
    ));
    out.push_str("## Top-level directories\n\n");
    out.push_str("| name | kind | owners | files | dirs | size (GB) |\n");
    out.push_str("|---|---|---|---:|---:|---:|\n");
    for t in &summary.top_level {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {:.2} |\n",
            t.name,
            t.kind,
            t.owners.iter().map(|o| o.to_string()).collect::<Vec<_>>().join(","),
            t.file_count,
            t.directory_count,
            t.total_size as f64 / 1e9,
        ));
    }
    out
}

fn write_index_html(output_dir: &std::path::Path) -> Result<()> {
    let html = include_str!("catalog_index.html");
    fs::write(output_dir.join("index.html"), html)?;
    Ok(())
}
