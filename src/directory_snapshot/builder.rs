// SPDX-License-Identifier: GPL-3.0-or-later

use crate::directory_snapshot::types::*;
use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection, OpenFlags};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const ROOT_ITEM_KEY_TYPES: [u8; 3] = [132, 144, 156];

#[derive(Debug, Clone)]
struct InodeRow {
    owner: u64,
    inode: u64,
    generation: u64,
    size: u64,
    mode: u32,
    nlink: u32,
    status: String,
}

#[derive(Debug, Clone)]
struct EdgeRow {
    owner: u64,
    parent_inode: u64,
    child_inode: u64,
    name_raw: String,
    name_display: String,
    item_type: String,
    source_bytenr: Option<u64>,
    source_generation: Option<u64>,
    source_key: String,
    confidence: &'static str,
}

#[derive(Debug, Clone)]
struct PathRow {
    owner: u64,
    inode: u64,
    resolved_path: String,
    path_status: String,
    evidence_count: u64,
    selected: bool,
}

#[derive(Debug, Clone)]
struct ConflictRow {
    owner: u64,
    inode: Option<u64>,
    conflict_type: String,
    details: String,
}

#[derive(Default)]
struct OwnerData {
    owner: u64,
    has_fs_map: bool,
    root_inode: Option<u64>,
    tree_completed: bool,
    tree_missing_branches: u64,
    inodes: HashMap<u64, InodeRow>,
    edges: Vec<EdgeRow>,
    paths: Vec<PathRow>,
    conflicts: Vec<ConflictRow>,
}

pub fn dry_run_stats(options: &DirectorySnapshotOptions) -> Result<DirectorySnapshotSummary> {
    build_internal(options, true)
}

pub fn build(options: &DirectorySnapshotOptions) -> Result<DirectorySnapshotSummary> {
    if options.output_dir.exists() && !options.force && !options.dry_run {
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
    build_internal(options, false)
}

fn build_internal(options: &DirectorySnapshotOptions, dry_run: bool) -> Result<DirectorySnapshotSummary> {
    let mut inputs = Vec::new();
    let mut owners: HashMap<u64, OwnerData> = HashMap::new();

    for db_path in &options.fs_map_dbs {
        inputs.push(hash_input(db_path)?);
        load_fs_map_db(db_path, &mut owners)
            .with_context(|| format!("failed to read fs-map database {}", db_path.display()))?;
    }
    for tree_path in &options.tree_walk_reports {
        inputs.push(hash_input(tree_path)?);
        load_tree_walk_report(tree_path, &mut owners)
            .with_context(|| format!("failed to read tree-walk report {}", tree_path.display()))?;
    }

    let manifest_index = if let Some(manifest_path) = &options.manifest {
        inputs.push(hash_input(manifest_path)?);
        load_manifest(manifest_path)
            .with_context(|| format!("failed to read manifest {}", manifest_path.display()))?
    } else {
        HashMap::new()
    };

    // Determinism: always process owners in a fixed order.
    let mut owner_ids: Vec<u64> = owners.keys().copied().collect();
    owner_ids.sort_unstable();

    let mut owner_summaries = Vec::new();
    let mut total_nodes = 0_u64;
    let mut total_edges = 0_u64;
    let mut total_paths = 0_u64;
    let mut total_conflicts = 0_u64;

    let mut sqlite_conn = if dry_run {
        None
    } else {
        fs::create_dir_all(&options.output_dir)?;
        let db_path = options.output_dir.join("directory_snapshot.sqlite");
        if db_path.exists() {
            fs::remove_file(&db_path)?;
        }
        let conn = Connection::open(&db_path)?;
        init_output_schema(&conn)?;
        Some(conn)
    };

    let mut entries_writer = if dry_run {
        None
    } else {
        Some(BufWriter::new(File::create(
            options.output_dir.join("entries.jsonl"),
        )?))
    };
    let mut conflicts_writer = if dry_run {
        None
    } else {
        Some(BufWriter::new(File::create(
            options.output_dir.join("conflicts.jsonl"),
        )?))
    };

    if !dry_run {
        fs::create_dir_all(options.output_dir.join("tree"))?;
        fs::create_dir_all(options.output_dir.join("tree").join("unresolved"))?;
    }

    for owner in owner_ids {
        let data = owners.remove(&owner).expect("owner key came from this map");
        let summary = process_owner(
            data,
            options,
            &manifest_index,
            sqlite_conn.as_mut(),
            entries_writer.as_mut(),
            conflicts_writer.as_mut(),
            dry_run,
        )?;
        total_nodes += summary.inode_count;
        total_edges += 0; // filled in below from actual edge count per owner
        total_paths += summary.resolved_path_count + summary.orphan_count;
        total_conflicts += summary.conflict_count;
        owner_summaries.push(summary);
    }

    if let Some(mut w) = entries_writer {
        w.flush()?;
    }
    if let Some(mut w) = conflicts_writer {
        w.flush()?;
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    let summary = DirectorySnapshotSummary {
        schema_version: DIRECTORY_SNAPSHOT_SCHEMA_VERSION,
        tool_version: env!("CARGO_PKG_VERSION").to_owned(),
        tool_commit: options.tool_commit.clone(),
        generated_at_unix: now,
        inputs,
        dry_run,
        owners: owner_summaries,
        total_nodes,
        total_edges,
        total_paths,
        total_conflicts,
    };

    if !dry_run {
        fs::write(
            options.output_dir.join("summary.json"),
            serde_json::to_string_pretty(&summary)?,
        )?;
        fs::write(
            options.output_dir.join("summary.md"),
            render_summary_markdown(&summary),
        )?;
    }

    Ok(summary)
}

#[allow(clippy::too_many_arguments)]
fn process_owner(
    data: OwnerData,
    options: &DirectorySnapshotOptions,
    manifest_index: &HashMap<(u64, u64), String>,
    mut sqlite_conn: Option<&mut Connection>,
    mut entries_writer: Option<&mut BufWriter<File>>,
    mut conflicts_writer: Option<&mut BufWriter<File>>,
    dry_run: bool,
) -> Result<OwnerSummary> {
    let owner = data.owner;

    // Direct inode-level conflicts.
    let mut conflicted_inodes: HashSet<u64> = HashSet::new();
    for conflict in &data.conflicts {
        if let Some(inode) = conflict.inode {
            conflicted_inodes.insert(inode);
        } else if let Ok(value) = serde_json::from_str::<Value>(&conflict.details) {
            for key in ["inodes", "targets"] {
                if let Some(list) = value.get(key).and_then(Value::as_array) {
                    for item in list {
                        if let Some(n) = item.as_u64() {
                            conflicted_inodes.insert(n);
                        }
                    }
                }
            }
        }
    }

    // Multi-parent detection from forward hierarchy edges (dir_item/dir_index).
    let mut parents_of: HashMap<u64, HashSet<u64>> = HashMap::new();
    let mut children_of: HashMap<u64, Vec<(u64, &str)>> = HashMap::new();
    for edge in &data.edges {
        if edge.item_type == "dir_item" || edge.item_type == "dir_index" {
            parents_of
                .entry(edge.child_inode)
                .or_default()
                .insert(edge.parent_inode);
            children_of
                .entry(edge.parent_inode)
                .or_default()
                .push((edge.child_inode, edge.name_display.as_str()));
        }
    }
    let mut multi_parent: HashSet<u64> = HashSet::new();
    let mut hardlinked: HashSet<u64> = HashSet::new();
    for (&inode, parents) in &parents_of {
        if parents.len() > 1 {
            let nlink = data.inodes.get(&inode).map(|i| i.nlink).unwrap_or(0);
            if nlink as usize >= parents.len() {
                hardlinked.insert(inode);
            } else {
                multi_parent.insert(inode);
            }
        }
    }

    // Cycle detection via DFS from the root inode (defaults to 256 if unknown).
    let root_inode = data.root_inode.unwrap_or(256);
    let mut broken_links: HashSet<u64> = HashSet::new();
    let mut on_stack: HashSet<u64> = HashSet::new();
    let mut visited: HashSet<u64> = HashSet::new();
    let mut cyclic: HashSet<u64> = HashSet::new();
    let mut max_depth = 0_u64;
    detect_cycles(
        root_inode,
        0,
        &children_of,
        &mut on_stack,
        &mut visited,
        &mut cyclic,
        &mut max_depth,
    );

    // Build path rows: reuse fs-map's own resolved/orphan paths, upgrading
    // status where our own analysis disagrees.
    let mut path_rows: Vec<PathRow> = Vec::new();
    let mut resolved_count = 0_u64;
    let mut orphan_count = 0_u64;
    for path in &data.paths {
        if path.path_status == "resolved" {
            resolved_count += 1;
        } else {
            orphan_count += 1;
        }
        path_rows.push(path.clone());
    }

    // Index paths and edges by inode once, up front: owners like 81891 have
    // hundreds of thousands of rows, and re-scanning those vectors inside
    // the per-inode loop below (formerly an unindexed `.any()`/`.filter()`
    // over the whole slice) made this an O(inodes * rows) operation --
    // multiple minutes on real data instead of milliseconds.
    let mut paths_by_inode: HashMap<u64, Vec<&PathRow>> = HashMap::new();
    for path in &path_rows {
        paths_by_inode.entry(path.inode).or_default().push(path);
    }
    let mut edges_by_child: HashMap<u64, Vec<&EdgeRow>> = HashMap::new();
    for edge in &data.edges {
        edges_by_child.entry(edge.child_inode).or_default().push(edge);
    }

    // namespace_status per inode.
    let mut invalid_count = 0_u64;
    let mut node_rows: Vec<(u64, NamespaceStatus, ContentStatus, InodeRow)> = Vec::new();
    let mut sorted_inodes: Vec<u64> = data.inodes.keys().copied().collect();
    sorted_inodes.sort_unstable();
    for inode in sorted_inodes {
        let row = data.inodes.get(&inode).expect("key from this map").clone();
        let has_resolved = paths_by_inode
            .get(&inode)
            .is_some_and(|rows| rows.iter().any(|p| p.path_status == "resolved"));
        let has_orphan_only = !has_resolved
            && paths_by_inode
                .get(&inode)
                .is_some_and(|rows| rows.iter().any(|p| p.path_status == "orphan"));

        let has_invalid_edge = edges_by_child
            .get(&inode)
            .is_some_and(|rows| rows.iter().any(|e| e.confidence == "invalid"));
        if has_invalid_edge {
            invalid_count += 1;
        }

        let status = if has_invalid_edge {
            NamespaceStatus::Invalid
        } else if conflicted_inodes.contains(&inode) || multi_parent.contains(&inode) {
            NamespaceStatus::Conflict
        } else if cyclic.contains(&inode) {
            NamespaceStatus::Uncertain
        } else if has_resolved {
            NamespaceStatus::Complete
        } else if has_orphan_only {
            NamespaceStatus::Orphan
        } else {
            NamespaceStatus::Uncertain
        };
        let content = ContentStatus::from_fs_map_inode_status(&row.status);
        node_rows.push((inode, status, content, row));
    }

    if root_inode != 256 {
        // no-op placeholder to keep clippy quiet about unused var in some
        // build configurations; root_inode is used above.
        let _ = root_inode;
    }
    broken_links.extend(cyclic.iter().copied());

    let mut content_complete = 0_u64;
    let mut content_partial = 0_u64;
    let mut content_missing = 0_u64;
    let mut content_unknown = 0_u64;
    let mut dir_count = 0_u64;
    let mut file_count = 0_u64;
    for (_, _, content, row) in &node_rows {
        match content {
            ContentStatus::Complete => content_complete += 1,
            ContentStatus::Partial => content_partial += 1,
            ContentStatus::Missing => content_missing += 1,
            ContentStatus::Unknown => content_unknown += 1,
        }
        if row.mode & 0o170000 == 0o040000 {
            dir_count += 1;
        } else if row.mode & 0o170000 == 0o100000 {
            file_count += 1;
        }
    }

    // --- write outputs ---
    let tx_conn = sqlite_conn.as_deref_mut();
    if let Some(conn) = tx_conn {
        let tx = conn.transaction()?;
        for (inode, status, content, row) in &node_rows {
            tx.execute(
                "INSERT INTO nodes(owner, inode, file_type, generation, size, namespace_status, content_status)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    owner as i64,
                    *inode as i64,
                    file_type_name(row.mode),
                    row.generation as i64,
                    row.size as i64,
                    status.as_str(),
                    content.as_str(),
                ],
            )?;
        }
        for edge in &data.edges {
            tx.execute(
                "INSERT INTO edges(owner, parent_inode, child_inode, name_raw, name_display, item_type,
                                    source_bytenr, source_generation, source_key, confidence)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    owner as i64,
                    edge.parent_inode as i64,
                    edge.child_inode as i64,
                    edge.name_raw,
                    edge.name_display,
                    edge.item_type,
                    edge.source_bytenr.map(|v| v as i64),
                    edge.source_generation.map(|v| v as i64),
                    edge.source_key,
                    edge.confidence,
                ],
            )?;
        }
        for path in &path_rows {
            let evidence = edges_by_child
                .get(&path.inode)
                .map_or(0, |rows| rows.len()) as i64;
            tx.execute(
                "INSERT INTO paths(owner, inode, resolved_path, path_status, evidence_count, selected)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    owner as i64,
                    path.inode as i64,
                    path.resolved_path,
                    path.path_status,
                    evidence,
                    path.selected as i64,
                ],
            )?;
        }
        for conflict in &data.conflicts {
            tx.execute(
                "INSERT INTO conflicts(owner, inode, conflict_type, details) VALUES (?1, ?2, ?3, ?4)",
                params![
                    owner as i64,
                    conflict.inode.map(|v| v as i64),
                    conflict.conflict_type,
                    conflict.details,
                ],
            )?;
        }
        for inode in &multi_parent {
            tx.execute(
                "INSERT INTO conflicts(owner, inode, conflict_type, details) VALUES (?1, ?2, ?3, ?4)",
                params![
                    owner as i64,
                    *inode as i64,
                    "multi_parent",
                    json!({"parents": parents_of.get(inode).map(|s| s.iter().collect::<Vec<_>>())}).to_string(),
                ],
            )?;
        }
        tx.commit()?;
    }

    if !dry_run {
        write_tree_placeholders(
            options,
            owner,
            &node_rows,
            &path_rows,
            manifest_index,
        )?;
    }

    if let Some(w) = entries_writer.as_deref_mut() {
        for (inode, status, content, row) in &node_rows {
            let export_path = manifest_index.get(&(owner, *inode));
            let line = json!({
                "owner": owner,
                "inode": inode,
                "generation": row.generation,
                "size": row.size,
                "namespace_status": status.as_str(),
                "content_status": content.as_str(),
                "current_export_path": export_path,
            });
            writeln!(w, "{line}")?;
        }
    }
    if let Some(w) = conflicts_writer.as_deref_mut() {
        for conflict in &data.conflicts {
            let line = json!({
                "owner": owner,
                "inode": conflict.inode,
                "conflict_type": conflict.conflict_type,
                "details": conflict.details,
            });
            writeln!(w, "{line}")?;
        }
        for inode in &multi_parent {
            let line = json!({
                "owner": owner,
                "inode": inode,
                "conflict_type": "multi_parent",
                "details": {"parents": parents_of.get(inode).map(|s| s.iter().collect::<Vec<_>>())},
            });
            writeln!(w, "{line}")?;
        }
    }

    let conflict_count = data.conflicts.len() as u64 + multi_parent.len() as u64;

    Ok(OwnerSummary {
        owner,
        has_fs_map: data.has_fs_map,
        inode_count: node_rows.len() as u64,
        directory_count: dir_count,
        file_count: file_count,
        resolved_path_count: resolved_count,
        orphan_count,
        broken_link_count: broken_links.len() as u64,
        multi_parent_count: multi_parent.len() as u64,
        conflict_count,
        invalid_entry_count: invalid_count,
        max_directory_depth: max_depth,
        content_complete_count: content_complete,
        content_partial_count: content_partial,
        content_missing_count: content_missing,
        content_unknown_count: content_unknown,
    })
}

fn detect_cycles(
    node: u64,
    depth: u64,
    children_of: &HashMap<u64, Vec<(u64, &str)>>,
    on_stack: &mut HashSet<u64>,
    visited: &mut HashSet<u64>,
    cyclic: &mut HashSet<u64>,
    max_depth: &mut u64,
) {
    if depth > *max_depth {
        *max_depth = depth;
    }
    if on_stack.contains(&node) {
        cyclic.insert(node);
        return;
    }
    if visited.contains(&node) {
        return;
    }
    visited.insert(node);
    on_stack.insert(node);
    if let Some(children) = children_of.get(&node) {
        // Bound recursion depth defensively; a real cycle is caught above
        // before this could run away.
        if depth < 4096 {
            for (child, _name) in children {
                detect_cycles(*child, depth + 1, children_of, on_stack, visited, cyclic, max_depth);
            }
        }
    }
    on_stack.remove(&node);
}

fn file_type_name(mode: u32) -> &'static str {
    match mode & 0o170000 {
        0o040000 => "directory",
        0o100000 => "regular",
        0o120000 => "symlink",
        0o060000 => "block_device",
        0o020000 => "char_device",
        0o010000 => "fifo",
        0o140000 => "socket",
        _ => "unknown",
    }
}

/// Detects unsafe/illegal directory-entry name patterns: an embedded NUL
/// byte, a literal `.`/`..` component, or an embedded `/`. Any of these
/// make the entry itself untrustworthy as a namespace edge -- it is kept
/// (for audit) but never treated as resolvable.
fn name_is_invalid(name: &str, name_hex: &str) -> bool {
    if name == "." || name == ".." {
        return true;
    }
    if name.contains('/') {
        return true;
    }
    if name_hex.to_ascii_lowercase().contains("00") {
        // A NUL byte anywhere in the raw name.
        if let Ok(bytes) = hex_decode(name_hex) {
            if bytes.contains(&0) {
                return true;
            }
        }
    }
    false
}

fn hex_decode(hex: &str) -> Result<Vec<u8>, std::num::ParseIntError> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..(i + 2).min(hex.len())], 16))
        .collect()
}

fn load_fs_map_db(path: &Path, owners: &mut HashMap<u64, OwnerData>) -> Result<()> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;

    let mut root_stmt = conn.prepare(
        "SELECT id, owner, root_inode, tree_completed, tree_missing_branches FROM roots",
    )?;
    let roots: Vec<(i64, i64, Option<i64>, i64, i64)> = root_stmt
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    for (root_id, owner_i64, root_inode, tree_completed, tree_missing_branches) in roots {
        let owner = owner_i64 as u64;
        let data = owners.entry(owner).or_insert_with(|| OwnerData {
            owner,
            has_fs_map: true,
            ..Default::default()
        });
        data.has_fs_map = true;
        data.root_inode = root_inode.map(|v| v as u64);
        data.tree_completed = tree_completed != 0;
        data.tree_missing_branches = tree_missing_branches as u64;

        let mut inode_stmt = conn.prepare(
            "SELECT inode, generation, size, mode, nlink, status FROM inodes WHERE root_id=?1",
        )?;
        let rows: Vec<(i64, i64, i64, i64, i64, String)> = inode_stmt
            .query_map(params![root_id], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (inode, generation, size, mode, nlink, status) in rows {
            data.inodes.insert(
                inode as u64,
                InodeRow {
                    owner,
                    inode: inode as u64,
                    generation: generation as u64,
                    size: size as u64,
                    mode: mode as u32,
                    nlink: nlink as u32,
                    status,
                },
            );
        }

        let mut dir_stmt = conn.prepare(
            "SELECT de.parent_inode, de.target_inode, de.target_key_type, de.name, de.name_hex,
                    sb.leaf_bytenr, sb.generation
             FROM directory_entries de
             LEFT JOIN source_blocks sb ON sb.id = de.source_block_id
             WHERE de.root_id=?1",
        )?;
        let dir_rows: Vec<(i64, i64, i64, String, String, Option<i64>, Option<i64>)> = dir_stmt
            .query_map(params![root_id], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (parent_inode, target_inode, target_key_type, name, name_hex, leaf_bytenr, generation) in
            dir_rows
        {
            let invalid = name_is_invalid(&name, &name_hex);
            let is_root_mount = ROOT_ITEM_KEY_TYPES.contains(&(target_key_type as u8));
            let item_type = if is_root_mount {
                "subvolume_mount"
            } else {
                "dir_item"
            };
            data.edges.push(EdgeRow {
                owner,
                parent_inode: parent_inode as u64,
                child_inode: target_inode as u64,
                name_raw: name_hex.clone(),
                name_display: name,
                item_type: item_type.to_owned(),
                source_bytenr: leaf_bytenr.map(|v| v as u64),
                source_generation: generation.map(|v| v as u64),
                source_key: format!("target_key=({target_key_type},offset=u64)"),
                confidence: if invalid {
                    "invalid"
                } else if is_root_mount {
                    "subvolume_mount"
                } else {
                    "direct"
                },
            });
        }

        let mut ref_stmt = conn.prepare(
            "SELECT ir.inode, ir.parent_inode, ir.name, ir.name_hex, sb.leaf_bytenr, sb.generation
             FROM inode_refs ir
             LEFT JOIN source_blocks sb ON sb.id = ir.source_block_id
             WHERE ir.root_id=?1",
        )?;
        let ref_rows: Vec<(i64, i64, String, String, Option<i64>, Option<i64>)> = ref_stmt
            .query_map(params![root_id], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (inode, parent_inode, name, name_hex, leaf_bytenr, generation) in ref_rows {
            let invalid = name_is_invalid(&name, &name_hex);
            data.edges.push(EdgeRow {
                owner,
                parent_inode: parent_inode as u64,
                child_inode: inode as u64,
                name_raw: name_hex,
                name_display: name,
                item_type: "inode_ref".to_owned(),
                source_bytenr: leaf_bytenr.map(|v| v as u64),
                source_generation: generation.map(|v| v as u64),
                source_key: format!("inode_ref({inode},parent={parent_inode})"),
                confidence: if invalid { "invalid" } else { "direct" },
            });
        }

        let mut path_stmt = conn.prepare(
            "SELECT inode, path, path_status FROM paths WHERE root_id=?1",
        )?;
        let path_rows: Vec<(i64, String, String)> = path_stmt
            .query_map(params![root_id], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (inode, path, path_status) in path_rows {
            data.paths.push(PathRow {
                owner,
                inode: inode as u64,
                resolved_path: path,
                path_status,
                evidence_count: 0,
                selected: true,
            });
        }

        let mut conflict_stmt = conn.prepare(
            "SELECT kind, conflict_key, details_json, inode FROM conflicts WHERE root_id=?1",
        )?;
        let conflict_rows: Vec<(String, String, String, Option<i64>)> = conflict_stmt
            .query_map(params![root_id], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (kind, _key, details, inode) in conflict_rows {
            data.conflicts.push(ConflictRow {
                owner,
                inode: inode.map(|v| v as u64),
                conflict_type: kind,
                details,
            });
        }
    }
    Ok(())
}

fn load_tree_walk_report(path: &Path, owners: &mut HashMap<u64, OwnerData>) -> Result<()> {
    let text = fs::read_to_string(path)?;
    let value: Value = serde_json::from_str(&text)?;
    let owner = value
        .get("owner")
        .and_then(Value::as_u64)
        .with_context(|| format!("tree-walk report {} has no owner field", path.display()))?;
    let data = owners.entry(owner).or_insert_with(|| OwnerData {
        owner,
        has_fs_map: false,
        ..Default::default()
    });
    // Only fill in coarse info if fs-map hasn't already populated real data
    // for this owner; a tree-walk report is a weaker fallback source.
    if !data.has_fs_map {
        data.tree_completed = value
            .get("completed")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        data.tree_missing_branches = value
            .get("summary")
            .and_then(|s| s.get("missing_branches"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
    }
    Ok(())
}

fn load_manifest(path: &Path) -> Result<HashMap<(u64, u64), String>> {
    let text = fs::read_to_string(path)?;
    let value: Value = serde_json::from_str(&text)?;
    let mut index = HashMap::new();
    if let Some(entries) = value.get("entries").and_then(Value::as_array) {
        for entry in entries {
            let owner = entry.get("owner").and_then(Value::as_u64);
            let inode = entry.get("inode").and_then(Value::as_u64);
            let output = entry.get("output").and_then(Value::as_str);
            if let (Some(owner), Some(inode), Some(output)) = (owner, inode, output) {
                index.insert((owner, inode), output.to_owned());
            }
        }
    }
    Ok(index)
}

fn write_tree_placeholders(
    options: &DirectorySnapshotOptions,
    owner: u64,
    node_rows: &[(u64, NamespaceStatus, ContentStatus, InodeRow)],
    path_rows: &[PathRow],
    manifest_index: &HashMap<(u64, u64), String>,
) -> Result<()> {
    let owner_dir = options
        .output_dir
        .join("tree")
        .join(format!("owner-{owner}"));

    let resolved: Vec<&PathRow> = path_rows.iter().filter(|p| p.path_status == "resolved").collect();

    if resolved.len() > options.max_placeholder_files_per_owner {
        // Too large: record a marker file instead of writing thousands of
        // tiny placeholders (see entries.jsonl / SQLite for the real data).
        fs::create_dir_all(&owner_dir)?;
        fs::write(
            owner_dir.join("TOO_LARGE_SEE_SQLITE_AND_JSONL.txt"),
            format!(
                "{} resolved paths for owner {owner} -- individual placeholder files were \
                 skipped to avoid creating an excessive number of tiny files. \
                 See ../../directory_snapshot.sqlite (paths table) and ../../entries.jsonl instead.\n",
                resolved.len()
            ),
        )?;
    } else {
        let content_by_inode: HashMap<u64, (NamespaceStatus, ContentStatus, &InodeRow)> = node_rows
            .iter()
            .map(|(inode, ns, cs, row)| (*inode, (*ns, *cs, row)))
            .collect();
        for path in &resolved {
            let (ns, cs, row) = content_by_inode
                .get(&path.inode)
                .map(|(a, b, c)| (*a, *b, *c))
                .unwrap_or((NamespaceStatus::Uncertain, ContentStatus::Unknown, &DEFAULT_INODE_ROW));
            let placeholder = json!({
                "owner": owner,
                "inode": path.inode,
                "size": row.size,
                "generation": row.generation,
                "namespace_status": ns.as_str(),
                "content_status": cs.as_str(),
                "current_export_path": manifest_index.get(&(owner, path.inode)),
            });

            // A path string is untrusted data, exactly like a raw directory
            // entry name: `.`/`..` components (or one that resolves outside
            // owner_dir) must never be used to build a real filesystem path,
            // even though fs-map itself labeled it "resolved" (e.g. owner=265's
            // self-referencing INODE_REF(256,256,"..") produces a "/.." path
            // row). Divert those into unresolved/ instead of writing outside
            // the owner directory or silently colliding with it.
            match safe_relative_components(&path.resolved_path) {
                Some(components) if components.is_empty() => {
                    // The owner's own root ("/"): write inside the owner
                    // directory, not as a sibling of it.
                    fs::create_dir_all(&owner_dir)?;
                    fs::write(
                        owner_dir.join("_root.recovery.json"),
                        serde_json::to_string_pretty(&placeholder)?,
                    )?;
                }
                Some(components) => {
                    let full = owner_dir.join(components.join("/"));
                    if let Some(parent) = full.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    let file_name = format!(
                        "{}.recovery.json",
                        full.file_name().and_then(|n| n.to_str()).unwrap_or("entry")
                    );
                    fs::write(full.with_file_name(file_name), serde_json::to_string_pretty(&placeholder)?)?;
                }
                None => {
                    write_unsafe_path_record(options, owner, path, "unsafe_path_component")?;
                }
            }
        }
    }

    // Unresolved (orphan) placeholder: one small file per owner listing
    // orphan inodes, never one file per orphan (that's exactly the
    // "tens of thousands of empty files" case this must avoid).
    let orphans: Vec<&PathRow> = path_rows.iter().filter(|p| p.path_status != "resolved").collect();
    if !orphans.is_empty() {
        let unresolved_dir = options
            .output_dir
            .join("tree")
            .join("unresolved")
            .join(format!("owner-{owner}"));
        fs::create_dir_all(&unresolved_dir)?;
        let mut out = BufWriter::new(File::create(unresolved_dir.join("orphans.jsonl"))?);
        for path in &orphans {
            writeln!(
                out,
                "{}",
                json!({
                    "owner": owner,
                    "inode": path.inode,
                    "current_export_path": manifest_index.get(&(owner, path.inode)),
                })
            )?;
        }
    }
    Ok(())
}

/// Splits a resolved-path string into safe relative components, or returns
/// `None` if any component is empty, `.`, or `..` -- the same set of
/// components `name_is_invalid` rejects for a single directory-entry name,
/// applied to a full path. An empty `Vec` means the path is the owner's own
/// root (`"/"`). This must be checked before joining onto `owner_dir`: a
/// path string is untrusted evidence, not a trusted filesystem path, and a
/// literal `..` component must never be allowed to escape the intended
/// output directory.
fn safe_relative_components(path: &str) -> Option<Vec<&str>> {
    let trimmed = path.trim_start_matches('/');
    if trimmed.is_empty() {
        return Some(Vec::new());
    }
    let mut components = Vec::new();
    for part in trimmed.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return None;
        }
        components.push(part);
    }
    Some(components)
}

fn write_unsafe_path_record(
    options: &DirectorySnapshotOptions,
    owner: u64,
    path: &PathRow,
    reason: &str,
) -> Result<()> {
    let unresolved_dir = options
        .output_dir
        .join("tree")
        .join("unresolved")
        .join(format!("owner-{owner}"));
    fs::create_dir_all(&unresolved_dir)?;
    let mut out = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(unresolved_dir.join("unsafe_paths.jsonl"))?;
    writeln!(
        out,
        "{}",
        json!({
            "owner": owner,
            "inode": path.inode,
            "raw_path": path.resolved_path,
            "reason": reason,
        })
    )?;
    Ok(())
}

static DEFAULT_INODE_ROW: InodeRow = InodeRow {
    owner: 0,
    inode: 0,
    generation: 0,
    size: 0,
    mode: 0,
    nlink: 0,
    status: String::new(),
};

fn init_output_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        r#"
CREATE TABLE nodes (
    owner INTEGER NOT NULL,
    inode INTEGER NOT NULL,
    file_type TEXT NOT NULL,
    generation INTEGER NOT NULL,
    size INTEGER NOT NULL,
    namespace_status TEXT NOT NULL,
    content_status TEXT NOT NULL,
    PRIMARY KEY (owner, inode)
);
CREATE TABLE edges (
    id INTEGER PRIMARY KEY,
    owner INTEGER NOT NULL,
    parent_inode INTEGER NOT NULL,
    child_inode INTEGER NOT NULL,
    name_raw TEXT NOT NULL,
    name_display TEXT NOT NULL,
    item_type TEXT NOT NULL,
    source_bytenr INTEGER,
    source_generation INTEGER,
    source_key TEXT NOT NULL,
    confidence TEXT NOT NULL
);
CREATE TABLE paths (
    id INTEGER PRIMARY KEY,
    owner INTEGER NOT NULL,
    inode INTEGER NOT NULL,
    resolved_path TEXT NOT NULL,
    path_status TEXT NOT NULL,
    evidence_count INTEGER NOT NULL,
    selected INTEGER NOT NULL
);
CREATE TABLE conflicts (
    id INTEGER PRIMARY KEY,
    owner INTEGER NOT NULL,
    inode INTEGER,
    conflict_type TEXT NOT NULL,
    details TEXT NOT NULL
);
CREATE INDEX idx_nodes_owner ON nodes(owner);
CREATE INDEX idx_edges_owner_parent ON edges(owner, parent_inode);
CREATE INDEX idx_edges_owner_child ON edges(owner, child_inode);
CREATE INDEX idx_paths_owner_inode ON paths(owner, inode);
CREATE INDEX idx_conflicts_owner_inode ON conflicts(owner, inode);
"#,
    )?;
    Ok(())
}

fn hash_input(path: &Path) -> Result<SourceInputRecord> {
    let metadata = fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    let mut file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 1 << 20];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let modified_unix = metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64);
    Ok(SourceInputRecord {
        path: path.display().to_string(),
        sha256: format!("{:x}", hasher.finalize()),
        modified_unix,
        byte_len: metadata.len(),
    })
}

fn render_summary_markdown(summary: &DirectorySnapshotSummary) -> String {
    let mut out = String::new();
    out.push_str("# Directory Snapshot Summary\n\n");
    out.push_str(&format!("- schema_version: {}\n", summary.schema_version));
    out.push_str(&format!("- tool_version: {}\n", summary.tool_version));
    out.push_str(&format!(
        "- tool_commit: {}\n",
        summary.tool_commit.as_deref().unwrap_or("unknown")
    ));
    out.push_str(&format!("- generated_at_unix: {}\n", summary.generated_at_unix));
    out.push_str(&format!("- dry_run: {}\n\n", summary.dry_run));
    out.push_str("## Inputs\n\n");
    for input in &summary.inputs {
        out.push_str(&format!(
            "- `{}` sha256=`{}` bytes={}\n",
            input.path, input.sha256, input.byte_len
        ));
    }
    out.push_str("\n## Owners\n\n");
    out.push_str("| owner | fs-map | inodes | dirs | files | resolved | orphan | broken_links | multi_parent | conflicts | invalid | max_depth | content complete/partial/missing/unknown |\n");
    out.push_str("|---:|:---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|\n");
    for o in &summary.owners {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {}/{}/{}/{} |\n",
            o.owner,
            if o.has_fs_map { "yes" } else { "no" },
            o.inode_count,
            o.directory_count,
            o.file_count,
            o.resolved_path_count,
            o.orphan_count,
            o.broken_link_count,
            o.multi_parent_count,
            o.conflict_count,
            o.invalid_entry_count,
            o.max_directory_depth,
            o.content_complete_count,
            o.content_partial_count,
            o.content_missing_count,
            o.content_unknown_count,
        ));
    }
    out.push_str(&format!(
        "\n**Totals**: nodes={} paths={} conflicts={}\n",
        summary.total_nodes, summary.total_paths, summary.total_conflicts
    ));
    out
}
