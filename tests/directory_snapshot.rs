// SPDX-License-Identifier: GPL-3.0-or-later

use btrfs_map_recover::directory_snapshot::{build, dry_run_stats, DirectorySnapshotOptions};
use rusqlite::Connection;
use serde_json::json;
use std::fs;
use tempfile::tempdir;

const FS_MAP_SCHEMA: &str = r#"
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
    root_id INTEGER NOT NULL,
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
    trusted INTEGER NOT NULL
);
CREATE TABLE inodes (
    root_id INTEGER NOT NULL,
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
    source_block_id INTEGER NOT NULL,
    item_index INTEGER NOT NULL
);
CREATE TABLE directory_entries (
    id INTEGER PRIMARY KEY,
    root_id INTEGER NOT NULL,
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
    source_block_id INTEGER NOT NULL,
    item_index INTEGER NOT NULL
);
CREATE TABLE inode_refs (
    id INTEGER PRIMARY KEY,
    root_id INTEGER NOT NULL,
    inode INTEGER NOT NULL,
    parent_inode INTEGER NOT NULL,
    name TEXT NOT NULL,
    name_hex TEXT NOT NULL,
    directory_index INTEGER NOT NULL,
    source_block_id INTEGER NOT NULL,
    item_index INTEGER NOT NULL
);
CREATE TABLE paths (
    id INTEGER PRIMARY KEY,
    root_id INTEGER NOT NULL,
    path TEXT NOT NULL,
    inode INTEGER NOT NULL,
    parent_inode INTEGER,
    name TEXT NOT NULL,
    name_hex TEXT NOT NULL,
    source_kind TEXT NOT NULL,
    path_status TEXT NOT NULL,
    synthetic INTEGER NOT NULL,
    source_block_id INTEGER,
    item_index INTEGER
);
CREATE TABLE conflicts (
    id INTEGER PRIMARY KEY,
    root_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    conflict_key TEXT NOT NULL,
    details_json TEXT NOT NULL,
    leaf_bytenr INTEGER,
    item_index INTEGER,
    inode INTEGER
);
"#;

fn insert_source_block(conn: &Connection, root_id: i64, index: i64, bytenr: i64) -> i64 {
    conn.execute(
        "INSERT INTO source_blocks(root_id, tree_block_index, leaf_bytenr, owner, generation, level,
            source, device, lv_offset, base_offset, checksum_valid, structural_valid, trusted)
         VALUES (?1, ?2, ?3, 0, 1, 0, 'sdb', 'sdb', 0, 0, 1, 1, 1)",
        rusqlite::params![root_id, index, bytenr],
    )
    .unwrap();
    conn.last_insert_rowid()
}

fn insert_inode(conn: &Connection, root_id: i64, inode: i64, mode: i64, nlink: i64, source_block_id: i64) {
    conn.execute(
        "INSERT INTO inodes(root_id, inode, generation, transid, size, nbytes, block_group, nlink, uid, gid,
            mode, rdev, flags, sequence, atime_seconds, atime_nanoseconds, ctime_seconds, ctime_nanoseconds,
            mtime_seconds, mtime_nanoseconds, otime_seconds, otime_nanoseconds, status, source_block_id, item_index)
         VALUES (?1, ?2, 1, 1, 100, 100, 0, ?3, 0, 0, ?4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 'complete', ?5, 0)",
        rusqlite::params![root_id, inode, nlink, mode, source_block_id],
    )
    .unwrap();
}

fn insert_dir_entry(
    conn: &Connection,
    root_id: i64,
    parent: i64,
    target: i64,
    key_type: i64,
    name: &str,
    source_block_id: i64,
) {
    conn.execute(
        "INSERT INTO directory_entries(root_id, parent_inode, target_inode, target_key_type, target_key_offset,
            name, name_hex, entry_type, entry_type_name, transid, source_kind, source_block_id, item_index)
         VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6, 1, 'file', 1, 'direct', ?7, 0)",
        rusqlite::params![root_id, parent, target, key_type, name, hex::encode(name), source_block_id],
    )
    .unwrap();
}

fn insert_path(conn: &Connection, root_id: i64, inode: i64, path: &str, status: &str) {
    conn.execute(
        "INSERT INTO paths(root_id, path, inode, name, name_hex, source_kind, path_status, synthetic)
         VALUES (?1, ?2, ?3, ?4, ?5, 'direct', ?6, 0)",
        rusqlite::params![root_id, path, inode, path, hex::encode(path), status],
    )
    .unwrap();
}

mod hex {
    pub fn encode(s: &str) -> String {
        s.bytes().map(|b| format!("{b:02x}")).collect()
    }
}

fn make_fs_map_db(dir: &std::path::Path, name: &str, owner: i64, root_inode: i64) -> (std::path::PathBuf, i64, i64) {
    let path = dir.join(name);
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch(FS_MAP_SCHEMA).unwrap();
    conn.execute(
        "INSERT INTO roots(owner, root_bytenr, root_inode, tree_report, tree_schema_version, tree_completed, tree_missing_branches)
         VALUES (?1, 1, ?2, '{}', 1, 1, 0)",
        rusqlite::params![owner, root_inode],
    )
    .unwrap();
    let root_id = conn.last_insert_rowid();
    (path, root_id, owner)
}

#[test]
fn builds_clean_owner_with_resolved_paths_and_correct_statuses() {
    let dir = tempdir().unwrap();
    let (db_path, root_id, owner) = make_fs_map_db(dir.path(), "owner-256.sqlite", 256, 256);
    let conn = Connection::open(&db_path).unwrap();
    let sb = insert_source_block(&conn, root_id, 0, 1000);
    insert_inode(&conn, root_id, 256, 0o040755, 1, sb);
    insert_inode(&conn, root_id, 257, 0o100644, 1, sb);
    insert_dir_entry(&conn, root_id, 256, 257, 1, "hello.txt", sb);
    insert_path(&conn, root_id, 257, "/hello.txt", "resolved");

    let output = dir.path().join("out");
    let options = DirectorySnapshotOptions {
        fs_map_dbs: vec![db_path],
        tree_walk_reports: vec![],
        manifest: None,
        output_dir: output.clone(),
        dry_run: false,
        force: false,
        max_placeholder_files_per_owner: 100,
        tool_commit: None,
    };
    let summary = build(&options).unwrap();
    assert_eq!(summary.owners.len(), 1);
    let owner_summary = &summary.owners[0];
    assert_eq!(owner_summary.owner, owner as u64);
    assert_eq!(owner_summary.resolved_path_count, 1);
    assert_eq!(owner_summary.conflict_count, 0);
    assert_eq!(owner_summary.invalid_entry_count, 0);

    assert!(output.join("directory_snapshot.sqlite").exists());
    assert!(output.join("summary.json").exists());
    assert!(output.join("summary.md").exists());
    assert!(output.join("entries.jsonl").exists());
    assert!(output.join("tree/owner-256/hello.txt.recovery.json").exists());

    let out_conn = Connection::open(output.join("directory_snapshot.sqlite")).unwrap();
    let status: String = out_conn
        .query_row(
            "SELECT namespace_status FROM nodes WHERE owner=256 AND inode=257",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(status, "complete");
}

#[test]
fn detects_conflict_invalid_name_and_multi_parent() {
    let dir = tempdir().unwrap();
    let (db_path, root_id, _owner) = make_fs_map_db(dir.path(), "owner-300.sqlite", 300, 300);
    let conn = Connection::open(&db_path).unwrap();
    let sb = insert_source_block(&conn, root_id, 0, 2000);

    insert_inode(&conn, root_id, 300, 0o040755, 1, sb);
    insert_inode(&conn, root_id, 301, 0o040755, 1, sb);
    insert_inode(&conn, root_id, 302, 0o100644, 1, sb); // conflicted inode, nlink=1
    insert_inode(&conn, root_id, 303, 0o100644, 1, sb); // invalid-name target
    insert_dir_entry(&conn, root_id, 300, 301, 1, "sub", sb);
    // multi-parent: 302 referenced from both 300 and 301 but nlink==1 (not a real hardlink)
    insert_dir_entry(&conn, root_id, 300, 302, 1, "dup_a", sb);
    insert_dir_entry(&conn, root_id, 301, 302, 1, "dup_b", sb);
    // invalid entry name: literal ".."
    conn.execute(
        "INSERT INTO directory_entries(root_id, parent_inode, target_inode, target_key_type, target_key_offset,
            name, name_hex, entry_type, entry_type_name, transid, source_kind, source_block_id, item_index)
         VALUES (?1, 300, 303, 1, 0, '..', '2e2e', 1, 'file', 1, 'direct', ?2, 0)",
        rusqlite::params![root_id, sb],
    )
    .unwrap();

    conn.execute(
        "INSERT INTO conflicts(root_id, kind, conflict_key, details_json, inode) VALUES (?1, 'directory_name_collision', 'x', '{}', 302)",
        rusqlite::params![root_id],
    )
    .unwrap();

    insert_path(&conn, root_id, 301, "/sub", "resolved");
    insert_path(&conn, root_id, 302, "/dup_a", "resolved");

    let output = dir.path().join("out");
    let options = DirectorySnapshotOptions {
        fs_map_dbs: vec![db_path],
        tree_walk_reports: vec![],
        manifest: None,
        output_dir: output.clone(),
        dry_run: false,
        force: false,
        max_placeholder_files_per_owner: 100,
        tool_commit: None,
    };
    let summary = build(&options).unwrap();
    let owner_summary = &summary.owners[0];
    assert_eq!(owner_summary.invalid_entry_count, 1, "the '..' entry must be flagged invalid, not crash the build");
    assert!(owner_summary.conflict_count >= 1);

    let out_conn = Connection::open(output.join("directory_snapshot.sqlite")).unwrap();
    let status_302: String = out_conn
        .query_row(
            "SELECT namespace_status FROM nodes WHERE owner=300 AND inode=302",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(status_302, "conflict");
}

#[test]
fn dry_run_never_writes_output_directory() {
    let dir = tempdir().unwrap();
    let (db_path, root_id, _owner) = make_fs_map_db(dir.path(), "owner-256.sqlite", 256, 256);
    let conn = Connection::open(&db_path).unwrap();
    let sb = insert_source_block(&conn, root_id, 0, 1000);
    insert_inode(&conn, root_id, 256, 0o040755, 1, sb);

    let output = dir.path().join("out-dry");
    let options = DirectorySnapshotOptions {
        fs_map_dbs: vec![db_path],
        tree_walk_reports: vec![],
        manifest: None,
        output_dir: output.clone(),
        dry_run: true,
        force: false,
        max_placeholder_files_per_owner: 100,
        tool_commit: None,
    };
    let summary = dry_run_stats(&options).unwrap();
    assert!(summary.dry_run);
    assert!(!output.exists(), "dry-run must not create the output directory");
}

/// Regression test for a real bug found against production data (owner=265):
/// fs-map's own `paths` table can contain a resolved "/" (the owner's own
/// root) and, for a subvolume-root INODE_REF that self-references with the
/// literal name "..", a resolved "/..". The original placeholder writer
/// used `Path::with_file_name` on these degenerate paths without validating
/// them first: "/" wrote a stray `tree/owner-N.recovery.json` *sibling* of
/// the owner directory instead of a file inside it, and "/.." resolved (via
/// the OS, since Rust does not normalize ".." away when pushed) all the way
/// out to `tree/entry.recovery.json`, outside every owner directory.
#[test]
fn root_and_dotdot_resolved_paths_never_escape_the_owner_directory() {
    let dir = tempdir().unwrap();
    let (db_path, root_id, _owner) = make_fs_map_db(dir.path(), "owner-265.sqlite", 265, 256);
    let conn = Connection::open(&db_path).unwrap();
    let sb = insert_source_block(&conn, root_id, 0, 3000);
    insert_inode(&conn, root_id, 256, 0o040755, 1, sb);
    insert_path(&conn, root_id, 256, "/", "resolved");
    insert_path(&conn, root_id, 256, "/..", "resolved");

    let output = dir.path().join("out");
    let options = DirectorySnapshotOptions {
        fs_map_dbs: vec![db_path],
        tree_walk_reports: vec![],
        manifest: None,
        output_dir: output.clone(),
        dry_run: false,
        force: false,
        max_placeholder_files_per_owner: 100,
        tool_commit: None,
    };
    build(&options).unwrap();

    // Nothing must ever be written directly under tree/ except the owner
    // and unresolved subdirectories -- no stray "owner-265.recovery.json"
    // or "entry.recovery.json" siblings.
    let tree_top: Vec<String> = fs::read_dir(output.join("tree"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        tree_top.iter().filter(|n| n.ends_with(".recovery.json")).count(),
        0,
        "no placeholder file may be written directly under tree/, found: {tree_top:?}"
    );

    assert!(
        output.join("tree/owner-265/_root.recovery.json").exists(),
        "the owner's own root path must be written inside its own directory"
    );

    let unsafe_log = fs::read_to_string(output.join("tree/unresolved/owner-265/unsafe_paths.jsonl")).unwrap();
    assert!(
        unsafe_log.contains("\"raw_path\":\"/..\""),
        "the unsafe '/..' path must be diverted to unresolved/, not used to build a real path: {unsafe_log}"
    );
}

#[test]
fn manifest_cross_reference_is_read_only_lookup() {
    let dir = tempdir().unwrap();
    let (db_path, root_id, _owner) = make_fs_map_db(dir.path(), "owner-256.sqlite", 256, 256);
    let conn = Connection::open(&db_path).unwrap();
    let sb = insert_source_block(&conn, root_id, 0, 1000);
    insert_inode(&conn, root_id, 256, 0o040755, 1, sb);
    insert_inode(&conn, root_id, 257, 0o100644, 1, sb);
    insert_dir_entry(&conn, root_id, 256, 257, 1, "hello.txt", sb);
    insert_path(&conn, root_id, 257, "/hello.txt", "resolved");

    let manifest_path = dir.path().join("orphans-manifest.json");
    fs::write(
        &manifest_path,
        json!({
            "entries": [
                {"owner": 256, "inode": 257, "path": "/hello.txt", "output": "/example/export-owner256/hello.txt"}
            ]
        })
        .to_string(),
    )
    .unwrap();

    let output = dir.path().join("out");
    let options = DirectorySnapshotOptions {
        fs_map_dbs: vec![db_path],
        tree_walk_reports: vec![],
        manifest: Some(manifest_path),
        output_dir: output.clone(),
        dry_run: false,
        force: false,
        max_placeholder_files_per_owner: 100,
        tool_commit: None,
    };
    build(&options).unwrap();

    let placeholder = fs::read_to_string(output.join("tree/owner-256/hello.txt.recovery.json")).unwrap();
    assert!(placeholder.contains("export-owner256/hello.txt"));
}

/// Regression test for a real quadratic-blowup bug found against production
/// data: owner=81891 has ~460k inodes and ~475k path/edge rows, and the
/// original implementation re-scanned the full paths/edges vectors inside
/// the per-inode loop (an unindexed `.any()`/`.filter()` over the whole
/// slice), making the whole build effectively O(inodes * rows). On real
/// data that never finished in a reasonable time; with a proper HashMap
/// index this scale finishes in well under a second.
#[test]
fn large_owner_completes_quickly_instead_of_quadratically() {
    let dir = tempdir().unwrap();
    let (db_path, root_id, _owner) = make_fs_map_db(dir.path(), "owner-400.sqlite", 400, 400);
    let conn = Connection::open(&db_path).unwrap();
    let sb = insert_source_block(&conn, root_id, 0, 5000);
    insert_inode(&conn, root_id, 400, 0o040755, 1, sb);

    const N: i64 = 40_000;
    conn.execute_batch("BEGIN").unwrap();
    for i in 1..=N {
        let inode = 1000 + i;
        insert_inode(&conn, root_id, inode, 0o100644, 1, sb);
        insert_dir_entry(&conn, root_id, 400, inode, 1, &format!("file{i}"), sb);
        insert_path(&conn, root_id, inode, &format!("/file{i}"), "resolved");
    }
    conn.execute_batch("COMMIT").unwrap();

    let output = dir.path().join("out");
    let options = DirectorySnapshotOptions {
        fs_map_dbs: vec![db_path],
        tree_walk_reports: vec![],
        manifest: None,
        output_dir: output.clone(),
        dry_run: false,
        force: false,
        max_placeholder_files_per_owner: 0, // skip placeholder-file writing; not what this test measures
        tool_commit: None,
    };

    let started = std::time::Instant::now();
    let summary = build(&options).unwrap();
    let elapsed = started.elapsed();

    assert_eq!(summary.owners[0].resolved_path_count, N as u64);
    assert!(
        elapsed.as_secs() < 5,
        "expected the indexed lookup to finish in well under 5s for {N} inodes, took {elapsed:?} \
         (a regression here likely means the O(inodes * rows) linear-scan bug is back)"
    );
}

#[test]
fn rerunning_build_is_deterministic_and_rejects_nonempty_output_without_force() {
    let dir = tempdir().unwrap();
    let (db_path, root_id, _owner) = make_fs_map_db(dir.path(), "owner-256.sqlite", 256, 256);
    let conn = Connection::open(&db_path).unwrap();
    let sb = insert_source_block(&conn, root_id, 0, 1000);
    insert_inode(&conn, root_id, 256, 0o040755, 1, sb);
    insert_inode(&conn, root_id, 257, 0o100644, 1, sb);
    insert_dir_entry(&conn, root_id, 256, 257, 1, "hello.txt", sb);
    insert_path(&conn, root_id, 257, "/hello.txt", "resolved");

    let output = dir.path().join("out");
    let options = DirectorySnapshotOptions {
        fs_map_dbs: vec![db_path],
        tree_walk_reports: vec![],
        manifest: None,
        output_dir: output.clone(),
        dry_run: false,
        force: false,
        max_placeholder_files_per_owner: 100,
        tool_commit: None,
    };
    let first = build(&options).unwrap();

    // Rerunning without --force against the now-populated directory must fail loudly.
    let err = build(&options).unwrap_err();
    assert!(err.to_string().contains("already has content"));

    let mut forced_options = options.clone();
    forced_options.force = true;
    let second = build(&forced_options).unwrap();
    assert_eq!(first.total_nodes, second.total_nodes);
    assert_eq!(first.total_paths, second.total_paths);
}
