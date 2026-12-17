// SPDX-License-Identifier: GPL-3.0-or-later

use btrfs_map_recover::directory_snapshot::{assemble, AssembleOptions};
use rusqlite::Connection;
use serde_json::json;
use std::fs;
use tempfile::tempdir;

const SNAPSHOT_SCHEMA: &str = r#"
CREATE TABLE nodes (
    owner INTEGER NOT NULL, inode INTEGER NOT NULL, file_type TEXT NOT NULL, generation INTEGER NOT NULL,
    size INTEGER NOT NULL, namespace_status TEXT NOT NULL, content_status TEXT NOT NULL,
    PRIMARY KEY (owner, inode)
);
CREATE TABLE edges (
    id INTEGER PRIMARY KEY, owner INTEGER NOT NULL, parent_inode INTEGER NOT NULL, child_inode INTEGER NOT NULL,
    name_raw TEXT NOT NULL, name_display TEXT NOT NULL, item_type TEXT NOT NULL,
    source_bytenr INTEGER, source_generation INTEGER, source_key TEXT NOT NULL, confidence TEXT NOT NULL
);
CREATE TABLE paths (
    id INTEGER PRIMARY KEY, owner INTEGER NOT NULL, inode INTEGER NOT NULL, resolved_path TEXT NOT NULL,
    path_status TEXT NOT NULL, evidence_count INTEGER NOT NULL, selected INTEGER NOT NULL
);
CREATE TABLE conflicts (
    id INTEGER PRIMARY KEY, owner INTEGER NOT NULL, inode INTEGER, conflict_type TEXT NOT NULL, details TEXT NOT NULL
);
"#;

fn make_snapshot_db(path: &std::path::Path) -> Connection {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(SNAPSHOT_SCHEMA).unwrap();
    conn
}

fn insert_node(conn: &Connection, owner: i64, inode: i64, file_type: &str, size: i64, ns: &str, cs: &str) {
    conn.execute(
        "INSERT INTO nodes(owner, inode, file_type, generation, size, namespace_status, content_status)
         VALUES (?1, ?2, ?3, 1, ?4, ?5, ?6)",
        rusqlite::params![owner, inode, file_type, size, ns, cs],
    )
    .unwrap();
}

fn insert_path(conn: &Connection, owner: i64, inode: i64, path: &str, status: &str) {
    conn.execute(
        "INSERT INTO paths(owner, inode, resolved_path, path_status, evidence_count, selected)
         VALUES (?1, ?2, ?3, ?4, 1, 1)",
        rusqlite::params![owner, inode, path, status],
    )
    .unwrap();
}

fn insert_mount(conn: &Connection, owner: i64, parent_inode: i64, child_owner: i64, name: &str) {
    conn.execute(
        "INSERT INTO edges(owner, parent_inode, child_inode, name_raw, name_display, item_type, source_key, confidence)
         VALUES (?1, ?2, ?3, ?4, ?4, 'subvolume_mount', 'x', 'subvolume_mount')",
        rusqlite::params![owner, parent_inode, child_owner, name],
    )
    .unwrap();
}

#[test]
fn known_owner_gets_a_fixed_named_top_level_slot() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("snapshot.sqlite");
    let conn = make_snapshot_db(&db_path);
    insert_node(&conn, 256, 256, "directory", 0, "complete", "unknown");
    insert_node(&conn, 256, 257, "regular", 1000, "complete", "complete");
    insert_path(&conn, 256, 257, "/hello.txt", "resolved");
    drop(conn);

    let output = dir.path().join("catalog");
    let summary = assemble(&AssembleOptions {
        snapshot_db: db_path,
        manifest: None,
        output_dir: output.clone(),
        force: false,
    })
    .unwrap();

    assert!(summary.top_level.iter().any(|t| t.name == "主数据卷" && t.kind == "known"));
    let files_jsonl = fs::read_to_string(output.join("files.jsonl")).unwrap();
    assert!(files_jsonl.contains("主数据卷/hello.txt"));
    assert!(output.join("index.html").exists());
    assert!(output.join("catalog.sqlite").exists());
    assert!(output.join("shards/manifest.js").exists());
}

#[test]
fn snapshot_schedule_owners_are_aggregated_under_one_folder_not_shown_as_their_own_toplevel() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("snapshot.sqlite");
    let conn = make_snapshot_db(&db_path);
    // owner=265 is a schedule directory; it mounts owner=81918 (a plain snapshot owner).
    insert_node(&conn, 265, 256, "directory", 0, "complete", "unknown");
    insert_node(&conn, 81918, 300, "directory", 0, "complete", "unknown");
    insert_node(&conn, 81918, 301, "regular", 500, "complete", "complete");
    insert_path(&conn, 81918, 301, "/data.bin", "resolved");
    insert_mount(&conn, 265, 256, 81918, "UTC+08-2026.07.18-00.00.00");
    drop(conn);

    let output = dir.path().join("catalog");
    let summary = assemble(&AssembleOptions {
        snapshot_db: db_path,
        manifest: None,
        output_dir: output.clone(),
        force: false,
    })
    .unwrap();

    // owner 265 itself never becomes a top-level folder.
    assert!(!summary.top_level.iter().any(|t| t.name == "265"));
    // its mount target lands under 快照/<name>.
    let files_jsonl = fs::read_to_string(output.join("files.jsonl")).unwrap();
    assert!(files_jsonl.contains("快照/UTC+08-2026.07.18-00.00.00/data.bin"));
}

#[test]
fn owner_with_no_evidence_at_all_goes_to_unresolved_never_guessed() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("snapshot.sqlite");
    let conn = make_snapshot_db(&db_path);
    insert_node(&conn, 99999, 5, "regular", 42, "orphan", "complete");
    insert_path(&conn, 99999, 5, "/mystery.bin", "resolved");
    // no mount edge references owner=99999 anywhere, and it has no documented identity.
    drop(conn);

    let output = dir.path().join("catalog");
    let summary = assemble(&AssembleOptions {
        snapshot_db: db_path,
        manifest: None,
        output_dir: output.clone(),
        force: false,
    })
    .unwrap();

    // Aggregated per-owner under one "unresolved" top-level bucket, listing
    // every unplaceable owner -- never guessed into a real-looking location.
    assert!(summary
        .top_level
        .iter()
        .any(|t| t.name == "unresolved" && t.kind == "unresolved" && t.owners.contains(&99999)));
    let files_jsonl = fs::read_to_string(output.join("files.jsonl")).unwrap();
    assert!(files_jsonl.contains("unresolved/subvolumes/owner-99999/mystery.bin"));
}

#[test]
fn hardlinked_inode_keeps_every_path_not_just_one() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("snapshot.sqlite");
    let conn = make_snapshot_db(&db_path);
    insert_node(&conn, 256, 500, "regular", 10, "complete", "complete");
    insert_path(&conn, 256, 500, "/a/one.bin", "resolved");
    insert_path(&conn, 256, 500, "/b/two.bin", "resolved");
    drop(conn);

    let output = dir.path().join("catalog");
    assemble(&AssembleOptions {
        snapshot_db: db_path,
        manifest: None,
        output_dir: output.clone(),
        force: false,
    })
    .unwrap();

    let files_jsonl = fs::read_to_string(output.join("files.jsonl")).unwrap();
    let line: serde_json::Value = files_jsonl.lines().find(|l| l.contains("500")).map(|l| serde_json::from_str(l).unwrap()).unwrap();
    let all_paths = line["all_paths"].as_array().unwrap();
    assert_eq!(all_paths.len(), 2, "both hardlink paths must be preserved: {all_paths:?}");
}

/// Regression test for a real bug found against production data: owner=81900
/// has ~126k inodes but only 1 resolved path -- the original implementation
/// drove the emission loop off `paths_by_owner_inode` (built only from
/// resolved rows), so every orphan inode silently never appeared anywhere in
/// files.jsonl/directories.jsonl or the top-level stats at all. Orphan
/// inodes must still get a real, findable catalog entry under
/// unresolved/orphan-inodes/, and must be counted.
#[test]
fn orphan_inodes_are_still_emitted_under_unresolved_orphan_inodes() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("snapshot.sqlite");
    let conn = make_snapshot_db(&db_path);
    insert_node(&conn, 81900, 1, "directory", 0, "complete", "unknown");
    insert_path(&conn, 81900, 1, "/", "resolved");
    // 3 more inodes exist in `nodes` but have no resolved path at all --
    // exactly the owner=81900 shape (only the root resolves).
    insert_node(&conn, 81900, 2, "regular", 111, "orphan", "partial");
    insert_node(&conn, 81900, 3, "regular", 222, "orphan", "complete");
    insert_node(&conn, 81900, 4, "regular", 333, "uncertain", "missing");
    drop(conn);

    let output = dir.path().join("catalog");
    let summary = assemble(&AssembleOptions {
        snapshot_db: db_path,
        manifest: None,
        output_dir: output.clone(),
        force: false,
    })
    .unwrap();

    // 1 directory (the resolved root) + 3 orphan files must all appear.
    assert_eq!(summary.files_total, 3, "all 3 orphan-only inodes must still be emitted");
    let files_jsonl = fs::read_to_string(output.join("files.jsonl")).unwrap();
    for inode in [2, 3, 4] {
        assert!(
            files_jsonl.contains(&format!("unresolved/orphan-inodes/owner-81900/inode-{inode}")),
            "inode {inode} missing from catalog: {files_jsonl}"
        );
    }
    assert!(summary
        .top_level
        .iter()
        .any(|t| t.name == "unresolved" && t.file_count == 3));
    // the resolved root still lands under its known top-level name.
    assert!(summary.top_level.iter().any(|t| t.name == "主快照根" && t.directory_count == 1));
}

/// Regression test for a second real gap found in the same production run:
/// a resolved path can point at an inode that has no `nodes` row at all
/// (fs-map's own "path_target_without_inode" conflict kind -- ~4,816 such
/// entries for owner=81891 alone). Driving emission off `nodes` alone
/// silently dropped these; they must still be surfaced with synthesized
/// ("unknown") metadata instead of disappearing from the catalog.
#[test]
fn resolved_path_with_no_matching_node_row_is_still_surfaced_not_dropped() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("snapshot.sqlite");
    let conn = make_snapshot_db(&db_path);
    insert_node(&conn, 81891, 256, "directory", 0, "complete", "unknown");
    // inode 999 has a resolved path but was never inserted into `nodes`.
    insert_path(&conn, 81891, 999, "/dangling.bin", "resolved");
    drop(conn);

    let output = dir.path().join("catalog");
    let summary = assemble(&AssembleOptions {
        snapshot_db: db_path,
        manifest: None,
        output_dir: output.clone(),
        force: false,
    })
    .unwrap();

    assert_eq!(summary.files_total, 1, "the dangling path must still produce one file entry");
    let files_jsonl = fs::read_to_string(output.join("files.jsonl")).unwrap();
    assert!(files_jsonl.contains("系统根/dangling.bin"));
    assert!(files_jsonl.contains("\"file_type\":\"unknown\""));
}

#[test]
fn manifest_export_association_is_read_only_lookup() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("snapshot.sqlite");
    let conn = make_snapshot_db(&db_path);
    insert_node(&conn, 81891, 700, "regular", 10, "complete", "complete");
    insert_path(&conn, 81891, 700, "/foo.bin", "resolved");
    drop(conn);

    let manifest_path = dir.path().join("manifest.json");
    fs::write(
        &manifest_path,
        json!({"entries": [{"owner": 81891, "inode": 700, "output": "/example/export-owner81891/foo.bin"}]}).to_string(),
    )
    .unwrap();

    let output = dir.path().join("catalog");
    let summary = assemble(&AssembleOptions {
        snapshot_db: db_path,
        manifest: Some(manifest_path),
        output_dir: output.clone(),
        force: false,
    })
    .unwrap();

    assert_eq!(summary.exported_file_count, 1);
    let files_jsonl = fs::read_to_string(output.join("files.jsonl")).unwrap();
    assert!(files_jsonl.contains("export-owner81891/foo.bin"));
}

#[test]
fn mount_with_missing_target_owner_is_reported_not_silently_dropped() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("snapshot.sqlite");
    let conn = make_snapshot_db(&db_path);
    insert_node(&conn, 265, 256, "directory", 0, "complete", "unknown");
    // Mount points at owner=81999 which has no fs-map / no nodes at all in this snapshot.
    insert_mount(&conn, 265, 256, 81999, "UTC+08-2026.07.20-00.00.00");
    drop(conn);

    let output = dir.path().join("catalog");
    let summary = assemble(&AssembleOptions {
        snapshot_db: db_path,
        manifest: None,
        output_dir: output.clone(),
        force: false,
    })
    .unwrap();

    assert_eq!(summary.mounts_target_missing, 1);
    let mounts_jsonl = fs::read_to_string(output.join("mounts.jsonl")).unwrap();
    assert!(mounts_jsonl.contains("\"target_resolved\":false"));
}

#[test]
fn rerunning_without_force_is_rejected_against_nonempty_output() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("snapshot.sqlite");
    let conn = make_snapshot_db(&db_path);
    insert_node(&conn, 256, 256, "directory", 0, "complete", "unknown");
    drop(conn);

    let output = dir.path().join("catalog");
    let options = AssembleOptions {
        snapshot_db: db_path,
        manifest: None,
        output_dir: output.clone(),
        force: false,
    };
    assemble(&options).unwrap();
    let err = assemble(&options).unwrap_err();
    assert!(err.to_string().contains("already has content"));

    let mut forced = options.clone();
    forced.force = true;
    assemble(&forced).unwrap();
}
