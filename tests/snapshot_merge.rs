// SPDX-License-Identifier: GPL-3.0-or-later

use btrfs_map_recover::snapshot_merge::{
    merge_snapshots, SnapshotMergeOptions, SnapshotMergeSummary,
};
use rusqlite::Connection;
use serde_json::{json, Value};
use std::fs;
use tempfile::tempdir;

const SNAPSHOT_SCHEMA: &str = r#"
CREATE TABLE nodes (
    owner INTEGER NOT NULL, inode INTEGER NOT NULL, file_type TEXT NOT NULL, generation INTEGER NOT NULL,
    size INTEGER NOT NULL, namespace_status TEXT NOT NULL, content_status TEXT NOT NULL,
    PRIMARY KEY (owner, inode)
);
CREATE TABLE paths (
    id INTEGER PRIMARY KEY, owner INTEGER NOT NULL, inode INTEGER NOT NULL, resolved_path TEXT NOT NULL,
    path_status TEXT NOT NULL, evidence_count INTEGER NOT NULL, selected INTEGER NOT NULL
);
CREATE TABLE conflicts (
    id INTEGER PRIMARY KEY, owner INTEGER NOT NULL, inode INTEGER, conflict_type TEXT NOT NULL, details TEXT NOT NULL
);
"#;

fn make_snapshot(path: &std::path::Path) -> Connection {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(SNAPSHOT_SCHEMA).unwrap();
    conn
}

fn insert_node(
    conn: &Connection,
    owner: i64,
    inode: i64,
    file_type: &str,
    size: i64,
    namespace_status: &str,
    content_status: &str,
) {
    conn.execute(
        "INSERT INTO nodes(owner, inode, file_type, generation, size, namespace_status, content_status)
         VALUES (?1, ?2, ?3, 10, ?4, ?5, ?6)",
        rusqlite::params![owner, inode, file_type, size, namespace_status, content_status],
    )
    .unwrap();
}

fn insert_path(conn: &Connection, owner: i64, inode: i64, path: &str) {
    conn.execute(
        "INSERT INTO paths(owner, inode, resolved_path, path_status, evidence_count, selected)
         VALUES (?1, ?2, ?3, 'resolved', 1, 1)",
        rusqlite::params![owner, inode, path],
    )
    .unwrap();
}

fn read_jsonl(path: &std::path::Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn insert_dangling_path(conn: &Connection, owner: i64, inode: i64, path: &str) {
    // A path row with no corresponding `nodes` row -- the real-world case is
    // a resolved DIR_INDEX/INODE_REF entry whose target inode's own INODE_ITEM
    // leaf was never recovered.
    conn.execute(
        "INSERT INTO paths(owner, inode, resolved_path, path_status, evidence_count, selected)
         VALUES (?1, ?2, ?3, 'resolved', 1, 1)",
        rusqlite::params![owner, inode, path],
    )
    .unwrap();
}

fn write_spec(dir: &std::path::Path, spec: &Value) -> std::path::PathBuf {
    let spec_path = dir.join("merge.json");
    fs::write(&spec_path, serde_json::to_string_pretty(spec).unwrap()).unwrap();
    spec_path
}

#[test]
fn mounts_child_snapshot_and_preserves_full_provenance() {
    let dir = tempdir().unwrap();
    let parent_db = dir.path().join("parent.sqlite");
    let parent = make_snapshot(&parent_db);
    insert_node(&parent, 81900, 10, "directory", 0, "complete", "unknown");
    insert_path(&parent, 81900, 10, "/users");
    drop(parent);

    let child_db = dir.path().join("child.sqlite");
    let child = make_snapshot(&child_db);
    insert_node(&child, 256, 100, "regular", 1234, "complete", "complete");
    insert_path(&child, 256, 100, "/hello.txt");
    insert_node(&child, 256, 101, "regular", 55, "orphan", "partial");
    drop(child);

    let spec_path = dir.path().join("merge.json");
    fs::write(
        &spec_path,
        serde_json::to_string_pretty(&json!({
            "schema_version": 1,
            "inputs": [
                {
                    "id": "sda-81900-primary",
                    "snapshot_db": "parent.sqlite",
                    "source_device": "sda",
                    "source_owner": 81900,
                    "source_root_bytenr": 111,
                    "source_root_generation": 2847202,
                    "root_role": "primary",
                    "display_prefix": "primary/主快照根"
                },
                {
                    "id": "sda-256-primary",
                    "snapshot_db": "child.sqlite",
                    "source_device": "sda",
                    "source_owner": 256,
                    "source_root_bytenr": 222,
                    "source_root_generation": 3360372,
                    "root_role": "primary"
                }
            ],
            "mounts": [
                {
                    "parent_input": "sda-81900-primary",
                    "parent_inode": 10,
                    "child_input": "sda-256-primary",
                    "mount_name": "1000",
                    "relation_source": "directory_entry"
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let output = dir.path().join("merged");
    let summary: SnapshotMergeSummary = merge_snapshots(&SnapshotMergeOptions {
        spec: spec_path,
        output_dir: output.clone(),
        force: false,
    })
    .unwrap();

    assert_eq!(summary.inputs_total, 2);
    assert_eq!(summary.mounts_resolved, 1);
    assert_eq!(summary.synthetic_orphan_entries, 1);

    let entries = read_jsonl(&output.join("entries.jsonl"));
    let file = entries
        .iter()
        .find(|entry| entry["source_inode"] == 100)
        .unwrap();
    assert_eq!(
        file["display_path"],
        "primary/主快照根/users/1000/hello.txt"
    );
    assert_eq!(file["source_device"], "sda");
    assert_eq!(file["source_owner"], 256);
    assert_eq!(file["source_root_bytenr"], 222);
    assert_eq!(file["source_root_generation"], 3360372);
    assert_eq!(file["root_role"], "primary");
    assert_eq!(file["display_parent_owner"], 81900);
    assert_eq!(file["mounted_from_owner"], 81900);
    assert_eq!(file["mount_relation_source"], "directory_entry");

    let orphan = entries
        .iter()
        .find(|entry| entry["source_inode"] == 101)
        .unwrap();
    assert_eq!(
        orphan["display_path"],
        "primary/主快照根/users/1000/.orphans/inode-101"
    );
    assert_eq!(orphan["path_status"], "synthetic_orphan");

    let conn = Connection::open(output.join("snapshot_merge.sqlite")).unwrap();
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM entries", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, summary.entries_total as i64);
}

#[test]
fn duplicate_display_paths_are_kept_and_recorded_as_conflicts() {
    let dir = tempdir().unwrap();
    let left_db = dir.path().join("left.sqlite");
    let left = make_snapshot(&left_db);
    insert_node(&left, 256, 1, "regular", 10, "complete", "complete");
    insert_path(&left, 256, 1, "/same.bin");
    drop(left);

    let right_db = dir.path().join("right.sqlite");
    let right = make_snapshot(&right_db);
    insert_node(&right, 256, 2, "regular", 20, "complete", "complete");
    insert_path(&right, 256, 2, "/same.bin");
    drop(right);

    let spec_path = dir.path().join("merge.json");
    fs::write(
        &spec_path,
        serde_json::to_string_pretty(&json!({
            "schema_version": 1,
            "inputs": [
                {
                    "id": "primary",
                    "snapshot_db": "left.sqlite",
                    "source_device": "sda",
                    "source_owner": 256,
                    "source_root_bytenr": 1,
                    "source_root_generation": 1,
                    "root_role": "primary",
                    "display_prefix": "shared"
                },
                {
                    "id": "historical",
                    "snapshot_db": "right.sqlite",
                    "source_device": "sda",
                    "source_owner": 256,
                    "source_root_bytenr": 2,
                    "source_root_generation": 2,
                    "root_role": "historical",
                    "display_prefix": "shared"
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let output = dir.path().join("merged");
    let summary = merge_snapshots(&SnapshotMergeOptions {
        spec: spec_path,
        output_dir: output.clone(),
        force: false,
    })
    .unwrap();

    assert_eq!(summary.display_path_collisions, 1);
    let entries = read_jsonl(&output.join("entries.jsonl"));
    assert_eq!(entries.len(), 2);
    assert!(entries
        .iter()
        .all(|entry| entry["merge_status"] == "display_path_collision"));
    let conflicts = read_jsonl(&output.join("conflicts.jsonl"));
    assert!(conflicts
        .iter()
        .any(|conflict| conflict["conflict_type"] == "display_path_collision"));
}

#[test]
fn multi_level_mount_chain_produces_full_nested_display_path() {
    // A -> B -> C (three levels). The final child's display path must
    // contain every ancestor's mount name in order, and its provenance
    // must record its *immediate* parent (B), not the root ancestor (A).
    let dir = tempdir().unwrap();

    let a_db = dir.path().join("a.sqlite");
    let a = make_snapshot(&a_db);
    insert_node(&a, 1, 10, "directory", 0, "complete", "unknown");
    insert_path(&a, 1, 10, "/mnt");
    drop(a);

    let b_db = dir.path().join("b.sqlite");
    let b = make_snapshot(&b_db);
    insert_node(&b, 2, 20, "directory", 0, "complete", "unknown");
    insert_path(&b, 2, 20, "/inner");
    drop(b);

    let c_db = dir.path().join("c.sqlite");
    let c = make_snapshot(&c_db);
    insert_node(&c, 3, 30, "regular", 42, "complete", "complete");
    insert_path(&c, 3, 30, "/leaf.txt");
    drop(c);

    let spec_path = write_spec(
        dir.path(),
        &json!({
            "schema_version": 1,
            "inputs": [
                {"id": "a", "snapshot_db": "a.sqlite", "source_device": "sda", "source_owner": 1,
                 "source_root_bytenr": 1, "source_root_generation": 1, "root_role": "primary",
                 "display_prefix": "root-a"},
                {"id": "b", "snapshot_db": "b.sqlite", "source_device": "sda", "source_owner": 2,
                 "source_root_bytenr": 2, "source_root_generation": 2, "root_role": "primary"},
                {"id": "c", "snapshot_db": "c.sqlite", "source_device": "sda", "source_owner": 3,
                 "source_root_bytenr": 3, "source_root_generation": 3, "root_role": "primary"}
            ],
            "mounts": [
                {"parent_input": "a", "parent_inode": 10, "child_input": "b", "mount_name": "mnt-b", "relation_source": "root_ref"},
                {"parent_input": "b", "parent_inode": 20, "child_input": "c", "mount_name": "mnt-c", "relation_source": "root_ref"}
            ]
        }),
    );

    let output = dir.path().join("merged");
    let summary = merge_snapshots(&SnapshotMergeOptions {
        spec: spec_path,
        output_dir: output.clone(),
        force: false,
    })
    .unwrap();

    assert_eq!(summary.mounts_resolved, 2);
    assert_eq!(summary.mounts_unresolved, 0);

    let entries = read_jsonl(&output.join("entries.jsonl"));
    let leaf = entries.iter().find(|e| e["source_inode"] == 30).unwrap();
    assert_eq!(leaf["display_path"], "root-a/mnt/mnt-b/inner/mnt-c/leaf.txt");
    // Immediate parent is B (owner=2), not the root ancestor A (owner=1).
    assert_eq!(leaf["display_parent_owner"], 2);
    assert_eq!(leaf["mounted_from_owner"], 2);
    assert_eq!(leaf["source_owner"], 3);
}

#[test]
fn dangling_path_target_without_matching_node_is_retained_not_dropped() {
    // A resolved path pointing at an inode that has no `nodes` row -- must
    // surface as a distinct, clearly labeled entry, never silently vanish.
    let dir = tempdir().unwrap();
    let db = dir.path().join("snap.sqlite");
    let conn = make_snapshot(&db);
    insert_node(&conn, 256, 1, "directory", 0, "complete", "unknown");
    insert_path(&conn, 256, 1, "/");
    insert_dangling_path(&conn, 256, 999, "/ghost-file.bin");
    drop(conn);

    let spec_path = write_spec(
        dir.path(),
        &json!({
            "schema_version": 1,
            "inputs": [
                {"id": "only", "snapshot_db": "snap.sqlite", "source_device": "sda", "source_owner": 256,
                 "source_root_bytenr": 1, "source_root_generation": 1, "root_role": "primary",
                 "display_prefix": "root"}
            ]
        }),
    );

    let output = dir.path().join("merged");
    let summary = merge_snapshots(&SnapshotMergeOptions {
        spec: spec_path,
        output_dir: output.clone(),
        force: false,
    })
    .unwrap();

    assert_eq!(summary.dangling_path_entries, 1);
    let entries = read_jsonl(&output.join("entries.jsonl"));
    let ghost = entries.iter().find(|e| e["source_inode"] == 999).unwrap();
    assert_eq!(ghost["merge_status"], "dangling_path_without_inode");
    assert_eq!(ghost["file_type"], "unknown");
    assert_eq!(ghost["display_path"], "root/ghost-file.bin");
}

#[test]
fn mount_cycle_between_two_inputs_is_rejected_not_looped_forever() {
    let dir = tempdir().unwrap();
    let a_db = dir.path().join("a.sqlite");
    let a = make_snapshot(&a_db);
    insert_node(&a, 1, 10, "directory", 0, "complete", "unknown");
    insert_path(&a, 1, 10, "/x");
    drop(a);

    let b_db = dir.path().join("b.sqlite");
    let b = make_snapshot(&b_db);
    insert_node(&b, 2, 20, "directory", 0, "complete", "unknown");
    insert_path(&b, 2, 20, "/y");
    drop(b);

    let spec_path = write_spec(
        dir.path(),
        &json!({
            "schema_version": 1,
            "inputs": [
                {"id": "a", "snapshot_db": "a.sqlite", "source_device": "sda", "source_owner": 1,
                 "source_root_bytenr": 1, "source_root_generation": 1, "root_role": "primary"},
                {"id": "b", "snapshot_db": "b.sqlite", "source_device": "sda", "source_owner": 2,
                 "source_root_bytenr": 2, "source_root_generation": 2, "root_role": "primary"}
            ],
            "mounts": [
                {"parent_input": "a", "parent_inode": 10, "child_input": "b", "mount_name": "b-under-a", "relation_source": "root_ref"},
                {"parent_input": "b", "parent_inode": 20, "child_input": "a", "mount_name": "a-under-b", "relation_source": "root_ref"}
            ]
        }),
    );

    let output = dir.path().join("merged");
    let result = merge_snapshots(&SnapshotMergeOptions {
        spec: spec_path,
        output_dir: output,
        force: false,
    });
    let err = result.expect_err("a 2-cycle mount graph must be rejected, not accepted or hung");
    assert!(err.to_string().contains("cycle"), "error was: {err}");
}

#[test]
fn self_mount_is_rejected() {
    let dir = tempdir().unwrap();
    let db = dir.path().join("a.sqlite");
    let conn = make_snapshot(&db);
    insert_node(&conn, 1, 10, "directory", 0, "complete", "unknown");
    insert_path(&conn, 1, 10, "/x");
    drop(conn);

    let spec_path = write_spec(
        dir.path(),
        &json!({
            "schema_version": 1,
            "inputs": [
                {"id": "a", "snapshot_db": "a.sqlite", "source_device": "sda", "source_owner": 1,
                 "source_root_bytenr": 1, "source_root_generation": 1, "root_role": "primary"}
            ],
            "mounts": [
                {"parent_input": "a", "parent_inode": 10, "child_input": "a", "mount_name": "self", "relation_source": "root_ref"}
            ]
        }),
    );

    let output = dir.path().join("merged");
    let result = merge_snapshots(&SnapshotMergeOptions {
        spec: spec_path,
        output_dir: output,
        force: false,
    });
    result.expect_err("a self-mount must be rejected in v1");
}

#[test]
fn mount_with_missing_parent_evidence_falls_back_to_unresolved_placement() {
    // The mount spec names a parent_inode the parent snapshot has no
    // resolved path for (e.g. a root whose own blocks are missing so its
    // directory entries were never recovered). The child must not be
    // dropped or silently attached at the wrong place -- it must be
    // reported as an unresolved mount with a clearly labeled fallback path.
    let dir = tempdir().unwrap();

    let parent_db = dir.path().join("parent.sqlite");
    let parent = make_snapshot(&parent_db);
    // Parent snapshot has zero nodes/paths for inode 256 -- root_known_blocks_missing.
    insert_node(&parent, 264, 1, "directory", 0, "complete", "unknown");
    insert_path(&parent, 264, 1, "/only-known-entry");
    drop(parent);

    let child_db = dir.path().join("child.sqlite");
    let child = make_snapshot(&child_db);
    insert_node(&child, 265, 50, "regular", 100, "complete", "complete");
    insert_path(&child, 265, 50, "/data.bin");
    drop(child);

    let spec_path = write_spec(
        dir.path(),
        &json!({
            "schema_version": 1,
            "inputs": [
                {"id": "parent", "snapshot_db": "parent.sqlite", "source_device": "sda", "source_owner": 264,
                 "source_root_bytenr": 1, "source_root_generation": 1, "root_role": "best_available_root",
                 "display_prefix": "parent-root"},
                {"id": "child", "snapshot_db": "child.sqlite", "source_device": "sda", "source_owner": 265,
                 "source_root_bytenr": 2, "source_root_generation": 2, "root_role": "primary"}
            ],
            "mounts": [
                {"parent_input": "parent", "parent_inode": 256, "child_input": "child", "mount_name": "265", "relation_source": "root_ref"}
            ]
        }),
    );

    let output = dir.path().join("merged");
    let summary = merge_snapshots(&SnapshotMergeOptions {
        spec: spec_path,
        output_dir: output.clone(),
        force: false,
    })
    .unwrap();

    assert_eq!(summary.mounts_total, 1);
    assert_eq!(summary.mounts_resolved, 0);
    assert_eq!(summary.mounts_unresolved, 1);

    let mounts = read_jsonl(&output.join("mounts.jsonl"));
    assert_eq!(mounts[0]["status"], "parent_path_unresolved");
    assert_eq!(mounts[0]["target_resolved"], true);
    assert_eq!(mounts[0]["parent_path_resolved"], false);

    // The child's own content is still present, just under an explicit
    // unresolved/ prefix -- never dropped, never silently misplaced.
    let entries = read_jsonl(&output.join("entries.jsonl"));
    let leaf = entries.iter().find(|e| e["source_inode"] == 50).unwrap();
    let display_path = leaf["display_path"].as_str().unwrap();
    assert!(
        display_path.starts_with("unresolved/unmounted/"),
        "expected unresolved fallback placement, got {display_path}"
    );
}

#[test]
fn mount_resolution_mode_and_source_dirid_are_recorded_for_audit() {
    // parent_inode=None ("mount at the parent's own display root") must be
    // distinguishable in the output from an explicit specific_inode mount,
    // and the real dirid evidence that justified using parent_root mode
    // must survive into the resolved mounts output -- not silently dropped.
    let dir = tempdir().unwrap();
    let parent_db = dir.path().join("parent.sqlite");
    let parent = make_snapshot(&parent_db);
    insert_node(&parent, 5, 256, "directory", 0, "complete", "unknown");
    drop(parent);

    let child_db = dir.path().join("child.sqlite");
    let child = make_snapshot(&child_db);
    insert_node(&child, 256, 1, "regular", 10, "complete", "complete");
    insert_path(&child, 256, 1, "/f.bin");
    drop(child);

    let spec_path = write_spec(
        dir.path(),
        &json!({
            "schema_version": 1,
            "inputs": [
                {"id": "root5", "snapshot_db": "parent.sqlite", "source_device": "sda", "source_owner": 5,
                 "source_root_bytenr": 1, "source_root_generation": 1, "root_role": "best_available_root",
                 "display_prefix": "root", "allow_empty_source": true},
                {"id": "c256", "snapshot_db": "child.sqlite", "source_device": "sda", "source_owner": 256,
                 "source_root_bytenr": 2, "source_root_generation": 2, "root_role": "primary"}
            ],
            "mounts": [
                {"parent_input": "root5", "parent_inode": null, "child_input": "c256",
                 "mount_name": "1000", "relation_source": "root_ref", "source_dirid": 256}
            ]
        }),
    );

    let output = dir.path().join("merged");
    merge_snapshots(&SnapshotMergeOptions { spec: spec_path, output_dir: output.clone(), force: false }).unwrap();

    let mounts = read_jsonl(&output.join("mounts.jsonl"));
    assert_eq!(mounts[0]["mount_resolution_mode"], "parent_root");
    assert_eq!(mounts[0]["source_dirid"], 256);
    assert_eq!(mounts[0]["status"], "resolved");

    // Also survives into the resolved spec, per the operator's audit requirement.
    let resolved_spec: Value =
        serde_json::from_str(&fs::read_to_string(output.join("merge-spec.resolved.json")).unwrap()).unwrap();
    assert_eq!(resolved_spec["mounts"][0]["source_dirid"], 256);
}

#[test]
fn empty_input_without_the_explicit_flag_is_still_rejected() {
    // Protects against an operator mistake (wrong snapshot_db/source_owner)
    // silently producing an empty source.
    let dir = tempdir().unwrap();
    let db = dir.path().join("empty.sqlite");
    make_snapshot(&db); // schema only, zero rows

    let spec_path = write_spec(
        dir.path(),
        &json!({
            "schema_version": 1,
            "inputs": [
                {"id": "empty", "snapshot_db": "empty.sqlite", "source_device": "sda", "source_owner": 264,
                 "source_root_bytenr": 1, "source_root_generation": 1, "root_role": "best_available_root"}
            ]
        }),
    );

    let output = dir.path().join("merged");
    let result = merge_snapshots(&SnapshotMergeOptions {
        spec: spec_path,
        output_dir: output,
        force: false,
    });
    result.expect_err("an empty source without allow_empty_source=true must still be rejected");
}

#[test]
fn root_known_blocks_missing_owner_accepted_with_explicit_flag_and_its_mounts_still_resolve() {
    // Mirrors the real owner=264 situation: its own ROOT_TREE pointer is
    // known but no block was ever found in the scan index, so its snapshot
    // is genuinely empty. With allow_empty_source=true it must load, its
    // mount FROM a readable parent must resolve normally (the parent has
    // its own evidence), and it must contribute zero entries -- not error,
    // not fabricate content.
    let dir = tempdir().unwrap();

    let parent_db = dir.path().join("parent.sqlite");
    let parent = make_snapshot(&parent_db);
    insert_node(&parent, 81900, 256, "directory", 0, "complete", "unknown");
    insert_path(&parent, 81900, 256, "/");
    drop(parent);

    let empty_db = dir.path().join("owner264.sqlite");
    make_snapshot(&empty_db); // schema only, zero rows -- root_known_blocks_missing

    let spec_path = write_spec(
        dir.path(),
        &json!({
            "schema_version": 1,
            "inputs": [
                {"id": "parent", "snapshot_db": "parent.sqlite", "source_device": "sda", "source_owner": 81900,
                 "source_root_bytenr": 3399367622656_u64, "source_root_generation": 2847202, "root_role": "primary",
                 "display_prefix": "primary"},
                {"id": "owner264", "snapshot_db": "owner264.sqlite", "source_device": "sda", "source_owner": 264,
                 "source_root_bytenr": 3872602750976_u64, "source_root_generation": 3359792,
                 "root_role": "best_available_root", "allow_empty_source": true}
            ],
            "mounts": [
                {"parent_input": "parent", "parent_inode": 256, "child_input": "owner264", "mount_name": "@snapshot", "relation_source": "directory_entry"}
            ]
        }),
    );

    let output = dir.path().join("merged");
    let summary = merge_snapshots(&SnapshotMergeOptions {
        spec: spec_path,
        output_dir: output.clone(),
        force: false,
    })
    .unwrap();

    assert_eq!(summary.inputs_total, 2);
    assert_eq!(summary.mounts_resolved, 1);
    let sources = read_jsonl(&output.join("entries.jsonl"));
    assert!(sources.iter().all(|e| e["source_id"] != "owner264"));

    let source_summary = summary.sources.iter().find(|s| s.id == "owner264").unwrap();
    assert_eq!(source_summary.nodes_loaded, 0);
    assert_eq!(source_summary.source_root_bytenr, 3872602750976);
}

#[test]
fn primary_historical_and_best_available_roles_are_all_preserved_and_counted() {
    let dir = tempdir().unwrap();

    let mk = |name: &str, owner: i64, inode: i64| {
        let db = dir.path().join(name);
        let conn = make_snapshot(&db);
        insert_node(&conn, owner, inode, "regular", 1, "complete", "complete");
        insert_path(&conn, owner, inode, "/f.bin");
        drop(conn);
    };
    mk("primary.sqlite", 100, 1);
    mk("historical.sqlite", 100, 2);
    mk("fragmented.sqlite", 200, 3);

    let spec_path = write_spec(
        dir.path(),
        &json!({
            "schema_version": 1,
            "inputs": [
                {"id": "p", "snapshot_db": "primary.sqlite", "source_device": "sda", "source_owner": 100,
                 "source_root_bytenr": 1, "source_root_generation": 3, "root_role": "primary",
                 "display_prefix": "p"},
                {"id": "h", "snapshot_db": "historical.sqlite", "source_device": "sda", "source_owner": 100,
                 "source_root_bytenr": 2, "source_root_generation": 2, "root_role": "historical",
                 "display_prefix": "h"},
                {"id": "f", "snapshot_db": "fragmented.sqlite", "source_device": "sda", "source_owner": 200,
                 "source_root_bytenr": 3, "source_root_generation": 1, "root_role": "best_available_root",
                 "display_prefix": "f"}
            ]
        }),
    );

    let output = dir.path().join("merged");
    let summary = merge_snapshots(&SnapshotMergeOptions {
        spec: spec_path,
        output_dir: output.clone(),
        force: false,
    })
    .unwrap();

    assert_eq!(summary.role_counts.get("primary"), Some(&1));
    assert_eq!(summary.role_counts.get("historical"), Some(&1));
    assert_eq!(summary.role_counts.get("best_available_root"), Some(&1));

    let entries = read_jsonl(&output.join("entries.jsonl"));
    let by_source = |id: &str| entries.iter().find(|e| e["source_id"] == id).unwrap();
    assert_eq!(by_source("p")["root_role"], "primary");
    assert_eq!(by_source("h")["root_role"], "historical");
    assert_eq!(by_source("f")["root_role"], "best_available_root");
}
