// SPDX-License-Identifier: GPL-3.0-or-later

use btrfs_map_recover::namespace_reconstruct::{
    reconstruct_namespace, HypothesisConfidence, NamespaceReconstructOptions,
};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use tempfile::tempdir;

const FS_MAP_SCHEMA: &str = r#"
CREATE TABLE roots (
    id INTEGER PRIMARY KEY,
    owner INTEGER NOT NULL,
    root_bytenr INTEGER NOT NULL,
    root_generation INTEGER,
    tree_completed INTEGER NOT NULL,
    tree_missing_branches INTEGER NOT NULL
);
CREATE TABLE inodes (
    root_id INTEGER NOT NULL,
    inode INTEGER NOT NULL,
    size INTEGER NOT NULL,
    status TEXT NOT NULL,
    mode INTEGER NOT NULL,
    PRIMARY KEY(root_id, inode)
);
CREATE TABLE paths (
    id INTEGER PRIMARY KEY,
    root_id INTEGER NOT NULL,
    path TEXT NOT NULL,
    inode INTEGER NOT NULL,
    path_status TEXT NOT NULL,
    synthetic INTEGER NOT NULL
);
CREATE TABLE extents (
    id INTEGER PRIMARY KEY,
    root_id INTEGER NOT NULL,
    inode INTEGER NOT NULL,
    file_offset INTEGER NOT NULL,
    disk_bytenr INTEGER,
    disk_num_bytes INTEGER,
    is_canonical INTEGER NOT NULL
);
"#;

fn make_map(path: &Path, owner: i64, root_bytenr: i64) -> Connection {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(FS_MAP_SCHEMA).unwrap();
    conn.execute(
        "INSERT INTO roots(id, owner, root_bytenr, root_generation, tree_completed, tree_missing_branches)
         VALUES (1, ?1, ?2, 100, 1, 0)",
        params![owner, root_bytenr],
    )
    .unwrap();
    conn
}

fn insert_file(
    conn: &Connection,
    inode: i64,
    path: &str,
    size: i64,
    status: &str,
    disk_bytenr: i64,
) {
    conn.execute(
        "INSERT INTO inodes(root_id, inode, size, status, mode)
         VALUES (1, ?1, ?2, ?3, ?4)",
        params![inode, size, status, 0o100644_i64],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO paths(root_id, path, inode, path_status, synthetic)
         VALUES (1, ?1, ?2, 'resolved', 0)",
        params![path, inode],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO extents(root_id, inode, file_offset, disk_bytenr, disk_num_bytes, is_canonical)
         VALUES (1, ?1, 0, ?2, ?3, 1)",
        params![inode, disk_bytenr, size],
    )
    .unwrap();
}

fn read_jsonl(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn reconstructs_high_confidence_missing_prefix_and_authoritative_mount_paths() {
    let dir = tempdir().unwrap();
    let local_db = dir.path().join("owner-256.sqlite");
    let local = make_map(&local_db, 256, 111);
    insert_file(
        &local,
        100,
        "/样本/2025/a.png",
        1000,
        "complete",
        10_000,
    );
    insert_file(
        &local,
        101,
        "/样本/2025/b.png",
        2000,
        "complete",
        20_000,
    );
    insert_file(
        &local,
        102,
        "/样本/2025/c.png",
        3000,
        "complete",
        30_000,
    );
    drop(local);

    let root_db = dir.path().join("owner-81900.sqlite");
    let root = make_map(&root_db, 81900, 222);
    insert_file(
        &root,
        900,
        "/資料/样本/2025/a.png",
        1000,
        "complete",
        10_000,
    );
    insert_file(
        &root,
        901,
        "/資料/样本/2025/b.png",
        2000,
        "complete",
        20_000,
    );
    insert_file(
        &root,
        902,
        "/資料/样本/2025/c.png",
        3000,
        "complete",
        30_000,
    );
    drop(root);

    let mount_relations = dir.path().join("mount-relations.jsonl");
    fs::write(
        &mount_relations,
        [
            json!({"parent_owner": 5, "child_owner": 256, "name": "1000", "relation_source": "root_ref"}),
            json!({"parent_owner": 5, "child_owner": 264, "name": "@snapshot", "relation_source": "root_ref"}),
            json!({"parent_owner": 264, "child_owner": 265, "name": "root", "relation_source": "root_ref"}),
            json!({"parent_owner": 265, "child_owner": 81900, "name": "2026-01-01", "relation_source": "root_ref"}),
        ]
        .iter()
        .map(|value| serde_json::to_string(value).unwrap())
        .collect::<Vec<_>>()
        .join("\n"),
    )
    .unwrap();

    let spec = dir.path().join("spec.json");
    fs::write(
        &spec,
        serde_json::to_string_pretty(&json!({
            "schema_version": 1,
            "mount_relations": "mount-relations.jsonl",
            "root_owner": 5,
            "sources": [
                {
                    "id": "owner-256-primary",
                    "fs_map": "owner-256.sqlite",
                    "owner": 256,
                    "role": "primary",
                    "namespace_group": "user-1000"
                },
                {
                    "id": "owner-81900-root-snapshot",
                    "fs_map": "owner-81900.sqlite",
                    "owner": 81900,
                    "role": "root_snapshot",
                    "namespace_group": "root-namespace"
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let output = dir.path().join("output");
    let summary = reconstruct_namespace(&NamespaceReconstructOptions {
        spec,
        output_dir: output.clone(),
        force: false,
    })
    .unwrap();

    assert_eq!(summary.high_confidence_hypotheses, 1);
    assert_eq!(summary.evidence_matches, 3);

    let hypotheses = read_jsonl(&output.join("prefix-hypotheses.jsonl"));
    assert_eq!(hypotheses.len(), 1);
    assert_eq!(hypotheses[0]["target_owner"], 256);
    assert_eq!(hypotheses[0]["local_anchor"], "/样本");
    assert_eq!(hypotheses[0]["proposed_prefix"], "/資料");
    assert_eq!(
        hypotheses[0]["proposed_anchor_path"],
        "/資料/样本"
    );
    assert_eq!(hypotheses[0]["confidence"], "high");
    assert_eq!(hypotheses[0]["distinct_fingerprints"], 3);
    assert_eq!(
        hypotheses[0]["application_mode"],
        "proposal_only_never_auto_apply"
    );

    let mount_paths = read_jsonl(&output.join("mount-paths.jsonl"));
    assert!(mount_paths
        .iter()
        .any(|record| record["owner"] == 256 && record["path"] == "/1000"));
    assert!(mount_paths.iter().any(|record| {
        record["owner"] == 81900
            && record["path"] == "/@snapshot/root/2026-01-01"
    }));
}

#[test]
fn competing_prefixes_are_ambiguous_and_never_auto_selected() {
    let dir = tempdir().unwrap();
    let local_db = dir.path().join("local.sqlite");
    let local = make_map(&local_db, 256, 111);
    for (inode, name, bytenr) in [
        (100, "a.png", 10_000),
        (101, "b.png", 20_000),
        (102, "c.png", 30_000),
    ] {
        insert_file(
            &local,
            inode,
            &format!("/样本/2025/{name}"),
            1000,
            "complete",
            bytenr,
        );
    }
    drop(local);

    let work_db = dir.path().join("work.sqlite");
    let work = make_map(&work_db, 81900, 222);
    for (inode, name, bytenr) in [
        (900, "a.png", 10_000),
        (901, "b.png", 20_000),
        (902, "c.png", 30_000),
    ] {
        insert_file(
            &work,
            inode,
            &format!("/資料/样本/2025/{name}"),
            1000,
            "complete",
            bytenr,
        );
    }
    drop(work);

    let archive_db = dir.path().join("archive.sqlite");
    let archive = make_map(&archive_db, 81891, 333);
    for (inode, name, bytenr) in [
        (800, "a.png", 10_000),
        (801, "b.png", 20_000),
        (802, "c.png", 30_000),
    ] {
        insert_file(
            &archive,
            inode,
            &format!("/归档/样本/2025/{name}"),
            1000,
            "complete",
            bytenr,
        );
    }
    drop(archive);

    fs::write(dir.path().join("mounts.jsonl"), "").unwrap();
    fs::write(
        dir.path().join("spec.json"),
        serde_json::to_string_pretty(&json!({
            "mount_relations": "mounts.jsonl",
            "sources": [
                {"id": "local", "fs_map": "local.sqlite", "owner": 256},
                {"id": "work", "fs_map": "work.sqlite", "owner": 81900},
                {"id": "archive", "fs_map": "archive.sqlite", "owner": 81891}
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let output = dir.path().join("output");
    let summary = reconstruct_namespace(&NamespaceReconstructOptions {
        spec: dir.path().join("spec.json"),
        output_dir: output.clone(),
        force: false,
    })
    .unwrap();

    assert_eq!(summary.high_confidence_hypotheses, 0);
    assert_eq!(summary.ambiguous_hypotheses, 2);

    let hypotheses = read_jsonl(&output.join("prefix-hypotheses.jsonl"));
    let local_hypotheses = hypotheses
        .iter()
        .filter(|hypothesis| hypothesis["target_source_id"] == "local")
        .collect::<Vec<_>>();
    assert_eq!(local_hypotheses.len(), 2);
    assert!(local_hypotheses
        .iter()
        .all(|hypothesis| hypothesis["confidence"] == "ambiguous"));
    assert!(local_hypotheses.iter().all(|hypothesis| {
        hypothesis["application_mode"] == "proposal_only_never_auto_apply"
    }));
}

#[test]
fn partial_files_are_excluded_by_default() {
    let dir = tempdir().unwrap();
    let left_db = dir.path().join("left.sqlite");
    let left = make_map(&left_db, 256, 111);
    insert_file(
        &left,
        100,
        "/样本/2025/a.png",
        1000,
        "partial",
        10_000,
    );
    drop(left);

    let right_db = dir.path().join("right.sqlite");
    let right = make_map(&right_db, 81900, 222);
    insert_file(
        &right,
        900,
        "/資料/样本/2025/a.png",
        1000,
        "complete",
        10_000,
    );
    drop(right);

    fs::write(dir.path().join("mounts.jsonl"), "").unwrap();
    fs::write(
        dir.path().join("spec.json"),
        serde_json::to_string_pretty(&json!({
            "mount_relations": "mounts.jsonl",
            "sources": [
                {"id": "left", "fs_map": "left.sqlite", "owner": 256},
                {"id": "right", "fs_map": "right.sqlite", "owner": 81900}
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let output = dir.path().join("output");
    let summary = reconstruct_namespace(&NamespaceReconstructOptions {
        spec: dir.path().join("spec.json"),
        output_dir: output,
        force: false,
    })
    .unwrap();

    assert_eq!(summary.evidence_matches, 0);
    assert_eq!(summary.prefix_hypotheses, 0);
    let left_summary = summary
        .sources
        .iter()
        .find(|source| source.id == "left")
        .unwrap();
    assert_eq!(left_summary.partial_paths_skipped, 1);
}

#[test]
fn confidence_enum_serializes_to_stable_v1_names() {
    assert_eq!(
        serde_json::to_string(&HypothesisConfidence::High).unwrap(),
        "\"high\""
    );
    assert_eq!(
        serde_json::to_string(&HypothesisConfidence::Ambiguous).unwrap(),
        "\"ambiguous\""
    );
}

#[test]
fn same_extent_with_different_file_size_is_not_namespace_evidence() {
    let dir = tempdir().unwrap();
    let left_db = dir.path().join("left-size.sqlite");
    let left = make_map(&left_db, 256, 111);
    insert_file(
        &left,
        100,
        "/样本/2025/a.png",
        1000,
        "complete",
        10_000,
    );
    drop(left);

    let right_db = dir.path().join("right-size.sqlite");
    let right = make_map(&right_db, 81900, 222);
    insert_file(
        &right,
        900,
        "/資料/样本/2025/a.png",
        900,
        "complete",
        10_000,
    );
    right
        .execute(
            "UPDATE extents SET disk_num_bytes = 1000 WHERE inode = 900",
            [],
        )
        .unwrap();
    drop(right);

    fs::write(dir.path().join("mounts.jsonl"), "").unwrap();
    fs::write(
        dir.path().join("spec.json"),
        serde_json::to_string_pretty(&json!({
            "mount_relations": "mounts.jsonl",
            "sources": [
                {"id": "left", "fs_map": "left-size.sqlite", "owner": 256},
                {"id": "right", "fs_map": "right-size.sqlite", "owner": 81900}
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let summary = reconstruct_namespace(&NamespaceReconstructOptions {
        spec: dir.path().join("spec.json"),
        output_dir: dir.path().join("output"),
        force: false,
    })
    .unwrap();

    assert_eq!(summary.evidence_matches, 0);
    assert_eq!(summary.prefix_hypotheses, 0);
}

#[test]
fn non_root_directory_mount_relation_fails_closed_in_v1() {
    let dir = tempdir().unwrap();
    let map_db = dir.path().join("map.sqlite");
    let map = make_map(&map_db, 256, 111);
    drop(map);

    fs::write(
        dir.path().join("mounts.jsonl"),
        serde_json::to_string(&json!({
            "parent_owner": 5,
            "child_owner": 256,
            "name": "1000",
            "dirid": 999,
            "relation_source": "root_ref"
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        dir.path().join("spec.json"),
        serde_json::to_string_pretty(&json!({
            "mount_relations": "mounts.jsonl",
            "sources": [
                {"id": "map", "fs_map": "map.sqlite", "owner": 256}
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let error = reconstruct_namespace(&NamespaceReconstructOptions {
        spec: dir.path().join("spec.json"),
        output_dir: dir.path().join("output"),
        force: false,
    })
    .unwrap_err();

    assert!(error.to_string().contains("dirid=256"));
}

#[test]
fn verified_nested_mount_uses_real_edges_and_rejects_conflicts() {
    let dir = tempdir().unwrap();
    let db = make_map(&dir.path().join("map.sqlite"), 5, 111);
    db.execute_batch("
        CREATE TABLE directory_entries(parent_inode, target_inode, name, entry_type_name);
        CREATE TABLE inode_refs(inode, parent_inode, name);
        INSERT INTO inodes VALUES(1,999,0,'complete',16877);
        INSERT INTO paths VALUES(1,1,'/',256,'resolved',0);
        INSERT INTO paths VALUES(2,1,'/..',256,'resolved',0);
        INSERT INTO directory_entries VALUES(256,999,'media','DIR');
        INSERT INTO inode_refs VALUES(999,256,'media');").unwrap();
    fs::write(dir.path().join("mounts.jsonl"), json!({
        "parent_owner":5,"child_owner":300,"dirid":999,"name":"archive",
        "verified":true,"relation_source":"root_ref"
    }).to_string()).unwrap();
    let spec = dir.path().join("spec.json");
    fs::write(&spec,json!({"mount_relations":"mounts.jsonl","root_owner":5,
        "sources":[{"id":"parent","owner":5,"fs_map":"map.sqlite"}]}).to_string()).unwrap();
    let run = |name| reconstruct_namespace(&NamespaceReconstructOptions {
        spec:spec.clone(),output_dir:dir.path().join(name),force:false
    });
    run("good").unwrap();
    let paths = read_jsonl(&dir.path().join("good/mount-paths.jsonl"));
    assert!(paths.iter().any(|r| r["path"] == "/media/archive"));
    db.execute_batch("INSERT INTO inode_refs VALUES(999,256,'other')").unwrap();
    assert!(run("ambiguous").unwrap_err().to_string().contains("conflicting"));
}
