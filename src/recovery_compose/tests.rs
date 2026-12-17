// SPDX-License-Identifier: GPL-3.0-or-later

//! Unit tests for recovery-compose, covering the base pipeline, chain-stitch
//! integration, and the generic source-group candidate classification
//! model. Kept as one file (per-module split not needed) so cross-module
//! fixtures (e.g. a single make_fs_map() used by both base-pipeline and
//! source-group tests) stay in one place.

use super::*;
use super::base_pipeline::*;
use super::evidence::*;
use super::model::*;
use super::output::*;
use super::source_groups::*;
use super::spec::*;
use anyhow::Result;
use rusqlite::Connection as TestConnection;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use tempfile::tempdir;

    fn make_fs_map(path: &Path, owner: u64, root_inode: u64) {
        let conn = TestConnection::open(path).unwrap();
        conn.execute_batch(
            "CREATE TABLE roots (id INTEGER PRIMARY KEY, owner INTEGER, root_bytenr INTEGER, root_generation INTEGER, root_level INTEGER, root_inode INTEGER, tree_report TEXT, tree_schema_version INTEGER, tree_completed INTEGER, tree_missing_branches INTEGER);
             CREATE TABLE paths (id INTEGER PRIMARY KEY, root_id INTEGER, path TEXT, inode INTEGER, parent_inode INTEGER, name TEXT, name_hex TEXT, source_kind TEXT, path_status TEXT, synthetic INTEGER, source_block_id INTEGER, item_index INTEGER);
             CREATE TABLE inodes (root_id INTEGER, inode INTEGER, generation INTEGER, transid INTEGER, size INTEGER, nbytes INTEGER, block_group INTEGER, nlink INTEGER, uid INTEGER, gid INTEGER, mode INTEGER, rdev INTEGER, flags INTEGER, sequence INTEGER, atime_seconds INTEGER, atime_nanoseconds INTEGER, ctime_seconds INTEGER, ctime_nanoseconds INTEGER, mtime_seconds INTEGER, mtime_nanoseconds INTEGER, otime_seconds INTEGER, otime_nanoseconds INTEGER, status TEXT, extent_count INTEGER, path_count INTEGER, missing_extent_risk INTEGER, source_block_id INTEGER, item_index INTEGER);
             CREATE TABLE extents (id INTEGER PRIMARY KEY, root_id INTEGER, inode INTEGER, file_offset INTEGER, generation INTEGER, ram_bytes INTEGER, compression INTEGER, compression_name TEXT, encryption INTEGER, other_encoding INTEGER, extent_type INTEGER, extent_type_name TEXT, disk_bytenr INTEGER, disk_num_bytes INTEGER, extent_offset INTEGER, num_bytes INTEGER, inline_data BLOB, is_canonical INTEGER, source_block_id INTEGER, item_index INTEGER);
             CREATE TABLE directory_entries (id INTEGER PRIMARY KEY, root_id INTEGER, parent_inode INTEGER, target_inode INTEGER, entry_type_name TEXT, name TEXT);
             CREATE TABLE inode_refs (id INTEGER PRIMARY KEY, root_id INTEGER, inode INTEGER, parent_inode INTEGER, name TEXT);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO roots (id, owner, root_bytenr, root_generation, root_inode) VALUES (1, ?1, 1, 10, ?2)",
            rusqlite::params![owner, root_inode],
        )
        .unwrap();
        conn.execute("INSERT INTO paths (root_id, path, inode, path_status, synthetic) VALUES (1, '/', ?1, 'resolved', 0)", [root_inode]).unwrap();
        conn.execute("INSERT INTO inodes (root_id, inode, size, mode) VALUES (1, ?1, 0, 16877)", [root_inode]).unwrap();
    }

    fn add_inode(path: &Path, inode: u64, size: i64, mode: i64) {
        let conn = TestConnection::open(path).unwrap();
        conn.execute(
            "INSERT INTO inodes (root_id, inode, size, mode) VALUES (1, ?1, ?2, ?3)",
            rusqlite::params![inode, size, mode],
        )
        .unwrap();
    }

    fn add_resolved_path(path: &Path, root_path: &str, inode: u64, mode: i64, size: i64) {
        let conn = TestConnection::open(path).unwrap();
        conn.execute(
            "INSERT INTO paths (root_id, path, inode, path_status, synthetic) VALUES (1, ?1, ?2, 'resolved', 0)",
            rusqlite::params![root_path, inode],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO inodes (root_id, inode, size, mode) VALUES (1, ?1, ?2, ?3)",
            rusqlite::params![inode, size, mode],
        )
        .unwrap();
    }

    fn add_dir_edge(path: &Path, parent: u64, child: u64, name: &str) {
        let conn = TestConnection::open(path).unwrap();
        conn.execute(
            "INSERT INTO directory_entries (parent_inode, target_inode, entry_type_name, name) VALUES (?1, ?2, 'DIR', ?3)",
            rusqlite::params![parent as i64, child as i64, name],
        )
        .unwrap();
    }

    fn add_inode_ref_edge(path: &Path, child: u64, parent: u64, name: &str) {
        let conn = TestConnection::open(path).unwrap();
        conn.execute(
            "INSERT INTO inode_refs (inode, parent_inode, name) VALUES (?1, ?2, ?3)",
            rusqlite::params![child as i64, parent as i64, name],
        )
        .unwrap();
    }

    fn write_json_lines(path: &Path, lines: &[&str]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, lines.join("\n") + "\n").unwrap();
    }

    fn minimal_spec(dir: &Path) -> RecoveryComposeSpec {
        let fs_map_256 = dir.join("owner-256.sqlite");
        make_fs_map(&fs_map_256, 256, 1000);
        add_resolved_path(&fs_map_256, "/existing.txt", 1001, 33188, 42);
        // synthetic-group member with a real INODE_ITEM saying it's a directory,
        // not a file -- the anchor itself (9999) intentionally has no INODE_ITEM.
        add_inode(&fs_map_256, 1003, 4096, 0o40755);

        let fs_map_259 = dir.join("owner-259.sqlite");
        make_fs_map(&fs_map_259, 259, 2000);

        let fs_map_81900 = dir.join("owner-81900.sqlite");
        make_fs_map(&fs_map_81900, 81900, 3000);

        let fs_map_81891 = dir.join("owner-81891.sqlite");
        make_fs_map(&fs_map_81891, 81891, 4000);

        let chain_256 = dir.join("chain-256");
        write_json_lines(
            &chain_256.join("resolved-paths.jsonl"),
            &[r#"{"owner":256,"inode":1002,"recovered_path":"/new/reattached.txt","source_parent_chain":["reattached.txt","new"],"anchor_known_path":"/","anchor_inode":1000,"resolution_method":"inode_ref_chain","confidence":"high","provenance":{}}"#],
        );
        write_json_lines(
            &chain_256.join("break-groups.jsonl"),
            &[r#"{"owner":256,"missing_ancestor_inode":9999,"member_count":1,"distinct_suffix_count":1,"distinct_fingerprint_count":0,"relative_paths":["a.txt"],"member_inodes":[1003],"structure_confidence":"high","original_directory_name":null,"synthetic_name_suggestion":"__missing_dir_inode_9999","provenance":{}}"#],
        );
        write_json_lines(
            &chain_256.join("namespace-evidence.jsonl"),
            &[r#"{"owner":256,"orphan_inode":1003,"kind":"broken","chain_names":["a.txt"],"terminal_inode":9999}"#],
        );

        let chain_259 = dir.join("chain-259");
        write_json_lines(&chain_259.join("resolved-paths.jsonl"), &[]);
        write_json_lines(&chain_259.join("break-groups.jsonl"), &[]);
        write_json_lines(&chain_259.join("namespace-evidence.jsonl"), &[]);

        let chain_81900 = dir.join("chain-81900");
        write_json_lines(&chain_81900.join("resolved-paths.jsonl"), &[]);
        write_json_lines(&chain_81900.join("namespace-evidence.jsonl"), &[]);

        let correlate_81900 = dir.join("correlate-81900");
        write_json_lines(&correlate_81900.join("compose-ready.jsonl"), &[]);
        write_json_lines(&correlate_81900.join("recovered-group-names.jsonl"), &[]);
        write_json_lines(&correlate_81900.join("ambiguous-prefixes.jsonl"), &[]);
        write_json_lines(&correlate_81900.join("unresolved-break-groups.jsonl"), &[]);

        #[allow(deprecated)]
        RecoveryComposeSpec {
            schema_version: 1,
            owner_256: Some(RecoveryComposeOwnerSpec {
                owner: 256,
                fs_map: fs_map_256,
                chain_dir: chain_256,
                logical_root: "/unresolved-owner-256".to_string(),
                btrfs_internal_name: "1000".to_string(),
                snapshot_shared_fs_maps: vec![],
                evidence: EvidenceSourceSpec::default(),
            }),
            owner_259: Some(RecoveryComposeOwnerSpec {
                owner: 259,
                fs_map: fs_map_259,
                chain_dir: chain_259,
                logical_root: "/unresolved-owner-259".to_string(),
                btrfs_internal_name: "1003".to_string(),
                snapshot_shared_fs_maps: vec![],
                evidence: EvidenceSourceSpec::default(),
            }),
            owner_81900: Some(RecoveryComposeOwnerSpec {
                owner: 81900,
                fs_map: fs_map_81900,
                chain_dir: chain_81900,
                logical_root: "/system-root-snapshot-81900".to_string(),
                btrfs_internal_name: "81900".to_string(),
                snapshot_shared_fs_maps: vec![],
                evidence: EvidenceSourceSpec::default(),
            }),
            reference_owner_81891_fs_map: Some(fs_map_81891),
            correlate_81900_dir: Some(correlate_81900),
            base_namespaces: None,
            historical_dir: None,
            source_groups: vec![],
        }
    }

    fn run_with_spec(dir: &Path, spec: &RecoveryComposeSpec) -> RecoveryComposeSummary {
        let spec_path = dir.join("spec.json");
        fs::write(&spec_path, serde_json::to_string(spec).unwrap()).unwrap();
        compose(&RecoveryComposeOptions {
            spec: spec_path,
            output_dir: dir.join("out"),
            force: true,
        })
        .unwrap()
    }

    #[test]
    fn chain_stitch_resolves_missing_dir_inode_anchor_via_snapshot_shared_fs_map() {
        // The break-group anchor (9999) has NO evidence in owner=256's own
        // fs-map (that's exactly why it became a __missing_dir_inode_9999
        // synthetic group) -- but a snapshot-shared fs-map from the same
        // lineage has the real DIR_ITEM edge proving anchor=9999's parent
        // is the already-resolved root. Must resolve automatically when
        // (and only when) snapshot_shared_fs_maps is configured.
        let dir = tempdir().unwrap();
        let mut spec = minimal_spec(dir.path());

        let snapshot_fs_map = dir.path().join("owner-88888-snapshot.sqlite");
        make_fs_map(&snapshot_fs_map, 88888, 5000);
        add_dir_edge(&snapshot_fs_map, 1000, 9999, "folder");

        spec.owner_256.as_mut().unwrap().snapshot_shared_fs_maps = vec![SnapshotSharedFsMapSpec {
            owner: 88888,
            fs_map: snapshot_fs_map,
        }];

        let summary = run_with_spec(dir.path(), &spec);
        assert_eq!(summary.chain_stitch_256.anchors_considered, 1);
        assert_eq!(summary.chain_stitch_256.resolved, 1);
        assert_eq!(summary.chain_stitch_256.unresolved, 0);
        assert_eq!(summary.chain_stitch_256.conflict, 0);
        assert_eq!(summary.chain_stitch_256.entries_moved, 1);

        let entries: Vec<CatalogEntry> = read_jsonl(&dir.path().join("out/entries.jsonl")).unwrap();
        let moved = entries.iter().find(|e| e.inode == 1003).unwrap();
        assert_eq!(moved.composed_path, "/folder/a.txt");
        assert_eq!(moved.resolution_method, "chain_stitch_resolved");
        assert!(!moved.composed_path.contains("__missing_dir_inode_"));
        assert!(!moved.composed_path.contains("//"));

        // Never touch compose-v1/base entries or owners chain-stitch
        // wasn't configured for.
        let base = entries.iter().find(|e| e.composed_path == "/unresolved-owner-256/existing.txt").unwrap();
        assert_eq!(base.resolution_method, "primary_base");
        assert_eq!(summary.chain_stitch_259.anchors_considered, 0);
        assert_eq!(summary.chain_stitch_81900.anchors_considered, 0);
    }

    #[test]
    fn chain_stitch_disabled_by_default_leaves_anchor_synthetic() {
        // Without snapshot_shared_fs_maps configured (the default), the
        // exact same anchor must stay exactly as before -- chain-stitch is
        // strictly opt-in, never speculative.
        let dir = tempdir().unwrap();
        let spec = minimal_spec(dir.path());
        let summary = run_with_spec(dir.path(), &spec);
        assert_eq!(summary.chain_stitch_256.anchors_considered, 0);

        let entries: Vec<CatalogEntry> = read_jsonl(&dir.path().join("out/entries.jsonl")).unwrap();
        let still_synthetic = entries.iter().find(|e| e.inode == 1003).unwrap();
        assert!(still_synthetic.composed_path.contains("__missing_dir_inode_9999"));
        assert_eq!(still_synthetic.resolution_method, "shared_unresolved_ancestor_inode_ref_chain");
    }

    #[test]
    fn chain_stitch_single_sided_inode_ref_evidence_resolves() {
        // Only inode_refs evidence exists (no directory_entries anywhere)
        // -- must still resolve, exercising the INODE_REF/INODE_EXTREF
        // side of chain-stitch through the real compose pipeline.
        let dir = tempdir().unwrap();
        let mut spec = minimal_spec(dir.path());

        let snapshot_fs_map = dir.path().join("owner-77777-snapshot.sqlite");
        make_fs_map(&snapshot_fs_map, 77777, 6000);
        add_inode_ref_edge(&snapshot_fs_map, 9999, 1000, "folder");

        spec.owner_256.as_mut().unwrap().snapshot_shared_fs_maps = vec![SnapshotSharedFsMapSpec {
            owner: 77777,
            fs_map: snapshot_fs_map,
        }];

        let summary = run_with_spec(dir.path(), &spec);
        assert_eq!(summary.chain_stitch_256.resolved, 1);

        let entries: Vec<CatalogEntry> = read_jsonl(&dir.path().join("out/entries.jsonl")).unwrap();
        let moved = entries.iter().find(|e| e.inode == 1003).unwrap();
        assert_eq!(moved.composed_path, "/folder/a.txt");
    }

    #[test]
    fn chain_stitch_no_evidence_anywhere_stays_unresolved_never_fabricated() {
        // A snapshot-shared fs-map IS configured, but it has no evidence
        // for this particular anchor either -- must stay exactly as the
        // synthetic group, never guessed.
        let dir = tempdir().unwrap();
        let mut spec = minimal_spec(dir.path());

        let snapshot_fs_map = dir.path().join("owner-66666-snapshot.sqlite");
        make_fs_map(&snapshot_fs_map, 66666, 7000);
        // No edges added for anchor=9999 at all.

        spec.owner_256.as_mut().unwrap().snapshot_shared_fs_maps = vec![SnapshotSharedFsMapSpec {
            owner: 66666,
            fs_map: snapshot_fs_map,
        }];

        let summary = run_with_spec(dir.path(), &spec);
        assert_eq!(summary.chain_stitch_256.resolved, 0);
        assert_eq!(summary.chain_stitch_256.unresolved, 1);

        let entries: Vec<CatalogEntry> = read_jsonl(&dir.path().join("out/entries.jsonl")).unwrap();
        let still_synthetic = entries.iter().find(|e| e.inode == 1003).unwrap();
        assert!(still_synthetic.composed_path.contains("__missing_dir_inode_9999"));
    }

    #[test]
    fn chain_stitch_conflicting_evidence_stays_unresolved_never_auto_picked() {
        // Two snapshot-shared fs-maps disagree about anchor=9999's parent
        // -- must stay unresolved/synthetic, never silently pick one.
        let dir = tempdir().unwrap();
        let mut spec = minimal_spec(dir.path());

        let map_a = dir.path().join("owner-55555-snapshot.sqlite");
        make_fs_map(&map_a, 55555, 8000);
        add_dir_edge(&map_a, 1000, 9999, "folder");

        let map_b = dir.path().join("owner-44444-snapshot.sqlite");
        make_fs_map(&map_b, 44444, 9000);
        add_dir_edge(&map_b, 424242, 9999, "folder");

        spec.owner_256.as_mut().unwrap().snapshot_shared_fs_maps = vec![
            SnapshotSharedFsMapSpec { owner: 55555, fs_map: map_a },
            SnapshotSharedFsMapSpec { owner: 44444, fs_map: map_b },
        ];

        let summary = run_with_spec(dir.path(), &spec);
        assert_eq!(summary.chain_stitch_256.conflict, 1);
        assert_eq!(summary.chain_stitch_256.resolved, 0);

        let entries: Vec<CatalogEntry> = read_jsonl(&dir.path().join("out/entries.jsonl")).unwrap();
        let still_synthetic = entries.iter().find(|e| e.inode == 1003).unwrap();
        assert!(still_synthetic.composed_path.contains("__missing_dir_inode_9999"));
    }

    #[test]
    fn double_slash_normalization_never_touches_a_legitimate_single_slash() {
        assert_eq!(normalize_double_slashes("/a//b///c"), "/a/b/c");
        assert_eq!(normalize_double_slashes("/a/b/c"), "/a/b/c");
        assert_eq!(normalize_double_slashes("/"), "/");
        assert_eq!(normalize_double_slashes("//"), "/");
    }

    #[test]
    fn base_path_is_never_overwritten_and_chain_reattach_fills_only_gaps() {
        let dir = tempdir().unwrap();
        let spec = minimal_spec(dir.path());
        let summary = run_with_spec(dir.path(), &spec);

        let entries: Vec<CatalogEntry> = read_jsonl(&dir.path().join("out/entries.jsonl")).unwrap();
        let base = entries.iter().find(|e| e.composed_path == "/unresolved-owner-256/existing.txt").unwrap();
        assert_eq!(base.resolution_method, "primary_base");

        let reattached = entries.iter().find(|e| e.composed_path == "/unresolved-owner-256/new/reattached.txt").unwrap();
        assert_eq!(reattached.resolution_method, "inode_ref_chain");
        assert_eq!(reattached.confidence, "high");
        assert!(!reattached.provenance_ids.is_empty());
        assert!(!reattached.evidence_ids.is_empty());

        assert_eq!(summary.owner_256.chain_reattached_applied, 1);
    }

    #[test]
    fn high_break_group_becomes_synthetic_directory_never_named() {
        let dir = tempdir().unwrap();
        let spec = minimal_spec(dir.path());
        run_with_spec(dir.path(), &spec);

        let entries: Vec<CatalogEntry> = read_jsonl(&dir.path().join("out/entries.jsonl")).unwrap();
        let synth = entries
            .iter()
            .find(|e| e.composed_path == "/unresolved-owner-256/__missing_dir_inode_9999/a.txt")
            .unwrap();
        assert!(synth.synthetic_path_component);
        assert_eq!(synth.missing_directory_inode, Some(9999));
        assert_eq!(synth.original_directory_name, None);
        // member 1003 has a real INODE_ITEM saying directory -- must not be
        // hardcoded to "regular" just because it sits under a synthetic dir.
        assert_eq!(synth.file_type, "directory");

        let dirs: Vec<SyntheticDirectoryRecord> = read_jsonl(&dir.path().join("out/synthetic-directories.jsonl")).unwrap();
        assert_eq!(dirs.iter().filter(|d| d.missing_directory_inode == 9999).count(), 1);
    }

    #[test]
    fn owner_259_break_group_keeps_real_filename_never_inode_placeholder() {
        let dir = tempdir().unwrap();
        let mut spec = minimal_spec(dir.path());
        write_json_lines(
            &spec.owner_259.as_ref().unwrap().chain_dir.join("break-groups.jsonl"),
            &[r#"{"owner":259,"missing_ancestor_inode":2814,"member_count":1,"distinct_suffix_count":1,"distinct_fingerprint_count":1,"relative_paths":["chatbox-exported-data-2026-6-29.json"],"member_inodes":[10682],"structure_confidence":"low","original_directory_name":null,"synthetic_name_suggestion":"__missing_dir_inode_2814","provenance":{}}"#],
        );
        write_json_lines(
            &spec.owner_259.as_ref().unwrap().chain_dir.join("namespace-evidence.jsonl"),
            &[r#"{"owner":259,"orphan_inode":10682,"kind":"broken","chain_names":["chatbox-exported-data-2026-6-29.json"],"terminal_inode":2814}"#],
        );
        run_with_spec(dir.path(), &spec);

        let entries: Vec<CatalogEntry> = read_jsonl(&dir.path().join("out/entries.jsonl")).unwrap();
        let entry = entries
            .iter()
            .find(|e| e.composed_path == "/unresolved-owner-259/__unresolved_anchor_inode_2814__/chatbox-exported-data-2026-6-29.json")
            .unwrap();
        assert_eq!(entry.confidence, "low");
        assert_eq!(entry.resolution_method, "partial_inode_ref_chain");
        assert!(!entries.iter().any(|e| e.composed_path.contains("inode_10682")));
    }

    #[test]
    fn visible_mount_name_is_always_unresolved_never_1000_or_1003() {
        let dir = tempdir().unwrap();
        let spec = minimal_spec(dir.path());
        run_with_spec(dir.path(), &spec);
        let entries: Vec<CatalogEntry> = read_jsonl(&dir.path().join("out/entries.jsonl")).unwrap();
        assert!(entries.iter().all(|e| e.visible_mount_name == "unresolved"));
        assert!(entries.iter().any(|e| e.btrfs_internal_name == "1000"));
    }

    #[test]
    fn rerunning_without_force_against_nonempty_output_is_rejected() {
        let dir = tempdir().unwrap();
        let spec = minimal_spec(dir.path());
        run_with_spec(dir.path(), &spec);
        let spec_path = dir.path().join("spec.json");
        let err = compose(&RecoveryComposeOptions {
            spec: spec_path,
            output_dir: dir.path().join("out"),
            force: false,
        })
        .unwrap_err();
        assert!(err.to_string().contains("not empty"));
    }

    #[test]
    fn output_is_deterministic_across_reruns() {
        let dir1 = tempdir().unwrap();
        let spec1 = minimal_spec(dir1.path());
        run_with_spec(dir1.path(), &spec1);
        let text1 = fs::read_to_string(dir1.path().join("out/entries.jsonl")).unwrap();

        let dir2 = tempdir().unwrap();
        let spec2 = minimal_spec(dir2.path());
        run_with_spec(dir2.path(), &spec2);
        let text2 = fs::read_to_string(dir2.path().join("out/entries.jsonl")).unwrap();

        assert_eq!(text1, text2);
    }

    #[test]
    fn source_group_primary_only_ingests_primary_and_skips_corroborating_as_reference() {
        let dir = tempdir().unwrap();
        let mut spec = minimal_spec(dir.path());

        let primary_map = dir.path().join("group-primary.sqlite");
        make_fs_map(&primary_map, 5000, 9000);
        add_resolved_path(&primary_map, "/only-in-primary.txt", 9001, 33188, 7);

        let corroborating_map = dir.path().join("group-corroborating.sqlite");
        make_fs_map(&corroborating_map, 5001, 9000);
        add_resolved_path(&corroborating_map, "/only-in-corroborating.txt", 9002, 33188, 9);

        spec.source_groups.push(SourceGroupSpec {
            group_id: "test-group-5".to_string(),
            group_type: "primary_with_corroborating".to_string(),
            lineage_owner: 81900,
            sources: vec![
                SourceGroupMember { owner: 5000, fs_map: primary_map, role: "primary".to_string(), source_snapshot_owner: None, ..Default::default() },
                SourceGroupMember { owner: 5001, fs_map: corroborating_map, role: "corroborating".to_string(), source_snapshot_owner: None, ..Default::default() },
            ],
            mount_path_prefix: "/test-group-5".to_string(),
            mount_path_prefix_by_role: BTreeMap::new(),
            merge_policy: "primary_only".to_string(),
            readability_report: None,
            validation_mode: None,
        });

        let summary = run_with_spec(dir.path(), &spec);
        let entries: Vec<CatalogEntry> = read_jsonl(&dir.path().join("out/entries.jsonl")).unwrap();

        assert!(entries.iter().any(|e| e.composed_path == "/test-group-5/only-in-primary.txt"));
        assert!(!entries.iter().any(|e| e.composed_path.contains("only-in-corroborating")));

        let stats = &summary.source_groups[0];
        assert_eq!(stats.sources_ingested, 1);
        assert_eq!(stats.sources_reference_only, 1);
        assert_eq!(stats.new_entries_added, 1);
    }

    #[test]
    fn directory_identity_preserves_distinct_paths() {
        let dir = tempdir().unwrap();
        let mut spec = minimal_spec(dir.path());

        let group_map = dir.path().join("group-256-dup.sqlite");
        make_fs_map(&group_map, 6000, 9500);
        add_resolved_path(&group_map, "/dup-dir", 1003, 0o40755, 4096);
        add_resolved_path(&group_map, "/dup-dir/child.txt", 9502, 33188, 3);

        spec.source_groups.push(SourceGroupSpec {
            group_id: "test-group-256-dup".to_string(),
            group_type: "clustered".to_string(),
            lineage_owner: 256,
            sources: vec![SourceGroupMember { owner: 6000, fs_map: group_map, role: "historical".to_string(), source_snapshot_owner: None, ..Default::default() }],
            mount_path_prefix: "/test-256-historical".to_string(),
            mount_path_prefix_by_role: BTreeMap::new(),
            merge_policy: "sequential_first_wins".to_string(),
            readability_report: None,
            validation_mode: None,
        });

        let summary = run_with_spec(dir.path(), &spec);
        let entries: Vec<CatalogEntry> = read_jsonl(&dir.path().join("out/entries.jsonl")).unwrap();
        let duplicates: Vec<serde_json::Value> = read_jsonl(&dir.path().join("out/duplicates.jsonl")).unwrap();
        let skipped: Vec<serde_json::Value> = read_jsonl(&dir.path().join("out/skipped-entries.jsonl")).unwrap();

        assert!(entries.iter().any(|e| e.composed_path == "/test-256-historical/dup-dir"));
        assert!(entries.iter().any(|e| e.composed_path == "/test-256-historical/dup-dir/child.txt"));
        assert_eq!(summary.source_groups[0].new_entries_added, 2);
        assert!(duplicates.is_empty() && skipped.is_empty());
    }

    #[test]
    fn source_group_same_identity_without_content_evidence_becomes_conflict_not_duplicate() {
        // Two sources agree on the SAME (lineage_owner, inode) at the SAME
        // path, but neither has ever actually been read (no readability
        // report, no checksum) -- fresh out of compute_entries every file
        // defaults to "metadata_complete_not_read", which must NOT be
        // treated as "we verified the content is the same". Per the
        // project rule, insufficient evidence must isolate as conflict,
        // never silently fold into a duplicate.
        let dir = tempdir().unwrap();
        let mut spec = minimal_spec(dir.path());

        let baseline_map = dir.path().join("group-baseline.sqlite");
        make_fs_map(&baseline_map, 7000, 9600);
        add_resolved_path(&baseline_map, "/shared.txt", 9601, 33188, 11);

        let historical_map = dir.path().join("group-historical.sqlite");
        make_fs_map(&historical_map, 7001, 9600);
        add_resolved_path(&historical_map, "/shared.txt", 9601, 33188, 11);
        add_resolved_path(&historical_map, "/only-historical.txt", 9602, 33188, 22);

        spec.source_groups.push(SourceGroupSpec {
            group_id: "test-group-intra".to_string(),
            group_type: "clustered".to_string(),
            lineage_owner: 999999, // isolated lineage id, never collides with 256/259/81900
            sources: vec![
                SourceGroupMember { owner: 7000, fs_map: baseline_map, role: "baseline".to_string(), source_snapshot_owner: None, ..Default::default() },
                SourceGroupMember { owner: 7001, fs_map: historical_map, role: "historical".to_string(), source_snapshot_owner: None, ..Default::default() },
            ],
            mount_path_prefix: "/test-intra".to_string(),
            mount_path_prefix_by_role: BTreeMap::new(),
            merge_policy: "sequential_first_wins".to_string(),
            readability_report: None,
            validation_mode: None,
        });

        let summary = run_with_spec(dir.path(), &spec);
        let entries: Vec<CatalogEntry> = read_jsonl(&dir.path().join("out/entries.jsonl")).unwrap();
        let conflicts: Vec<ConflictRecord> = read_jsonl(&dir.path().join("out/conflicts.jsonl")).unwrap();

        let shared_matches = entries.iter().filter(|e| e.composed_path == "/test-intra/shared.txt").count();
        assert_eq!(shared_matches, 1, "the first (baseline) candidate is kept; the unverifiable second one is isolated, not added a second time");
        assert!(entries.iter().any(|e| e.composed_path == "/test-intra/only-historical.txt"));

        let stats = &summary.source_groups[0];
        assert_eq!(stats.conflicts_isolated, 1);
        assert_eq!(stats.duplicates_folded, 0);
        assert_eq!(conflicts.len(), 1);
        assert_eq!(stats.new_entries_added, 2);
    }

    fn write_readability_report(path: &Path, records: &[(u64, &str)]) {
        let lines: Vec<String> = records.iter().map(|(inode, status)| format!(r#"{{"inode":{inode},"status":"{status}"}}"#)).collect();
        write_json_lines(path, &lines.iter().map(|s| s.as_str()).collect::<Vec<_>>());
    }

    /// Writes a directory in the same layout `recovery_audit::compare_snapshots`
    /// (strict mode) produces, so `load_content_fingerprint_facts` can be
    /// exercised against it exactly as it would be against real reused
    /// evidence.
    fn write_content_fingerprint_report(
        dir: &Path,
        primary_owner: u64,
        equivalent: &[(u64, u64, u64, bool)],  // (primary_inode, snapshot_owner, snapshot_inode, fingerprint_comparable)
        different: &[(u64, u64, u64)],         // (primary_inode, snapshot_owner, snapshot_inode)
        conflicts: &[(u64, u64, u64)],         // (primary_inode, snapshot_owner, snapshot_inode)
    ) {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join("snapshot-summary.json"), format!(r#"{{"primary_owner":{primary_owner}}}"#)).unwrap();
        let eq_lines: Vec<String> = equivalent
            .iter()
            .map(|(pi, so, si, fc)| format!(r#"{{"primary_inode":{pi},"snapshot_owner":{so},"snapshot_inode":{si},"fingerprint_comparable":{fc}}}"#))
            .collect();
        write_json_lines(&dir.join("equivalent-files.jsonl"), &eq_lines.iter().map(|s| s.as_str()).collect::<Vec<_>>());
        let diff_lines: Vec<String> = different
            .iter()
            .map(|(pi, so, si)| format!(r#"{{"snapshot_owner":{so},"primary":{{"inode":{pi}}},"snapshot":{{"inode":{si}}}}}"#))
            .collect();
        write_json_lines(&dir.join("different-files.jsonl"), &diff_lines.iter().map(|s| s.as_str()).collect::<Vec<_>>());
        let conf_lines: Vec<String> = conflicts
            .iter()
            .map(|(pi, so, si)| format!(r#"{{"primary_inode":{pi},"snapshot_owner":{so},"snapshot_inode":{si}}}"#))
            .collect();
        write_json_lines(&dir.join("conflicts.jsonl"), &conf_lines.iter().map(|s| s.as_str()).collect::<Vec<_>>());
    }

    #[test]
    fn source_group_same_identity_with_verified_content_becomes_duplicate() {
        let dir = tempdir().unwrap();
        let mut spec = minimal_spec(dir.path());

        let baseline_map = dir.path().join("group-baseline-v.sqlite");
        make_fs_map(&baseline_map, 7100, 9700);
        add_resolved_path(&baseline_map, "/verified.txt", 9701, 33188, 100);

        let historical_map = dir.path().join("group-historical-v.sqlite");
        make_fs_map(&historical_map, 7101, 9700);
        add_resolved_path(&historical_map, "/verified.txt", 9701, 33188, 100);

        let readability = dir.path().join("readability.jsonl");
        write_readability_report(&readability, &[(9701, "complete_readable_unverified")]);

        let fp = dir.path().join("paired");
        write_content_fingerprint_report(&fp, 7100, &[(9701, 7101, 9701, true)], &[], &[]);
        spec.source_groups.push(SourceGroupSpec {
            group_id: "test-group-verified-dup".to_string(),
            group_type: "clustered".to_string(),
            lineage_owner: 999998,
            sources: vec![
                SourceGroupMember { owner: 7100, fs_map: baseline_map, role: "baseline".to_string(), source_snapshot_owner: None, ..Default::default() },
                SourceGroupMember { evidence: EvidenceSourceSpec { content_fingerprint_report: Some(fp), ..Default::default() }, owner: 7101, fs_map: historical_map, role: "historical".to_string(), source_snapshot_owner: None, ..Default::default() },
            ],
            mount_path_prefix: "/test-verified".to_string(),
            mount_path_prefix_by_role: BTreeMap::new(),
            merge_policy: "sequential_first_wins".to_string(),
            readability_report: Some(readability),
            validation_mode: None,
        });

        let summary = run_with_spec(dir.path(), &spec);
        let entries: Vec<CatalogEntry> = read_jsonl(&dir.path().join("out/entries.jsonl")).unwrap();
        let duplicates: Vec<DuplicateRecord> = read_jsonl(&dir.path().join("out/duplicates.jsonl")).unwrap();

        let matches = entries.iter().filter(|e| e.composed_path == "/test-verified/verified.txt").count();
        assert_eq!(matches, 1);
        let stats = &summary.source_groups[0];
        assert_eq!(stats.duplicates_folded, 1);
        assert_eq!(stats.new_entries_added, 1);
        assert_eq!(duplicates.len(), 1);
        assert!(duplicates[0].reason.contains("same_content"));
    }

    #[test]
    fn source_group_same_identity_different_size_becomes_version_never_overwrites_first() {
        let dir = tempdir().unwrap();
        let mut spec = minimal_spec(dir.path());

        let current_map = dir.path().join("group-current-ver.sqlite");
        make_fs_map(&current_map, 7200, 9800);
        add_resolved_path(&current_map, "/changed.bin", 9801, 33188, 500);

        let historical_map = dir.path().join("group-historical-ver.sqlite");
        make_fs_map(&historical_map, 7201, 9800);
        add_resolved_path(&historical_map, "/changed.bin", 9801, 33188, 999); // different size -> real content change

        let readability = dir.path().join("readability-ver.jsonl");
        write_readability_report(&readability, &[(9801, "complete_readable_unverified")]);

        spec.source_groups.push(SourceGroupSpec {
            group_id: "test-group-version".to_string(),
            group_type: "clustered".to_string(),
            lineage_owner: 999997,
            sources: vec![
                SourceGroupMember { owner: 7200, fs_map: current_map, role: "current".to_string(), source_snapshot_owner: None, ..Default::default() },
                SourceGroupMember { owner: 7201, fs_map: historical_map, role: "historical".to_string(), source_snapshot_owner: None, ..Default::default() },
            ],
            mount_path_prefix: "/test-version".to_string(),
            mount_path_prefix_by_role: BTreeMap::new(),
            merge_policy: "sequential_first_wins".to_string(),
            readability_report: Some(readability),
            validation_mode: None,
        });

        let summary = run_with_spec(dir.path(), &spec);
        let entries: Vec<CatalogEntry> = read_jsonl(&dir.path().join("out/entries.jsonl")).unwrap();
        let versions: Vec<VersionRecord> = read_jsonl(&dir.path().join("out/versions.jsonl")).unwrap();

        // Only the CURRENT (first, spec-order-priority) candidate becomes a
        // main-tree entry; the historical one is never allowed to overwrite
        // it -- it is recorded as a version instead.
        let kept: Vec<&CatalogEntry> = entries.iter().filter(|e| e.composed_path == "/test-version/changed.bin").collect();
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].size, Some(500), "current source must never be overwritten by a later historical source");

        let stats = &summary.source_groups[0];
        assert_eq!(stats.versions_recorded, 1);
        assert_eq!(stats.new_entries_added, 1);
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].category, "source_group_content_version");
    }

    #[test]
    fn source_group_same_identity_verified_content_different_path_becomes_alias() {
        let dir = tempdir().unwrap();
        let mut spec = minimal_spec(dir.path());

        let source_a = dir.path().join("group-alias-a.sqlite");
        make_fs_map(&source_a, 7300, 9900);
        add_resolved_path(&source_a, "/original-name.bin", 9901, 33188, 42);

        // Same lineage, same inode, verified-identical content, but a
        // DIFFERENT relative path (the object was renamed between
        // snapshots) -- must surface as an extra reachable path (alias),
        // not silently dropped and not folded into the original.
        let source_b = dir.path().join("group-alias-b.sqlite");
        make_fs_map(&source_b, 7301, 9900);
        add_resolved_path(&source_b, "/renamed-name.bin", 9901, 33188, 42);

        let readability = dir.path().join("readability-alias.jsonl");
        write_readability_report(&readability, &[(9901, "complete_readable_unverified")]);

        let fp = dir.path().join("paired");
        write_content_fingerprint_report(&fp, 7300, &[(9901, 7301, 9901, true)], &[], &[]);
        spec.source_groups.push(SourceGroupSpec {
            group_id: "test-group-alias".to_string(),
            group_type: "clustered".to_string(),
            lineage_owner: 999996,
            sources: vec![
                SourceGroupMember { owner: 7300, fs_map: source_a, role: "baseline".to_string(), source_snapshot_owner: None, ..Default::default() },
                SourceGroupMember { evidence: EvidenceSourceSpec { content_fingerprint_report: Some(fp), ..Default::default() }, owner: 7301, fs_map: source_b, role: "historical".to_string(), source_snapshot_owner: None, ..Default::default() },
            ],
            mount_path_prefix: "/test-alias".to_string(),
            mount_path_prefix_by_role: BTreeMap::new(),
            merge_policy: "sequential_first_wins".to_string(),
            readability_report: Some(readability),
            validation_mode: None,
        });

        let summary = run_with_spec(dir.path(), &spec);
        let entries: Vec<CatalogEntry> = read_jsonl(&dir.path().join("out/entries.jsonl")).unwrap();
        let aliases: Vec<AliasRecord> = read_jsonl(&dir.path().join("out/aliases.jsonl")).unwrap();

        assert!(entries.iter().any(|e| e.composed_path == "/test-alias/original-name.bin"));
        assert!(entries.iter().any(|e| e.composed_path == "/test-alias/renamed-name.bin"), "alias must still get its own reachable path, never dropped");

        let stats = &summary.source_groups[0];
        assert_eq!(stats.aliases_added, 1);
        assert_eq!(stats.new_entries_added, 1);
        assert_eq!(aliases.len(), 1);
        assert_eq!(aliases[0].alias_of, "/test-alias/original-name.bin");
    }

    #[test]
    fn source_group_skipped_entries_count_matches_aggregate_classification_stats() {
        let dir = tempdir().unwrap();
        let mut spec = minimal_spec(dir.path());

        // Build a group producing one of each non-"new" classification so
        // the aggregate stats (duplicates_folded + versions_recorded +
        // conflicts_isolated) can be checked against skipped-entries.jsonl's
        // actual row count -- nothing may go missing between the two.
        let m1 = dir.path().join("agg-1.sqlite");
        make_fs_map(&m1, 7400, 10000);
        add_resolved_path(&m1, "/dup.txt", 10001, 33188, 5); // duplicate target
        add_resolved_path(&m1, "/ver.bin", 10002, 33188, 5); // version target
        add_resolved_path(&m1, "/conf.bin", 10003, 33188, 5); // conflict target

        let m2 = dir.path().join("agg-2.sqlite");
        make_fs_map(&m2, 7401, 10000);
        add_resolved_path(&m2, "/dup.txt", 10001, 33188, 5); // same content -> duplicate
        add_resolved_path(&m2, "/ver.bin", 10002, 33188, 9); // different size -> version
        // /conf.bin re-declared with no readability evidence -> conflict
        add_resolved_path(&m2, "/conf.bin", 10003, 33188, 5);

        let readability = dir.path().join("readability-agg.jsonl");
        write_readability_report(&readability, &[(10001, "complete_readable_unverified"), (10002, "complete_readable_unverified")]);

        spec.source_groups.push(SourceGroupSpec {
            group_id: "test-group-aggregate".to_string(),
            group_type: "clustered".to_string(),
            lineage_owner: 999995,
            sources: vec![
                SourceGroupMember { owner: 7400, fs_map: m1, role: "current".to_string(), source_snapshot_owner: None, ..Default::default() },
                SourceGroupMember { owner: 7401, fs_map: m2, role: "historical".to_string(), source_snapshot_owner: None, ..Default::default() },
            ],
            mount_path_prefix: "/test-agg".to_string(),
            mount_path_prefix_by_role: BTreeMap::new(),
            merge_policy: "sequential_first_wins".to_string(),
            readability_report: Some(readability),
            validation_mode: None,
        });

        let summary = run_with_spec(dir.path(), &spec);
        let skipped: Vec<serde_json::Value> = read_jsonl(&dir.path().join("out/skipped-entries.jsonl")).unwrap();
        let decisions: Vec<serde_json::Value> = read_jsonl(&dir.path().join("out/candidate-decisions.jsonl")).unwrap();

        let stats = &summary.source_groups[0];
        let aggregate_skipped = stats.duplicates_folded + stats.versions_recorded + stats.conflicts_isolated;
        assert_eq!(skipped.len(), aggregate_skipped, "skipped-entries.jsonl row count must exactly match the aggregate skip counters");
        assert_eq!(decisions.len(), stats.candidates_considered, "every single candidate must have exactly one decision record, none silently missing");
        assert!(skipped.iter().all(|s| !s["reason"].as_str().unwrap_or("").is_empty()), "every skipped row must carry a real reason, never a generic/blank one");
    }

    #[test]
    fn source_group_reused_fingerprint_strong_equal_becomes_duplicate_without_any_readability_report() {
        // No readability_report anywhere in this test -- the ONLY evidence
        // is a reused compare_snapshots-style fingerprint report, proving
        // that real extent/checksum fingerprint evidence alone (not
        // metadata_complete_not_read) is sufficient for duplicate.
        let dir = tempdir().unwrap();
        let mut spec = minimal_spec(dir.path());

        let current_map = dir.path().join("fp-current.sqlite");
        make_fs_map(&current_map, 8000, 11000);
        add_resolved_path(&current_map, "/same.bin", 11001, 33188, 77);

        let historical_map = dir.path().join("fp-historical.sqlite");
        make_fs_map(&historical_map, 8001, 11000);
        add_resolved_path(&historical_map, "/same.bin", 11001, 33188, 77);

        let fp_dir = dir.path().join("fp-report");
        write_content_fingerprint_report(&fp_dir, 8000, &[(11001, 8001, 11001, true)], &[], &[]);

        spec.source_groups.push(SourceGroupSpec {
            group_id: "test-group-fp-duplicate".to_string(),
            group_type: "clustered".to_string(),
            lineage_owner: 999994,
            sources: vec![
                SourceGroupMember {
                    owner: 8000,
                    fs_map: current_map,
                    role: "current".to_string(),
                    evidence: EvidenceSourceSpec { content_fingerprint_report: Some(fp_dir.clone()), ..Default::default() },
                    ..Default::default()
                },
                SourceGroupMember {
                    owner: 8001,
                    fs_map: historical_map,
                    role: "historical".to_string(),
                    evidence: EvidenceSourceSpec { content_fingerprint_report: Some(fp_dir), ..Default::default() },
                    ..Default::default()
                },
            ],
            mount_path_prefix: "/test-fp-dup".to_string(),
            mount_path_prefix_by_role: BTreeMap::new(),
            merge_policy: "sequential_first_wins".to_string(),
            readability_report: None,
            validation_mode: None,
        });

        let summary = run_with_spec(dir.path(), &spec);
        let entries: Vec<CatalogEntry> = read_jsonl(&dir.path().join("out/entries.jsonl")).unwrap();
        let duplicates: Vec<DuplicateRecord> = read_jsonl(&dir.path().join("out/duplicates.jsonl")).unwrap();

        let matches = entries.iter().filter(|e| e.composed_path == "/test-fp-dup/same.bin").count();
        assert_eq!(matches, 1);
        let stats = &summary.source_groups[0];
        assert_eq!(stats.duplicates_folded, 1);
        assert_eq!(stats.conflicts_isolated, 0);
        assert_eq!(duplicates.len(), 1);
        assert!(duplicates[0].evidence["content_tier"] == "strong_equal");
        assert!(duplicates[0].evidence["content_tier_source"].as_str().unwrap().contains("compare_snapshots"));
    }

    #[test]
    fn source_group_reused_fingerprint_metadata_only_equal_is_not_enough_alone() {
        // fingerprint_comparable=false in the reused report -- same
        // type+size only, no real fingerprint backing it. Per the project
        // rule this must NOT resolve to duplicate on its own.
        let dir = tempdir().unwrap();
        let mut spec = minimal_spec(dir.path());

        let current_map = dir.path().join("fp2-current.sqlite");
        make_fs_map(&current_map, 8100, 11100);
        add_resolved_path(&current_map, "/maybe-same.bin", 11101, 33188, 88);

        let historical_map = dir.path().join("fp2-historical.sqlite");
        make_fs_map(&historical_map, 8101, 11100);
        add_resolved_path(&historical_map, "/maybe-same.bin", 11101, 33188, 88);

        let fp_dir = dir.path().join("fp2-report");
        write_content_fingerprint_report(&fp_dir, 8100, &[(11101, 8101, 11101, false)], &[], &[]);

        spec.source_groups.push(SourceGroupSpec {
            group_id: "test-group-fp-metadata-only".to_string(),
            group_type: "clustered".to_string(),
            lineage_owner: 999993,
            sources: vec![
                SourceGroupMember {
                    owner: 8100,
                    fs_map: current_map,
                    role: "current".to_string(),
                    evidence: EvidenceSourceSpec { content_fingerprint_report: Some(fp_dir.clone()), ..Default::default() },
                    ..Default::default()
                },
                SourceGroupMember {
                    owner: 8101,
                    fs_map: historical_map,
                    role: "historical".to_string(),
                    evidence: EvidenceSourceSpec { content_fingerprint_report: Some(fp_dir), ..Default::default() },
                    ..Default::default()
                },
            ],
            mount_path_prefix: "/test-fp-meta".to_string(),
            mount_path_prefix_by_role: BTreeMap::new(),
            merge_policy: "sequential_first_wins".to_string(),
            readability_report: None,
            validation_mode: None,
        });

        let summary = run_with_spec(dir.path(), &spec);
        let conflicts: Vec<ConflictRecord> = read_jsonl(&dir.path().join("out/conflicts.jsonl")).unwrap();
        let stats = &summary.source_groups[0];
        assert_eq!(stats.duplicates_folded, 0);
        assert_eq!(stats.conflicts_isolated, 1);
        assert_eq!(conflicts.len(), 1);
    }

    #[test]
    fn source_group_reused_fingerprint_strong_different_becomes_version_never_conflict() {
        let dir = tempdir().unwrap();
        let mut spec = minimal_spec(dir.path());

        let current_map = dir.path().join("fp3-current.sqlite");
        make_fs_map(&current_map, 8200, 11200);
        add_resolved_path(&current_map, "/edited.bin", 11201, 33188, 100);

        let historical_map = dir.path().join("fp3-historical.sqlite");
        make_fs_map(&historical_map, 8201, 11200);
        add_resolved_path(&historical_map, "/edited.bin", 11201, 33188, 100); // same size, but fingerprint says different

        let fp_dir = dir.path().join("fp3-report");
        write_content_fingerprint_report(&fp_dir, 8200, &[], &[], &[(11201, 8201, 11201)]);

        spec.source_groups.push(SourceGroupSpec {
            group_id: "test-group-fp-different".to_string(),
            group_type: "clustered".to_string(),
            lineage_owner: 999992,
            sources: vec![
                SourceGroupMember {
                    owner: 8200,
                    fs_map: current_map,
                    role: "current".to_string(),
                    evidence: EvidenceSourceSpec { content_fingerprint_report: Some(fp_dir.clone()), ..Default::default() },
                    ..Default::default()
                },
                SourceGroupMember {
                    owner: 8201,
                    fs_map: historical_map,
                    role: "historical".to_string(),
                    evidence: EvidenceSourceSpec { content_fingerprint_report: Some(fp_dir), ..Default::default() },
                    ..Default::default()
                },
            ],
            mount_path_prefix: "/test-fp-diff".to_string(),
            mount_path_prefix_by_role: BTreeMap::new(),
            merge_policy: "sequential_first_wins".to_string(),
            readability_report: None,
            validation_mode: None,
        });

        let summary = run_with_spec(dir.path(), &spec);
        let entries: Vec<CatalogEntry> = read_jsonl(&dir.path().join("out/entries.jsonl")).unwrap();
        let versions: Vec<VersionRecord> = read_jsonl(&dir.path().join("out/versions.jsonl")).unwrap();

        let kept: Vec<&CatalogEntry> = entries.iter().filter(|e| e.composed_path == "/test-fp-diff/edited.bin").collect();
        assert_eq!(kept.len(), 1, "the current source's own row is kept; the historical one becomes a version, not a second entries.jsonl row");
        let stats = &summary.source_groups[0];
        assert_eq!(stats.versions_recorded, 1);
        assert_eq!(stats.conflicts_isolated, 0);
        assert_eq!(versions.len(), 1);
    }

    #[test]
    fn primary_owner_evidence_lets_pre_existing_entries_resolve_source_group_candidates() {
        // Same shape as the earlier "no evidence -> conflict" test, but this
        // time the colliding identity is against owner=259's OWN
        // pre-existing primary-tree entry (not another source-group
        // member), fed real evidence via the new
        // RecoveryComposeOwnerSpec::evidence field -- proving evidence now
        // reaches BOTH sides of a comparison, not just source-group
        // candidates.
        let dir = tempdir().unwrap();
        let mut spec = minimal_spec(dir.path());

        // owner=259's own primary tree already has this real file.
        add_resolved_path(&spec.owner_259.as_ref().unwrap().fs_map, "/shared-with-1003.jpg", 30001, 33188, 555);
        let owner259_readability = dir.path().join("owner-259-readability.jsonl");
        write_readability_report(&owner259_readability, &[(30001, "complete_readable_unverified")]);
        spec.owner_259.as_mut().unwrap().evidence = EvidenceSourceSpec {
            readability_report: Some(owner259_readability),
            ..Default::default()
        };

        // A source-group candidate sharing owner=259's lineage, same
        // inode, same size, also actually-read -- should now resolve
        // against the (evidence-backed) pre-existing owner=259 entry.
        let group_map = dir.path().join("group-1003-like.sqlite");
        make_fs_map(&group_map, 9000, 12000);
        add_resolved_path(&group_map, "/1003/shared-with-1003.jpg", 30001, 33188, 555);
        let group_readability = dir.path().join("group-1003-readability.jsonl");
        write_readability_report(&group_readability, &[(30001, "complete_readable_unverified")]);

        let fp = dir.path().join("paired");
        write_content_fingerprint_report(&fp, 259, &[(30001, 9000, 30001, true)], &[], &[]);
        spec.source_groups.push(SourceGroupSpec {
            group_id: "test-group-259-evidence".to_string(),
            group_type: "primary_with_corroborating".to_string(),
            lineage_owner: 259,
            sources: vec![SourceGroupMember {
                owner: 9000,
                fs_map: group_map,
                role: "primary".to_string(),
                evidence: EvidenceSourceSpec {
                    content_fingerprint_report: Some(fp),
                    readability_report: Some(group_readability),
                    ..Default::default()
                },
                ..Default::default()
            }],
            mount_path_prefix: "/1003".to_string(),
            mount_path_prefix_by_role: BTreeMap::new(),
            merge_policy: "primary_only".to_string(),
            readability_report: None,
            validation_mode: None,
        });

        let summary = run_with_spec(dir.path(), &spec);
        let aliases: Vec<AliasRecord> = read_jsonl(&dir.path().join("out/aliases.jsonl")).unwrap();

        // The 1003 group mounts under "/1003", owner=259's own tree mounts
        // under "/unresolved-owner-259" -- same identity + verified content
        // but a different composed_path is exactly the alias case (not
        // duplicate, since duplicate additionally requires the SAME path).
        let stats = &summary.source_groups[0];
        assert_eq!(stats.conflicts_isolated, 0, "with real evidence on BOTH sides, this must no longer be an unverifiable conflict");
        assert_eq!(stats.aliases_added, 1);
        assert_eq!(aliases.len(), 1);
        assert_eq!(aliases[0].alias_of, "/unresolved-owner-259/shared-with-1003.jpg");
    }

    // ---- generic base_namespaces[] / normalize_legacy_spec tests ----

    #[allow(deprecated)]
    fn spec_with_both_legacy_and_generic_fields(dir: &Path) -> RecoveryComposeSpec {
        let mut spec = minimal_spec(dir);
        spec.base_namespaces = Some(vec![]);
        spec
    }

    #[test]
    fn normalize_legacy_spec_rejects_both_legacy_and_generic_fields_present() {
        let dir = tempdir().unwrap();
        let spec = spec_with_both_legacy_and_generic_fields(dir.path());
        let err = normalize_legacy_spec(&spec).unwrap_err();
        assert!(err.to_string().contains("both"), "error must clearly say both formats were present, got: {err}");
    }

    #[test]
    fn normalize_legacy_spec_rejects_neither_legacy_nor_generic_fields_present() {
        #[allow(deprecated)]
        let spec = RecoveryComposeSpec {
            schema_version: 1,
            owner_256: None,
            owner_259: None,
            owner_81900: None,
            reference_owner_81891_fs_map: None,
            correlate_81900_dir: None,
            base_namespaces: None,
            historical_dir: None,
            source_groups: vec![],
        };
        let err = normalize_legacy_spec(&spec).unwrap_err();
        assert!(err.to_string().contains("base_namespaces"), "error must name the missing input, got: {err}");
    }

    #[test]
    fn normalize_legacy_spec_converts_legacy_fields_into_three_base_namespaces_with_correct_policies() {
        let dir = tempdir().unwrap();
        let legacy_spec = minimal_spec(dir.path());
        let normalized = normalize_legacy_spec(&legacy_spec).unwrap();
        assert_eq!(normalized.base_namespaces.len(), 3);

        let ns256 = normalized.base_namespaces.iter().find(|n| n.owner == 256).unwrap();
        assert_eq!(ns256.namespace_id, "owner-256");
        assert!(ns256.recovery_policy.apply_resolved_chain);
        assert!(ns256.recovery_policy.resolved_chain_provenance_includes_chain_field);
        assert_eq!(ns256.recovery_policy.break_group_policy, BreakGroupPolicy::SyntheticByConfidence);
        assert!(ns256.recovery_policy.emit_medium_candidates);
        assert!(ns256.recovery_policy.emit_low_candidates);
        assert!(ns256.correlate.is_none());

        let ns259 = normalized.base_namespaces.iter().find(|n| n.owner == 259).unwrap();
        assert!(!ns259.recovery_policy.apply_resolved_chain);
        assert_eq!(ns259.recovery_policy.break_group_policy, BreakGroupPolicy::AlwaysVisibleSingleFilename);
        assert!(!ns259.recovery_policy.emit_medium_candidates);
        assert!(!ns259.recovery_policy.emit_low_candidates);
        assert!(ns259.correlate.is_none());

        let ns81900 = normalized.base_namespaces.iter().find(|n| n.owner == 81900).unwrap();
        assert!(ns81900.recovery_policy.apply_resolved_chain);
        assert!(!ns81900.recovery_policy.resolved_chain_provenance_includes_chain_field);
        assert_eq!(ns81900.recovery_policy.break_group_policy, BreakGroupPolicy::Ignore);
        let correlate = ns81900.correlate.as_ref().unwrap();
        assert_eq!(correlate.reference_owner, 81891);
        assert_eq!(correlate.min_supporting_members, 3);
        assert_eq!(correlate.required_confidence, "high");
        assert!(correlate.reject_competing_prefixes);
    }

    /// Builds an equivalent `base_namespaces[]`-only spec (no legacy fields
    /// at all) from the same fixtures `minimal_spec` uses, so the two input
    /// formats can be compared directly against each other.
    fn minimal_generic_base_spec(dir: &Path) -> RecoveryComposeSpec {
        let legacy = minimal_spec(dir);
        let normalized = normalize_legacy_spec(&legacy).unwrap();
        #[allow(deprecated)]
        RecoveryComposeSpec {
            schema_version: 1,
            owner_256: None,
            owner_259: None,
            owner_81900: None,
            reference_owner_81891_fs_map: None,
            correlate_81900_dir: None,
            base_namespaces: Some(normalized.base_namespaces),
            historical_dir: legacy.historical_dir,
            source_groups: legacy.source_groups,
        }
    }

    #[test]
    fn generic_base_namespace_spec_runs_standalone_with_no_legacy_fields() {
        let dir = tempdir().unwrap();
        let spec = minimal_generic_base_spec(dir.path());
        let summary = run_with_spec(dir.path(), &spec);
        // Same fixtures as the legacy-format tests -- same expected shape.
        assert!(summary.main_tree_entries_total > 0);
        assert_eq!(summary.owner_256.owner, 256);
        assert_eq!(summary.owner_259.owner, 259);
        assert_eq!(summary.owner_81900.owner, 81900);
    }

    #[test]
    fn legacy_spec_and_equivalent_generic_base_spec_produce_byte_identical_entries() {
        let dir1 = tempdir().unwrap();
        let legacy_spec = minimal_spec(dir1.path());
        run_with_spec(dir1.path(), &legacy_spec);
        let legacy_entries = fs::read_to_string(dir1.path().join("out/entries.jsonl")).unwrap();

        let dir2 = tempdir().unwrap();
        let generic_spec = minimal_generic_base_spec(dir2.path());
        run_with_spec(dir2.path(), &generic_spec);
        let generic_entries = fs::read_to_string(dir2.path().join("out/entries.jsonl")).unwrap();

        assert_eq!(legacy_entries, generic_entries, "legacy and generic-base spec formats must produce byte-identical entries.jsonl for an equivalent input");
    }
