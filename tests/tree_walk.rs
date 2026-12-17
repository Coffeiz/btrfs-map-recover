// SPDX-License-Identifier: GPL-3.0-or-later

use btrfs_map_recover::block_read::checksum::{calculate, ChecksumAlgorithm, ChecksumChoice};
use btrfs_map_recover::block_read::source::SourceSpec;
use btrfs_map_recover::scan_index::importer::{import_logs, ImportOptions};
use btrfs_map_recover::tree_walk::{walk_tree, EdgeStatus, TreeWalkOptions, TreeWalkReport};
use std::collections::HashMap;
use tempfile::tempdir;

const NODE_SIZE: usize = 16_384;
const HEADER_SIZE: usize = 0x65;

#[test]
fn walks_only_children_referenced_by_the_root() {
    let fixture = make_fixture(false, false);
    let report = walk_tree(&fixture.options).unwrap();

    assert!(report.root.readable);
    assert!(report.completed);
    assert_eq!(report.summary.blocks_readable, 3);
    assert_eq!(report.summary.internal_readable, 1);
    assert_eq!(report.summary.leaf_readable, 2);
    assert_eq!(report.summary.missing_branches, 0);
    assert_eq!(report.edges.len(), 2);
    assert!(report
        .edges
        .iter()
        .all(|edge| edge.status == EdgeStatus::Readable));
    assert!(report.blocks.iter().all(|block| block.bytenr != 65_536));
}

#[test]
fn does_not_substitute_a_different_child_generation() {
    let fixture = make_fixture(true, false);
    let report = walk_tree(&fixture.options).unwrap();

    assert!(report.root.readable);
    assert_eq!(report.summary.blocks_readable, 2);
    assert_eq!(report.summary.generation_mismatches, 1);
    assert_eq!(report.missing_branches.len(), 1);
    assert_eq!(
        report.missing_branches[0].status,
        EdgeStatus::GenerationMismatch
    );
}

#[test]
fn records_a_cycle_without_recursing() {
    let fixture = make_fixture(false, true);
    let report = walk_tree(&fixture.options).unwrap();

    assert!(report.root.readable);
    assert_eq!(report.summary.cycle_references, 1);
    assert!(report
        .edges
        .iter()
        .any(|edge| edge.status == EdgeStatus::Cycle));
}

#[test]
fn json_schema_round_trips() {
    let fixture = make_fixture(false, false);
    let report = walk_tree(&fixture.options).unwrap();
    let json = serde_json::to_string(&report).unwrap();
    let decoded: TreeWalkReport = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded.schema_version, report.schema_version);
    assert_eq!(decoded.summary.blocks_readable, 3);
}

#[test]
fn max_blocks_stops_the_walk_without_panicking() {
    let mut fixture = make_fixture(false, false);
    fixture.options.max_blocks = 1;
    let report = walk_tree(&fixture.options).unwrap();
    assert!(!report.completed);
    assert_eq!(report.summary.blocks_readable, 1);
    assert!(report.aborted_reason.is_some());
}

// ---------------------------------------------------------------------------
// snapshot-shared-owner validation (constrained: alt_owner is a single fixed
// value, never a wildcard; bytenr/generation/level/checksum stay exact).
// ---------------------------------------------------------------------------

const SOURCE_OWNER: u64 = 259; // the "1003" live subvolume whose CoW-shared leaves are being read
const SNAPSHOT_OWNER: u64 = 81877; // a real, ROOT_REF-verified 1003-chain snapshot

fn shared_fixture(
    real_bytenr: u64,
    indexed_bytenr: u64,
    real_owner: u64,
    real_generation: u64,
    real_level: u8,
    requested_owner: u64,
    requested_generation: u64,
    requested_level: u8,
    alt_owner: Option<u64>,
    lineage_evidence: Option<String>,
) -> Fixture {
    let directory = tempdir().unwrap();
    let database = directory.path().join("recovery.db");
    let log = directory.path().join("scan.log");
    let image = directory.path().join("source.img");

    let block = if real_level == 0 {
        make_leaf(real_bytenr, real_owner, real_generation, 1)
    } else {
        make_internal(real_bytenr, real_owner, real_generation, vec![])
    };
    std::fs::write(&image, &block).unwrap();

    std::fs::write(
        &log,
        format!(
            "PRI|sdb|lv=0|bytenr={indexed_bytenr}|owner={real_owner}|gen={real_generation}|level={real_level}|n=1|key=1\n"
        ),
    )
    .unwrap();
    import_logs(
        &database,
        &[log],
        &ImportOptions { strict: true, batch_size: 100, quiet_errors: true },
    )
    .unwrap();

    let mut sources = HashMap::new();
    sources.insert(
        "sdb".to_owned(),
        SourceSpec { name: "sdb".to_owned(), path: image, base_offset: 0 },
    );

    Fixture {
        _directory: directory,
        options: TreeWalkOptions {
            database,
            owner: requested_owner,
            root_bytenr: indexed_bytenr,
            root_generation: Some(requested_generation),
            root_level: Some(requested_level),
            nodesize: NODE_SIZE,
            checksum: ChecksumChoice::Auto,
            sources,
            max_blocks: 100,
            max_depth: 7,
            fail_on_missing: false,
            progress: false,
            snapshot_shared_owner: alt_owner,
            lineage_evidence,
            verified_block_cache: None,
            instrumentation_report: None,
        },
    }
}

fn evidence() -> Option<String> {
    Some("owner=81877 confirmed child of owner=269 via mount-relations.jsonl ROOT_REF/ROOT_BACKREF; 269 traced to source owner=259".to_owned())
}

#[test]
fn exact_owner_match_passes_without_any_relaxation() {
    let fixture = shared_fixture(4096, 4096, SOURCE_OWNER, 500, 0, SOURCE_OWNER, 500, 0, None, None);
    let report = walk_tree(&fixture.options).unwrap();
    assert!(report.root.readable);
    assert_eq!(report.blocks[0].validation_mode, "exact");
    assert!(report.blocks[0].lineage_evidence.is_none());
}

#[test]
fn snapshot_shared_owner_block_passes_under_full_constraints() {
    let fixture = shared_fixture(
        4096, 4096, SOURCE_OWNER, 500, 0, SNAPSHOT_OWNER, 500, 0, Some(SOURCE_OWNER), evidence(),
    );
    let report = walk_tree(&fixture.options).unwrap();
    assert!(report.root.readable);
    assert_eq!(report.blocks.len(), 1);
    assert_eq!(report.blocks[0].validation_mode, "snapshot_shared");
    assert_eq!(report.blocks[0].actual.owner, SOURCE_OWNER);
    assert_eq!(report.blocks[0].expected.owner, SNAPSHOT_OWNER);
    assert_eq!(report.blocks[0].expected.alt_owner, Some(SOURCE_OWNER));
    assert!(report.blocks[0].lineage_evidence.is_some());
}

#[test]
fn generation_mismatch_is_rejected_even_with_snapshot_shared_owner() {
    let fixture = shared_fixture(
        4096, 4096, SOURCE_OWNER, 500, 0, SNAPSHOT_OWNER, 501, 0, Some(SOURCE_OWNER), evidence(),
    );
    let report = walk_tree(&fixture.options).unwrap();
    assert!(!report.root.readable);
}

#[test]
fn bytenr_mismatch_is_rejected_even_with_snapshot_shared_owner() {
    // Indexed under a different logical bytenr than the block's own stamped
    // header.bytenr -- a real bytenr check failure, not an owner check.
    let fixture = shared_fixture(
        4096, 8192, SOURCE_OWNER, 500, 0, SNAPSHOT_OWNER, 500, 0, Some(SOURCE_OWNER), evidence(),
    );
    let report = walk_tree(&fixture.options).unwrap();
    assert!(!report.root.readable);
}

#[test]
fn level_mismatch_is_rejected_even_with_snapshot_shared_owner() {
    let fixture = shared_fixture(
        4096, 4096, SOURCE_OWNER, 500, 0, SNAPSHOT_OWNER, 500, 1, Some(SOURCE_OWNER), evidence(),
    );
    let report = walk_tree(&fixture.options).unwrap();
    assert!(!report.root.readable);
}

#[test]
fn non_source_owner_is_rejected() {
    // Real header.owner is neither the requested owner nor the approved
    // alt_owner -- must never be treated as a wildcard match.
    let fixture = shared_fixture(
        4096, 4096, 999_999, 500, 0, SNAPSHOT_OWNER, 500, 0, Some(SOURCE_OWNER), evidence(),
    );
    let report = walk_tree(&fixture.options).unwrap();
    assert!(!report.root.readable);
}

#[test]
fn orphan_block_with_no_real_parent_pointer_is_never_visited() {
    // A second, otherwise-perfectly-valid shared-owner leaf exists on disk
    // but is never referenced by any pointer from the trusted root -- it
    // must not appear in the walk just because it would pass validation.
    let directory = tempdir().unwrap();
    let database = directory.path().join("recovery.db");
    let log = directory.path().join("scan.log");
    let image = directory.path().join("source.img");

    let root = make_internal(16_384, SNAPSHOT_OWNER, 500, vec![((1, 1, 0), 32_768, 500)]);
    let real_child = make_leaf(32_768, SOURCE_OWNER, 500, 1);
    let orphan = make_leaf(49_152, SOURCE_OWNER, 500, 2); // valid header, never pointed to

    let mut image_bytes = vec![0_u8; NODE_SIZE * 3];
    image_bytes[0..NODE_SIZE].copy_from_slice(&root);
    image_bytes[NODE_SIZE..NODE_SIZE * 2].copy_from_slice(&real_child);
    image_bytes[NODE_SIZE * 2..NODE_SIZE * 3].copy_from_slice(&orphan);
    std::fs::write(&image, image_bytes).unwrap();

    std::fs::write(
        &log,
        format!(
            "PRI|sdb|lv=0|bytenr=16384|owner={SNAPSHOT_OWNER}|gen=500|level=1|n=1|key=1\n\
             PRI|sdb|lv={NODE_SIZE}|bytenr=32768|owner={SOURCE_OWNER}|gen=500|level=0|n=1|key=1\n\
             PRI|sdb|lv={}|bytenr=49152|owner={SOURCE_OWNER}|gen=500|level=0|n=1|key=2\n",
            NODE_SIZE * 2
        ),
    )
    .unwrap();
    import_logs(&database, &[log], &ImportOptions { strict: true, batch_size: 100, quiet_errors: true }).unwrap();

    let mut sources = HashMap::new();
    sources.insert("sdb".to_owned(), SourceSpec { name: "sdb".to_owned(), path: image, base_offset: 0 });

    let options = TreeWalkOptions {
        database,
        owner: SNAPSHOT_OWNER,
        root_bytenr: 16_384,
        root_generation: Some(500),
        root_level: Some(1),
        nodesize: NODE_SIZE,
        checksum: ChecksumChoice::Auto,
        sources,
        max_blocks: 100,
        max_depth: 7,
        fail_on_missing: false,
        progress: false,
        snapshot_shared_owner: Some(SOURCE_OWNER),
        lineage_evidence: evidence(),
        verified_block_cache: None,
        instrumentation_report: None,
    };
    let report = walk_tree(&options).unwrap();
    assert!(report.blocks.iter().all(|b| b.bytenr != 49_152));
    assert!(report.blocks.iter().any(|b| b.bytenr == 32_768 && b.validation_mode == "snapshot_shared"));
}

#[test]
fn snapshot_shared_owner_requires_lineage_evidence_and_vice_versa() {
    let fixture = shared_fixture(4096, 4096, SOURCE_OWNER, 500, 0, SNAPSHOT_OWNER, 500, 0, Some(SOURCE_OWNER), None);
    let err = walk_tree(&fixture.options).unwrap_err();
    assert!(err.to_string().contains("must be supplied together"));
}

#[test]
fn snapshot_shared_owner_must_differ_from_requested_owner() {
    let fixture = shared_fixture(4096, 4096, SOURCE_OWNER, 500, 0, SOURCE_OWNER, 500, 0, Some(SOURCE_OWNER), evidence());
    let err = walk_tree(&fixture.options).unwrap_err();
    assert!(err.to_string().contains("must not equal"));
}

struct Fixture {
    _directory: tempfile::TempDir,
    options: TreeWalkOptions,
}

fn make_fixture(generation_mismatch: bool, cycle: bool) -> Fixture {
    let directory = tempdir().unwrap();
    let database = directory.path().join("recovery.db");
    let log = directory.path().join("scan.log");
    let image = directory.path().join("source.img");

    let root_bytenr = 16_384_u64;
    let first_child = 32_768_u64;
    let second_child = if cycle { root_bytenr } else { 49_152_u64 };
    let first_generation = 90_u64;
    let expected_second_generation = 91_u64;
    let actual_second_generation = if generation_mismatch {
        999_u64
    } else {
        expected_second_generation
    };

    let root = make_internal(
        root_bytenr,
        256,
        100,
        vec![
            ((1, 1, 0), first_child, first_generation),
            ((2, 1, 0), second_child, expected_second_generation),
        ],
    );
    let first_leaf = make_leaf(first_child, 256, first_generation, 1);
    let second_leaf = make_leaf(second_child, 256, actual_second_generation, 2);
    let orphan_leaf = make_leaf(65_536, 256, 70, 3);

    let mut image_bytes = vec![0_u8; NODE_SIZE * 4];
    image_bytes[0..NODE_SIZE].copy_from_slice(&root);
    image_bytes[NODE_SIZE..NODE_SIZE * 2].copy_from_slice(&first_leaf);
    if !cycle {
        image_bytes[NODE_SIZE * 2..NODE_SIZE * 3].copy_from_slice(&second_leaf);
    }
    image_bytes[NODE_SIZE * 3..NODE_SIZE * 4].copy_from_slice(&orphan_leaf);
    std::fs::write(&image, image_bytes).unwrap();

    let mut lines = vec![
        format!(
            "PRI|sdb|lv=0|bytenr={root_bytenr}|owner=256|gen=100|level=1|n=2|key=1"
        ),
        format!(
            "PRI|sdb|lv={NODE_SIZE}|bytenr={first_child}|owner=256|gen={first_generation}|level=0|n=1|key=1"
        ),
        format!(
            "PRI|sdb|lv={}|bytenr=65536|owner=256|gen=70|level=0|n=1|key=3",
            NODE_SIZE * 3
        ),
    ];
    if !cycle {
        lines.push(format!(
            "PRI|sdb|lv={}|bytenr={second_child}|owner=256|gen={actual_second_generation}|level=0|n=1|key=2",
            NODE_SIZE * 2
        ));
    }
    std::fs::write(&log, format!("{}\n", lines.join("\n"))).unwrap();
    import_logs(
        &database,
        &[log],
        &ImportOptions {
            strict: true,
            batch_size: 100,
            quiet_errors: true,
        },
    )
    .unwrap();

    let mut sources = HashMap::new();
    sources.insert(
        "sdb".to_owned(),
        SourceSpec {
            name: "sdb".to_owned(),
            path: image,
            base_offset: 0,
        },
    );

    Fixture {
        _directory: directory,
        options: TreeWalkOptions {
            database,
            owner: 256,
            root_bytenr,
            root_generation: Some(100),
            root_level: Some(1),
            nodesize: NODE_SIZE,
            checksum: ChecksumChoice::Auto,
            sources,
            max_blocks: 100,
            max_depth: 7,
            fail_on_missing: false,
            progress: false,
            snapshot_shared_owner: None,
            lineage_evidence: None,
            verified_block_cache: None,
            instrumentation_report: None,
        },
    }
}

fn make_internal(
    bytenr: u64,
    owner: u64,
    generation: u64,
    pointers: Vec<((u64, u8, u64), u64, u64)>,
) -> Vec<u8> {
    let mut block = make_header(bytenr, owner, generation, 1, pointers.len() as u32);
    for (index, (key, child_bytenr, child_generation)) in pointers.into_iter().enumerate() {
        let offset = HEADER_SIZE + index * 33;
        put_key(&mut block, offset, key);
        put_u64(&mut block, offset + 17, child_bytenr);
        put_u64(&mut block, offset + 25, child_generation);
    }
    sign(&mut block);
    block
}

fn make_leaf(
    bytenr: u64,
    owner: u64,
    generation: u64,
    objectid: u64,
) -> Vec<u8> {
    let payload = [0xaa_u8, 0xbb, 0xcc, 0xdd];
    let mut block = make_header(bytenr, owner, generation, 0, 1);
    let payload_start = NODE_SIZE - payload.len();
    block[payload_start..].copy_from_slice(&payload);
    put_key(&mut block, HEADER_SIZE, (objectid, 250, 0));
    put_u32(
        &mut block,
        HEADER_SIZE + 17,
        (payload_start - HEADER_SIZE) as u32,
    );
    put_u32(&mut block, HEADER_SIZE + 21, payload.len() as u32);
    sign(&mut block);
    block
}

fn make_header(
    bytenr: u64,
    owner: u64,
    generation: u64,
    level: u8,
    nritems: u32,
) -> Vec<u8> {
    let mut block = vec![0_u8; NODE_SIZE];
    block[0x20..0x30].copy_from_slice(&[0x11; 16]);
    put_u64(&mut block, 0x30, bytenr);
    put_u64(&mut block, 0x38, 1);
    block[0x40..0x50].copy_from_slice(&[0x22; 16]);
    put_u64(&mut block, 0x50, generation);
    put_u64(&mut block, 0x58, owner);
    put_u32(&mut block, 0x60, nritems);
    block[0x64] = level;
    block
}

fn sign(block: &mut [u8]) {
    let checksum = calculate(ChecksumAlgorithm::Crc32c, &block[32..]).unwrap();
    block[..checksum.len()].copy_from_slice(&checksum);
}

fn put_key(bytes: &mut [u8], offset: usize, key: (u64, u8, u64)) {
    put_u64(bytes, offset, key.0);
    bytes[offset + 8] = key.1;
    put_u64(bytes, offset + 9, key.2);
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}
