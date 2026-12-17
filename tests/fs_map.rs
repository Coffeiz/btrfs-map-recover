// SPDX-License-Identifier: GPL-3.0-or-later

use btrfs_map_recover::block_dump::payload::{
    BTRFS_FILE_EXTENT_REGULAR_SIZE, BTRFS_INODE_ITEM_SIZE,
};
use btrfs_map_recover::block_dump::{
    BTRFS_DIR_ITEM_KEY, BTRFS_EXTENT_DATA_KEY, BTRFS_INODE_ITEM_KEY, BTRFS_INODE_REF_KEY,
};
use btrfs_map_recover::block_read::checksum::{calculate, ChecksumAlgorithm, ChecksumChoice};
use btrfs_map_recover::block_read::source::SourceSpec;
use btrfs_map_recover::fs_map::{build_fs_map, FsMapOptions, FsMapReport};
use btrfs_map_recover::scan_index::importer::{import_logs, ImportOptions};
use btrfs_map_recover::tree_walk::{walk_tree, TreeWalkOptions};
use rusqlite::Connection;
use std::collections::HashMap;
use tempfile::tempdir;

const NODE_SIZE: usize = 16_384;
const HEADER_SIZE: usize = 0x65;

#[test]
fn builds_paths_inodes_and_extents_from_reachable_leaves() {
    let fixture = make_fixture(true);
    let report = build_fs_map(&fixture.options).unwrap();

    assert!(report.completed);
    assert_eq!(report.summary.leaf_blocks_mapped, 1);
    assert_eq!(report.summary.inode_items, 2);
    assert_eq!(report.summary.extent_items, 1);

    let connection = Connection::open(&fixture.options.map_database).unwrap();
    let inode: i64 = connection
        .query_row(
            "SELECT inode FROM paths WHERE path='/hello.txt'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(inode, 257);
    let status: String = connection
        .query_row(
            "SELECT status FROM inodes WHERE inode=257",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(status, "complete");
    let extents: i64 = connection
        .query_row("SELECT COUNT(*) FROM extents WHERE inode=257", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(extents, 1);
}

#[test]
fn does_not_import_unreachable_orphan_leaf_from_scan_index() {
    let fixture = make_fixture(true);
    build_fs_map(&fixture.options).unwrap();
    let connection = Connection::open(&fixture.options.map_database).unwrap();
    let count: i64 = connection
        .query_row("SELECT COUNT(*) FROM inodes WHERE inode=999", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(count, 0);
}

#[test]
fn json_report_round_trips() {
    let fixture = make_fixture(false);
    let report = build_fs_map(&fixture.options).unwrap();
    let json = serde_json::to_string(&report).unwrap();
    let decoded: FsMapReport = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded.schema_version, report.schema_version);
    assert_eq!(decoded.root.owner, 256);
}

struct Fixture {
    _directory: tempfile::TempDir,
    options: FsMapOptions,
}

fn make_fixture(include_orphan: bool) -> Fixture {
    let directory = tempdir().unwrap();
    let scan_database = directory.path().join("recovery.db");
    let log = directory.path().join("scan.log");
    let image = directory.path().join("source.img");
    let tree_json = directory.path().join("tree.json");
    let map_database = directory.path().join("map.sqlite");
    let report_output = directory.path().join("map.report.json");

    let root_bytenr = 16_384_u64;
    let leaf_bytenr = 32_768_u64;
    let orphan_bytenr = 49_152_u64;
    let root = make_internal(root_bytenr, 256, 100, leaf_bytenr, 90);
    let leaf = make_filesystem_leaf(leaf_bytenr, 256, 90);
    let orphan = make_inode_only_leaf(orphan_bytenr, 256, 80, 999);

    let mut image_bytes = vec![0_u8; NODE_SIZE * if include_orphan { 3 } else { 2 }];
    image_bytes[..NODE_SIZE].copy_from_slice(&root);
    image_bytes[NODE_SIZE..NODE_SIZE * 2].copy_from_slice(&leaf);
    if include_orphan {
        image_bytes[NODE_SIZE * 2..NODE_SIZE * 3].copy_from_slice(&orphan);
    }
    std::fs::write(&image, image_bytes).unwrap();

    let mut lines = vec![
        format!(
            "PRI|sdb|lv=0|bytenr={root_bytenr}|owner=256|gen=100|level=1|n=1|key=256"
        ),
        format!(
            "PRI|sdb|lv={NODE_SIZE}|bytenr={leaf_bytenr}|owner=256|gen=90|level=0|n=5|key=256"
        ),
    ];
    if include_orphan {
        lines.push(format!(
            "PRI|sdb|lv={}|bytenr={orphan_bytenr}|owner=256|gen=80|level=0|n=1|key=999",
            NODE_SIZE * 2
        ));
    }
    std::fs::write(&log, format!("{}\n", lines.join("\n"))).unwrap();
    import_logs(
        &scan_database,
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
    let tree = walk_tree(&TreeWalkOptions {
        database: scan_database.clone(),
        owner: 256,
        root_bytenr,
        root_generation: Some(100),
        root_level: Some(1),
        nodesize: NODE_SIZE,
        checksum: ChecksumChoice::Auto,
        sources: sources.clone(),
        max_blocks: 100,
        max_depth: 7,
        fail_on_missing: false,
        progress: false,
        snapshot_shared_owner: None,
        lineage_evidence: None,
        verified_block_cache: None,
        instrumentation_report: None,
    })
    .unwrap();
    std::fs::write(&tree_json, serde_json::to_vec_pretty(&tree).unwrap()).unwrap();

    Fixture {
        _directory: directory,
        options: FsMapOptions {
            tree_report: tree_json,
            scan_database: Some(scan_database),
            map_database,
            report_output,
            sources,
            strict: true,
            progress: false,
            force: false,
            verified_block_cache: None,
            instrumentation_report: None,
        },
    }
}

fn make_filesystem_leaf(bytenr: u64, owner: u64, generation: u64) -> Vec<u8> {
    let root_inode = make_inode(1, 0, 0o040755);
    let mut dir_item = vec![0_u8; 30];
    put_key(&mut dir_item, 0, (257, BTRFS_INODE_ITEM_KEY, 0));
    put_u64(&mut dir_item, 17, generation);
    put_u16(&mut dir_item, 25, 0);
    put_u16(&mut dir_item, 27, 9);
    dir_item[29] = 1;
    dir_item.extend_from_slice(b"hello.txt");

    let file_inode = make_inode(2, 4096, 0o100644);
    let mut inode_ref = Vec::new();
    inode_ref.extend_from_slice(&1_u64.to_le_bytes());
    inode_ref.extend_from_slice(&9_u16.to_le_bytes());
    inode_ref.extend_from_slice(b"hello.txt");

    let mut extent = vec![0_u8; BTRFS_FILE_EXTENT_REGULAR_SIZE];
    put_u64(&mut extent, 0, generation);
    put_u64(&mut extent, 8, 4096);
    extent[16] = 0;
    extent[20] = 1;
    put_u64(&mut extent, 21, 1_000_000);
    put_u64(&mut extent, 29, 4096);
    put_u64(&mut extent, 37, 0);
    put_u64(&mut extent, 45, 4096);

    make_leaf(
        bytenr,
        owner,
        generation,
        vec![
            ((256, BTRFS_INODE_ITEM_KEY, 0), root_inode),
            ((256, BTRFS_DIR_ITEM_KEY, 123), dir_item),
            ((257, BTRFS_INODE_ITEM_KEY, 0), file_inode),
            ((257, BTRFS_INODE_REF_KEY, 256), inode_ref),
            ((257, BTRFS_EXTENT_DATA_KEY, 0), extent),
        ],
    )
}

fn make_inode_only_leaf(
    bytenr: u64,
    owner: u64,
    generation: u64,
    inode: u64,
) -> Vec<u8> {
    make_leaf(
        bytenr,
        owner,
        generation,
        vec![((inode, BTRFS_INODE_ITEM_KEY, 0), make_inode(1, 0, 0o100644))],
    )
}

fn make_inode(generation: u64, size: u64, mode: u32) -> Vec<u8> {
    let mut inode = vec![0_u8; BTRFS_INODE_ITEM_SIZE];
    put_u64(&mut inode, 0, generation);
    put_u64(&mut inode, 8, generation);
    put_u64(&mut inode, 16, size);
    put_u64(&mut inode, 24, size);
    put_u32(&mut inode, 40, 1);
    put_u32(&mut inode, 44, 1000);
    put_u32(&mut inode, 48, 1000);
    put_u32(&mut inode, 52, mode);
    inode
}

fn make_internal(
    bytenr: u64,
    owner: u64,
    generation: u64,
    child_bytenr: u64,
    child_generation: u64,
) -> Vec<u8> {
    let mut block = make_header(bytenr, owner, generation, 1, 1);
    put_key(&mut block, HEADER_SIZE, (256, BTRFS_INODE_ITEM_KEY, 0));
    put_u64(&mut block, HEADER_SIZE + 17, child_bytenr);
    put_u64(&mut block, HEADER_SIZE + 25, child_generation);
    sign(&mut block);
    block
}

fn make_leaf(
    bytenr: u64,
    owner: u64,
    generation: u64,
    items: Vec<((u64, u8, u64), Vec<u8>)>,
) -> Vec<u8> {
    let mut block = make_header(bytenr, owner, generation, 0, items.len() as u32);
    let mut payload_cursor = NODE_SIZE;
    for (index, (key, payload)) in items.into_iter().enumerate() {
        payload_cursor -= payload.len();
        block[payload_cursor..payload_cursor + payload.len()].copy_from_slice(&payload);
        let item_header = HEADER_SIZE + index * 25;
        put_key(&mut block, item_header, key);
        put_u32(
            &mut block,
            item_header + 17,
            (payload_cursor - HEADER_SIZE) as u32,
        );
        put_u32(&mut block, item_header + 21, payload.len() as u32);
    }
    sign(&mut block);
    block
}

fn make_header(bytenr: u64, owner: u64, generation: u64, level: u8, nritems: u32) -> Vec<u8> {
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

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}
