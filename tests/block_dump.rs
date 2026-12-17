// SPDX-License-Identifier: GPL-3.0-or-later

use btrfs_map_recover::block_dump::payload::{
    BTRFS_FILE_EXTENT_REGULAR_SIZE, BTRFS_INODE_ITEM_SIZE, BTRFS_ROOT_ITEM_V1_SIZE,
};
use btrfs_map_recover::block_dump::{
    parse_tree_block, BlockKind, DumpOptions, DumpSource, DumpSourceMode, IssueSeverity,
    ItemPayload, BTRFS_DIR_ITEM_KEY, BTRFS_EXTENT_DATA_KEY, BTRFS_INODE_ITEM_KEY,
    BTRFS_INODE_REF_KEY, BTRFS_ROOT_BACKREF_KEY, BTRFS_ROOT_ITEM_KEY, BTRFS_ROOT_REF_KEY,
};
use btrfs_map_recover::block_read::checksum::{calculate, ChecksumAlgorithm};

const NODE_SIZE: usize = 16_384;
const HEADER_SIZE: usize = 0x65;

#[test]
fn parses_signed_level_one_chunk_root() {
    let pointers = (0..22u64).map(|i| {
        let offset = if i == 21 { 3_752_758_083_584 } else { i << 30 };
        let child = if i == 21 { 26_542_080 } else { 25_034_752 + i * 16384 };
        (key(256, 228, offset), child, 3_359_765)
    }).collect();
    let mut block = make_internal(3_359_766, pointers);
    put_u64(&mut block, 0x30, 26_525_696);
    put_u64(&mut block, 0x58, 3);
    sign(&mut block);
    let report = parse_tree_block(&block, file_source("synthetic.bin"), &DumpOptions::default())
        .expect("synthetic chunk root should parse");

    assert!(report.verification.checksum.valid);
    assert!(report.structural_valid);
    assert_eq!(report.block_kind, BlockKind::Internal);
    assert_eq!(report.header.bytenr, 26_525_696);
    assert_eq!(report.header.owner, 3);
    assert_eq!(report.header.generation, 3_359_766);
    assert_eq!(report.header.level, 1);
    assert_eq!(report.pointers.len(), 22);
    assert_eq!(report.pointers[0].child_bytenr, 25_034_752);
    assert_eq!(report.pointers[21].child_bytenr, 26_542_080);
    assert_eq!(report.pointers[21].key.offset, 3_752_758_083_584);
}


#[test]
fn parses_legal_synthetic_internal_pointers() {
    let block = make_internal(
        77,
        vec![
            (key(1, BTRFS_INODE_ITEM_KEY, 0), 32_768, 70),
            (key(2, BTRFS_DIR_ITEM_KEY, 10), 49_152, 71),
        ],
    );
    let report = parse_tree_block(
        &block,
        file_source("internal.bin"),
        &DumpOptions::default(),
    )
    .unwrap();

    assert!(report.structural_valid);
    assert_eq!(report.block_kind, BlockKind::Internal);
    assert_eq!(report.pointers.len(), 2);
    assert_eq!(report.pointers[0].child_bytenr, 32_768);
    assert!(report.pointers[0].aligned);
    assert!(report.pointers[1].generation_plausible);
}

#[test]
fn truncated_child_pointer_array_is_reported_without_panicking() {
    let mut block = make_header(16_384, 256, 77, 1, 1);
    block.truncate(HEADER_SIZE + 20);
    sign(&mut block);

    let result = std::panic::catch_unwind(|| {
        parse_tree_block(
            &block,
            file_source("pointer-truncated.bin"),
            &DumpOptions::default(),
        )
    });
    assert!(result.is_ok());
    let report = result.unwrap().expect("common header remains readable");
    assert!(!report.structural_valid);
    assert!(has_error(&report, "pointer_array_out_of_bounds"));
}

#[test]
fn invalid_internal_pointer_fields_are_reported() {
    let block = make_internal(
        50,
        vec![
            (key(2, BTRFS_DIR_ITEM_KEY, 0), 32_769, 51),
            (key(1, BTRFS_INODE_ITEM_KEY, 0), 49_152, 0),
        ],
    );
    let report = parse_tree_block(
        &block,
        file_source("invalid-pointers.bin"),
        &DumpOptions::default(),
    )
    .unwrap();

    assert!(!report.structural_valid);
    assert!(has_error(&report, "child_bytenr_unaligned"));
    assert!(has_error(&report, "child_generation_newer_than_parent"));
    assert!(has_error(&report, "child_generation_zero"));
    assert!(has_error(&report, "key_order_invalid"));
}

#[test]
fn truncated_block_returns_error_without_panicking() {
    let result = std::panic::catch_unwind(|| {
        parse_tree_block(
            &[0_u8; 50],
            file_source("truncated.bin"),
            &DumpOptions::default(),
        )
    });
    assert!(result.is_ok());
    assert!(result.unwrap().is_err());
}


#[test]
fn invalid_level_is_reported_instead_of_panicking() {
    let mut block = make_header(16_384, 256, 42, u8::MAX, 0);
    sign(&mut block);
    let report = parse_tree_block(
        &block,
        file_source("invalid-level.bin"),
        &DumpOptions::default(),
    )
    .expect("fixed header is still readable");

    assert!(!report.structural_valid);
    assert!(has_error(&report, "level_invalid"));
}

#[test]
fn oversized_nritems_is_reported_as_structural_damage() {
    let mut block = make_header(100, 256, 42, 1, u32::MAX);
    sign(&mut block);
    let report = parse_tree_block(&block, file_source("huge.bin"), &DumpOptions::default())
        .expect("header remains parseable");
    assert!(!report.structural_valid);
    assert!(has_error(&report, "nritems_exceeds_capacity"));
    assert!(has_error(&report, "pointer_array_out_of_bounds"));
}

#[test]
fn valid_leaf_inode_item_is_parsed() {
    let mut inode = vec![0_u8; BTRFS_INODE_ITEM_SIZE];
    put_u64(&mut inode, 0, 9);
    put_u64(&mut inode, 8, 10);
    put_u64(&mut inode, 16, 12_345);
    put_u64(&mut inode, 24, 8_192);
    put_u32(&mut inode, 40, 2);
    put_u32(&mut inode, 44, 1000);
    put_u32(&mut inode, 48, 1000);
    put_u32(&mut inode, 52, 0o100644);
    let block = make_leaf(vec![(key(257, BTRFS_INODE_ITEM_KEY, 0), inode)]);

    let report = parse_tree_block(&block, file_source("inode.bin"), &DumpOptions::default())
        .unwrap();
    assert!(report.structural_valid);
    assert_eq!(report.items.len(), 1);
    match &report.items[0].payload {
        ItemPayload::InodeItem(item) => {
            assert_eq!(item.size, 12_345);
            assert_eq!(item.uid, 1000);
            assert_eq!(item.mode, 0o100644);
        }
        other => panic!("unexpected payload: {other:?}"),
    }
}

#[test]
fn inode_ref_dir_item_extent_and_root_payloads_are_supported() {
    let mut inode_ref = Vec::new();
    inode_ref.extend_from_slice(&7_u64.to_le_bytes());
    inode_ref.extend_from_slice(&4_u16.to_le_bytes());
    inode_ref.extend_from_slice(b"name");

    let mut dir_item = vec![0_u8; 30];
    put_key(&mut dir_item, 0, key(500, BTRFS_INODE_ITEM_KEY, 0));
    put_u64(&mut dir_item, 17, 88);
    put_u16(&mut dir_item, 25, 0);
    put_u16(&mut dir_item, 27, 3);
    dir_item[29] = 1;
    dir_item.extend_from_slice(b"foo");

    let mut extent = vec![0_u8; BTRFS_FILE_EXTENT_REGULAR_SIZE];
    put_u64(&mut extent, 0, 90);
    put_u64(&mut extent, 8, 4096);
    extent[16] = 3;
    extent[20] = 1;
    put_u64(&mut extent, 21, 1_000_000);
    put_u64(&mut extent, 29, 4096);
    put_u64(&mut extent, 37, 0);
    put_u64(&mut extent, 45, 4096);

    let mut root = vec![0_u8; BTRFS_ROOT_ITEM_V1_SIZE];
    put_u64(&mut root, 160, 100);
    put_u64(&mut root, 168, 256);
    put_u64(&mut root, 176, 2_000_000);
    put_u64(&mut root, 192, 123_456);
    put_u32(&mut root, 216, 1);
    root[238] = 2;

    let block = make_leaf(vec![
        (key(257, BTRFS_INODE_REF_KEY, 256), inode_ref),
        (key(300, BTRFS_DIR_ITEM_KEY, 123), dir_item),
        (key(500, BTRFS_EXTENT_DATA_KEY, 0), extent),
        (key(81900, BTRFS_ROOT_ITEM_KEY, 0), root),
    ]);
    let report = parse_tree_block(&block, file_source("payloads.bin"), &DumpOptions::default())
        .unwrap();
    assert!(report.structural_valid);
    assert!(matches!(report.items[0].payload, ItemPayload::InodeRef(_)));
    assert!(matches!(report.items[1].payload, ItemPayload::DirItem(_)));
    assert!(matches!(report.items[2].payload, ItemPayload::ExtentData(_)));
    assert!(matches!(report.items[3].payload, ItemPayload::RootItem(_)));
}

#[test]
fn root_ref_and_root_backref_payloads_expose_dirid_and_name() {
    // btrfs_root_ref: __le64 dirid, __le64 sequence, __le16 name_len, name.
    // ROOT_REF (256 -> 264, mounted as "@snapshot" under dirid 256) and
    // ROOT_BACKREF (264 -> 256, the reverse-lookup entry) share this layout.
    let mut root_ref = vec![0_u8; 18];
    put_u64(&mut root_ref, 0, 256);
    put_u64(&mut root_ref, 8, 42);
    put_u16(&mut root_ref, 16, 9);
    root_ref.extend_from_slice(b"@snapshot");

    let mut root_backref = vec![0_u8; 18];
    put_u64(&mut root_backref, 0, 256);
    put_u64(&mut root_backref, 8, 42);
    put_u16(&mut root_backref, 16, 9);
    root_backref.extend_from_slice(b"@snapshot");

    let block = make_leaf(vec![
        (key(256, BTRFS_ROOT_REF_KEY, 264), root_ref),
        (key(264, BTRFS_ROOT_BACKREF_KEY, 256), root_backref),
    ]);
    let report = parse_tree_block(&block, file_source("root_refs.bin"), &DumpOptions::default())
        .unwrap();
    assert!(report.structural_valid);

    match &report.items[0].payload {
        ItemPayload::RootRef(item) => {
            assert_eq!(item.dirid, 256);
            assert_eq!(item.sequence, 42);
            assert_eq!(item.name, "@snapshot");
        }
        other => panic!("unexpected payload for ROOT_REF: {other:?}"),
    }
    match &report.items[1].payload {
        ItemPayload::RootRef(item) => {
            assert_eq!(item.dirid, 256);
            assert_eq!(item.name, "@snapshot");
        }
        other => panic!("unexpected payload for ROOT_BACKREF: {other:?}"),
    }
}

#[test]
fn root_ref_truncated_payload_is_reported_not_panicking() {
    // A ROOT_REF item shorter than the fixed 18-byte header must surface as
    // a structural issue, never panic on the missing name_len/dirid bytes.
    let block = make_leaf(vec![(key(256, BTRFS_ROOT_REF_KEY, 264), vec![1, 2, 3])]);
    let report = parse_tree_block(&block, file_source("truncated_root_ref.bin"), &DumpOptions::default())
        .unwrap();
    assert!(!report.structural_valid);
    match &report.items[0].payload {
        ItemPayload::Malformed(_) => {}
        other => panic!("expected malformed payload for truncated ROOT_REF, got {other:?}"),
    }
}

#[test]
fn payload_out_of_bounds_is_reported() {
    let mut block = make_leaf(vec![(key(1, 200, 0), vec![1, 2, 3])]);
    put_u32(&mut block, HEADER_SIZE + 17, u32::MAX);
    sign(&mut block);
    let report = parse_tree_block(&block, file_source("oob.bin"), &DumpOptions::default())
        .unwrap();
    assert!(!report.structural_valid);
    assert!(has_error(&report, "payload_out_of_bounds") || has_error(&report, "payload_range_overflow"));
}

#[test]
fn overlapping_payloads_are_reported() {
    let mut block = make_leaf(vec![
        (key(1, 200, 0), vec![1, 2, 3, 4]),
        (key(2, 201, 0), vec![5, 6, 7, 8]),
    ]);
    let first_offset = u32::from_le_bytes(block[HEADER_SIZE + 17..HEADER_SIZE + 21].try_into().unwrap());
    put_u32(&mut block, HEADER_SIZE + 25 + 17, first_offset - 2);
    sign(&mut block);
    let report = parse_tree_block(&block, file_source("overlap.bin"), &DumpOptions::default())
        .unwrap();
    assert!(!report.structural_valid);
    assert!(has_error(&report, "payload_overlap"));
}

#[test]
fn unknown_item_is_preserved_as_raw_summary() {
    let block = make_leaf(vec![(key(1, 250, 0), vec![0xaa; 200])]);
    let options = DumpOptions {
        hex_limit: 16,
        ..DumpOptions::default()
    };
    let report = parse_tree_block(&block, file_source("unknown.bin"), &options).unwrap();
    match &report.items[0].payload {
        ItemPayload::Unknown(raw) => {
            assert_eq!(raw.size, 200);
            assert!(raw.truncated);
            assert_eq!(raw.hex.len(), 32);
        }
        other => panic!("unexpected payload: {other:?}"),
    }
}


#[test]
fn output_filter_does_not_hide_payload_corruption() {
    let block = make_leaf(vec![
        (key(1, BTRFS_INODE_ITEM_KEY, 0), vec![0_u8; 8]),
        (key(2, 250, 0), vec![0xaa; 16]),
    ]);
    let options = DumpOptions {
        item_type: Some(250),
        item_type_label: Some("250".to_owned()),
        ..DumpOptions::default()
    };
    let report = parse_tree_block(&block, file_source("filtered.bin"), &options).unwrap();

    assert_eq!(report.items.len(), 1);
    assert_eq!(report.items[0].key.item_type, 250);
    assert!(!report.structural_valid);
    assert!(has_error(&report, "payload_parse_error"));
}

#[test]
fn trailing_bytes_are_not_treated_as_part_of_the_tree_block() {
    let mut block = make_leaf(vec![(key(1, 250, 0), vec![1, 2, 3])]);
    block.extend_from_slice(&[0xff; 64]);
    let report = parse_tree_block(
        &block,
        file_source("trailing.bin"),
        &DumpOptions::default(),
    )
    .unwrap();

    assert!(report.verification.checksum.valid);
    assert!(!report.structural_valid);
    assert!(has_error(&report, "block_size_mismatch"));
    assert_eq!(report.items.len(), 1);
}

#[test]
fn json_schema_round_trips() {
    let block = make_leaf(vec![(key(1, 250, 0), vec![1, 2, 3])]);
    let report = parse_tree_block(&block, file_source("json.bin"), &DumpOptions::default())
        .unwrap();
    let json = serde_json::to_string(&report).unwrap();
    let decoded: btrfs_map_recover::block_dump::BlockDumpReport =
        serde_json::from_str(&json).unwrap();
    assert_eq!(decoded.schema_version, report.schema_version);
    assert_eq!(decoded.header.bytenr, report.header.bytenr);
}

#[test]
fn arbitrary_bytes_never_panic() {
    let mut state = 0x1234_5678_9abc_def0_u64;
    for length in [0_usize, 1, 31, 32, 100, 101, 1024, NODE_SIZE] {
        for _ in 0..64 {
            let mut bytes = vec![0_u8; length];
            for byte in &mut bytes {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *byte = state as u8;
            }
            let result = std::panic::catch_unwind(|| {
                parse_tree_block(&bytes, file_source("random.bin"), &DumpOptions::default())
            });
            assert!(result.is_ok(), "parser panicked for length {length}");
        }
    }
}

fn file_source(path: &str) -> DumpSource {
    DumpSource {
        mode: DumpSourceMode::File,
        input: Some(path.to_owned()),
        requested_bytenr: None,
        block_read: None,
    }
}

fn has_error(report: &btrfs_map_recover::block_dump::BlockDumpReport, code: &str) -> bool {
    report
        .issues
        .iter()
        .any(|issue| issue.severity == IssueSeverity::Error && issue.code == code)
}

fn key(objectid: u64, item_type: u8, offset: u64) -> (u64, u8, u64) {
    (objectid, item_type, offset)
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


fn make_internal(
    generation: u64,
    pointers: Vec<((u64, u8, u64), u64, u64)>,
) -> Vec<u8> {
    let mut block = make_header(16_384, 256, generation, 1, pointers.len() as u32);
    for (index, (key, child_bytenr, child_generation)) in pointers.into_iter().enumerate() {
        let pointer_offset = HEADER_SIZE + index * 33;
        put_key(&mut block, pointer_offset, key);
        put_u64(&mut block, pointer_offset + 17, child_bytenr);
        put_u64(&mut block, pointer_offset + 25, child_generation);
    }
    sign(&mut block);
    block
}

fn make_leaf(items: Vec<((u64, u8, u64), Vec<u8>)>) -> Vec<u8> {
    let mut block = make_header(16_384, 256, 100, 0, items.len() as u32);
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
