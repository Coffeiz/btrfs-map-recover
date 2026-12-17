// SPDX-License-Identifier: GPL-3.0-or-later

use btrfs_map_recover::block_read::checksum::{calculate, ChecksumAlgorithm, ChecksumChoice};
use btrfs_map_recover::block_read::reader::{execute, ReadMode, ReadRequest};
use btrfs_map_recover::block_read::source::SourceSpec;
use btrfs_map_recover::scan_index::importer::{import_logs, ImportOptions};
use std::collections::HashMap;
use std::path::PathBuf;
use tempfile::tempdir;

const NODE_SIZE: usize = 16_384;

#[test]
fn direct_mode_reads_and_validates_a_tree_block() {
    let directory = tempdir().unwrap();
    let image = directory.path().join("source.img");
    let output = directory.path().join("block.bin");
    let base_offset = 8_192_u64;
    let lv_offset = 4_096_u64;
    let block = make_tree_block(26_525_696, 3, 3_359_766, 1, 22);

    let mut image_bytes = vec![0_u8; usize::try_from(base_offset + lv_offset).unwrap()];
    image_bytes.extend_from_slice(&block);
    std::fs::write(&image, image_bytes).unwrap();

    let report = execute(ReadRequest {
        database: None,
        bytenr: None,
        source: Some("sdb".to_owned()),
        lv_offset: Some(lv_offset),
        expected_bytenr: Some(26_525_696),
        expected_owner: Some(3),
        expected_generation: Some(3_359_766),
        expected_level: Some(1),
        nodesize: NODE_SIZE,
        checksum: ChecksumChoice::Auto,
        sources: source_map("sdb", image, base_offset),
        output: Some(output.clone()),
        force: false,
        all_candidates: false,
    })
    .unwrap();

    assert_eq!(report.mode, ReadMode::Direct);
    assert_eq!(report.selected_attempt, Some(0));
    assert!(report.attempts[0].valid);
    assert_eq!(report.attempts[0].file_offset, Some(base_offset + lv_offset));
    assert_eq!(std::fs::read(output).unwrap(), block);
}

#[test]
fn indexed_mode_falls_back_to_the_second_dup_copy() {
    let directory = tempdir().unwrap();
    let database = directory.path().join("recovery.db");
    let log = directory.path().join("scan.log");
    let image = directory.path().join("source.img");
    let bytenr = 987_654_321_u64;
    let valid_offset = NODE_SIZE as u64;

    std::fs::write(
        &log,
        format!(
            "PRI|sdb|lv=0|bytenr={bytenr}|owner=256|gen=42|level=0|n=1|key=0\n\
             PRI|sdb|lv={valid_offset}|bytenr={bytenr}|owner=256|gen=42|level=0|n=1|key=0\n"
        ),
    )
    .unwrap();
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

    let valid = make_tree_block(bytenr, 256, 42, 0, 1);
    let mut image_bytes = vec![0xa5_u8; NODE_SIZE];
    image_bytes.extend_from_slice(&valid);
    std::fs::write(&image, image_bytes).unwrap();

    let report = execute(ReadRequest {
        database: Some(database),
        bytenr: Some(bytenr),
        source: None,
        lv_offset: None,
        expected_bytenr: None,
        expected_owner: None,
        expected_generation: None,
        expected_level: None,
        nodesize: NODE_SIZE,
        checksum: ChecksumChoice::Auto,
        sources: source_map("sdb", image, 0),
        output: None,
        force: false,
        all_candidates: false,
    })
    .unwrap();

    assert_eq!(report.mode, ReadMode::Indexed);
    assert_eq!(report.attempts.len(), 2);
    assert!(!report.attempts[0].valid);
    assert!(report.attempts[1].valid);
    assert_eq!(report.selected_attempt, Some(1));
}

#[test]
fn checksum_failure_prevents_selection() {
    let directory = tempdir().unwrap();
    let image = directory.path().join("bad.img");
    let mut block = make_tree_block(100, 256, 5, 0, 1);
    block[500] ^= 0xff;
    std::fs::write(&image, block).unwrap();

    let report = execute(ReadRequest {
        database: None,
        bytenr: None,
        source: Some("sda".to_owned()),
        lv_offset: Some(0),
        expected_bytenr: Some(100),
        expected_owner: Some(256),
        expected_generation: Some(5),
        expected_level: Some(0),
        nodesize: NODE_SIZE,
        checksum: ChecksumChoice::Auto,
        sources: source_map("sda", image, 0),
        output: None,
        force: false,
        all_candidates: false,
    })
    .unwrap();

    assert_eq!(report.selected_attempt, None);
    assert!(!report.attempts[0].checksum.as_ref().unwrap().valid);
}


#[test]
fn output_does_not_overwrite_existing_file_without_force() {
    let directory = tempdir().unwrap();
    let image = directory.path().join("source.img");
    let output = directory.path().join("block.bin");
    let block = make_tree_block(100, 256, 5, 0, 1);
    std::fs::write(&image, &block).unwrap();
    std::fs::write(&output, b"keep-me").unwrap();

    let error = execute(ReadRequest {
        database: None,
        bytenr: None,
        source: Some("sda".to_owned()),
        lv_offset: Some(0),
        expected_bytenr: Some(100),
        expected_owner: Some(256),
        expected_generation: Some(5),
        expected_level: Some(0),
        nodesize: NODE_SIZE,
        checksum: ChecksumChoice::Auto,
        sources: source_map("sda", image, 0),
        output: Some(output.clone()),
        force: false,
        all_candidates: false,
    })
    .unwrap_err();

    assert!(error.to_string().contains("--force"));
    assert_eq!(std::fs::read(output).unwrap(), b"keep-me");
}

#[test]
fn output_cannot_replace_the_source_even_with_force() {
    let directory = tempdir().unwrap();
    let image = directory.path().join("source.img");
    let block = make_tree_block(100, 256, 5, 0, 1);
    std::fs::write(&image, &block).unwrap();

    let error = execute(ReadRequest {
        database: None,
        bytenr: None,
        source: Some("sda".to_owned()),
        lv_offset: Some(0),
        expected_bytenr: Some(100),
        expected_owner: Some(256),
        expected_generation: Some(5),
        expected_level: Some(0),
        nodesize: NODE_SIZE,
        checksum: ChecksumChoice::Auto,
        sources: source_map("sda", image.clone(), 0),
        output: Some(image.clone()),
        force: true,
        all_candidates: false,
    })
    .unwrap_err();

    assert!(error.to_string().contains("refusing to write output over source"));
    assert_eq!(std::fs::read(image).unwrap(), block);
}

fn source_map(name: &str, path: PathBuf, base_offset: u64) -> HashMap<String, SourceSpec> {
    HashMap::from([(
        name.to_owned(),
        SourceSpec {
            name: name.to_owned(),
            path,
            base_offset,
        },
    )])
}

fn make_tree_block(
    bytenr: u64,
    owner: u64,
    generation: u64,
    level: u8,
    nritems: u32,
) -> Vec<u8> {
    let mut block = vec![0_u8; NODE_SIZE];
    block[0x20..0x30].copy_from_slice(&[0x11; 16]);
    block[0x30..0x38].copy_from_slice(&bytenr.to_le_bytes());
    block[0x38..0x40].copy_from_slice(&1_u64.to_le_bytes());
    block[0x40..0x50].copy_from_slice(&[0x22; 16]);
    block[0x50..0x58].copy_from_slice(&generation.to_le_bytes());
    block[0x58..0x60].copy_from_slice(&owner.to_le_bytes());
    block[0x60..0x64].copy_from_slice(&nritems.to_le_bytes());
    block[0x64] = level;

    let checksum = calculate(ChecksumAlgorithm::Crc32c, &block[32..]).unwrap();
    block[..checksum.len()].copy_from_slice(&checksum);
    block
}
