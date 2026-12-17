// SPDX-License-Identifier: GPL-3.0-or-later

use btrfs_map_recover::file_export::source::DataSourceSpec;
use btrfs_map_recover::file_export::{
    export_files, ContentHashPolicy, ContentHashStatus, DataChecksumStatus, ExportStatus,
    FileExportOptions,
};
use flate2::write::ZlibEncoder;
use flate2::Compression;
use rusqlite::{params, Connection};
#[allow(unused_imports)]
use serde_json;
use std::collections::HashMap;
use std::fs::{read, write, File};
use std::io::Write;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use tempfile::tempdir;

const MODE_FILE: u32 = 0o100644;
const MODE_DIR: u32 = 0o040755;

fn create_map(path: &std::path::Path) -> Connection {
    let connection = Connection::open(path).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE roots(
                id INTEGER PRIMARY KEY,
                owner INTEGER NOT NULL,
                root_generation INTEGER
             );
             CREATE TABLE inodes(
                root_id INTEGER NOT NULL,
                inode INTEGER NOT NULL,
                size INTEGER NOT NULL,
                mode INTEGER NOT NULL,
                status TEXT NOT NULL
             );
             CREATE TABLE paths(
                root_id INTEGER NOT NULL,
                path TEXT NOT NULL,
                inode INTEGER NOT NULL,
                synthetic INTEGER NOT NULL
             );
             CREATE TABLE extents(
                id INTEGER PRIMARY KEY,
                root_id INTEGER NOT NULL,
                inode INTEGER NOT NULL,
                file_offset INTEGER NOT NULL,
                ram_bytes INTEGER NOT NULL,
                compression INTEGER NOT NULL,
                compression_name TEXT NOT NULL,
                encryption INTEGER NOT NULL,
                other_encoding INTEGER NOT NULL,
                extent_type INTEGER NOT NULL,
                extent_type_name TEXT NOT NULL,
                disk_bytenr INTEGER,
                disk_num_bytes INTEGER,
                extent_offset INTEGER,
                num_bytes INTEGER,
                inline_data BLOB,
                is_canonical INTEGER NOT NULL
             );
             INSERT INTO roots(id, owner, root_generation) VALUES(1, 256, 3360373);",
        )
        .unwrap();
    connection
}

fn insert_file(connection: &Connection, inode: u64, path: &str, size: u64, status: &str) {
    connection
        .execute(
            "INSERT INTO inodes(root_id,inode,size,mode,status) VALUES(1,?1,?2,?3,?4)",
            params![inode as i64, size as i64, MODE_FILE as i64, status],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO paths(root_id,path,inode,synthetic) VALUES(1,?1,?2,0)",
            params![path, inode as i64],
        )
        .unwrap();
}

fn insert_dir(connection: &Connection, inode: u64, path: &str) {
    connection
        .execute(
            "INSERT INTO inodes(root_id,inode,size,mode,status) VALUES(1,?1,0,?2,'complete')",
            params![inode as i64, MODE_DIR as i64],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO paths(root_id,path,inode,synthetic) VALUES(1,?1,?2,0)",
            params![path, inode as i64],
        )
        .unwrap();
}

fn write_chunk_map(path: &std::path::Path, logical: u64, physical: u64, length: u64) {
    write(
        path,
        format!(
            r#"{{
  "schema_version": 1,
  "chunks": [{{
    "logical_start": {logical},
    "length": {length},
    "stripe_len": 65536,
    "sub_stripes": 1,
    "profile": "single",
    "stripes": [{{"devid": 1, "physical_start": {physical}}}]
  }}]
}}"#
        ),
    )
    .unwrap();
}

fn options(
    map: &std::path::Path,
    chunks: &std::path::Path,
    device: &std::path::Path,
    output: &std::path::Path,
    selected_path: &str,
) -> FileExportOptions {
    let mut sources = HashMap::new();
    sources.insert(
        1,
        vec![DataSourceSpec {
            devid: 1,
            label: "test".to_owned(),
            path: device.to_path_buf(),
            base_offset: 0,
        }],
    );
    FileExportOptions {
        map_database: map.to_path_buf(),
        chunk_map: chunks.to_path_buf(),
        output_root: output.to_path_buf(),
        report_output: output.join("report.json"),
        path: Some(selected_path.to_owned()),
        inode: None,
        selection: None,
        alias_policy: "first".to_owned(),
        recursive: false,
        include_synthetic: false,
        allow_partial: false,
        verify_copies: false,
        no_hash: false,
        dry_run: false,
        strict: true,
        force: false,
        progress: false,
        max_files: None,
        max_extent_bytes: 1024 * 1024,
        sources,
        nodesize: 16_384,
        // These fixtures have no `source_blocks` table (they predate the
        // base-offset guard and are exercising unrelated behavior) --
        // force_base_offset=true is the correct, honest way to say "this
        // is fabricated test data, not a real device, don't try to
        // metadata-verify it".
        force_base_offset: true,
        phase_timing_report: None,
        content_hash_policy: ContentHashPolicy::Full,
    }
}

#[test]
fn exports_regular_extent_through_chunk_map() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_file(&connection, 1000, "/hello.txt", 5, "complete");
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,1000,0,5,0,'none',0,0,1,'regular',1000000,5,0,5,NULL,1)",
            [],
        )
        .unwrap();
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(4096).unwrap();
    assert_eq!(file.write_at(b"hello", 128).unwrap(), 5);
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 128, 4096);
    let output = directory.path().join("recovered");

    let report = export_files(&options(
        &map_path,
        &chunks,
        &image,
        &output,
        "/hello.txt",
    ))
    .unwrap();
    assert_eq!(report.files[0].status, ExportStatus::Complete);
    assert_eq!(read(output.join("hello.txt")).unwrap(), b"hello");
}

/// `content_hash_status` must never be confused with `btrfs_data_checksum`
/// (which this codebase never actually verifies) or with `output_sha256`
/// (the whole-file hash, only present for a real, written export). A
/// single-candidate read with the default options (`--verify-copies` off)
/// still computes a content fingerprint unconditionally, in both dry-run
/// and real-export mode.
#[test]
fn content_hash_status_is_computed_and_distinct_from_other_hash_fields_in_dry_run_and_real_export() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_file(&connection, 1000, "/hello.txt", 5, "complete");
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,1000,0,5,0,'none',0,0,1,'regular',1000000,5,0,5,NULL,1)",
            [],
        )
        .unwrap();
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(4096).unwrap();
    assert_eq!(file.write_at(b"hello", 128).unwrap(), 5);
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 128, 4096);

    // Real export: content_hash_status is Computed, output_sha256 is the
    // whole-file hash (a different value/purpose than the per-candidate
    // content_sha256), btrfs_data_checksum stays NotAvailable (never
    // actually verified).
    let real_output = directory.path().join("recovered-real");
    let real_options = options(&map_path, &chunks, &image, &real_output, "/hello.txt");
    let real_report = export_files(&real_options).unwrap();
    let real_file = &real_report.files[0];
    assert_eq!(real_file.status, ExportStatus::Complete);
    assert_eq!(real_file.content_hash_status, ContentHashStatus::Computed);
    assert_eq!(real_file.btrfs_data_checksum, DataChecksumStatus::NotAvailable);
    assert!(real_file.output_sha256.is_some());
    let candidate_digest = real_file.extents[0].candidate_attempts[0]
        .content_sha256
        .clone()
        .expect("content fingerprint computed even without --verify-copies");
    // The per-candidate content fingerprint and the whole-file output hash
    // happen to be over the same 5 bytes here, but they are computed by
    // different code paths for different purposes -- assert both exist
    // independently rather than assuming either implies the other.
    assert!(!candidate_digest.is_empty());

    // Dry-run: content_hash_status is still Computed (the read/hash still
    // happens), but output_sha256 is None (nothing was written) and
    // btrfs_data_checksum is NotChecked (the dry-run-specific placeholder,
    // still never a real verification).
    let dry_output = directory.path().join("recovered-dry");
    let mut dry_options = options(&map_path, &chunks, &image, &dry_output, "/hello.txt");
    dry_options.dry_run = true;
    dry_options.report_output = dry_output.join("report.json");
    let dry_report = export_files(&dry_options).unwrap();
    let dry_file = &dry_report.files[0];
    assert_eq!(dry_file.status, ExportStatus::DryRun);
    assert_eq!(dry_file.content_hash_status, ContentHashStatus::Computed);
    assert_eq!(dry_file.btrfs_data_checksum, DataChecksumStatus::NotChecked);
    assert!(dry_file.output_sha256.is_none());
    assert_eq!(
        dry_file.extents[0].candidate_attempts[0].content_sha256,
        Some(candidate_digest)
    );
}

/// An inline extent never issues a physical read (its bytes come straight
/// from the map database's own `inline_data` column) and so never produces
/// a `DataCandidateAttempt`/`content_sha256` at all -- `content_hash_status`
/// must report `Unavailable`, not `Computed`, distinguishing "nothing to
/// fingerprint by construction" from a real fingerprinting failure.
#[test]
fn content_hash_status_is_unavailable_for_inline_only_extent() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    let payload = b"tiny";
    insert_file(&connection, 1001, "/inline.txt", payload.len() as u64, "complete");
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,1001,0,?1,0,'none',0,0,0,'inline',NULL,NULL,NULL,NULL,?2,1)",
            params![payload.len() as i64, payload.to_vec()],
        )
        .unwrap();
    drop(connection);

    let image = directory.path().join("device.img");
    File::create(&image).unwrap().set_len(4096).unwrap();
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 0, 4096);
    let output = directory.path().join("recovered");

    let report = export_files(&options(&map_path, &chunks, &image, &output, "/inline.txt")).unwrap();
    let exported = &report.files[0];
    assert_eq!(exported.status, ExportStatus::Complete);
    assert!(exported.extents[0].candidate_attempts.is_empty());
    assert_eq!(exported.content_hash_status, ContentHashStatus::Unavailable);
}

/// Two physical candidates for the same range, read under
/// `--verify-copies`, with genuinely different content: `content_sha256`
/// is computed for both attempts (`content_hash_status` = Computed), and
/// separately, the mismatch between them is reported via the per-extent
/// `copy_mismatch` issue / `summary.copy_mismatches` -- two independent
/// signals, neither implied by the other.
#[test]
fn multi_candidate_verify_copies_reports_content_hash_and_copy_mismatch_independently() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_file(&connection, 1002, "/multi.txt", 5, "complete");
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,1002,0,5,0,'none',0,0,1,'regular',1000000,5,0,5,NULL,1)",
            [],
        )
        .unwrap();
    drop(connection);

    let copy_a = directory.path().join("copy-a.img");
    write(&copy_a, b"AAAAA").unwrap();
    let copy_b = directory.path().join("copy-b.img");
    write(&copy_b, b"BBBBB").unwrap();
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 0, 4096);
    let output = directory.path().join("recovered");

    let mut recovery = options(&map_path, &chunks, &copy_a, &output, "/multi.txt");
    recovery.verify_copies = true;
    recovery.sources.insert(
        1,
        vec![
            DataSourceSpec {
                devid: 1,
                label: "copy-a".to_owned(),
                path: copy_a,
                base_offset: 0,
            },
            DataSourceSpec {
                devid: 1,
                label: "copy-b".to_owned(),
                path: copy_b,
                base_offset: 0,
            },
        ],
    );
    let report = export_files(&recovery).unwrap();
    let exported = &report.files[0];
    assert_eq!(exported.status, ExportStatus::Complete);
    assert_eq!(exported.content_hash_status, ContentHashStatus::Computed);
    let attempts = &exported.extents[0].candidate_attempts;
    assert_eq!(attempts.len(), 2);
    assert!(attempts.iter().all(|attempt| attempt.content_sha256.is_some()));
    assert_ne!(attempts[0].content_sha256, attempts[1].content_sha256);
    assert!(exported
        .issues
        .iter()
        .any(|issue| issue.code == "copy_mismatch"));
    assert_eq!(report.summary.copy_mismatches, 1);
}

/// `--no-hash` only suppresses the whole-file `output_sha256`
/// (post-write). It must have no effect on the per-candidate content
/// fingerprint computed during the read itself -- `content_hash_status`
/// stays Computed either way.
#[test]
fn no_hash_only_suppresses_output_sha256_not_content_hash_status() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_file(&connection, 1003, "/nohash.txt", 5, "complete");
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,1003,0,5,0,'none',0,0,1,'regular',1000000,5,0,5,NULL,1)",
            [],
        )
        .unwrap();
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(4096).unwrap();
    assert_eq!(file.write_at(b"hello", 128).unwrap(), 5);
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 128, 4096);
    let output = directory.path().join("recovered");

    let mut recovery = options(&map_path, &chunks, &image, &output, "/nohash.txt");
    recovery.no_hash = true;
    let report = export_files(&recovery).unwrap();
    let exported = &report.files[0];
    assert_eq!(exported.status, ExportStatus::Complete);
    assert!(exported.output_sha256.is_none());
    assert_eq!(exported.content_hash_status, ContentHashStatus::Computed);
    assert!(exported.extents[0].candidate_attempts[0]
        .content_sha256
        .is_some());
}

/// `--content-hash-policy=copies` with a single candidate and
/// `--verify-copies` off: no comparison is possible, so the fingerprint is
/// skipped -- `content_hash_status` must say `SkippedByPolicy`, never
/// `Computed` (that would misrepresent nothing having been hashed) and
/// never silently omit the field.
#[test]
fn copies_policy_skips_single_candidate_hash_when_verify_copies_is_off() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_file(&connection, 1010, "/copies-single.txt", 5, "complete");
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,1010,0,5,0,'none',0,0,1,'regular',1000000,5,0,5,NULL,1)",
            [],
        )
        .unwrap();
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(4096).unwrap();
    assert_eq!(file.write_at(b"hello", 128).unwrap(), 5);
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 128, 4096);
    let output = directory.path().join("recovered");

    let mut recovery = options(&map_path, &chunks, &image, &output, "/copies-single.txt");
    recovery.content_hash_policy = ContentHashPolicy::Copies;
    assert!(!recovery.verify_copies);
    let report = export_files(&recovery).unwrap();
    let exported = &report.files[0];
    assert_eq!(exported.status, ExportStatus::Complete);
    assert_eq!(read(output.join("copies-single.txt")).unwrap(), b"hello");
    assert_eq!(exported.content_hash_status, ContentHashStatus::SkippedByPolicy);
    assert!(exported.extents[0].candidate_attempts[0]
        .content_sha256
        .is_none());
    assert!(exported.extents[0].candidate_attempts[0].readable);
}

/// `--content-hash-policy=copies` with `--verify-copies` on and two
/// genuinely different candidates: hashing still happens (needed for the
/// comparison) and `copy_mismatch` is still detected -- identical outcome
/// to `Full` for this case, proving `Copies` never weakens a real
/// comparison that was actually requested.
#[test]
fn copies_policy_still_hashes_and_detects_mismatch_under_verify_copies() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_file(&connection, 1011, "/copies-multi.txt", 5, "complete");
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,1011,0,5,0,'none',0,0,1,'regular',1000000,5,0,5,NULL,1)",
            [],
        )
        .unwrap();
    drop(connection);

    let copy_a = directory.path().join("copy-a.img");
    write(&copy_a, b"AAAAA").unwrap();
    let copy_b = directory.path().join("copy-b.img");
    write(&copy_b, b"BBBBB").unwrap();
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 0, 4096);
    let output = directory.path().join("recovered");

    let mut recovery = options(&map_path, &chunks, &copy_a, &output, "/copies-multi.txt");
    recovery.verify_copies = true;
    recovery.content_hash_policy = ContentHashPolicy::Copies;
    recovery.sources.insert(
        1,
        vec![
            DataSourceSpec {
                devid: 1,
                label: "copy-a".to_owned(),
                path: copy_a,
                base_offset: 0,
            },
            DataSourceSpec {
                devid: 1,
                label: "copy-b".to_owned(),
                path: copy_b,
                base_offset: 0,
            },
        ],
    );
    let report = export_files(&recovery).unwrap();
    let exported = &report.files[0];
    assert_eq!(exported.content_hash_status, ContentHashStatus::Computed);
    let attempts = &exported.extents[0].candidate_attempts;
    assert!(attempts.iter().all(|attempt| attempt.content_sha256.is_some()));
    assert!(exported
        .issues
        .iter()
        .any(|issue| issue.code == "copy_mismatch"));
    assert_eq!(report.summary.copy_mismatches, 1);
}

/// `--content-hash-policy=copies` with `--verify-copies` on and two
/// candidates that genuinely agree: both still get hashed (needed to
/// perform the comparison at all), but no mismatch is reported --
/// `content_hash_status` must never be confused with `copy_mismatch`: the
/// former says a fingerprint exists, the latter says what the comparison
/// found.
#[test]
fn copies_policy_hashes_but_reports_no_mismatch_for_consistent_copies() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_file(&connection, 1014, "/copies-consistent.txt", 5, "complete");
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,1014,0,5,0,'none',0,0,1,'regular',1000000,5,0,5,NULL,1)",
            [],
        )
        .unwrap();
    drop(connection);

    let copy_a = directory.path().join("copy-a.img");
    write(&copy_a, b"SAME!").unwrap();
    let copy_b = directory.path().join("copy-b.img");
    write(&copy_b, b"SAME!").unwrap();
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 0, 4096);
    let output = directory.path().join("recovered");

    let mut recovery = options(&map_path, &chunks, &copy_a, &output, "/copies-consistent.txt");
    recovery.verify_copies = true;
    recovery.content_hash_policy = ContentHashPolicy::Copies;
    recovery.sources.insert(
        1,
        vec![
            DataSourceSpec {
                devid: 1,
                label: "copy-a".to_owned(),
                path: copy_a,
                base_offset: 0,
            },
            DataSourceSpec {
                devid: 1,
                label: "copy-b".to_owned(),
                path: copy_b,
                base_offset: 0,
            },
        ],
    );
    let report = export_files(&recovery).unwrap();
    let exported = &report.files[0];
    assert_eq!(exported.status, ExportStatus::Complete);
    assert_eq!(read(output.join("copies-consistent.txt")).unwrap(), b"SAME!");
    assert_eq!(exported.content_hash_status, ContentHashStatus::Computed);
    let attempts = &exported.extents[0].candidate_attempts;
    assert_eq!(attempts.len(), 2);
    assert!(attempts.iter().all(|attempt| attempt.content_sha256.is_some()));
    assert_eq!(attempts[0].content_sha256, attempts[1].content_sha256);
    assert!(!exported
        .issues
        .iter()
        .any(|issue| issue.code == "copy_mismatch"));
    assert_eq!(report.summary.copy_mismatches, 0);
}

/// `--content-hash-policy=none` never computes a content fingerprint, even
/// for a fully successful export -- `content_hash_status` is
/// `SkippedByPolicy`, and the actual exported bytes are unaffected.
#[test]
fn none_policy_never_hashes_candidates() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_file(&connection, 1012, "/none-policy.txt", 5, "complete");
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,1012,0,5,0,'none',0,0,1,'regular',1000000,5,0,5,NULL,1)",
            [],
        )
        .unwrap();
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(4096).unwrap();
    assert_eq!(file.write_at(b"hello", 128).unwrap(), 5);
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 128, 4096);
    let output = directory.path().join("recovered");

    let mut recovery = options(&map_path, &chunks, &image, &output, "/none-policy.txt");
    recovery.content_hash_policy = ContentHashPolicy::None;
    let report = export_files(&recovery).unwrap();
    let exported = &report.files[0];
    assert_eq!(exported.status, ExportStatus::Complete);
    assert_eq!(read(output.join("none-policy.txt")).unwrap(), b"hello");
    assert_eq!(exported.content_hash_status, ContentHashStatus::SkippedByPolicy);
    assert!(exported.extents[0].candidate_attempts[0]
        .content_sha256
        .is_none());
}

/// `--content-hash-policy=none` combined with `--verify-copies` is refused
/// at validation time -- silently allowing it would make a real multi-copy
/// mismatch undetectable while still reporting `--verify-copies` as
/// "on" in the request echo.
#[test]
fn none_policy_combined_with_verify_copies_is_rejected() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_file(&connection, 1013, "/rejected.txt", 5, "complete");
    drop(connection);

    let image = directory.path().join("device.img");
    File::create(&image).unwrap().set_len(4096).unwrap();
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 128, 4096);
    let output = directory.path().join("recovered");

    let mut recovery = options(&map_path, &chunks, &image, &output, "/rejected.txt");
    recovery.verify_copies = true;
    recovery.content_hash_policy = ContentHashPolicy::None;
    let error = export_files(&recovery).unwrap_err();
    assert!(format!("{error:#}").contains("--content-hash-policy=none"));
}

/// `ContentHashPolicy::default()` (what a bare `file-export` invocation
/// with no `--content-hash-policy` gets, via clap's `default_value =
/// "copies"`) must be `Copies`, and a run using the derived default must
/// behave identically -- same skipped-hash behavior, same
/// `content_hash_status`, same output bytes -- to a run that requests
/// `--content-hash-policy copies` explicitly.
#[test]
fn default_content_hash_policy_is_copies_and_behaves_identically_to_explicit_copies() {
    assert_eq!(ContentHashPolicy::default(), ContentHashPolicy::Copies);

    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_file(&connection, 1015, "/default-policy.txt", 5, "complete");
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,1015,0,5,0,'none',0,0,1,'regular',1000000,5,0,5,NULL,1)",
            [],
        )
        .unwrap();
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(4096).unwrap();
    assert_eq!(file.write_at(b"hello", 128).unwrap(), 5);
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 128, 4096);

    let default_output = directory.path().join("recovered-default");
    let mut default_options = options(&map_path, &chunks, &image, &default_output, "/default-policy.txt");
    default_options.content_hash_policy = ContentHashPolicy::default();
    assert!(!default_options.verify_copies);
    let default_report = export_files(&default_options).unwrap();
    let default_file = &default_report.files[0];

    let explicit_output = directory.path().join("recovered-explicit-copies");
    let mut explicit_options =
        options(&map_path, &chunks, &image, &explicit_output, "/default-policy.txt");
    explicit_options.content_hash_policy = ContentHashPolicy::Copies;
    let explicit_report = export_files(&explicit_options).unwrap();
    let explicit_file = &explicit_report.files[0];

    // No unnecessary hash: single candidate, --verify-copies off.
    assert_eq!(default_file.content_hash_status, ContentHashStatus::SkippedByPolicy);
    assert!(default_file.extents[0].candidate_attempts[0]
        .content_sha256
        .is_none());
    assert!(default_file.extents[0].candidate_attempts[0].readable);

    assert_eq!(default_file.status, explicit_file.status);
    assert_eq!(default_file.content_hash_status, explicit_file.content_hash_status);
    assert_eq!(default_file.readable_bytes, explicit_file.readable_bytes);
    assert_eq!(default_file.coverage, explicit_file.coverage);
    assert_eq!(
        read(default_output.join("default-policy.txt")).unwrap(),
        read(explicit_output.join("default-policy.txt")).unwrap()
    );
}

#[test]
fn phase_timing_report_is_written_when_requested_and_does_not_alter_export_report() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_file(&connection, 1000, "/hello.txt", 5, "complete");
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,1000,0,5,0,'none',0,0,1,'regular',1000000,5,0,5,NULL,1)",
            [],
        )
        .unwrap();
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(4096).unwrap();
    assert_eq!(file.write_at(b"hello", 128).unwrap(), 5);
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 128, 4096);
    let output = directory.path().join("recovered");
    let phase_timing_path = directory.path().join("phase-timing.json");

    let mut export_options = options(&map_path, &chunks, &image, &output, "/hello.txt");
    export_options.phase_timing_report = Some(phase_timing_path.clone());

    let report_with_timing = export_files(&export_options).unwrap();
    assert_eq!(report_with_timing.files[0].status, ExportStatus::Complete);

    let timing_text = std::fs::read_to_string(&phase_timing_path).unwrap();
    let timing_json: serde_json::Value = serde_json::from_str(&timing_text).unwrap();
    assert!(timing_json.get("pread_seconds").unwrap().as_f64().unwrap() >= 0.0);
    assert!(timing_json.get("checksum_seconds").unwrap().as_f64().unwrap() >= 0.0);
    assert!(timing_json.get("total_seconds").unwrap().as_f64().unwrap() >= 0.0);

    let output_without_timing = directory.path().join("recovered-no-timing");
    let mut options_without_timing =
        options(&map_path, &chunks, &image, &output_without_timing, "/hello.txt");
    options_without_timing.phase_timing_report = None;
    let report_without_timing = export_files(&options_without_timing).unwrap();

    assert_eq!(
        serde_json::to_value(&report_with_timing.files[0].status).unwrap(),
        serde_json::to_value(&report_without_timing.files[0].status).unwrap()
    );
    assert_eq!(report_with_timing.summary.files_complete, report_without_timing.summary.files_complete);
}

#[test]
fn exports_inline_extent_without_reading_data_device() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_file(&connection, 1001, "/inline.txt", 6, "complete");
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,1001,0,6,0,'none',0,0,0,'inline',NULL,NULL,NULL,NULL,?1,1)",
            params![b"inline".as_slice()],
        )
        .unwrap();
    drop(connection);

    let image = directory.path().join("device.img");
    write(&image, []).unwrap();
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 0, 4096);
    let output = directory.path().join("recovered");
    let report = export_files(&options(
        &map_path,
        &chunks,
        &image,
        &output,
        "/inline.txt",
    ))
    .unwrap();
    assert_eq!(report.files[0].status, ExportStatus::Complete);
    assert_eq!(read(output.join("inline.txt")).unwrap(), b"inline");
}

#[test]
fn preserves_sparse_holes_between_extents() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_file(&connection, 1002, "/sparse.bin", 10, "complete");
    for (id, file_offset, disk_bytenr) in [(1, 0, 1_000_000), (2, 8, 1_000_002)] {
        connection
            .execute(
                "INSERT INTO extents(
                    id,root_id,inode,file_offset,ram_bytes,compression,compression_name,
                    encryption,other_encoding,extent_type,extent_type_name,
                    disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
                 ) VALUES(?1,1,1002,?2,2,0,'none',0,0,1,'regular',?3,2,0,2,NULL,1)",
                params![id, file_offset, disk_bytenr],
            )
            .unwrap();
    }
    drop(connection);
    let image = directory.path().join("device.img");
    write(&image, b"ABCD").unwrap();
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 0, 4096);
    let output = directory.path().join("recovered");
    export_files(&options(
        &map_path,
        &chunks,
        &image,
        &output,
        "/sparse.bin",
    ))
    .unwrap();
    assert_eq!(
        read(output.join("sparse.bin")).unwrap(),
        [b'A', b'B', 0, 0, 0, 0, 0, 0, b'C', b'D']
    );
}

#[test]
fn exports_zlib_compressed_extent() {
    let directory = tempdir().unwrap();
    let original = b"compressed-data";
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(original).unwrap();
    let compressed = encoder.finish().unwrap();

    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_file(
        &connection,
        1003,
        "/compressed.txt",
        original.len() as u64,
        "complete",
    );
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,1003,0,?1,1,'zlib',0,0,1,'regular',1000000,?2,0,?1,NULL,1)",
            params![original.len() as i64, compressed.len() as i64],
        )
        .unwrap();
    drop(connection);
    let image = directory.path().join("device.img");
    write(&image, &compressed).unwrap();
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 0, 4096);
    let output = directory.path().join("recovered");
    export_files(&options(
        &map_path,
        &chunks,
        &image,
        &output,
        "/compressed.txt",
    ))
    .unwrap();
    assert_eq!(read(output.join("compressed.txt")).unwrap(), original);
}

#[test]
fn writes_partial_suffix_when_chunk_is_missing() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_file(&connection, 1004, "/partial.bin", 4, "partial");
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,1004,0,4,0,'none',0,0,1,'regular',2000000,4,0,4,NULL,1)",
            [],
        )
        .unwrap();
    drop(connection);
    let image = directory.path().join("device.img");
    write(&image, []).unwrap();
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 0, 4096);
    let output = directory.path().join("recovered");
    let mut options = options(&map_path, &chunks, &image, &output, "/partial.bin");
    options.allow_partial = true;
    options.strict = false;
    let report = export_files(&options).unwrap();
    assert_eq!(report.files[0].status, ExportStatus::Partial);
    assert_eq!(read(output.join("partial.bin.partial")).unwrap(), [0, 0, 0, 0]);
}

#[test]
fn compressed_extent_falls_back_when_first_copy_cannot_decompress() {
    let directory = tempdir().unwrap();
    let original = b"second-copy-is-valid";
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(original).unwrap();
    let compressed = encoder.finish().unwrap();

    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_file(
        &connection,
        1005,
        "/fallback.txt",
        original.len() as u64,
        "complete",
    );
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,1005,0,?1,1,'zlib',0,0,1,'regular',1000000,?2,0,?1,NULL,1)",
            params![original.len() as i64, compressed.len() as i64],
        )
        .unwrap();
    drop(connection);

    let bad = directory.path().join("bad.img");
    write(&bad, vec![0x55; compressed.len()]).unwrap();
    let good = directory.path().join("good.img");
    write(&good, &compressed).unwrap();
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 0, 4096);
    let output = directory.path().join("recovered");
    let mut recovery = options(&map_path, &chunks, &bad, &output, "/fallback.txt");
    recovery.sources.insert(
        1,
        vec![
            DataSourceSpec {
                devid: 1,
                label: "bad".to_owned(),
                path: bad,
                base_offset: 0,
            },
            DataSourceSpec {
                devid: 1,
                label: "good".to_owned(),
                path: good,
                base_offset: 0,
            },
        ],
    );
    let report = export_files(&recovery).unwrap();
    assert_eq!(report.files[0].status, ExportStatus::Complete);
    assert_eq!(read(output.join("fallback.txt")).unwrap(), original);
    assert_eq!(
        report.files[0].extents[0].selected_segments[0].source_label,
        "good"
    );
}

#[test]
fn parses_btrfs_progs_chunk_text_and_stops_at_next_non_chunk_item() {
    use btrfs_map_recover::file_export::chunk_map::{ChunkMap, ChunkProfile};

    let directory = tempdir().unwrap();
    let dump = directory.path().join("chunk-tree.txt");
    write(
        &dump,
        r#"item 0 key (FIRST_CHUNK_TREE CHUNK_ITEM 1048576) itemoff 100 itemsize 80
    length 4096 owner 2 stripe_len 65536 type DATA|single
    num_stripes 1 sub_stripes 1
        stripe 0 devid 1 offset 8192
item 1 key (1 DEV_ITEM 1) itemoff 20 itemsize 98
    devid 1 total_bytes 123 bytes_used 45
"#,
    )
    .unwrap();

    let map = ChunkMap::load(&dump).unwrap();
    assert_eq!(map.chunks.len(), 1);
    assert_eq!(map.chunks[0].logical_start, 1_048_576);
    assert_eq!(map.chunks[0].profile, ChunkProfile::Single);
    assert_eq!(map.chunks[0].stripes[0].physical_start, 8192);
}

#[test]
fn exports_zstd_compressed_extent() {
    use std::io::Cursor;

    let directory = tempdir().unwrap();
    let original = b"zstd-compressed-data";
    let compressed = zstd::stream::encode_all(Cursor::new(original), 1).unwrap();

    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_file(
        &connection,
        1006,
        "/zstd.txt",
        original.len() as u64,
        "complete",
    );
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,1006,0,?1,3,'zstd',0,0,1,'regular',1000000,?2,0,?1,NULL,1)",
            params![original.len() as i64, compressed.len() as i64],
        )
        .unwrap();
    drop(connection);

    let image = directory.path().join("device.img");
    write(&image, &compressed).unwrap();
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 0, 4096);
    let output = directory.path().join("recovered");
    let report = export_files(&options(
        &map_path,
        &chunks,
        &image,
        &output,
        "/zstd.txt",
    ))
    .unwrap();
    assert_eq!(report.files[0].status, ExportStatus::Complete);
    assert_eq!(read(output.join("zstd.txt")).unwrap(), original);
}

#[test]
fn dry_run_reports_unrecoverable_file_as_incomplete_operation() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_file(&connection, 1007, "/missing.bin", 4, "partial");
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,1007,0,4,0,'none',0,0,1,'regular',2000000,4,0,4,NULL,1)",
            [],
        )
        .unwrap();
    drop(connection);

    let image = directory.path().join("device.img");
    write(&image, b"").unwrap();
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 0, 4096);
    let output = directory.path().join("recovered");
    let mut recovery = options(&map_path, &chunks, &image, &output, "/missing.bin");
    recovery.dry_run = true;
    recovery.strict = false;
    let report = export_files(&recovery).unwrap();
    assert!(!report.completed);
    assert_eq!(report.summary.files_failed, 1);
    assert_eq!(report.files[0].status, ExportStatus::DryRun);
    assert!(!output.join("missing.bin").exists());
}

#[test]
fn refuses_conflicting_inodes_for_the_same_output_path() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_file(&connection, 1008, "/conflict.bin", 0, "conflict");
    insert_file(&connection, 1009, "/conflict.bin", 0, "conflict");
    drop(connection);

    let image = directory.path().join("device.img");
    write(&image, b"").unwrap();
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 0, 4096);
    let output = directory.path().join("recovered");
    let error = export_files(&options(
        &map_path,
        &chunks,
        &image,
        &output,
        "/conflict.bin",
    ))
    .unwrap_err();
    assert!(format!("{error:#}").contains("conflicting inodes"));
}

#[test]
fn refuses_symlink_components_inside_output_root() {
    use std::os::unix::fs::symlink;

    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_file(&connection, 1010, "/escape/file.txt", 0, "complete");
    drop(connection);

    let image = directory.path().join("device.img");
    write(&image, b"").unwrap();
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 0, 4096);
    let output = directory.path().join("recovered");
    let outside = directory.path().join("outside");
    std::fs::create_dir_all(&output).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    symlink(&outside, output.join("escape")).unwrap();

    let error = export_files(&options(
        &map_path,
        &chunks,
        &image,
        &output,
        "/escape/file.txt",
    ))
    .unwrap_err();
    assert!(format!("{error:#}").contains("symlink output component"));
    assert!(!outside.join("file.txt").exists());
}

// -- extent tail-padding tolerance -----------------------------------------
//
// Btrfs allocates the on-disk extent length in sector-aligned units, so a
// file's last extent routinely reports a `num_bytes` a few bytes to a few
// KiB past the inode's real `size` -- this is normal tail padding, not
// corruption. `file-export` must clamp the read/write window to
// `min(extent_length, inode_size - extent_file_offset)` instead of rejecting
// the whole file, while still catching a genuinely out-of-bounds extent
// start.

#[test]
fn case1_extent_length_equal_to_inode_size_exports_cleanly() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_file(&connection, 2000, "/exact.bin", 5, "complete");
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,2000,0,5,0,'none',0,0,1,'regular',1000000,5,0,5,NULL,1)",
            [],
        )
        .unwrap();
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(4096).unwrap();
    assert_eq!(file.write_at(b"exact", 128).unwrap(), 5);
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 128, 4096);
    let output = directory.path().join("recovered");

    let report = export_files(&options(&map_path, &chunks, &image, &output, "/exact.bin")).unwrap();
    assert_eq!(report.files[0].status, ExportStatus::Complete);
    assert!(report.files[0].issues.is_empty());
    assert_eq!(read(output.join("exact.bin")).unwrap(), b"exact");
}

#[test]
fn case2_extent_length_exceeds_inode_size_by_4095_bytes_is_clamped() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    // inode size 10, extent reports num_bytes = 10 + 4095 (one byte short of a
    // full sector of padding) -- must still export exactly 10 bytes, not fail.
    insert_file(&connection, 2001, "/padded.bin", 10, "complete");
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,2001,0,4105,0,'none',0,0,1,'regular',1000000,4105,0,4105,NULL,1)",
            [],
        )
        .unwrap();
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(4096).unwrap();
    assert_eq!(file.write_at(b"0123456789", 128).unwrap(), 10);
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 128, 4096);
    let output = directory.path().join("recovered");

    let report = export_files(&options(&map_path, &chunks, &image, &output, "/padded.bin")).unwrap();
    assert_eq!(report.files[0].status, ExportStatus::Complete);
    assert!(report.files[0].issues.is_empty());
    assert_eq!(report.files[0].coverage, 1.0);
    assert_eq!(read(output.join("padded.bin")).unwrap(), b"0123456789");
}

#[test]
fn case3_last_of_multiple_extents_has_tail_padding() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    // inode size 10: first extent covers 0..8 exactly, second (last) extent
    // covers file_offset=8 with num_bytes padded to 2008 (only 2 real bytes
    // remain before inode.size).
    insert_file(&connection, 2002, "/multi.bin", 10, "complete");
    connection
        .execute(
            "INSERT INTO extents(
                id,root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,1,2002,0,8,0,'none',0,0,1,'regular',1000000,8,0,8,NULL,1)",
            [],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO extents(
                id,root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(2,1,2002,8,2008,0,'none',0,0,1,'regular',2000000,2008,0,2008,NULL,1)",
            [],
        )
        .unwrap();
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(8192).unwrap();
    assert_eq!(file.write_at(b"ABCDEFGH", 0).unwrap(), 8);
    assert_eq!(file.write_at(b"IJ", 4096).unwrap(), 2);
    let chunks_path = directory.path().join("chunks.json");
    write(
        &chunks_path,
        r#"{
  "schema_version": 1,
  "chunks": [
    {"logical_start": 1000000, "length": 4096, "stripe_len": 65536, "sub_stripes": 1, "profile": "single",
     "stripes": [{"devid": 1, "physical_start": 0}]},
    {"logical_start": 2000000, "length": 4096, "stripe_len": 65536, "sub_stripes": 1, "profile": "single",
     "stripes": [{"devid": 1, "physical_start": 4096}]}
  ]
}"#,
    )
    .unwrap();
    let output = directory.path().join("recovered");

    let report = export_files(&options(&map_path, &chunks_path, &image, &output, "/multi.bin")).unwrap();
    assert_eq!(report.files[0].status, ExportStatus::Complete);
    assert!(report.files[0].issues.is_empty());
    assert_eq!(read(output.join("multi.bin")).unwrap(), b"ABCDEFGHIJ");
}

#[test]
fn case4_extent_start_beyond_inode_size_is_still_rejected() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    // inode size 5, but the extent claims to start at file_offset=10 -- this
    // is a genuine structural inconsistency (not tail padding) and must still
    // be reported as extent_out_of_inode.
    insert_file(&connection, 2003, "/broken.bin", 5, "complete");
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,2003,10,5,0,'none',0,0,1,'regular',1000000,5,0,5,NULL,1)",
            [],
        )
        .unwrap();
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(4096).unwrap();
    assert_eq!(file.write_at(b"wrong", 128).unwrap(), 5);
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 128, 4096);
    let output = directory.path().join("recovered");

    let mut opts = options(&map_path, &chunks, &image, &output, "/broken.bin");
    opts.strict = false;
    opts.allow_partial = true;
    let report = export_files(&opts).unwrap();
    assert_ne!(report.files[0].status, ExportStatus::Complete);
    assert!(report.files[0]
        .issues
        .iter()
        .any(|issue| issue.code == "extent_out_of_inode"));
}

// -- export scheduling statistics -------------------------------------------
//
// Verifies the observability added around physical-order scheduling and
// extent merging: that merging actually reduces the number of physical read
// operations for contiguous extents, that non-contiguous extents are never
// incorrectly merged, that a forced merge failure falls back to individual
// reads without corrupting output, and that collecting these statistics
// never changes the exported file's own correctness.

#[test]
fn stats_merge_reduces_read_operations_for_contiguous_extents() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_file(&connection, 3000, "/contig.bin", 12, "complete");
    for (id, file_offset, disk_bytenr) in [(1, 0, 1_000_000), (2, 4, 1_000_004), (3, 8, 1_000_008)] {
        connection
            .execute(
                "INSERT INTO extents(
                    id,root_id,inode,file_offset,ram_bytes,compression,compression_name,
                    encryption,other_encoding,extent_type,extent_type_name,
                    disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
                 ) VALUES(?1,1,3000,?2,4,0,'none',0,0,1,'regular',?3,4,0,4,NULL,1)",
                params![id, file_offset, disk_bytenr],
            )
            .unwrap();
    }
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(4096).unwrap();
    assert_eq!(file.write_at(b"ABCDEFGHIJKL", 0).unwrap(), 12);
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 0, 4096);
    let output = directory.path().join("recovered");

    let report = export_files(&options(&map_path, &chunks, &image, &output, "/contig.bin")).unwrap();
    assert_eq!(report.files[0].status, ExportStatus::Complete);
    assert_eq!(read(output.join("contig.bin")).unwrap(), b"ABCDEFGHIJKL");

    assert_eq!(report.stats.io.original_read_operations, 3);
    assert_eq!(report.stats.io.merged_read_operations, 1);
    assert_eq!(report.stats.io.merged_extent_count, 3);
    assert_eq!(report.stats.io.merged_bytes, 12);
    assert_eq!(report.stats.io.fallback_count, 0);
}

#[test]
fn stats_does_not_merge_noncontiguous_extents() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_file(&connection, 3001, "/gap.bin", 8, "complete");
    // Same file, but the two extents' disk addresses are far apart --
    // physically non-contiguous and must never be merged into one read.
    for (id, file_offset, disk_bytenr) in [(1, 0, 1_000_000), (2, 4, 2_000_000)] {
        connection
            .execute(
                "INSERT INTO extents(
                    id,root_id,inode,file_offset,ram_bytes,compression,compression_name,
                    encryption,other_encoding,extent_type,extent_type_name,
                    disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
                 ) VALUES(?1,1,3001,?2,4,0,'none',0,0,1,'regular',?3,4,0,4,NULL,1)",
                params![id, file_offset, disk_bytenr],
            )
            .unwrap();
    }
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(4096).unwrap();
    assert_eq!(file.write_at(b"ABCD", 0).unwrap(), 4);
    assert_eq!(file.write_at(b"WXYZ", 1024).unwrap(), 4);
    let chunks_path = directory.path().join("chunks.json");
    write(
        &chunks_path,
        r#"{
  "schema_version": 1,
  "chunks": [
    {"logical_start": 1000000, "length": 4096, "stripe_len": 65536, "sub_stripes": 1, "profile": "single",
     "stripes": [{"devid": 1, "physical_start": 0}]},
    {"logical_start": 2000000, "length": 4096, "stripe_len": 65536, "sub_stripes": 1, "profile": "single",
     "stripes": [{"devid": 1, "physical_start": 1024}]}
  ]
}"#,
    )
    .unwrap();
    let output = directory.path().join("recovered");

    let report = export_files(&options(&map_path, &chunks_path, &image, &output, "/gap.bin")).unwrap();
    assert_eq!(report.files[0].status, ExportStatus::Complete);
    assert_eq!(read(output.join("gap.bin")).unwrap(), b"ABCDWXYZ");

    assert_eq!(report.stats.io.original_read_operations, 2);
    assert_eq!(report.stats.io.merged_read_operations, 2);
    assert_eq!(report.stats.io.merged_extent_count, 0);
    assert_eq!(report.stats.io.merged_bytes, 0);
}

#[test]
fn stats_merge_failure_falls_back_to_individual_reads() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_file(&connection, 3002, "/fallback.bin", 8, "complete");
    // Physically contiguous (would normally merge into one 8-byte read), but
    // --max-extent-bytes is set below 8 so the merged read must be rejected
    // and the exporter must fall back to two individual 4-byte reads.
    for (id, file_offset, disk_bytenr) in [(1, 0, 1_000_000), (2, 4, 1_000_004)] {
        connection
            .execute(
                "INSERT INTO extents(
                    id,root_id,inode,file_offset,ram_bytes,compression,compression_name,
                    encryption,other_encoding,extent_type,extent_type_name,
                    disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
                 ) VALUES(?1,1,3002,?2,4,0,'none',0,0,1,'regular',?3,4,0,4,NULL,1)",
                params![id, file_offset, disk_bytenr],
            )
            .unwrap();
    }
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(4096).unwrap();
    assert_eq!(file.write_at(b"ABCDEFGH", 0).unwrap(), 8);
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 0, 4096);
    let output = directory.path().join("recovered");

    let mut opts = options(&map_path, &chunks, &image, &output, "/fallback.bin");
    opts.max_extent_bytes = 6; // smaller than the merged 8 bytes, larger than either extent alone
    let report = export_files(&opts).unwrap();

    assert_eq!(report.files[0].status, ExportStatus::Complete);
    assert_eq!(read(output.join("fallback.bin")).unwrap(), b"ABCDEFGH");

    assert_eq!(report.stats.io.fallback_count, 1);
    assert_eq!(report.stats.io.merged_read_operations, 2);
    assert_eq!(report.stats.io.merged_extent_count, 0);
}

#[test]
fn stats_do_not_affect_export_outcome_or_content() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_file(&connection, 3003, "/plain.txt", 5, "complete");
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,3003,0,5,0,'none',0,0,1,'regular',1000000,5,0,5,NULL,1)",
            [],
        )
        .unwrap();
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(4096).unwrap();
    assert_eq!(file.write_at(b"hello", 128).unwrap(), 5);
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 128, 4096);
    let output = directory.path().join("recovered");

    let report = export_files(&options(&map_path, &chunks, &image, &output, "/plain.txt")).unwrap();

    // Same correctness expectations as the equivalent stats-free test.
    assert_eq!(report.files[0].status, ExportStatus::Complete);
    assert_eq!(read(output.join("plain.txt")).unwrap(), b"hello");

    // Statistics reflect this single-file, single-extent run correctly.
    assert_eq!(report.stats.total_files, 1);
    assert_eq!(report.stats.completed_files, 1);
    assert_eq!(report.stats.failed_files, 0);
    assert_eq!(report.stats.total_logical_bytes, 5);
    assert_eq!(report.stats.total_read_bytes, 5);
    assert_eq!(report.stats.io.extent_count, 1);
    assert_eq!(report.stats.io.original_read_operations, 1);
    assert_eq!(report.stats.io.merged_read_operations, 1);
    assert!(report.stats.physical_order_enabled);
    assert!(report.stats.extent_merge_enabled);
    assert!(report.stats.elapsed_seconds >= 0.0);
}

// -- cross-file physical read planning --------------------------------------
//
// Verifies the `export_plan` upgrade: extents belonging to *different*
// files, if physically contiguous, must merge into a single read the same
// way same-file extents do -- and non-contiguous cross-file extents must
// never be incorrectly merged. Every scenario also checks that both files'
// output content is exactly correct, since scheduling changes must never
// alter what ends up on disk.

#[test]
fn cross_file_contiguous_extents_merge_into_one_read_task() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_dir(&connection, 1, "/");
    insert_file(&connection, 4000, "/a.bin", 4, "complete");
    insert_file(&connection, 4001, "/b.bin", 4, "complete");
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,4000,0,4,0,'none',0,0,1,'regular',1000000,4,0,4,NULL,1)",
            [],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,4001,0,4,0,'none',0,0,1,'regular',1000004,4,0,4,NULL,1)",
            [],
        )
        .unwrap();
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(4096).unwrap();
    assert_eq!(file.write_at(b"AAAA", 0).unwrap(), 4);
    assert_eq!(file.write_at(b"BBBB", 4).unwrap(), 4);
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 0, 4096);
    let output = directory.path().join("recovered");

    let mut opts = options(&map_path, &chunks, &image, &output, "/a.bin");
    opts.path = Some("/".to_owned());
    opts.recursive = true;
    let report = export_files(&opts).unwrap();

    let by_path = |p: &str| report.files.iter().find(|f| f.path == p).unwrap();
    assert_eq!(by_path("/a.bin").status, ExportStatus::Complete);
    assert_eq!(by_path("/b.bin").status, ExportStatus::Complete);
    assert_eq!(read(output.join("a.bin")).unwrap(), b"AAAA");
    assert_eq!(read(output.join("b.bin")).unwrap(), b"BBBB");

    // The whole point: two DIFFERENT files' extents, physically contiguous,
    // collapse into one read task.
    assert_eq!(report.stats.io.merged_extent_count, 2);
    assert_eq!(report.stats.io.merged_bytes, 8);
    assert_eq!(report.stats.io.fallback_count, 0);
}

#[test]
fn cross_file_noncontiguous_extents_are_not_merged() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_dir(&connection, 1, "/");
    insert_file(&connection, 4002, "/a.bin", 4, "complete");
    insert_file(&connection, 4003, "/b.bin", 4, "complete");
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,4002,0,4,0,'none',0,0,1,'regular',1000000,4,0,4,NULL,1)",
            [],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,4003,0,4,0,'none',0,0,1,'regular',2000000,4,0,4,NULL,1)",
            [],
        )
        .unwrap();
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(4096).unwrap();
    assert_eq!(file.write_at(b"AAAA", 0).unwrap(), 4);
    assert_eq!(file.write_at(b"BBBB", 1024).unwrap(), 4);
    let chunks_path = directory.path().join("chunks.json");
    write(
        &chunks_path,
        r#"{
  "schema_version": 1,
  "chunks": [
    {"logical_start": 1000000, "length": 4096, "stripe_len": 65536, "sub_stripes": 1, "profile": "single",
     "stripes": [{"devid": 1, "physical_start": 0}]},
    {"logical_start": 2000000, "length": 4096, "stripe_len": 65536, "sub_stripes": 1, "profile": "single",
     "stripes": [{"devid": 1, "physical_start": 1024}]}
  ]
}"#,
    )
    .unwrap();
    let output = directory.path().join("recovered");

    let mut opts = options(&map_path, &chunks_path, &image, &output, "/a.bin");
    opts.path = Some("/".to_owned());
    opts.recursive = true;
    let report = export_files(&opts).unwrap();

    let by_path = |p: &str| report.files.iter().find(|f| f.path == p).unwrap();
    assert_eq!(by_path("/a.bin").status, ExportStatus::Complete);
    assert_eq!(by_path("/b.bin").status, ExportStatus::Complete);
    assert_eq!(read(output.join("a.bin")).unwrap(), b"AAAA");
    assert_eq!(read(output.join("b.bin")).unwrap(), b"BBBB");

    assert_eq!(report.stats.io.merged_extent_count, 0);
    assert_eq!(report.stats.io.merged_bytes, 0);
}

#[test]
fn mixed_batch_merges_only_the_contiguous_pair_and_keeps_all_content_correct() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_dir(&connection, 1, "/");
    insert_file(&connection, 4004, "/a.bin", 4, "complete"); // contiguous with b.bin
    insert_file(&connection, 4005, "/b.bin", 4, "complete"); // contiguous with a.bin
    insert_file(&connection, 4006, "/c.bin", 4, "complete"); // physically isolated
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,4004,0,4,0,'none',0,0,1,'regular',1000000,4,0,4,NULL,1)",
            [],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,4005,0,4,0,'none',0,0,1,'regular',1000004,4,0,4,NULL,1)",
            [],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,4006,0,4,0,'none',0,0,1,'regular',2000000,4,0,4,NULL,1)",
            [],
        )
        .unwrap();
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(4096).unwrap();
    assert_eq!(file.write_at(b"AAAA", 0).unwrap(), 4);
    assert_eq!(file.write_at(b"BBBB", 4).unwrap(), 4);
    assert_eq!(file.write_at(b"CCCC", 1024).unwrap(), 4);
    let chunks_path = directory.path().join("chunks.json");
    write(
        &chunks_path,
        r#"{
  "schema_version": 1,
  "chunks": [
    {"logical_start": 1000000, "length": 4096, "stripe_len": 65536, "sub_stripes": 1, "profile": "single",
     "stripes": [{"devid": 1, "physical_start": 0}]},
    {"logical_start": 2000000, "length": 4096, "stripe_len": 65536, "sub_stripes": 1, "profile": "single",
     "stripes": [{"devid": 1, "physical_start": 1024}]}
  ]
}"#,
    )
    .unwrap();
    let output = directory.path().join("recovered");

    let mut opts = options(&map_path, &chunks_path, &image, &output, "/a.bin");
    opts.path = Some("/".to_owned());
    opts.recursive = true;
    let report = export_files(&opts).unwrap();

    let by_path = |p: &str| report.files.iter().find(|f| f.path == p).unwrap();
    assert_eq!(by_path("/a.bin").status, ExportStatus::Complete);
    assert_eq!(by_path("/b.bin").status, ExportStatus::Complete);
    assert_eq!(by_path("/c.bin").status, ExportStatus::Complete);
    assert_eq!(read(output.join("a.bin")).unwrap(), b"AAAA");
    assert_eq!(read(output.join("b.bin")).unwrap(), b"BBBB");
    assert_eq!(read(output.join("c.bin")).unwrap(), b"CCCC");

    // Only a.bin+b.bin merge; c.bin stays a separate read.
    assert_eq!(report.stats.io.merged_extent_count, 2);
    assert_eq!(report.stats.io.merged_bytes, 8);
    assert_eq!(report.stats.io.original_read_operations, 3);
    assert_eq!(report.stats.io.merged_read_operations, 2);
}

// -- fd usage regression ------------------------------------------------
//
// The cross-file plan prepares (and creates a temporary output for) every
// selected regular file *before* any reads run. An earlier version of that
// refactor kept each temporary output's file handle open for the whole
// batch, so a large export failed with EMFILE ("Too many open files") well
// before finishing. This pins the fd budget far below the file count and
// asserts every file still exports successfully -- temporary outputs must
// be reopened on demand, not held open across the batch.

#[test]
fn large_batch_does_not_exhaust_file_descriptors() {
    const FILE_COUNT: u64 = 300;

    // Lower this process's open-file limit well below FILE_COUNT so the
    // old "one fd held open per prepared file" bug would reliably trip
    // EMFILE long before the batch finished.
    unsafe {
        let limit = libc::rlimit {
            rlim_cur: 64,
            rlim_max: 64,
        };
        assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limit), 0);
    }

    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_dir(&connection, 1, "/");
    for inode in 0..FILE_COUNT {
        insert_file(&connection, 5000 + inode, &format!("/f{inode}.bin"), 4, "complete");
        connection
            .execute(
                "INSERT INTO extents(
                    root_id,inode,file_offset,ram_bytes,compression,compression_name,
                    encryption,other_encoding,extent_type,extent_type_name,
                    disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
                 ) VALUES(1,?1,0,4,0,'none',0,0,1,'regular',?2,4,0,4,NULL,1)",
                params![(5000 + inode) as i64, (1_000_000 + inode * 4096) as i64],
            )
            .unwrap();
    }
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(4096 * (FILE_COUNT + 1)).unwrap();
    for inode in 0..FILE_COUNT {
        let offset = inode * 4096;
        file.write_at(format!("F{inode:03}").as_bytes(), offset).unwrap();
    }
    let chunks_path = directory.path().join("chunks.json");
    let mut chunk_entries = String::new();
    for inode in 0..FILE_COUNT {
        if inode > 0 {
            chunk_entries.push(',');
        }
        chunk_entries.push_str(&format!(
            r#"{{"logical_start": {}, "length": 4096, "stripe_len": 65536, "sub_stripes": 1,
                "profile": "single", "stripes": [{{"devid": 1, "physical_start": {}}}]}}"#,
            1_000_000 + inode * 4096,
            inode * 4096,
        ));
    }
    write(
        &chunks_path,
        format!(r#"{{"schema_version": 1, "chunks": [{chunk_entries}]}}"#),
    )
    .unwrap();
    let output = directory.path().join("recovered");

    let mut opts = options(&map_path, &chunks_path, &image, &output, "/f0.bin");
    opts.path = Some("/".to_owned());
    opts.recursive = true;
    let report = export_files(&opts).unwrap();

    assert_eq!(report.summary.files_attempted, FILE_COUNT);
    assert_eq!(report.summary.files_complete, FILE_COUNT);
    assert_eq!(report.summary.files_failed, 0);
    for inode in 0..FILE_COUNT {
        assert_eq!(
            read(output.join(format!("f{inode}.bin"))).unwrap(),
            format!("F{inode:03}").as_bytes()
        );
    }
}

// -- unsafe directory path handling -----------------------------------------
//
// A directory entry whose map path contains an unsafe component (e.g. `..`)
// must fail just that one entry and continue -- not abort the whole export
// unconditionally regardless of --strict. An earlier version validated
// directory paths with a bare `?`, outside the strict/non-strict error
// handling every regular file goes through, so one bad directory path
// aborted an entire multi-thousand-file batch.

#[test]
fn unsafe_directory_path_fails_only_that_entry_when_not_strict() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_dir(&connection, 1, "/");
    // A directory whose map path contains a literal `..` component.
    connection
        .execute(
            "INSERT INTO inodes(root_id,inode,size,mode,status) VALUES(1,2,0,?1,'complete')",
            params![MODE_DIR as i64],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO paths(root_id,path,inode,synthetic) VALUES(1,'/a/../b',2,0)",
            [],
        )
        .unwrap();
    insert_file(&connection, 3, "/good.bin", 4, "complete");
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,3,0,4,0,'none',0,0,1,'regular',1000000,4,0,4,NULL,1)",
            [],
        )
        .unwrap();
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(4096).unwrap();
    assert_eq!(file.write_at(b"good", 128).unwrap(), 4);
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 128, 4096);
    let output = directory.path().join("recovered");

    let mut opts = options(&map_path, &chunks, &image, &output, "/good.bin");
    opts.path = Some("/".to_owned());
    opts.recursive = true;
    opts.strict = false;

    let report = export_files(&opts).unwrap();
    let good = report.files.iter().find(|f| f.path == "/good.bin").unwrap();
    assert_eq!(good.status, ExportStatus::Complete);
    assert_eq!(read(output.join("good.bin")).unwrap(), b"good");

    let bad = report.files.iter().find(|f| f.path == "/a/../b").unwrap();
    assert_eq!(bad.status, ExportStatus::Failed);
}

// -- completeness decision independent of fs-map's inode_status --------------
//
// fs-map's `inode_status` label is a coarse, conservative signal (does this
// inode's key range overlap any tree-walk missing branch at all) -- it can
// say "partial" even when every extent this file actually has is present
// and reads back perfectly (this happened for ~99.98% of owner=81891's
// "partial"-labeled files in a real recovery run). The exported filename/
// suffix must reflect what this export actually verified, not that label.

#[test]
fn inode_marked_partial_by_fs_map_but_fully_readable_exports_as_complete() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    // inode_status is "partial" here on purpose -- fs-map's conservative
    // label -- even though the extents below fully and contiguously cover
    // the file with no gap at all.
    insert_file(&connection, 6000, "/looks_partial_but_isnt.bin", 8, "partial");
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,6000,0,8,0,'none',0,0,1,'regular',1000000,8,0,8,NULL,1)",
            [],
        )
        .unwrap();
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(4096).unwrap();
    assert_eq!(file.write_at(b"ABCDEFGH", 128).unwrap(), 8);
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 128, 4096);
    let output = directory.path().join("recovered");

    let report = export_files(&options(
        &map_path,
        &chunks,
        &image,
        &output,
        "/looks_partial_but_isnt.bin",
    ))
    .unwrap();

    assert_eq!(report.files[0].status, ExportStatus::Complete);
    assert_eq!(report.files[0].inode_status, "partial");
    assert_eq!(
        read(output.join("looks_partial_but_isnt.bin")).unwrap(),
        b"ABCDEFGH"
    );
    // No `.partial` file should have been left behind either.
    assert!(!output.join("looks_partial_but_isnt.bin.partial").exists());
}

#[test]
fn inode_marked_partial_with_a_real_gap_still_exports_as_partial() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    // inode_status "partial", and this time there really is an unexplained
    // gap (bytes 4..8 have no extent at all) -- this must still be
    // reported as partial, not silently upgraded to complete.
    insert_file(&connection, 6001, "/really_partial.bin", 8, "partial");
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,6001,0,4,0,'none',0,0,1,'regular',1000000,4,0,4,NULL,1)",
            [],
        )
        .unwrap();
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(4096).unwrap();
    assert_eq!(file.write_at(b"ABCD", 128).unwrap(), 4);
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 128, 4096);
    let output = directory.path().join("recovered");

    let mut opts = options(&map_path, &chunks, &image, &output, "/really_partial.bin");
    opts.allow_partial = true;
    opts.strict = false;
    let report = export_files(&opts).unwrap();

    assert_eq!(report.files[0].status, ExportStatus::Partial);
}

// ---------------------------------------------------------------------
// Catalog-driven object selection (`--selection`): object identity comes
// from (owner, inode) in the JSONL selection file, never from the `paths`
// table. These tests exercise the same scenarios that motivated the
// feature: chain/synthetic/snapshot-shared recovered entries that have a
// real INODE_ITEM but no `paths` row, plus the safety rules around
// mismatched/missing objects, aliasing, and destination-path handling.

fn insert_orphan_file(connection: &Connection, inode: u64, size: u64, status: &str) {
    // Deliberately no `paths` row -- this is what a chain-reconnected or
    // synthetic-namespace inode looks like: real INODE_ITEM, no path.
    connection
        .execute(
            "INSERT INTO inodes(root_id,inode,size,mode,status) VALUES(1,?1,?2,?3,?4)",
            params![inode as i64, size as i64, MODE_FILE as i64, status],
        )
        .unwrap();
}

fn insert_extent(connection: &Connection, inode: u64, size: u64, disk_bytenr: u64) {
    connection
        .execute(
            "INSERT INTO extents(
                root_id,inode,file_offset,ram_bytes,compression,compression_name,
                encryption,other_encoding,extent_type,extent_type_name,
                disk_bytenr,disk_num_bytes,extent_offset,num_bytes,inline_data,is_canonical
             ) VALUES(1,?1,0,?2,0,'none',0,0,1,'regular',?3,?2,0,?2,NULL,1)",
            params![inode as i64, size as i64, disk_bytenr as i64],
        )
        .unwrap();
}

fn write_selection(path: &std::path::Path, lines: &[String]) {
    let mut file = File::create(path).unwrap();
    for line in lines {
        writeln!(file, "{line}").unwrap();
    }
}

fn catalog_options(
    map: &std::path::Path,
    chunks: &std::path::Path,
    device: &std::path::Path,
    output: &std::path::Path,
    selection: &std::path::Path,
) -> FileExportOptions {
    let mut opts = options(map, chunks, device, output, "/unused");
    opts.path = None;
    opts.selection = Some(selection.to_path_buf());
    opts
}

#[test]
fn catalog_mode_reads_orphan_inode_with_no_paths_row() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_orphan_file(&connection, 7001, 5, "complete");
    insert_extent(&connection, 7001, 5, 2_000_000);
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(4096).unwrap();
    assert_eq!(file.write_at(b"hello", 256).unwrap(), 5);
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 2_000_000, 256, 4096);
    let output = directory.path().join("recovered");

    let selection = directory.path().join("selection.jsonl");
    write_selection(
        &selection,
        &[format!(
            r#"{{"entry_id":"e1","owner":256,"inode":7001,"path":"/chain/hello.txt","file_type":"regular","size":5,"namespace_source":"chain","validation_mode":"exact","source_fs_map":"owner-256.sqlite","provenance":"reconnected via INODE_REF"}}"#
        )],
    );

    let mut opts = catalog_options(&map_path, &chunks, &image, &output, &selection);
    opts.dry_run = true;
    let report = export_files(&opts).unwrap();

    assert_eq!(report.files.len(), 1);
    let file = &report.files[0];
    assert_eq!(file.path, "/chain/hello.txt");
    assert_eq!(file.status, ExportStatus::DryRun);
    assert_eq!(file.readable_bytes, 5);
    let catalog = file.catalog.as_ref().expect("catalog metadata present");
    assert_eq!(catalog.namespace_source, "chain");
    assert_eq!(catalog.validation_mode, "exact");
    assert_eq!(catalog.entry_id, "e1");
    assert_eq!(report.summary.source_missing, 0);
    assert_eq!(report.summary.source_mismatch, 0);
}

#[test]
fn catalog_mode_preserves_snapshot_shared_provenance() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_orphan_file(&connection, 8001, 4, "complete");
    insert_extent(&connection, 8001, 4, 3_000_000);
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(4096).unwrap();
    assert_eq!(file.write_at(b"snap", 512).unwrap(), 4);
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 3_000_000, 512, 4096);
    let output = directory.path().join("recovered");

    let selection = directory.path().join("selection.jsonl");
    write_selection(
        &selection,
        &[format!(
            r#"{{"entry_id":"e2","owner":256,"inode":8001,"path":"/snap/file.bin","namespace_source":"snapshot_shared","validation_mode":"snapshot_shared","requested_owner":81877,"header_owner":259,"source_snapshot_owner":259,"source_fs_map":"owner-81877.sqlite"}}"#
        )],
    );

    let mut opts = catalog_options(&map_path, &chunks, &image, &output, &selection);
    opts.dry_run = true;
    let report = export_files(&opts).unwrap();

    let catalog = report.files[0]
        .catalog
        .as_ref()
        .expect("catalog metadata present");
    assert_eq!(catalog.validation_mode, "snapshot_shared");
    assert_eq!(catalog.source_snapshot_owner, Some(259));
    assert_eq!(catalog.header_owner, Some(259));
    assert_eq!(catalog.requested_owner, Some(81877));
}

#[test]
fn catalog_mode_source_missing_when_inode_absent() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    drop(connection);

    let image = directory.path().join("device.img");
    File::create(&image).unwrap().set_len(4096).unwrap();
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 0, 4096);
    let output = directory.path().join("recovered");

    let selection = directory.path().join("selection.jsonl");
    write_selection(
        &selection,
        &[r#"{"entry_id":"e3","owner":256,"inode":9999,"path":"/ghost.bin"}"#.to_owned()],
    );

    let mut opts = catalog_options(&map_path, &chunks, &image, &output, &selection);
    opts.dry_run = true;
    let report = export_files(&opts).unwrap();

    assert_eq!(report.files.len(), 1);
    assert_eq!(report.files[0].status, ExportStatus::SourceMissing);
    assert_eq!(report.summary.source_missing, 1);
    assert!(!report.completed);
}

#[test]
fn catalog_mode_source_mismatch_on_size_never_reads_silently() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_orphan_file(&connection, 7002, 5, "complete");
    insert_extent(&connection, 7002, 5, 2_000_000);
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(4096).unwrap();
    assert_eq!(file.write_at(b"hello", 256).unwrap(), 5);
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 2_000_000, 256, 4096);
    let output = directory.path().join("recovered");

    let selection = directory.path().join("selection.jsonl");
    write_selection(
        &selection,
        &[r#"{"entry_id":"e4","owner":256,"inode":7002,"path":"/mismatch.bin","size":999}"#
            .to_owned()],
    );

    let mut opts = catalog_options(&map_path, &chunks, &image, &output, &selection);
    opts.dry_run = true;
    let report = export_files(&opts).unwrap();

    assert_eq!(report.files[0].status, ExportStatus::SourceMismatch);
    assert_eq!(report.summary.source_mismatch, 1);
}

#[test]
fn catalog_mode_rejects_path_traversal_without_crashing() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_orphan_file(&connection, 7003, 5, "complete");
    insert_extent(&connection, 7003, 5, 2_000_000);
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(4096).unwrap();
    assert_eq!(file.write_at(b"hello", 256).unwrap(), 5);
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 2_000_000, 256, 4096);
    let output = directory.path().join("recovered");

    let selection = directory.path().join("selection.jsonl");
    write_selection(
        &selection,
        &[r#"{"entry_id":"e5","owner":256,"inode":7003,"path":"/../../etc/passwd"}"#.to_owned()],
    );

    let mut opts = catalog_options(&map_path, &chunks, &image, &output, &selection);
    opts.dry_run = true;
    let report = export_files(&opts).unwrap();

    assert_eq!(report.files.len(), 1);
    assert_eq!(report.files[0].status, ExportStatus::Failed);
    assert_eq!(report.files[0].issues[0].code, "invalid_export_path");
}

#[test]
fn catalog_mode_alias_first_policy_skips_later_duplicates() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_orphan_file(&connection, 7004, 5, "complete");
    insert_extent(&connection, 7004, 5, 2_000_000);
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(4096).unwrap();
    assert_eq!(file.write_at(b"hello", 256).unwrap(), 5);
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 2_000_000, 256, 4096);
    let output = directory.path().join("recovered");

    let selection = directory.path().join("selection.jsonl");
    write_selection(
        &selection,
        &[
            r#"{"entry_id":"e6a","owner":256,"inode":7004,"path":"/alias/one.bin"}"#.to_owned(),
            r#"{"entry_id":"e6b","owner":256,"inode":7004,"path":"/alias/two.bin"}"#.to_owned(),
        ],
    );

    let mut opts = catalog_options(&map_path, &chunks, &image, &output, &selection);
    opts.dry_run = true;
    let report = export_files(&opts).unwrap();

    assert_eq!(report.files.len(), 2);
    let one = report.files.iter().find(|f| f.path == "/alias/one.bin").unwrap();
    let two = report.files.iter().find(|f| f.path == "/alias/two.bin").unwrap();
    assert_ne!(one.status, ExportStatus::Skipped);
    assert_eq!(two.status, ExportStatus::Skipped);
    assert_eq!(report.summary.aliases_skipped, 1);
    opts.dry_run = false;
    opts.report_output = output.join("linked.json");
    opts.alias_policy = "hardlink".into();
    let report = export_files(&opts).unwrap();
    assert_eq!(report.summary.files_complete, 2);
    assert_eq!(report.summary.bytes_written, 5);
    use std::os::unix::fs::MetadataExt;
    assert_eq!(output.join("alias/one.bin").metadata().unwrap().ino(),
               output.join("alias/two.bin").metadata().unwrap().ino());
}

#[test]
fn catalog_mode_two_objects_claiming_same_export_path_is_a_conflict() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_orphan_file(&connection, 7005, 5, "complete");
    insert_extent(&connection, 7005, 5, 2_000_000);
    insert_orphan_file(&connection, 7006, 5, "complete");
    insert_extent(&connection, 7006, 5, 2_010_000);
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(20000).unwrap();
    assert_eq!(file.write_at(b"hello", 256).unwrap(), 5);
    assert_eq!(file.write_at(b"world", 512).unwrap(), 5);
    let chunks_path = directory.path().join("chunks.json");
    write(
        &chunks_path,
        r#"{
  "schema_version": 1,
  "chunks": [
    {"logical_start": 2000000, "length": 4096, "stripe_len": 65536, "sub_stripes": 1, "profile": "single", "stripes": [{"devid": 1, "physical_start": 256}]},
    {"logical_start": 2010000, "length": 4096, "stripe_len": 65536, "sub_stripes": 1, "profile": "single", "stripes": [{"devid": 1, "physical_start": 512}]}
  ]
}"#,
    )
    .unwrap();
    let output = directory.path().join("recovered");

    let selection = directory.path().join("selection.jsonl");
    write_selection(
        &selection,
        &[
            r#"{"entry_id":"e7a","owner":256,"inode":7005,"path":"/shared/name.bin"}"#.to_owned(),
            r#"{"entry_id":"e7b","owner":256,"inode":7006,"path":"/shared/name.bin"}"#.to_owned(),
        ],
    );

    let mut opts = catalog_options(&map_path, &chunks_path, &image, &output, &selection);
    opts.dry_run = true;
    let report = export_files(&opts).unwrap();

    assert_eq!(report.files.len(), 2);
    let conflicts = report
        .files
        .iter()
        .filter(|f| f.status == ExportStatus::PathConflict)
        .count();
    assert_eq!(conflicts, 1);
    let non_conflicts = report.files.len() - conflicts;
    assert_eq!(non_conflicts, 1);
    assert_eq!(report.summary.path_conflicts, 1);
}

#[test]
fn catalog_mode_still_selects_correctly_alongside_old_path_mode() {
    // Old --path/--inode selection must still work unmodified in the same
    // binary/report schema -- `catalog` is simply absent (None) on those
    // entries.
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_file(&connection, 1000, "/hello.txt", 5, "complete");
    insert_extent(&connection, 1000, 5, 1_000_000);
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(4096).unwrap();
    assert_eq!(file.write_at(b"hello", 128).unwrap(), 5);
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 1_000_000, 128, 4096);
    let output = directory.path().join("recovered");

    let report = export_files(&options(&map_path, &chunks, &image, &output, "/hello.txt")).unwrap();
    assert_eq!(report.files[0].status, ExportStatus::Complete);
    assert!(report.files[0].catalog.is_none());
}

#[test]
fn catalog_mode_supports_unicode_export_paths() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let connection = create_map(&map_path);
    insert_orphan_file(&connection, 7007, 5, "complete");
    insert_extent(&connection, 7007, 5, 2_000_000);
    drop(connection);

    let image = directory.path().join("device.img");
    let file = File::create(&image).unwrap();
    file.set_len(4096).unwrap();
    assert_eq!(file.write_at(b"hello", 256).unwrap(), 5);
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 2_000_000, 256, 4096);
    let output = directory.path().join("recovered");

    let selection = directory.path().join("selection.jsonl");
    write_selection(
        &selection,
        &[serde_json::json!({
            "entry_id": "e8",
            "owner": 256,
            "inode": 7007,
            "path": "/テスト/照片.jpg",
        })
        .to_string()],
    );

    let mut opts = catalog_options(&map_path, &chunks, &image, &output, &selection);
    opts.dry_run = false;
    let report = export_files(&opts).unwrap();

    assert_eq!(report.files[0].status, ExportStatus::Complete);
    let output_path = std::path::PathBuf::from(report.files[0].output.as_ref().unwrap());
    assert!(output_path.exists());
    assert_eq!(read(&output_path).unwrap(), b"hello");
}

// ---------------------------------------------------------------------
// Base-offset misuse guard. A wrong --base-offset otherwise reads
// unrelated bytes and still reports success -- these tests build a real,
// checksum-valid tree block + a real btrfs primary superblock (magic +
// FSID) on a fake device image, and a `source_blocks` row recording where
// that block actually lives, so the guard has real data to cross-check
// against, exactly like it would against a real fs-map.

const SUPERBLOCK_OFFSET: u64 = 65_536;
const NODESIZE: usize = 4096;

fn crc32c_btrfs(payload: &[u8]) -> u32 {
    // Re-implемented via the same public helper the tool itself uses.
    btrfs_map_recover::block_read::checksum::crc32c_btrfs(payload)
}

fn build_valid_tree_block(bytenr: u64, owner: u64, generation: u64, level: u8, fsid: &[u8; 16]) -> Vec<u8> {
    let mut block = vec![0_u8; NODESIZE];
    block[0x20..0x30].copy_from_slice(fsid);
    block[0x30..0x38].copy_from_slice(&bytenr.to_le_bytes());
    block[0x50..0x58].copy_from_slice(&generation.to_le_bytes());
    block[0x58..0x60].copy_from_slice(&owner.to_le_bytes());
    block[0x60..0x64].copy_from_slice(&0_u32.to_le_bytes()); // nritems = 0
    block[0x64] = level;
    let csum = crc32c_btrfs(&block[32..]);
    block[0..4].copy_from_slice(&csum.to_le_bytes());
    block
}

fn build_superblock(fsid: &[u8; 16]) -> Vec<u8> {
    let mut block = vec![0_u8; 4096];
    block[0x20..0x30].copy_from_slice(fsid);
    block[0x40..0x48].copy_from_slice(b"_BHRfS_M");
    block
}

/// Writes a fake device image containing a real superblock at
/// `base_offset + 65536` and a real checksum-valid tree block at
/// `base_offset + lv_offset`.
fn write_fake_device(path: &std::path::Path, base_offset: u64, lv_offset: u64, block: &[u8], fsid: &[u8; 16]) {
    let total_len = base_offset + SUPERBLOCK_OFFSET + 4096 + lv_offset + NODESIZE as u64 + 4096;
    let file = File::create(path).unwrap();
    file.set_len(total_len).unwrap();
    file.write_at(&build_superblock(fsid), base_offset + SUPERBLOCK_OFFSET).unwrap();
    file.write_at(block, base_offset + lv_offset).unwrap();
}

fn create_map_with_source_blocks(
    path: &std::path::Path,
    label: &str,
    recorded_base_offset: i64,
    leaf_bytenr: i64,
    owner: i64,
    generation: i64,
    level: i64,
    lv_offset: i64,
) -> Connection {
    let connection = create_map(path);
    connection
        .execute_batch(
            "CREATE TABLE source_blocks (
                id INTEGER PRIMARY KEY, root_id INTEGER, tree_block_index INTEGER,
                leaf_bytenr INTEGER, owner INTEGER, generation INTEGER, level INTEGER,
                source TEXT, device TEXT, lv_offset INTEGER, base_offset INTEGER,
                file_offset INTEGER, database_id INTEGER, record_type TEXT,
                checksum_valid INTEGER, checksum_algorithm TEXT, content_sha256 TEXT,
                structural_valid INTEGER, trusted INTEGER
             );",
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO source_blocks (leaf_bytenr, owner, generation, level, source, lv_offset, base_offset, checksum_valid, structural_valid, trusted)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, 1, 1)",
            params![leaf_bytenr, owner, generation, level, label, lv_offset, recorded_base_offset],
        )
        .unwrap();
    connection
}

fn offset_guard_options(
    map: &std::path::Path,
    device: &std::path::Path,
    output: &std::path::Path,
    label: &str,
    configured_base_offset: u64,
    force: bool,
) -> FileExportOptions {
    let mut sources = HashMap::new();
    sources.insert(
        1,
        vec![DataSourceSpec {
            devid: 1,
            label: label.to_owned(),
            path: device.to_path_buf(),
            base_offset: configured_base_offset,
        }],
    );
    FileExportOptions {
        map_database: map.to_path_buf(),
        chunk_map: PathBuf::new(), // filled in per-test after write_chunk_map
        output_root: output.to_path_buf(),
        report_output: output.join("report.json"),
        path: Some("/hello.txt".to_owned()),
        inode: None,
        selection: None,
        alias_policy: "first".to_owned(),
        recursive: false,
        include_synthetic: false,
        allow_partial: false,
        verify_copies: false,
        no_hash: false,
        dry_run: true,
        strict: true,
        force: true,
        progress: false,
        max_files: None,
        max_extent_bytes: 1024 * 1024,
        sources,
        nodesize: NODESIZE,
        force_base_offset: force,
        phase_timing_report: None,
        content_hash_policy: ContentHashPolicy::Full,
    }
}

#[test]
fn correct_base_offset_passes_probe_and_dry_run_behavior_is_unchanged() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let fsid = [7_u8; 16];
    let connection = create_map_with_source_blocks(&map_path, "image_a", 1_048_576, 999_000, 256, 10, 0, 4096);
    insert_file(&connection, 1000, "/hello.txt", 5, "complete");
    insert_extent(&connection, 1000, 5, 5_000_000);
    drop(connection);

    let device = directory.path().join("device.img");
    let block = build_valid_tree_block(999_000, 256, 10, 0, &fsid);
    write_fake_device(&device, 1_048_576, 4096, &block, &fsid);
    // real extent data lives well past the probe block/superblock region
    let extent_offset_in_device = 1_048_576 + SUPERBLOCK_OFFSET + 4096 + 4096 + NODESIZE as u64 + 512;
    File::options()
        .write(true)
        .open(&device)
        .unwrap()
        .write_at(b"hello", extent_offset_in_device)
        .unwrap();
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 5_000_000, extent_offset_in_device - 1_048_576, extent_offset_in_device + 4096);

    let output = directory.path().join("recovered");
    let mut opts = offset_guard_options(&map_path, &device, &output, "image_a", 1_048_576, false);
    opts.chunk_map = chunks;
    let report = export_files(&opts).unwrap();

    assert_eq!(report.offset_verification.len(), 1);
    let verification = &report.offset_verification[0];
    assert!(verification.offset_verified, "probe_result: {}", verification.probe_result);
    assert_eq!(verification.probe_result, "passed");
    assert_eq!(verification.expected_base_offset, Some(1_048_576));
    assert!(!verification.force_used);
    assert_eq!(report.files[0].status, ExportStatus::DryRun);
}

#[test]
fn wrong_base_offset_is_rejected_before_any_file_read() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let fsid = [7_u8; 16];
    let connection = create_map_with_source_blocks(&map_path, "image_a", 1_048_576, 999_000, 256, 10, 0, 4096);
    insert_file(&connection, 1000, "/hello.txt", 5, "complete");
    insert_extent(&connection, 1000, 5, 5_000_000);
    drop(connection);

    let device = directory.path().join("device.img");
    let block = build_valid_tree_block(999_000, 256, 10, 0, &fsid);
    write_fake_device(&device, 1_048_576, 4096, &block, &fsid);
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 5_000_000, 0, 4096);

    let output = directory.path().join("recovered");
    // Configured offset (0) does not match the fs-map's recorded 1048576.
    let mut opts = offset_guard_options(&map_path, &device, &output, "image_a", 0, false);
    opts.chunk_map = chunks;
    let error = export_files(&opts).unwrap_err();
    assert!(
        format!("{error:#}").contains("source_blocks records 1048576"),
        "expected a metadata-mismatch refusal, got: {error:#}"
    );
    assert!(!output.exists() || read_dir_is_empty(&output), "no output must be written before the offset guard passes");
}

fn read_dir_is_empty(path: &std::path::Path) -> bool {
    std::fs::read_dir(path).map(|mut entries| entries.next().is_none()).unwrap_or(true)
}

#[test]
fn wrong_base_offset_with_force_proceeds_but_is_flagged_unverified() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let fsid = [7_u8; 16];
    let connection = create_map_with_source_blocks(&map_path, "image_a", 1_048_576, 999_000, 256, 10, 0, 4096);
    insert_file(&connection, 1000, "/hello.txt", 5, "complete");
    insert_extent(&connection, 1000, 5, 5_000_000);
    drop(connection);

    // Build the device so that offset 0 (the wrong, forced offset) *also*
    // happens to have a structurally-plausible-looking region so the run
    // can proceed at all -- what matters here is only that the report
    // marks it unverified, not whether the forced read itself succeeds.
    let device = directory.path().join("device.img");
    let block = build_valid_tree_block(999_000, 256, 10, 0, &fsid);
    write_fake_device(&device, 1_048_576, 4096, &block, &fsid);
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 5_000_000, 0, 4096);

    let output = directory.path().join("recovered");
    let mut opts = offset_guard_options(&map_path, &device, &output, "image_a", 0, true);
    opts.chunk_map = chunks;
    opts.strict = false;
    let report = export_files(&opts).unwrap();

    assert_eq!(report.offset_verification.len(), 1);
    let verification = &report.offset_verification[0];
    assert!(!verification.offset_verified);
    assert!(verification.force_used);
    assert_eq!(verification.configured_base_offset, 0);
    assert_eq!(verification.expected_base_offset, Some(1_048_576));
}

#[test]
fn manually_matching_offset_is_accepted_as_verified() {
    let directory = tempdir().unwrap();
    let map_path = directory.path().join("map.sqlite");
    let fsid = [9_u8; 16];
    let connection = create_map_with_source_blocks(&map_path, "image_a", 2_097_152, 700_000, 256, 5, 0, 8192);
    insert_file(&connection, 1000, "/hello.txt", 5, "complete");
    insert_extent(&connection, 1000, 5, 6_000_000);
    drop(connection);

    let device = directory.path().join("device.img");
    let block = build_valid_tree_block(700_000, 256, 5, 0, &fsid);
    write_fake_device(&device, 2_097_152, 8192, &block, &fsid);
    let extent_offset_in_device = 2_097_152 + SUPERBLOCK_OFFSET + 4096 + 8192 + NODESIZE as u64 + 512;
    File::options()
        .write(true)
        .open(&device)
        .unwrap()
        .write_at(b"hello", extent_offset_in_device)
        .unwrap();
    let chunks = directory.path().join("chunks.json");
    write_chunk_map(&chunks, 6_000_000, extent_offset_in_device - 2_097_152, extent_offset_in_device + 4096);

    let output = directory.path().join("recovered");
    let mut opts = offset_guard_options(&map_path, &device, &output, "image_a", 2_097_152, false);
    opts.chunk_map = chunks;
    let report = export_files(&opts).unwrap();
    assert!(report.offset_verification[0].offset_verified);
}
