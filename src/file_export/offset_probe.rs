// SPDX-License-Identifier: GPL-3.0-or-later

//! Base-offset misuse guard.
//!
//! `--base-offset` is an operator-supplied number with no independent
//! confirmation today: if it's wrong, every physical read still "succeeds"
//! (the device file happily returns *some* bytes at *some* offset) and
//! `file-export` has historically had no way to tell the difference between
//! "read the real extent" and "read whatever garbage happened to be at the
//! wrong offset". This module closes that gap in two layers, both of which
//! run *before* any real file content is read:
//!
//! 1. **Metadata cross-check** -- if the fs-map's own `source_blocks` table
//!    (populated by `tree-walk`/`fs-map`, which already proved these exact
//!    blocks were checksum-valid at build time) records a single,
//!    unambiguous `base_offset` for the source label the caller is using,
//!    the caller-supplied value must match it exactly, or the run is
//!    refused.
//! 2. **Live probe** -- unconditionally (regardless of whether step 1 had
//!    an answer), one already-known-good tree block is re-read at the
//!    *current* configured offset and its checksum/bytenr/owner/
//!    generation/level are re-validated, plus the primary btrfs superblock
//!    at that same offset is read and its FSID cross-checked against the
//!    probed block's FSID. A wrong offset reads unrelated bytes, and the
//!    odds of unrelated bytes independently satisfying a checksum, four
//!    exact-match structural fields, a "_BHRfS_M" magic, and a matching
//!    128-bit FSID are astronomically low.
//!
//! Either layer failing refuses the run outright; `--force-base-offset` is
//! the only way to override, and doing so always marks the affected source
//! `offset_verified: false` in the report -- never silently downgraded to
//! a warning.

use crate::block_read::checksum::ChecksumChoice;
use crate::block_read::reader::{execute_with_block, ExpectedHeader, ReadRequest};
use crate::block_read::source::SourceSpec;
use crate::file_export::source::DataSourceSpec;
use crate::file_export::types::OffsetVerification;
use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::os::unix::fs::FileExt;

const SUPERBLOCK_OFFSET: u64 = 65_536;
const SUPERBLOCK_SIZE: usize = 4096;
const SUPERBLOCK_MAGIC_OFFSET: usize = 0x40;
const SUPERBLOCK_MAGIC: &[u8; 8] = b"_BHRfS_M";
const SUPERBLOCK_FSID_OFFSET: usize = 0x20;
const SUPERBLOCK_FSID_LEN: usize = 16;

struct TrustedProbeBlock {
    leaf_bytenr: u64,
    owner: u64,
    generation: u64,
    level: u8,
    lv_offset: u64,
}

/// Runs the full base-offset guard for every configured data source.
/// Returns one `OffsetVerification` per (devid, label) pair. Bails (before
/// any caller-visible file selection/read happens) the moment a source
/// fails verification and `force` was not requested.
pub fn verify_offsets(
    database: &Connection,
    sources: &HashMap<u64, Vec<DataSourceSpec>>,
    nodesize: usize,
    force: bool,
) -> Result<Vec<OffsetVerification>> {
    let mut results = Vec::new();
    let mut specs: Vec<&DataSourceSpec> = sources.values().flatten().collect();
    specs.sort_by(|a, b| (a.devid, &a.label).cmp(&(b.devid, &b.label)));

    for spec in specs {
        let expected = expected_base_offset_for_label(database, &spec.label)?;
        let offset_source = if expected.is_some() {
            "fs_map_source_blocks"
        } else {
            "unavailable"
        }
        .to_string();

        if let Some(expected_value) = expected {
            if expected_value != spec.base_offset && !force {
                bail!(
                    "--base-offset for source `{label}` is {configured}, but the filesystem map's own trusted source_blocks records {expected} for this source; refusing to read (pass --force-base-offset to override, at your own risk, if you are certain {configured} is correct)",
                    label = spec.label,
                    configured = spec.base_offset,
                    expected = expected_value,
                );
            }
        }

        let probe_block = find_trusted_probe_block(database, &spec.label)?;
        let (probe_passed, probe_bytenr, probe_result) = match &probe_block {
            None => (
                false,
                None,
                "skipped: no trusted (checksum-valid, structurally-valid) source_blocks row exists for this source in the filesystem map".to_string(),
            ),
            Some(block) => run_probe(spec, block, nodesize),
        };

        if !probe_passed && !force {
            bail!(
                "base-offset live probe failed for source `{label}` (configured base-offset {offset}): {reason}; refusing to read any file content (pass --force-base-offset to override, at your own risk, if you are certain this offset is correct)",
                label = spec.label,
                offset = spec.base_offset,
                reason = probe_result,
            );
        }

        let offset_matches_metadata = expected.map_or(true, |value| value == spec.base_offset);
        let offset_verified = probe_passed && offset_matches_metadata;
        let force_used = !offset_verified;

        results.push(OffsetVerification {
            source_label: spec.label.clone(),
            devid: spec.devid,
            configured_base_offset: spec.base_offset,
            expected_base_offset: expected,
            offset_source,
            offset_verified,
            probe_block_bytenr: probe_bytenr,
            probe_result,
            force_used,
        });
    }

    Ok(results)
}

fn source_blocks_table_exists(database: &Connection) -> Result<bool> {
    let exists: Option<String> = database
        .query_row(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='source_blocks'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    Ok(exists.is_some())
}

fn expected_base_offset_for_label(database: &Connection, label: &str) -> Result<Option<u64>> {
    if !source_blocks_table_exists(database)? {
        return Ok(None);
    }
    let mut statement = database.prepare(
        "SELECT DISTINCT base_offset FROM source_blocks
         WHERE source = ?1 AND checksum_valid = 1 AND structural_valid = 1 AND trusted = 1",
    )?;
    let values: Vec<i64> = statement
        .query_map(params![label], |row| row.get::<_, i64>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if values.len() == 1 {
        Ok(Some(values[0] as u64))
    } else {
        Ok(None)
    }
}

fn find_trusted_probe_block(database: &Connection, label: &str) -> Result<Option<TrustedProbeBlock>> {
    if !source_blocks_table_exists(database)? {
        return Ok(None);
    }
    database
        .query_row(
            "SELECT leaf_bytenr, owner, generation, level, lv_offset FROM source_blocks
             WHERE source = ?1 AND checksum_valid = 1 AND structural_valid = 1 AND trusted = 1
             ORDER BY id LIMIT 1",
            params![label],
            |row| {
                Ok(TrustedProbeBlock {
                    leaf_bytenr: row.get::<_, i64>(0)? as u64,
                    owner: row.get::<_, i64>(1)? as u64,
                    generation: row.get::<_, i64>(2)? as u64,
                    level: row.get::<_, i64>(3)? as u8,
                    lv_offset: row.get::<_, i64>(4)? as u64,
                })
            },
        )
        .optional()
        .context("querying source_blocks for a trusted probe block")
}

fn run_probe(
    spec: &DataSourceSpec,
    block: &TrustedProbeBlock,
    nodesize: usize,
) -> (bool, Option<u64>, String) {
    let mut sources = HashMap::new();
    sources.insert(
        spec.label.clone(),
        SourceSpec {
            name: spec.label.clone(),
            path: spec.path.clone(),
            base_offset: spec.base_offset,
        },
    );

    let request = ReadRequest {
        database: None,
        bytenr: None,
        source: Some(spec.label.clone()),
        lv_offset: Some(block.lv_offset),
        expected_bytenr: Some(block.leaf_bytenr),
        expected_owner: Some(block.owner),
        expected_generation: Some(block.generation),
        expected_level: Some(block.level),
        nodesize,
        checksum: ChecksumChoice::Auto,
        sources,
        output: None,
        force: false,
        all_candidates: false,
    };

    let result = match execute_with_block(request) {
        Ok(result) => result,
        Err(error) => return (false, Some(block.leaf_bytenr), format!("probe read error: {error:#}")),
    };

    let Some(selected_index) = result.report.selected_attempt else {
        let reason = result
            .report
            .attempts
            .first()
            .and_then(|attempt| attempt.error.clone())
            .unwrap_or_else(|| {
                "checksum/bytenr/owner/generation/level did not all validate against the known-good record".to_string()
            });
        return (false, Some(block.leaf_bytenr), format!("tree block re-validation failed: {reason}"));
    };
    let attempt = &result.report.attempts[selected_index];
    let Some(header) = &attempt.header else {
        return (
            false,
            Some(block.leaf_bytenr),
            "tree block re-validation reported valid but no header was parsed (internal inconsistency)".to_string(),
        );
    };

    match read_superblock_fsid(spec) {
        Ok(Some(superblock_fsid)) => {
            if superblock_fsid.eq_ignore_ascii_case(&header.fsid) {
                (true, Some(block.leaf_bytenr), "passed".to_string())
            } else {
                (
                    false,
                    Some(block.leaf_bytenr),
                    format!(
                        "fsid mismatch: primary superblock at configured offset has fsid {superblock_fsid}, but the re-validated tree block has fsid {}",
                        header.fsid
                    ),
                )
            }
        }
        Ok(None) => (
            false,
            Some(block.leaf_bytenr),
            "primary superblock magic (\"_BHRfS_M\") was not found at the configured base-offset -- this offset does not point at a btrfs filesystem".to_string(),
        ),
        Err(error) => (
            false,
            Some(block.leaf_bytenr),
            format!("failed to read primary superblock at configured offset: {error:#}"),
        ),
    }
}

/// Reads the primary btrfs superblock (fixed 64KiB into the volume) at the
/// caller's configured base-offset and returns its FSID as lowercase hex,
/// or `Ok(None)` if the magic bytes don't match (a strong, independent
/// signal that the offset is wrong -- distinct from a tree-block-level
/// checksum failure).
fn read_superblock_fsid(spec: &DataSourceSpec) -> Result<Option<String>> {
    let file = OpenOptions::new()
        .read(true)
        .open(&spec.path)
        .with_context(|| format!("failed to open {} read-only", spec.path.display()))?;
    let offset = spec
        .base_offset
        .checked_add(SUPERBLOCK_OFFSET)
        .context("base offset + superblock offset overflowed u64")?;
    let mut buffer = vec![0_u8; SUPERBLOCK_SIZE];
    file.read_exact_at(&mut buffer, offset)
        .with_context(|| format!("failed to read superblock at offset {offset}"))?;
    if &buffer[SUPERBLOCK_MAGIC_OFFSET..SUPERBLOCK_MAGIC_OFFSET + 8] != SUPERBLOCK_MAGIC {
        return Ok(None);
    }
    let fsid = &buffer[SUPERBLOCK_FSID_OFFSET..SUPERBLOCK_FSID_OFFSET + SUPERBLOCK_FSID_LEN];
    Ok(Some(hex_lower(fsid)))
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection as TestConnection;
    use tempfile::tempdir;

    fn make_fs_map_with_source_blocks(path: &std::path::Path, label: &str, base_offset: i64, trusted: i64) {
        let conn = TestConnection::open(path).unwrap();
        conn.execute_batch(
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
        conn.execute(
            "INSERT INTO source_blocks (leaf_bytenr, owner, generation, level, source, lv_offset, base_offset, checksum_valid, structural_valid, trusted)
             VALUES (12345, 256, 10, 0, ?1, 4096, ?2, 1, 1, ?3)",
            params![label, base_offset, trusted],
        )
        .unwrap();
    }

    #[test]
    fn expected_offset_is_read_from_a_single_trusted_source_blocks_value() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("map.sqlite");
        make_fs_map_with_source_blocks(&db_path, "image_a", 1_048_576, 1);
        let db = TestConnection::open(&db_path).unwrap();
        let expected = expected_base_offset_for_label(&db, "image_a").unwrap();
        assert_eq!(expected, Some(1_048_576));
    }

    #[test]
    fn expected_offset_is_none_when_no_trusted_row_exists() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("map.sqlite");
        make_fs_map_with_source_blocks(&db_path, "image_a", 1_048_576, 0); // not trusted
        let db = TestConnection::open(&db_path).unwrap();
        let expected = expected_base_offset_for_label(&db, "image_a").unwrap();
        assert_eq!(expected, None);
    }

    #[test]
    fn mismatched_offset_without_force_is_rejected_before_any_probe_read() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("map.sqlite");
        make_fs_map_with_source_blocks(&db_path, "image_a", 1_048_576, 1);
        let db = TestConnection::open(&db_path).unwrap();

        // Deliberately no backing device file at all -- if the code tried
        // to run the live probe before the metadata check, opening this
        // nonexistent path would produce a different (probe-read) error
        // message instead of the metadata-mismatch one.
        let mut sources = HashMap::new();
        sources.insert(
            1_u64,
            vec![DataSourceSpec {
                devid: 1,
                label: "image_a".to_string(),
                path: dir.path().join("does-not-exist.img"),
                base_offset: 0,
            }],
        );
        let error = verify_offsets(&db, &sources, 16_384, false).unwrap_err();
        assert!(
            format!("{error:#}").contains("source_blocks records 1048576"),
            "expected a metadata-mismatch error, got: {error:#}"
        );
    }

    #[test]
    fn no_metadata_available_and_no_probe_data_is_rejected_without_force() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("map.sqlite");
        let conn = TestConnection::open(&db_path).unwrap();
        conn.execute_batch(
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
        let mut sources = HashMap::new();
        sources.insert(
            1_u64,
            vec![DataSourceSpec {
                devid: 1,
                label: "image_a".to_string(),
                path: dir.path().join("does-not-exist.img"),
                base_offset: 0,
            }],
        );
        let error = verify_offsets(&conn, &sources, 16_384, false).unwrap_err();
        assert!(
            format!("{error:#}").contains("no trusted"),
            "expected a probe-unavailable error, got: {error:#}"
        );
    }

    #[test]
    fn no_metadata_available_but_force_allows_continuing_marked_unverified() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("map.sqlite");
        let conn = TestConnection::open(&db_path).unwrap();
        conn.execute_batch(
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
        let mut sources = HashMap::new();
        sources.insert(
            1_u64,
            vec![DataSourceSpec {
                devid: 1,
                label: "image_a".to_string(),
                path: dir.path().join("does-not-exist.img"),
                base_offset: 0,
            }],
        );
        let results = verify_offsets(&conn, &sources, 16_384, true).unwrap();
        assert_eq!(results.len(), 1);
        assert!(!results[0].offset_verified);
        assert!(results[0].force_used);
        assert_eq!(results[0].expected_base_offset, None);
        assert_eq!(results[0].offset_source, "unavailable");
    }

    #[test]
    fn wrong_offset_fails_probe_before_any_file_read_and_is_reported() {
        // A block-read/checksum-level integration test belongs in
        // tests/file_export.rs where a full ReadRequest environment is
        // easy to build; here we only check that pointing at a location
        // with no valid superblock magic is rejected by the FSID/magic
        // layer specifically, independent of the checksum layer.
        let dir = tempdir().unwrap();
        let device_path = dir.path().join("device.img");
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .open(&device_path)
            .unwrap();
        file.set_len(SUPERBLOCK_OFFSET + SUPERBLOCK_SIZE as u64 + 4096)
            .unwrap();
        // Deliberately no magic bytes written -- default zero-filled file.

        let spec = DataSourceSpec {
            devid: 1,
            label: "image_a".to_string(),
            path: device_path,
            base_offset: 0,
        };
        let result = read_superblock_fsid(&spec).unwrap();
        assert_eq!(result, None, "zero-filled device must not appear to have a valid superblock");
    }
}
