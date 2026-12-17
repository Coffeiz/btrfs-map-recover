// SPDX-License-Identifier: GPL-3.0-or-later

use btrfs_map_recover::db::Database;
use btrfs_map_recover::scan_index::importer::{import_logs, ImportOptions};
use std::path::PathBuf;
use tempfile::tempdir;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

/// Regression test for a real bug found running the sda exhaustive scan
/// against production data: a handful of scanner records have an `owner`
/// value near `u64::MAX` (a scanner bit-flip artifact, e.g.
/// `owner=18446744073709551610`) that doesn't fit in SQLite's signed 64-bit
/// INTEGER. The original `insert_batch` used a bare `?` on the conversion,
/// which aborted the *entire* import (and the whole batch's transaction)
/// the instant one such record was reached -- a single malformed record
/// must never abort the whole import, exactly like a line the text parser
/// itself can't understand.
#[test]
fn malformed_owner_value_is_rejected_not_fatal_to_the_whole_import() {
    let directory = tempdir().unwrap();
    let database_path = directory.path().join("recovery.db");
    let log_path = fixture("malformed_owner_scan.log");
    let options = ImportOptions {
        strict: false,
        batch_size: 10,
        quiet_errors: true,
    };

    let summary = import_logs(&database_path, std::slice::from_ref(&log_path), &options).unwrap();
    assert_eq!(summary.inserted, 2, "the two well-formed records must still import");
    assert_eq!(summary.failed, 1, "the out-of-range owner record must be counted as failed, not silently dropped");
    assert!(
        summary.issues.iter().any(|i| i.reason.contains("owner") && i.reason.contains("exceeds")),
        "the rejection reason must be recorded: {:?}",
        summary.issues
    );

    let database = Database::open_read_only(&database_path).unwrap();
    assert_eq!(database.find_bytenr(100).unwrap().len(), 1);
    assert_eq!(database.find_bytenr(300).unwrap().len(), 1);
    assert_eq!(database.find_bytenr(200).unwrap().len(), 0, "the malformed record must not have been inserted");
}

#[test]
fn imports_queries_and_deduplicates_records() {
    let directory = tempdir().unwrap();
    let database_path = directory.path().join("recovery.db");
    let log_path = fixture("sample_scan.log");
    let options = ImportOptions {
        strict: false,
        batch_size: 2,
        quiet_errors: true,
    };

    let first = import_logs(&database_path, std::slice::from_ref(&log_path), &options).unwrap();
    assert_eq!(first.inserted, 4);
    assert_eq!(first.duplicates, 0);
    assert_eq!(first.failed, 0);

    let second = import_logs(&database_path, &[log_path], &options).unwrap();
    assert_eq!(second.inserted, 0);
    assert_eq!(second.duplicates, 4);

    let database = Database::open_read_only(&database_path).unwrap();
    let rows = database.find_bytenr(100).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].physical_offset, 100);
    assert_eq!(rows[1].physical_offset, 1_073_741_924);

    let roots = database.roots(256, Some(2), None, 100).unwrap();
    assert_eq!(roots.len(), 2);
    assert!(roots.iter().all(|row| row.level == 2));

    let stats = database.stats(None).unwrap();
    assert_eq!(stats.total_records, 4);
    assert_eq!(stats.unique_bytenr, 3);
    assert_eq!(stats.bytenr_with_multiple_physical_candidates, 1);
    assert_eq!(stats.maximum_physical_candidates_per_bytenr, 2);
}

#[test]
fn non_strict_mode_skips_bad_lines_and_continues() {
    let directory = tempdir().unwrap();
    let database_path = directory.path().join("recovery.db");
    let options = ImportOptions {
        strict: false,
        batch_size: 100,
        quiet_errors: true,
    };

    let result = import_logs(
        &database_path,
        &[fixture("malformed_scan.log")],
        &options,
    )
    .unwrap();
    assert_eq!(result.inserted, 2);
    assert_eq!(result.failed, 3);
    assert_eq!(result.blank, 1);
}

#[test]
fn strict_mode_stops_at_first_bad_line() {
    let directory = tempdir().unwrap();
    let database_path = directory.path().join("recovery.db");
    let options = ImportOptions {
        strict: true,
        batch_size: 100,
        quiet_errors: true,
    };

    let result = import_logs(
        &database_path,
        &[fixture("malformed_scan.log")],
        &options,
    );
    assert!(result.is_err());
}

#[test]
fn roots_are_sorted_by_level_generation_and_bytenr() {
    let directory = tempdir().unwrap();
    let database_path = directory.path().join("recovery.db");
    let log_path = directory.path().join("roots.log");
    std::fs::write(
        &log_path,
        concat!(
            "PRI|sda|lv=1|bytenr=500|owner=256|gen=10|level=1|n=1|key=0\n",
            "PRI|sda|lv=2|bytenr=400|owner=256|gen=11|level=2|n=1|key=0\n",
            "PRI|sda|lv=3|bytenr=300|owner=256|gen=11|level=2|n=1|key=0\n",
            "PRI|sda|lv=4|bytenr=600|owner=256|gen=9|level=2|n=1|key=0\n",
            "PRI|sda|lv=5|bytenr=700|owner=256|gen=99|level=0|n=1|key=0\n"
        ),
    )
    .unwrap();

    import_logs(
        &database_path,
        &[log_path],
        &ImportOptions {
            strict: true,
            batch_size: 10,
            quiet_errors: true,
        },
    )
    .unwrap();

    let database = Database::open_read_only(&database_path).unwrap();
    let roots = database.roots(256, None, None, 100).unwrap();
    let order: Vec<(u8, u64, u64)> = roots
        .iter()
        .map(|row| (row.level, row.generation, row.bytenr))
        .collect();
    assert_eq!(
        order,
        vec![(2, 11, 300), (2, 11, 400), (2, 9, 600), (1, 10, 500)]
    );
}

#[test]
fn data_reloc_owner_round_trips_without_relaxing_other_integer_checks() {
    let work = tempdir().unwrap();
    let log = work.path().join("scan.log");
    let db = work.path().join("index.db");
    let owner = (-9i64) as u64;
    std::fs::write(&log, format!("PRI|image|lv=38912000|bytenr=30523392|owner={owner}|gen=5|level=0|n=2|key=1\n")).unwrap();
    let opts = ImportOptions { strict: true, batch_size: 10, quiet_errors: true };
    assert_eq!(import_logs(&db, &[log], &opts).unwrap().inserted, 1);
    let db = Database::open_read_only(&db).unwrap();
    assert_eq!(db.find_bytenr(30523392).unwrap()[0].owner, owner);
    assert_eq!(db.stats(Some(owner)).unwrap().by_owner[0].key, owner.to_string());
}
