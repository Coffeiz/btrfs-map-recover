// SPDX-License-Identifier: GPL-3.0-or-later

use super::filesystem::{
    create_temporary_output, ensure_output_directory, finish_temporary_output, hash_file,
    partial_output_path, prepare_final_output, rename_into_place, safe_relative_path,
    TemporaryOutput,
};
use super::options::FileExportOptions;
use super::report::write_report;
use super::selection::{MapRoot, SelectedPath};
use super::{optional_sql_u64, sql_u16, sql_u64, sql_u8, to_i64, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG};
use crate::file_export::types::*;
use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub(crate) struct MapExtent {
    pub(crate) file_offset: u64,
    pub(crate) ram_bytes: u64,
    pub(crate) compression: u8,
    pub(crate) compression_name: String,
    pub(crate) encryption: u8,
    pub(crate) other_encoding: u16,
    pub(crate) extent_type: u8,
    pub(crate) extent_type_name: String,
    pub(crate) disk_bytenr: Option<u64>,
    pub(crate) disk_num_bytes: Option<u64>,
    pub(crate) extent_offset: Option<u64>,
    pub(crate) num_bytes: Option<u64>,
    pub(crate) inline_data: Option<Vec<u8>>,
}

/// A structurally-validated extent that is ready to be physically read.
/// `report_index` doubles as the index into the owning `PreparedFile`'s
/// `extents`/`extent_reports` (each extent has exactly one report slot at
/// its own index), so the export plan can look up everything it needs from
/// just this and a file index.
pub(crate) struct PendingRead {
    pub(crate) report_index: usize,
    pub(crate) logical_length: u64,
    pub(crate) read_len: u64,
}

/// Per-file state between `prepare_file` (structural validation, in
/// file-offset order) and `finalize_file` (hashing/rename/report, after
/// every extent has been read). Everything read-related in between goes
/// through the cross-file `export_plan` instead of a per-file loop, so this
/// struct is what carries a file's mutable state across that gap.
pub(crate) struct PreparedFile {
    pub(crate) selected: SelectedPath,
    pub(crate) extents: Vec<MapExtent>,
    pub(crate) normal_output: PathBuf,
    pub(crate) temporary: Option<TemporaryOutput>,
    pub(crate) issues: Vec<ExportIssue>,
    pub(crate) extent_reports: Vec<Option<ExtentExportResult>>,
    pub(crate) readable_ranges: Vec<(u64, u64)>,
    pub(crate) readable_extents: usize,
    known_cursor: u64,
    /// `fs-map`'s own completeness label for this inode (`inode_status ==
    /// "complete"`). This still decides whether an unexplained byte gap
    /// between extents is treated as a legitimate sparse hole or as
    /// "ambiguous" (possibly a branch we never found) -- on a filesystem
    /// with the `NO_HOLES` feature (this one has it), a real hole and an
    /// undiscovered extent look byte-for-byte identical from here, so
    /// fs-map's own key-range/missing-branch analysis is the only signal
    /// that can tell them apart. What it no longer does is gate the final
    /// complete/partial decision on top of the byte-level result (see
    /// `fully_recovered` below) -- that redundant extra requirement was
    /// exactly what mislabeled ~99.98% of owner=81891's "partial" files
    /// that were, byte for byte, already fully readable.
    map_complete: bool,
    structural_failure: bool,
    pub(crate) pending: Vec<PendingRead>,
}

fn load_extents(database: &Connection, root_id: i64, inode: u64) -> Result<Vec<MapExtent>> {
    let mut statement = database.prepare(
        "SELECT file_offset, ram_bytes, compression, compression_name,
                encryption, other_encoding, extent_type, extent_type_name,
                disk_bytenr, disk_num_bytes, extent_offset, num_bytes, inline_data
         FROM extents
         WHERE root_id=?1 AND inode=?2 AND is_canonical=1
         ORDER BY file_offset, id",
    )?;
    let rows = statement
        .query_map(params![root_id, to_i64(inode, "inode")?], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, Option<i64>>(8)?,
                row.get::<_, Option<i64>>(9)?,
                row.get::<_, Option<i64>>(10)?,
                row.get::<_, Option<i64>>(11)?,
                row.get::<_, Option<Vec<u8>>>(12)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    rows.into_iter()
        .map(
            |(
                file_offset,
                ram_bytes,
                compression,
                compression_name,
                encryption,
                other_encoding,
                extent_type,
                extent_type_name,
                disk_bytenr,
                disk_num_bytes,
                extent_offset,
                num_bytes,
                inline_data,
            )| {
                Ok(MapExtent {
                    file_offset: sql_u64(file_offset, "extent file offset")?,
                    ram_bytes: sql_u64(ram_bytes, "extent ram bytes")?,
                    compression: sql_u8(compression, "extent compression")?,
                    compression_name,
                    encryption: sql_u8(encryption, "extent encryption")?,
                    other_encoding: sql_u16(other_encoding, "extent other encoding")?,
                    extent_type: sql_u8(extent_type, "extent type")?,
                    extent_type_name,
                    disk_bytenr: optional_sql_u64(disk_bytenr, "disk bytenr")?,
                    disk_num_bytes: optional_sql_u64(disk_num_bytes, "disk num bytes")?,
                    extent_offset: optional_sql_u64(extent_offset, "extent offset")?,
                    num_bytes: optional_sql_u64(num_bytes, "num bytes")?,
                    inline_data,
                })
            },
        )
        .collect()
}

fn extent_logical_length(extent: &MapExtent) -> Result<u64> {
    match extent.extent_type {
        0 => Ok(extent.ram_bytes),
        1 | 2 => extent
            .num_bytes
            .with_context(|| format!("{} extent has no num_bytes", extent.extent_type_name)),
        other => bail!("unknown extent type {other}"),
    }
}

fn failed_extent_report(
    extent: &MapExtent,
    logical_length: u64,
    status: ExtentExportStatus,
    message: String,
) -> ExtentExportResult {
    ExtentExportResult {
        file_offset: extent.file_offset,
        logical_length,
        extent_type: extent.extent_type_name.clone(),
        compression: extent.compression_name.clone(),
        disk_bytenr: extent.disk_bytenr,
        status,
        bytes_written: 0,
        selected_segments: Vec::new(),
        candidate_attempts: Vec::new(),
        issue: Some(message),
    }
}

fn prepare_file(
    database: &Connection,
    root: &MapRoot,
    selected: &SelectedPath,
    options: &FileExportOptions,
    io_stats: &mut IoScheduleStats,
) -> Result<PreparedFile> {
    let extents = load_extents(database, root.id, selected.inode)?;
    let relative = safe_relative_path(&selected.path)?;
    let normal_output = options.output_root.join(&relative);
    let mut issues = Vec::new();
    let readable_extents = 0_usize;
    let readable_ranges = Vec::<(u64, u64)>::new();
    let mut known_cursor = 0_u64;
    let map_complete = selected.inode_status == "complete";
    let mut structural_failure = false;

    let temporary = if options.dry_run {
        None
    } else {
        ensure_output_directory(
            &options.output_root,
            relative.parent().unwrap_or_else(|| Path::new("")),
        )?;
        Some(create_temporary_output(&normal_output, selected.size, options.force)?)
    };

    // Pass 1: structural validation, strictly in file-offset order. Overlap
    // and gap detection are inherently sequential over the file's logical
    // byte range, so this order must not change. Extents that pass are
    // deferred (not read yet) into `pending`; every slot in `extent_reports`
    // is filled either here (rejected) or in pass 2 (read).
    let mut extent_reports: Vec<Option<ExtentExportResult>> = vec![None; extents.len()];
    let mut pending: Vec<PendingRead> = Vec::new();

    for (index, extent) in extents.iter().enumerate() {
        io_stats.extent_count += 1;
        let logical_length = extent_logical_length(extent)?;
        if logical_length == 0 {
            extent_reports[index] = Some(ExtentExportResult {
                file_offset: extent.file_offset,
                logical_length: 0,
                extent_type: extent.extent_type_name.clone(),
                compression: extent.compression_name.clone(),
                disk_bytenr: extent.disk_bytenr,
                status: if options.dry_run {
                    ExtentExportStatus::DryRun
                } else {
                    ExtentExportStatus::Readable
                },
                bytes_written: 0,
                selected_segments: Vec::new(),
                candidate_attempts: Vec::new(),
                issue: None,
            });
            continue;
        }
        // The on-disk extent length is allocated in sector-aligned units, so a
        // file's last extent routinely extends a few bytes to a few KiB past
        // inode.size -- that is normal Btrfs tail padding, not corruption.
        // Only a genuinely out-of-bounds *start* (or an unrepresentable
        // offset+length sum) is treated as a structural error; a trailing
        // overshoot is silently clamped to the inode's real size instead.
        if extent.file_offset > selected.size {
            structural_failure = true;
            let message = format!(
                "extent start {} is beyond inode size {}",
                extent.file_offset, selected.size
            );
            issues.push(
                ExportIssue::new("extent_out_of_inode", &message)
                    .at_range(extent.file_offset, logical_length),
            );
            extent_reports[index] = Some(failed_extent_report(
                extent,
                logical_length,
                ExtentExportStatus::Invalid,
                message,
            ));
            continue;
        }
        let read_len = match extent.file_offset.checked_add(logical_length) {
            Some(end) if end <= selected.size => logical_length,
            Some(_) | None => selected.size - extent.file_offset,
        };
        let end = extent.file_offset + read_len;
        if extent.file_offset < known_cursor {
            structural_failure = true;
            let message = format!(
                "extent at {} overlaps previous canonical extent ending at {}",
                extent.file_offset, known_cursor
            );
            issues.push(
                ExportIssue::new("extent_overlap", &message)
                    .at_range(extent.file_offset, logical_length),
            );
            extent_reports[index] = Some(failed_extent_report(
                extent,
                logical_length,
                ExtentExportStatus::Invalid,
                message,
            ));
            continue;
        }
        if extent.file_offset > known_cursor && !map_complete {
            issues.push(
                ExportIssue::new(
                    "ambiguous_gap",
                    "gap between known extents may be sparse data or missing metadata",
                )
                .at_range(known_cursor, extent.file_offset - known_cursor),
            );
        }
        known_cursor = end;

        io_stats.original_read_operations += 1;
        pending.push(PendingRead {
            report_index: index,
            logical_length,
            read_len,
        });
    }

    Ok(PreparedFile {
        selected: selected.clone(),
        extents,
        normal_output,
        temporary,
        issues,
        extent_reports,
        readable_ranges,
        readable_extents,
        known_cursor,
        map_complete,
        structural_failure,
        pending,
    })
}

/// Whether at least one of this file's extents has a candidate read whose
/// `content_sha256` was actually computed. Purely a presence check over
/// what `materialize_extent`/`read_mapped_segment` already produced --
/// never influences which candidate was selected, never triggers a hash
/// computation itself, and is not a Btrfs checksum-tree verification (see
/// `ContentHashStatus` doc comment).
fn content_hash_status_for(extents: &[ExtentExportResult]) -> ContentHashStatus {
    let mut computed = false;
    let mut skipped_by_policy = false;
    for extent in extents {
        for attempt in &extent.candidate_attempts {
            if attempt.content_sha256.is_some() {
                computed = true;
            } else if attempt.readable {
                // A candidate that was successfully read (pread
                // succeeded) but has no content_sha256 can only mean
                // `content_hash_policy` chose to skip it -- under Full,
                // every readable candidate always gets a digest.
                skipped_by_policy = true;
            }
        }
    }
    if computed {
        ContentHashStatus::Computed
    } else if skipped_by_policy {
        ContentHashStatus::SkippedByPolicy
    } else {
        ContentHashStatus::Unavailable
    }
}

fn dry_run_is_complete(file: &ExportedFile) -> bool {
    file.coverage >= 1.0
        && (file.inode_status == "complete" || file.size == 0)
        && file.extents.iter().all(|extent| {
            matches!(
                extent.status,
                ExtentExportStatus::Readable
                    | ExtentExportStatus::Sparse
                    | ExtentExportStatus::Prealloc
                    | ExtentExportStatus::Inline
                    | ExtentExportStatus::DryRun
            )
        })
}

fn union_length(ranges: &[(u64, u64)]) -> u64 {
    let mut ranges = ranges
        .iter()
        .copied()
        .filter(|(start, end)| end > start)
        .collect::<Vec<_>>();
    ranges.sort_unstable();
    let mut total = 0_u64;
    let mut current: Option<(u64, u64)> = None;
    for (start, end) in ranges {
        match current {
            None => current = Some((start, end)),
            Some((current_start, current_end)) if start <= current_end => {
                current = Some((current_start, current_end.max(end)));
            }
            Some((current_start, current_end)) => {
                total = total.saturating_add(current_end - current_start);
                current = Some((start, end));
            }
        }
    }
    if let Some((start, end)) = current {
        total = total.saturating_add(end - start);
    }
    total
}

fn finalize_file(file: PreparedFile, options: &FileExportOptions) -> Result<ExportedFile> {
    let PreparedFile {
        selected,
        extents,
        normal_output,
        mut temporary,
        mut issues,
        extent_reports,
        readable_ranges,
        readable_extents,
        known_cursor,
        map_complete,
        structural_failure,
        pending: _,
    } = file;

    let extent_reports: Vec<ExtentExportResult> = extent_reports
        .into_iter()
        .map(|slot| slot.expect("every extent index is filled by pass 1 or the export plan"))
        .collect();

    if known_cursor < selected.size && !map_complete {
        issues.push(
            ExportIssue::new(
                "ambiguous_tail",
                "tail after the last known extent may be sparse data or missing metadata",
            )
            .at_range(known_cursor, selected.size - known_cursor),
        );
    }

    // When fs-map vouches this inode's key range has no missing branches
    // (`map_complete`), a gap between extents can only be a legitimate
    // sparse hole (this filesystem has the `NO_HOLES` feature, so a real
    // hole and an undiscovered extent are byte-for-byte indistinguishable
    // here -- fs-map's own tree-level analysis is the only thing that can
    // tell them apart) and every byte not covered by a *known-bad* extent
    // counts as readable. When it doesn't vouch for that, only positive
    // evidence counts: bytes actually covered by a successfully-read
    // extent. Either way, this is unchanged from before -- what changed is
    // only the final decision below, which no longer additionally requires
    // `map_complete` on top of a byte-exact result.
    let readable_bytes = if map_complete && !structural_failure {
        let failed_ranges = extent_reports
            .iter()
            .filter(|extent| {
                !matches!(
                    extent.status,
                    ExtentExportStatus::Readable
                        | ExtentExportStatus::Sparse
                        | ExtentExportStatus::Prealloc
                        | ExtentExportStatus::Inline
                        | ExtentExportStatus::DryRun
                )
            })
            .map(|extent| {
                (
                    extent.file_offset,
                    extent.file_offset.saturating_add(extent.logical_length),
                )
            })
            .collect::<Vec<_>>();
        selected
            .size
            .saturating_sub(union_length(&failed_ranges).min(selected.size))
    } else {
        union_length(&readable_ranges).min(selected.size)
    };

    // Informational only (rounds for display) -- never used to decide
    // completeness.
    let coverage = if selected.size == 0 {
        1.0
    } else {
        readable_bytes as f64 / selected.size as f64
    };

    let all_extents_ok = extent_reports.iter().all(|extent| {
        matches!(
            extent.status,
            ExtentExportStatus::Readable
                | ExtentExportStatus::Sparse
                | ExtentExportStatus::Prealloc
                | ExtentExportStatus::Inline
                | ExtentExportStatus::DryRun
        )
    });
    // Exact-integer equality -- not `coverage >= 1.0` -- so this can never
    // be fooled by floating-point rounding. Deliberately does *not* also
    // require `map_complete`: that redundant extra requirement is what
    // mislabeled ~99.98% of owner=81891's "partial" files that were, byte
    // for byte, already fully readable. fs-map's `inode_status` is kept
    // only as informational metadata on `ExportedFile.inode_status`; it no
    // longer decides the exported filename/suffix.
    let fully_recovered =
        !structural_failure && all_extents_ok && readable_bytes == selected.size;

    if options.dry_run {
        return Ok(ExportedFile {
            path: selected.path.clone(),
            inode: selected.inode,
            inode_status: selected.inode_status.clone(),
            mode: selected.mode,
            size: selected.size,
            output: Some(normal_output.display().to_string()),
            status: ExportStatus::DryRun,
            extent_count: extents.len(),
            readable_extents,
            readable_bytes,
            coverage,
            output_sha256: None,
            btrfs_data_checksum: DataChecksumStatus::NotChecked,
            content_hash_status: content_hash_status_for(&extent_reports),
            extents: extent_reports,
            issues,
            catalog: selected.catalog.clone(),
        });
    }

    let temporary_output = temporary.take().expect("temporary output exists");
    if !fully_recovered && !options.allow_partial {
        return Ok(ExportedFile {
            path: selected.path.clone(),
            inode: selected.inode,
            inode_status: selected.inode_status.clone(),
            mode: selected.mode,
            size: selected.size,
            output: None,
            status: ExportStatus::Failed,
            extent_count: extents.len(),
            readable_extents,
            readable_bytes,
            coverage,
            output_sha256: None,
            btrfs_data_checksum: DataChecksumStatus::NotAvailable,
            content_hash_status: content_hash_status_for(&extent_reports),
            extents: extent_reports,
            issues,
            catalog: selected.catalog.clone(),
        });
    }

    let mode = selected.mode & 0o7777;
    finish_temporary_output(&temporary_output.path, mode)?;

    let final_output = if fully_recovered {
        normal_output
    } else {
        partial_output_path(&normal_output)
    };
    prepare_final_output(&final_output, options.force)?;
    rename_into_place(&temporary_output.path, &final_output)?;
    let output_sha256 = if options.no_hash {
        None
    } else {
        Some(hash_file(&final_output)?)
    };

    Ok(ExportedFile {
        path: selected.path.clone(),
        inode: selected.inode,
        inode_status: selected.inode_status.clone(),
        mode: selected.mode,
        size: selected.size,
        output: Some(final_output.display().to_string()),
        status: if fully_recovered {
            ExportStatus::Complete
        } else {
            ExportStatus::Partial
        },
        extent_count: extents.len(),
        readable_extents,
        readable_bytes,
        coverage,
        output_sha256,
        btrfs_data_checksum: DataChecksumStatus::NotAvailable,
        content_hash_status: content_hash_status_for(&extent_reports),
        extents: extent_reports,
        issues,
        catalog: selected.catalog.clone(),
    })
}

/// Phase 1 of `export_files`: handle directories/unsupported entries
/// immediately, and structurally validate every regular file (in
/// file-offset order), deferring their actual reads into the returned
/// `PreparedFile`s instead of executing them one file at a time.
pub(crate) fn run_prepare_phase(
    database: &Connection,
    root: &MapRoot,
    selected: Vec<SelectedPath>,
    options: &FileExportOptions,
    report: &mut FileExportReport,
) -> Result<Vec<PreparedFile>> {
    let mut prepared: Vec<PreparedFile> = Vec::new();
    for selected_path in selected {
        let file_type = selected_path.mode & S_IFMT;
        if file_type == S_IFDIR {
            // A malformed/unsafe path here must be handled the same
            // strict/non-strict way a regular file's failure is -- not
            // propagated unconditionally with `?`, which previously aborted
            // the entire export (regardless of --strict) the moment any one
            // directory's map path contained something like `..`.
            let prepared_directory = safe_relative_path(&selected_path.path).and_then(|relative| {
                let output = options.output_root.join(&relative);
                if !options.dry_run {
                    ensure_output_directory(&options.output_root, &relative)?;
                }
                Ok(output)
            });
            match prepared_directory {
                Ok(output) => {
                    report.summary.directories_created += 1;
                    report.files.push(ExportedFile {
                        path: selected_path.path,
                        inode: selected_path.inode,
                        inode_status: selected_path.inode_status,
                        mode: selected_path.mode,
                        size: selected_path.size,
                        output: Some(output.display().to_string()),
                        status: if options.dry_run {
                            ExportStatus::DryRun
                        } else {
                            ExportStatus::Directory
                        },
                        extent_count: 0,
                        readable_extents: 0,
                        readable_bytes: 0,
                        coverage: 1.0,
                        output_sha256: None,
                        btrfs_data_checksum: DataChecksumStatus::NotAvailable,
                        content_hash_status: ContentHashStatus::Unavailable,
                        extents: Vec::new(),
                        issues: Vec::new(),
                        catalog: selected_path.catalog.clone(),
                    });
                }
                Err(error) => {
                    report.summary.files_failed += 1;
                    report.completed = false;
                    report.files.push(ExportedFile {
                        path: selected_path.path.clone(),
                        inode: selected_path.inode,
                        inode_status: selected_path.inode_status.clone(),
                        mode: selected_path.mode,
                        size: selected_path.size,
                        output: None,
                        status: ExportStatus::Failed,
                        extent_count: 0,
                        readable_extents: 0,
                        readable_bytes: 0,
                        coverage: 0.0,
                        output_sha256: None,
                        btrfs_data_checksum: DataChecksumStatus::NotAvailable,
                        content_hash_status: ContentHashStatus::Unavailable,
                        extents: Vec::new(),
                        issues: vec![ExportIssue::new("export_error", format!("{error:#}"))],
                        catalog: selected_path.catalog.clone(),
                    });
                    if options.strict {
                        write_report(&options.report_output, report, options.force)?;
                        return Err(error);
                    }
                }
            }
            continue;
        }
        if file_type != S_IFREG {
            report.summary.files_skipped += 1;
            report.files.push(ExportedFile {
                path: selected_path.path,
                inode: selected_path.inode,
                inode_status: selected_path.inode_status,
                mode: selected_path.mode,
                size: selected_path.size,
                output: None,
                status: ExportStatus::Skipped,
                extent_count: 0,
                readable_extents: 0,
                readable_bytes: 0,
                coverage: 0.0,
                output_sha256: None,
                btrfs_data_checksum: DataChecksumStatus::NotAvailable,
                content_hash_status: ContentHashStatus::Unavailable,
                extents: Vec::new(),
                issues: vec![ExportIssue::new(
                    if file_type == S_IFLNK {
                        "symlink_not_materialized"
                    } else {
                        "unsupported_inode_type"
                    },
                    "file-export v1 only materializes regular files and directories",
                )],
                catalog: selected_path.catalog.clone(),
            });
            continue;
        }

        report.summary.files_attempted += 1;
        report.summary.logical_bytes = report
            .summary
            .logical_bytes
            .saturating_add(selected_path.size);
        match prepare_file(database, root, &selected_path, options, &mut report.stats.io) {
            Ok(file) => prepared.push(file),
            Err(error) => {
                report.summary.files_failed += 1;
                report.completed = false;
                report.files.push(ExportedFile {
                    path: selected_path.path.clone(),
                    inode: selected_path.inode,
                    inode_status: selected_path.inode_status.clone(),
                    mode: selected_path.mode,
                    size: selected_path.size,
                    output: None,
                    status: ExportStatus::Failed,
                    extent_count: 0,
                    readable_extents: 0,
                    readable_bytes: 0,
                    coverage: 0.0,
                    output_sha256: None,
                    btrfs_data_checksum: DataChecksumStatus::NotAvailable,
                    content_hash_status: ContentHashStatus::Unavailable,
                    extents: Vec::new(),
                    issues: vec![ExportIssue::new("export_error", format!("{error:#}"))],
                    catalog: selected_path.catalog.clone(),
                });
                if options.strict {
                    write_report(&options.report_output, report, options.force)?;
                    return Err(error);
                }
            }
        }
    }
    Ok(prepared)
}

/// Phase 3 of `export_files`: finalize each file (hash/rename/report) now
/// that every one of its extents has been read. Strict mode is enforced
/// here, in original selection order.
pub(crate) fn run_finalize_phase(
    prepared: Vec<PreparedFile>,
    options: &FileExportOptions,
    report: &mut FileExportReport,
) -> Result<()> {
    let mut processed_files = 0_u64;
    for file in prepared {
        if options.progress && processed_files % 100 == 0 {
            eprintln!(
                "file-export: processed={} complete={} partial={} failed={}",
                processed_files,
                report.summary.files_complete,
                report.summary.files_partial,
                report.summary.files_failed
            );
        }
        processed_files += 1;
        let file_report = finalize_file(file, options);
        match file_report {
            Ok(file) => {
                report.summary.readable_bytes = report
                    .summary
                    .readable_bytes
                    .saturating_add(file.readable_bytes);
                let physically_written = file
                    .extents
                    .iter()
                    .map(|extent| extent.bytes_written)
                    .fold(0_u64, u64::saturating_add);
                report.summary.bytes_written = report
                    .summary
                    .bytes_written
                    .saturating_add(physically_written);
                report.summary.copy_mismatches += file
                    .issues
                    .iter()
                    .filter(|issue| issue.code == "copy_mismatch")
                    .count() as u64;
                match file.status {
                    ExportStatus::Complete => report.summary.files_complete += 1,
                    ExportStatus::Partial => report.summary.files_partial += 1,
                    ExportStatus::Failed => {
                        report.summary.files_failed += 1;
                        report.completed = false;
                    }
                    ExportStatus::Skipped => report.summary.files_skipped += 1,
                    ExportStatus::DryRun => {
                        if dry_run_is_complete(&file) {
                            report.summary.files_complete += 1;
                        } else if file.coverage > 0.0 && options.allow_partial {
                            report.summary.files_partial += 1;
                        } else {
                            report.summary.files_failed += 1;
                            report.completed = false;
                        }
                    }
                    ExportStatus::Directory => {}
                    ExportStatus::SourceMissing
                    | ExportStatus::SourceMismatch
                    | ExportStatus::PathConflict => {
                        // Never produced by finalize_file -- catalog-mode
                        // mismatches are seeded directly into report.files
                        // before Phase 1 and never enter this loop.
                    }
                }
                let failed = matches!(file.status, ExportStatus::Failed)
                    || (matches!(file.status, ExportStatus::DryRun)
                        && !dry_run_is_complete(&file));
                report.files.push(file);
                if failed && options.strict {
                    write_report(&options.report_output, report, options.force)?;
                    bail!("strict export stopped after a failed file");
                }
            }
            Err(error) => {
                report.summary.files_failed += 1;
                report.completed = false;
                if options.strict {
                    write_report(&options.report_output, report, options.force)?;
                    return Err(error);
                }
            }
        }
    }
    Ok(())
}
