// SPDX-License-Identifier: GPL-3.0-or-later

pub mod chunk_map;
pub mod duplicates;
mod executor;
pub mod export_plan;
mod file_state;
mod filesystem;
pub mod io_profile;
mod materialize;
pub mod offset_probe;
mod options;
mod report;
mod selection;
pub mod source;
mod timing;
pub mod types;

pub use options::FileExportOptions;
pub use types::*;

use crate::file_export::chunk_map::ChunkMap;
use crate::file_export::offset_probe::verify_offsets;
use anyhow::{bail, Context, Result};
use rusqlite::{Connection, OpenFlags};
use std::path::Path;
use std::time::Instant;

const S_IFMT: u32 = 0o170000;
const S_IFREG: u32 = 0o100000;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;

fn to_i64(value: u64, name: &str) -> Result<i64> {
    i64::try_from(value).with_context(|| format!("{name} exceeds SQLite signed integer range"))
}

fn sql_u64(value: i64, name: &str) -> Result<u64> {
    u64::try_from(value).with_context(|| format!("{name} is negative"))
}

fn optional_sql_u64(value: Option<i64>, name: &str) -> Result<Option<u64>> {
    value.map(|value| sql_u64(value, name)).transpose()
}

fn sql_u32(value: i64, name: &str) -> Result<u32> {
    u32::try_from(value).with_context(|| format!("{name} is outside u32 range"))
}

fn sql_u16(value: i64, name: &str) -> Result<u16> {
    u16::try_from(value).with_context(|| format!("{name} is outside u16 range"))
}

fn sql_u8(value: i64, name: &str) -> Result<u8> {
    u8::try_from(value).with_context(|| format!("{name} is outside u8 range"))
}

pub fn export_files(options: &FileExportOptions) -> Result<FileExportReport> {
    timing::phase_reset();
    options::validate_options(options)?;
    let chunk_map = ChunkMap::load(&options.chunk_map)?;
    let database = Connection::open_with_flags(
        &options.map_database,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .with_context(|| {
        format!(
            "failed to open filesystem map read-only {}",
            options.map_database.display()
        )
    })?;
    let root = options::load_root(&database)?;

    // Base-offset misuse guard: runs before any file-selection or
    // real-content read, including in --dry-run mode (a wrong offset
    // otherwise produces structurally-successful-looking dry-run reads --
    // see offset_probe module docs).
    let offset_verification = verify_offsets(
        &database,
        &options.sources,
        options.nodesize,
        options.force_base_offset,
    )?;

    let (mut selected, precomputed) = if let Some(selection_path) = &options.selection {
        selection::select_from_catalog(&database, &root, selection_path, options)?
    } else {
        (
            selection::select_paths(&database, &root, options)?,
            Vec::new(),
        )
    };
    selection::ensure_unique_selected_paths(&selected)?;
    if let Some(maximum) = options.max_files {
        if maximum == 0 {
            bail!("--max-files must be greater than zero");
        }
        selected.truncate(maximum);
    }
    if selected.is_empty() && precomputed.is_empty() {
        bail!("the requested path/inode/selection selected no exportable map entries");
    }

    // Selection has already been checked against one fs-map root.
    let mut aliases = Vec::new();
    if options.alias_policy == "hardlink" && !options.dry_run {
        let mut seen = std::collections::HashSet::new();
        selected.retain(|item| {
            if item.mode & S_IFMT == S_IFREG && !seen.insert(item.inode) {
                aliases.push(item.clone());
                false
            } else {
                true
            }
        });
    }
    let mut opened_sources = materialize::open_sources(&options.sources);
    if !options.dry_run {
        filesystem::ensure_output_directory(&options.output_root, Path::new(""))?;
        // A process killed during an export cannot run TemporaryOutput::drop.
        // Reclaim only staging files whose owner pid is no longer alive.
        filesystem::cleanup_stale_temporary_outputs(&options.output_root)?;
    }

    let mut report = FileExportReport {
        schema_version: FILE_EXPORT_SCHEMA_VERSION,
        map_database: options.map_database.display().to_string(),
        chunk_map: options.chunk_map.display().to_string(),
        output_root: options.output_root.display().to_string(),
        root: ExportRoot {
            root_id: root.id,
            owner: root.owner,
            generation: root.generation,
        },
        request: ExportRequestSummary {
            path: options.path.clone(),
            inode: options.inode,
            recursive: options.recursive,
            include_synthetic: options.include_synthetic,
            allow_partial: options.allow_partial,
            verify_copies: options.verify_copies,
            dry_run: options.dry_run,
            content_hash_policy: options.content_hash_policy,
        },
        summary: FileExportSummary {
            selected_paths: (selected.len() + aliases.len()) as u64,
            ..FileExportSummary::default()
        },
        files: Vec::with_capacity(selected.len()),
        completed: true,
        stats: ExportStats {
            physical_order_enabled: true,
            extent_merge_enabled: true,
            ..ExportStats::default()
        },
        offset_verification,
    };
    for pre in precomputed {
        match pre.status {
            ExportStatus::SourceMissing => {
                report.summary.source_missing += 1;
                report.summary.files_failed += 1;
                report.completed = false;
            }
            ExportStatus::SourceMismatch => {
                report.summary.source_mismatch += 1;
                report.summary.files_failed += 1;
                report.completed = false;
            }
            ExportStatus::PathConflict => {
                report.summary.path_conflicts += 1;
                report.summary.files_failed += 1;
                report.completed = false;
            }
            ExportStatus::Skipped => {
                report.summary.aliases_skipped += 1;
                report.summary.files_skipped += 1;
            }
            ExportStatus::Failed => {
                report.summary.files_failed += 1;
                report.completed = false;
            }
            _ => {}
        }
        report.files.push(pre);
    }

    let mut timers = timing::RunTimers::default();
    let export_start = Instant::now();

    // Phase 1: structural validation (directories/skip/prepare), in
    // original selection order -- see file_state::run_prepare_phase.
    let mut prepared =
        file_state::run_prepare_phase(&database, &root, selected, options, &mut report)?;

    // Phase 2: execute every prepared file's reads together through the
    // cross-file physical plan -- this is the only step that can merge
    // physically-contiguous extents belonging to *different* files.
    executor::execute_export_plan(
        &mut prepared,
        &chunk_map,
        &mut opened_sources,
        options,
        &mut report.stats.io,
        &mut timers,
    )?;

    // Phase 3: finalize each file (hash/rename/report) now that every one
    // of its extents has been read -- see file_state::run_finalize_phase.
    file_state::run_finalize_phase(prepared, options, &mut report)?;

    if !aliases.is_empty() {
        let complete: std::collections::HashMap<_, _> = report.files.iter().enumerate()
            .filter(|(_, f)| f.status == ExportStatus::Complete && f.mode & S_IFMT == S_IFREG)
            .map(|(i, f)| (f.inode, i)).collect();
        for alias in aliases {
            report.summary.files_attempted += 1;
            report.summary.logical_bytes = report.summary.logical_bytes.saturating_add(alias.size);
            let link = || -> Result<ExportedFile> {
                let index = complete.get(&alias.inode)
                    .with_context(|| format!("cannot link incomplete inode {}", alias.inode))?;
                let mut file = report.files[*index].clone();
                let relative = filesystem::safe_relative_path(&alias.path)?;
                filesystem::ensure_output_directory(&options.output_root, relative.parent().unwrap_or(Path::new("")))?;
                let dest = options.output_root.join(relative);
                let src = file.output.as_ref().context("completed file missing output path")?;
                std::fs::hard_link(src, &dest)
                    .with_context(|| format!("cannot hardlink {} to {}", src, dest.display()))?;
                file.path = alias.path.clone();
                file.catalog = alias.catalog.clone();
                file.output = Some(dest.display().to_string());
                file.extents.clear();
                file.extent_count = 0;
                file.readable_extents = 0;
                file.issues.push(ExportIssue::new("hardlink", format!("linked to {}", report.files[*index].path)));
                Ok(file)
            };
            match link() {
                Ok(file) => {
                    report.summary.files_complete += 1;
                    report.files.push(file);
                }
                Err(error) if options.strict => return Err(error),
                Err(error) => {
                    report.completed = false;
                    report.summary.files_failed += 1;
                    report.files.push(ExportedFile {
                        path: alias.path, inode: alias.inode, inode_status: alias.inode_status,
                        mode: alias.mode, size: alias.size, output: None, status: ExportStatus::Failed,
                        extent_count: 0, readable_extents: 0, readable_bytes: 0, coverage: 0.0,
                        output_sha256: None, btrfs_data_checksum: DataChecksumStatus::NotAvailable,
                        content_hash_status: ContentHashStatus::Unavailable, extents: Vec::new(),
                        issues: vec![ExportIssue::new("hardlink_error", format!("{error:#}"))],
                        catalog: alias.catalog,
                    });
                }
            }
        }
    }
    report.stats.total_files = report.summary.files_attempted;
    report.stats.completed_files = report.summary.files_complete;
    report.stats.failed_files = report.summary.files_failed;
    report.stats.total_logical_bytes = report.summary.logical_bytes;
    report.stats.total_read_bytes = report.summary.readable_bytes;
    report.stats.elapsed_seconds = export_start.elapsed().as_secs_f64();
    let read_seconds = timers.read.as_secs_f64();
    if read_seconds > 0.0 {
        report.stats.read_throughput_mbps =
            (report.stats.total_read_bytes as f64 / 1_000_000.0) / read_seconds;
    }
    let write_seconds = timers.write.as_secs_f64();
    if write_seconds > 0.0 {
        report.stats.write_throughput_mbps =
            (report.summary.bytes_written as f64 / 1_000_000.0) / write_seconds;
    }

    report::write_report(&options.report_output, &report, options.force)?;
    if let Some(phase_timing_path) = &options.phase_timing_report {
        timing::write_phase_timing_report(phase_timing_path, report.stats.elapsed_seconds)?;
    }
    Ok(report)
}
