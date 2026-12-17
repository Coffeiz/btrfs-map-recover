// SPDX-License-Identifier: GPL-3.0-or-later

use super::file_state::{MapExtent, PreparedFile};
use super::materialize::{materialize_extent, read_logical_range, ExtentFailure, OpenedSource};
use super::options::FileExportOptions;
use super::timing::{phase_add_fallback, RunTimers};
use crate::file_export::chunk_map::ChunkMap;
use crate::file_export::export_plan;
use crate::file_export::types::*;
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::fs::File;
use std::time::Instant;

/// The physical read address a task would issue, for scheduling purposes
/// only. Inline extents and prealloc/sparse placeholders (no disk address)
/// sort after everything with a real address but otherwise keep their
/// relative order, since reordering has no I/O benefit for them.
fn physical_addr(extent: &MapExtent) -> Option<u64> {
    if extent.extent_type != 1 {
        return None;
    }
    let disk_bytenr = extent.disk_bytenr?;
    if disk_bytenr == 0 {
        return None; // sparse hole, nothing to read
    }
    if extent.compression == 0 {
        Some(disk_bytenr + extent.extent_offset.unwrap_or(0))
    } else {
        Some(disk_bytenr) // compressed: the physical span starts at disk_bytenr regardless of extent_offset
    }
}

/// Execute the cross-file read plan for every file's pending reads.
/// Collects every file's validated-but-unread extents into one physical
/// plan (see `export_plan`), so physically-contiguous extents that happen to
/// belong to *different* files can still be merged into a single read --
/// the per-file version could only ever merge within one file. Order and
/// grouping are the only things this changes; every extent still ends up
/// read exactly once and written to its own file at its own `file_offset`.
pub(crate) fn execute_export_plan(
    files: &mut [PreparedFile],
    chunk_map: &ChunkMap,
    sources: &mut HashMap<u64, Vec<OpenedSource>>,
    options: &FileExportOptions,
    io_stats: &mut IoScheduleStats,
    timers: &mut RunTimers,
) -> Result<()> {
    // Flatten every file's pending reads into one global, opaque-id space.
    let mut lookup: Vec<(usize, usize)> = Vec::new(); // id -> (file_index, pending_index)
    let mut plan_inputs = Vec::new();
    for (file_index, file) in files.iter().enumerate() {
        for (pending_index, task) in file.pending.iter().enumerate() {
            let id = lookup.len();
            lookup.push((file_index, pending_index));
            let extent = &file.extents[task.report_index];
            plan_inputs.push(export_plan::PlanInput {
                id,
                physical_addr: physical_addr(extent),
                read_len: task.read_len,
            });
        }
    }

    for group in export_plan::plan_reads(&plan_inputs) {
        match group {
            export_plan::PlannedGroup::Single(id) => {
                let (file_index, pending_index) = lookup[id];
                let task_report_index = files[file_index].pending[pending_index].report_index;
                let task_logical_length = files[file_index].pending[pending_index].logical_length;
                let task_read_len = files[file_index].pending[pending_index].read_len;
                let extent = files[file_index].extents[task_report_index].clone();

                let read_started = Instant::now();
                let outcome = materialize_extent(
                    &extent,
                    task_logical_length,
                    task_read_len,
                    chunk_map,
                    sources,
                    options,
                );
                timers.read += read_started.elapsed();
                io_stats.merged_read_operations += 1;
                apply_read_outcome(
                    &extent,
                    task_report_index,
                    task_logical_length,
                    task_read_len,
                    outcome,
                    &mut files[file_index],
                    options,
                    timers,
                )?;
            }
            export_plan::PlannedGroup::Merged { start, length, members } => {
                let merged_result = if length > options.max_extent_bytes {
                    // `materialize_extent`'s --max-extent-bytes cap applies
                    // per extent; a merged read must not silently bypass it
                    // just because batching hid the individual extent
                    // boundaries. Skip straight to the per-task fallback.
                    Err(anyhow::anyhow!(
                        "merged read length {length} exceeds --max-extent-bytes {}",
                        options.max_extent_bytes
                    ))
                } else {
                    let read_started = Instant::now();
                    let result = read_logical_range(
                        start,
                        length,
                        chunk_map,
                        sources,
                        options.verify_copies,
                        options.content_hash_policy,
                    );
                    timers.read += read_started.elapsed();
                    result
                };
                match merged_result {
                    Ok(read) => {
                        io_stats.merged_read_operations += 1;
                        io_stats.merged_extent_count += members.len() as u64;
                        io_stats.merged_bytes += length;
                        for (id, offset_in_buffer) in &members {
                            let (file_index, pending_index) = lookup[*id];
                            let task_report_index =
                                files[file_index].pending[pending_index].report_index;
                            let task_logical_length =
                                files[file_index].pending[pending_index].logical_length;
                            let task_read_len = files[file_index].pending[pending_index].read_len;
                            let extent = files[file_index].extents[task_report_index].clone();

                            let start_offset = usize::try_from(*offset_in_buffer).unwrap_or(0);
                            let len = usize::try_from(task_read_len).unwrap_or(0);
                            let slice = read.bytes[start_offset..start_offset + len].to_vec();
                            let extent_report = ExtentExportResult {
                                file_offset: extent.file_offset,
                                logical_length: task_logical_length,
                                extent_type: extent.extent_type_name.clone(),
                                compression: extent.compression_name.clone(),
                                disk_bytenr: extent.disk_bytenr,
                                status: ExtentExportStatus::Readable,
                                bytes_written: 0,
                                selected_segments: read.selected_segments.clone(),
                                candidate_attempts: read.attempts.clone(),
                                issue: None,
                            };
                            let outcome: std::result::Result<
                                (Option<Vec<u8>>, ExtentExportResult, bool),
                                ExtentFailure,
                            > = Ok((Some(slice), extent_report, read.copy_mismatch));
                            apply_read_outcome(
                                &extent,
                                task_report_index,
                                task_logical_length,
                                task_read_len,
                                outcome,
                                &mut files[file_index],
                                options,
                                timers,
                            )?;
                        }
                    }
                    Err(error) => {
                        // Fall back to reading each extent in the group on
                        // its own -- a merged read can fail for reasons
                        // (e.g. a chunk boundary quirk, or the cap above)
                        // that wouldn't affect an individual, smaller read.
                        let _ = error;
                        io_stats.fallback_count += 1;
                        let fallback_loop_started = Instant::now();
                        for (id, _offset_in_buffer) in &members {
                            let (file_index, pending_index) = lookup[*id];
                            let task_report_index =
                                files[file_index].pending[pending_index].report_index;
                            let task_logical_length =
                                files[file_index].pending[pending_index].logical_length;
                            let task_read_len = files[file_index].pending[pending_index].read_len;
                            let extent = files[file_index].extents[task_report_index].clone();

                            let read_started = Instant::now();
                            let outcome = materialize_extent(
                                &extent,
                                task_logical_length,
                                task_read_len,
                                chunk_map,
                                sources,
                                options,
                            );
                            timers.read += read_started.elapsed();
                            io_stats.merged_read_operations += 1;
                            apply_read_outcome(
                                &extent,
                                task_report_index,
                                task_logical_length,
                                task_read_len,
                                outcome,
                                &mut files[file_index],
                                options,
                                timers,
                            )?;
                        }
                        phase_add_fallback(fallback_loop_started.elapsed());
                    }
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn apply_read_outcome(
    extent: &MapExtent,
    report_index: usize,
    logical_length: u64,
    read_len: u64,
    outcome: std::result::Result<(Option<Vec<u8>>, ExtentExportResult, bool), ExtentFailure>,
    file: &mut PreparedFile,
    options: &FileExportOptions,
    timers: &mut RunTimers,
) -> Result<()> {
    match outcome {
        Ok((bytes, mut extent_report, mismatch)) => {
            if let Some(bytes) = bytes {
                if !options.dry_run {
                    let write_started = Instant::now();
                    let temp_path = file
                        .temporary
                        .as_ref()
                        .expect("temporary output exists")
                        .path
                        .clone();
                    // Reopen (rather than keep a handle cached on
                    // `PreparedFile`) so a large cross-file batch never holds
                    // one fd per file open at once -- with thousands of
                    // files prepared up front, that would exhaust the
                    // process's fd limit long before any of them finished.
                    let handle = File::options()
                        .write(true)
                        .open(&temp_path)
                        .with_context(|| {
                            format!("failed to reopen temporary output {}", temp_path.display())
                        })?;
                    super::filesystem::write_all_at(&handle, &bytes, extent.file_offset).with_context(|| {
                        format!(
                            "failed to write inode {} at file offset {}",
                            file.selected.inode, extent.file_offset
                        )
                    })?;
                    timers.write += write_started.elapsed();
                    extent_report.bytes_written = bytes.len() as u64;
                }
            }
            if mismatch {
                file.issues.push(
                    ExportIssue::new(
                        "copy_mismatch",
                        "multiple readable physical copies returned different bytes; the selected readable/decodable copy is recorded in the extent report",
                    )
                    .at_range(extent.file_offset, logical_length),
                );
            }
            file.readable_ranges
                .push((extent.file_offset, extent.file_offset + read_len));
            file.readable_extents += 1;
            file.extent_reports[report_index] = Some(extent_report);
        }
        Err(failure) => {
            file.issues.push(
                ExportIssue::new(&failure.code, &failure.message)
                    .at_range(extent.file_offset, logical_length),
            );
            file.extent_reports[report_index] = Some(failure.report);
        }
    }
    Ok(())
}
