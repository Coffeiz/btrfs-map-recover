// SPDX-License-Identifier: GPL-3.0-or-later

use super::file_state::MapExtent;
use super::options::FileExportOptions;
use crate::file_export::types::ContentHashPolicy;
use super::timing::{
    phase_add_allocation, phase_add_buffer_copy, phase_add_candidate_attempts,
    phase_add_checksum, phase_add_decompress, phase_add_pread, phase_snapshot,
};
use crate::file_export::chunk_map::{ChunkMap, MappedSegment, PhysicalCandidate};
use crate::file_export::source::DataSourceSpec;
use crate::file_export::types::*;
use anyhow::{bail, Context, Result};
use flate2::read::ZlibDecoder;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Cursor, Read};
use std::os::unix::fs::FileExt;
use std::time::{Duration, Instant};

#[derive(Debug)]
pub(crate) struct RangeRead {
    pub(crate) bytes: Vec<u8>,
    pub(crate) selected_segments: Vec<SelectedDataSegment>,
    pub(crate) attempts: Vec<DataCandidateAttempt>,
    pub(crate) copy_mismatch: bool,
    pub(crate) single_segment_variants: Vec<RangeVariant>,
}

#[derive(Debug, Clone)]
pub(crate) struct RangeVariant {
    bytes: Vec<u8>,
    selected: SelectedDataSegment,
    attempt_index: usize,
}

#[derive(Debug)]
pub(crate) struct OpenedSource {
    spec: DataSourceSpec,
    file: Option<File>,
    open_error: Option<String>,
}

#[derive(Debug)]
pub(crate) struct ExtentFailure {
    pub(crate) code: String,
    pub(crate) message: String,
    pub(crate) report: ExtentExportResult,
}

pub(crate) fn materialize_extent(
    extent: &MapExtent,
    logical_length: u64,
    read_len: u64,
    chunk_map: &ChunkMap,
    sources: &mut HashMap<u64, Vec<OpenedSource>>,
    options: &FileExportOptions,
) -> std::result::Result<(Option<Vec<u8>>, ExtentExportResult, bool), ExtentFailure> {
    if extent.encryption != 0 || extent.other_encoding != 0 {
        return Err(extent_failure(
            extent,
            logical_length,
            ExtentExportStatus::Unsupported,
            "unsupported_encoding",
            format!(
                "encryption={} other_encoding={} are not supported",
                extent.encryption, extent.other_encoding
            ),
        ));
    }
    if logical_length > options.max_extent_bytes {
        return Err(extent_failure(
            extent,
            logical_length,
            ExtentExportStatus::Unsupported,
            "extent_too_large",
            format!(
                "extent logical length {} exceeds --max-extent-bytes {}",
                logical_length, options.max_extent_bytes
            ),
        ));
    }

    match extent.extent_type {
        0 => {
            let inline = extent.inline_data.as_ref().ok_or_else(|| {
                extent_failure(
                    extent,
                    logical_length,
                    ExtentExportStatus::Invalid,
                    "missing_inline_payload",
                    "inline extent has no inline_data".to_owned(),
                )
            })?;
            let decoded = decode_extent_bytes(inline, extent.compression, extent.ram_bytes)
                .map_err(|error| {
                    extent_failure(
                        extent,
                        logical_length,
                        ExtentExportStatus::DecompressionFailed,
                        "inline_decompression_failed",
                        format!("{error:#}"),
                    )
                })?;
            let length = usize::try_from(read_len).map_err(|error| {
                extent_failure(
                    extent,
                    logical_length,
                    ExtentExportStatus::Invalid,
                    "inline_length_overflow",
                    error.to_string(),
                )
            })?;
            if decoded.len() < length {
                return Err(extent_failure(
                    extent,
                    logical_length,
                    ExtentExportStatus::DecompressionFailed,
                    "inline_short_output",
                    format!(
                        "inline extent decoded to {} bytes, expected at least {length}",
                        decoded.len()
                    ),
                ));
            }
            let copy_started = Instant::now();
            let inline_slice = decoded[..length].to_vec();
            phase_add_buffer_copy(copy_started.elapsed());
            Ok((
                Some(inline_slice),
                ExtentExportResult {
                    file_offset: extent.file_offset,
                    logical_length,
                    extent_type: extent.extent_type_name.clone(),
                    compression: extent.compression_name.clone(),
                    disk_bytenr: None,
                    status: ExtentExportStatus::Inline,
                    bytes_written: 0,
                    selected_segments: Vec::new(),
                    candidate_attempts: Vec::new(),
                    issue: None,
                },
                false,
            ))
        }
        2 => Ok((
            None,
            ExtentExportResult {
                file_offset: extent.file_offset,
                logical_length,
                extent_type: extent.extent_type_name.clone(),
                compression: extent.compression_name.clone(),
                disk_bytenr: extent.disk_bytenr,
                status: ExtentExportStatus::Prealloc,
                bytes_written: 0,
                selected_segments: Vec::new(),
                candidate_attempts: Vec::new(),
                issue: None,
            },
            false,
        )),
        1 => {
            let disk_bytenr = extent.disk_bytenr.ok_or_else(|| {
                extent_failure(
                    extent,
                    logical_length,
                    ExtentExportStatus::Invalid,
                    "missing_disk_bytenr",
                    "regular extent has no disk_bytenr".to_owned(),
                )
            })?;
            if disk_bytenr == 0 {
                return Ok((
                    None,
                    ExtentExportResult {
                        file_offset: extent.file_offset,
                        logical_length,
                        extent_type: extent.extent_type_name.clone(),
                        compression: extent.compression_name.clone(),
                        disk_bytenr: Some(0),
                        status: ExtentExportStatus::Sparse,
                        bytes_written: 0,
                        selected_segments: Vec::new(),
                        candidate_attempts: Vec::new(),
                        issue: None,
                    },
                    false,
                ));
            }
            if extent.compression == 0 {
                let extent_offset = extent.extent_offset.unwrap_or(0);
                let logical = disk_bytenr.checked_add(extent_offset).ok_or_else(|| {
                    extent_failure(
                        extent,
                        logical_length,
                        ExtentExportStatus::Invalid,
                        "logical_offset_overflow",
                        "disk_bytenr + extent_offset overflow".to_owned(),
                    )
                })?;
                let read = read_logical_range(
                    logical,
                    read_len,
                    chunk_map,
                    sources,
                    options.verify_copies,
                    options.content_hash_policy,
                )
                .map_err(|error| {
                    extent_failure(
                        extent,
                        logical_length,
                        if format!("{error:#}").contains("no chunk mapping") {
                            ExtentExportStatus::MissingChunk
                        } else {
                            ExtentExportStatus::ReadFailed
                        },
                        "data_read_failed",
                        format!("{error:#}"),
                    )
                })?;
                Ok((
                    Some(read.bytes),
                    ExtentExportResult {
                        file_offset: extent.file_offset,
                        logical_length,
                        extent_type: extent.extent_type_name.clone(),
                        compression: extent.compression_name.clone(),
                        disk_bytenr: extent.disk_bytenr,
                        status: ExtentExportStatus::Readable,
                        bytes_written: 0,
                        selected_segments: read.selected_segments,
                        candidate_attempts: read.attempts,
                        issue: None,
                    },
                    read.copy_mismatch,
                ))
            } else {
                let disk_length = extent.disk_num_bytes.ok_or_else(|| {
                    extent_failure(
                        extent,
                        logical_length,
                        ExtentExportStatus::Invalid,
                        "missing_disk_num_bytes",
                        "compressed extent has no disk_num_bytes".to_owned(),
                    )
                })?;
                if disk_length > options.max_extent_bytes {
                    return Err(extent_failure(
                        extent,
                        logical_length,
                        ExtentExportStatus::Unsupported,
                        "compressed_extent_too_large",
                        format!(
                            "compressed extent length {disk_length} exceeds --max-extent-bytes {}",
                            options.max_extent_bytes
                        ),
                    ));
                }
                let read = read_logical_range(
                    disk_bytenr,
                    disk_length,
                    chunk_map,
                    sources,
                    true,
                    options.content_hash_policy,
                )
                .map_err(|error| {
                    extent_failure(
                        extent,
                        logical_length,
                        ExtentExportStatus::ReadFailed,
                        "compressed_data_read_failed",
                        format!("{error:#}"),
                    )
                })?;
                let (decoded, read) = decode_with_copy_fallback(
                    read,
                    extent.compression,
                    extent.ram_bytes,
                )
                .map_err(|error| {
                    extent_failure(
                        extent,
                        logical_length,
                        ExtentExportStatus::DecompressionFailed,
                        "decompression_failed",
                        format!("{error:#}"),
                    )
                })?;
                let offset = usize::try_from(extent.extent_offset.unwrap_or(0)).map_err(|error| {
                    extent_failure(
                        extent,
                        logical_length,
                        ExtentExportStatus::Invalid,
                        "extent_offset_overflow",
                        error.to_string(),
                    )
                })?;
                let length = usize::try_from(read_len).map_err(|error| {
                    extent_failure(
                        extent,
                        logical_length,
                        ExtentExportStatus::Invalid,
                        "extent_length_overflow",
                        error.to_string(),
                    )
                })?;
                let end = offset.checked_add(length).ok_or_else(|| {
                    extent_failure(
                        extent,
                        logical_length,
                        ExtentExportStatus::Invalid,
                        "decoded_slice_overflow",
                        "extent_offset + num_bytes overflow".to_owned(),
                    )
                })?;
                if end > decoded.len() {
                    return Err(extent_failure(
                        extent,
                        logical_length,
                        ExtentExportStatus::DecompressionFailed,
                        "decompressed_output_short",
                        format!(
                            "decoded extent has {} bytes, requested slice {offset}..{end}",
                            decoded.len()
                        ),
                    ));
                }
                let copy_started = Instant::now();
                let compressed_slice = decoded[offset..end].to_vec();
                phase_add_buffer_copy(copy_started.elapsed());
                Ok((
                    Some(compressed_slice),
                    ExtentExportResult {
                        file_offset: extent.file_offset,
                        logical_length,
                        extent_type: extent.extent_type_name.clone(),
                        compression: extent.compression_name.clone(),
                        disk_bytenr: extent.disk_bytenr,
                        status: ExtentExportStatus::Readable,
                        bytes_written: 0,
                        selected_segments: read.selected_segments,
                        candidate_attempts: read.attempts,
                        issue: None,
                    },
                    read.copy_mismatch,
                ))
            }
        }
        other => Err(extent_failure(
            extent,
            logical_length,
            ExtentExportStatus::Unsupported,
            "unsupported_extent_type",
            format!("extent type {other} is not supported"),
        )),
    }
}

fn decode_with_copy_fallback(
    mut read: RangeRead,
    compression: u8,
    expected_ram_bytes: u64,
) -> Result<(Vec<u8>, RangeRead)> {
    match decode_extent_bytes(&read.bytes, compression, expected_ram_bytes) {
        Ok(decoded) => return Ok((decoded, read)),
        Err(first_error) => {
            let initially_selected = read
                .attempts
                .iter()
                .position(|attempt| attempt.selected);
            let mut errors = vec![format!("selected copy: {first_error:#}")];
            for variant in read.single_segment_variants.clone() {
                if Some(variant.attempt_index) == initially_selected {
                    continue;
                }
                match decode_extent_bytes(&variant.bytes, compression, expected_ram_bytes) {
                    Ok(decoded) => {
                        for attempt in &mut read.attempts {
                            attempt.selected = false;
                        }
                        if let Some(attempt) = read.attempts.get_mut(variant.attempt_index) {
                            attempt.selected = true;
                        }
                        read.bytes = variant.bytes;
                        read.selected_segments = vec![variant.selected];
                        return Ok((decoded, read));
                    }
                    Err(error) => errors.push(format!(
                        "alternate {}: {error:#}",
                        variant.selected.source_label
                    )),
                }
            }
            bail!(
                "all readable compressed copies failed decompression: {}",
                errors.join("; ")
            )
        }
    }
}

fn extent_failure(
    extent: &MapExtent,
    logical_length: u64,
    status: ExtentExportStatus,
    code: impl Into<String>,
    message: impl Into<String>,
) -> ExtentFailure {
    let code = code.into();
    let message = message.into();
    ExtentFailure {
        code,
        message: message.clone(),
        report: ExtentExportResult {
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
        },
    }
}

fn decode_extent_bytes(bytes: &[u8], compression: u8, expected_ram_bytes: u64) -> Result<Vec<u8>> {
    let decode_started = Instant::now();
    let decoded = match compression {
        0 => {
            let copy_started = Instant::now();
            let copied = bytes.to_vec();
            phase_add_buffer_copy(copy_started.elapsed());
            copied
        }
        1 => {
            let mut decoder = ZlibDecoder::new(bytes);
            let mut output = Vec::new();
            decoder
                .read_to_end(&mut output)
                .context("zlib decompression failed")?;
            phase_add_decompress(decode_started.elapsed());
            output
        }
        2 => bail!("Btrfs LZO framing is not supported by file-export v1"),
        3 => {
            let output = zstd::stream::decode_all(Cursor::new(bytes)).context("zstd decompression failed")?;
            phase_add_decompress(decode_started.elapsed());
            output
        }
        other => bail!("unknown Btrfs compression value {other}"),
    };
    if expected_ram_bytes != 0 && decoded.len() < usize::try_from(expected_ram_bytes)? {
        bail!(
            "decoded extent has {} bytes, expected at least {}",
            decoded.len(),
            expected_ram_bytes
        );
    }
    Ok(decoded)
}

pub(crate) fn read_logical_range(
    logical_start: u64,
    length: u64,
    chunk_map: &ChunkMap,
    sources: &mut HashMap<u64, Vec<OpenedSource>>,
    verify_copies: bool,
    hash_policy: ContentHashPolicy,
) -> Result<RangeRead> {
    let mapped = chunk_map.map_range(logical_start, length)?;
    let single_segment = mapped.len() == 1;
    let alloc_started = Instant::now();
    let mut output = Vec::with_capacity(usize::try_from(length)?);
    phase_add_allocation(alloc_started.elapsed());
    let mut selected_segments = Vec::new();
    let mut attempts = Vec::new();
    let mut copy_mismatch = false;
    let mut single_segment_variants = Vec::new();
    for segment in mapped {
        let segment_result = read_mapped_segment(&segment, sources, verify_copies, hash_policy)?;
        let copy_started = Instant::now();
        output.extend_from_slice(&segment_result.bytes);
        phase_add_buffer_copy(copy_started.elapsed());
        selected_segments.push(segment_result.selected);
        if single_segment {
            single_segment_variants = segment_result.variants.clone();
        }
        attempts.extend(segment_result.attempts);
        copy_mismatch |= segment_result.copy_mismatch;
    }
    if output.len() != usize::try_from(length)? {
        bail!(
            "logical read returned {} bytes, expected {}",
            output.len(),
            length
        );
    }
    Ok(RangeRead {
        bytes: output,
        selected_segments,
        attempts,
        copy_mismatch,
        single_segment_variants,
    })
}

struct SegmentRead {
    bytes: Vec<u8>,
    selected: SelectedDataSegment,
    attempts: Vec<DataCandidateAttempt>,
    copy_mismatch: bool,
    variants: Vec<RangeVariant>,
}

fn read_mapped_segment(
    segment: &MappedSegment,
    sources: &mut HashMap<u64, Vec<OpenedSource>>,
    verify_copies: bool,
    hash_policy: ContentHashPolicy,
) -> Result<SegmentRead> {
    let segment_started = Instant::now();
    let before = phase_snapshot();
    let result = read_mapped_segment_inner(segment, sources, verify_copies, hash_policy);
    let after = phase_snapshot();
    let sub_total = (after.pread_seconds - before.pread_seconds)
        + (after.checksum_seconds - before.checksum_seconds)
        + (after.allocation_seconds - before.allocation_seconds)
        + (after.buffer_copy_seconds - before.buffer_copy_seconds);
    let remainder = (segment_started.elapsed().as_secs_f64() - sub_total).max(0.0);
    phase_add_candidate_attempts(Duration::from_secs_f64(remainder));
    result
}

fn read_mapped_segment_inner(segment: &MappedSegment, sources: &mut HashMap<u64, Vec<OpenedSource>>, verify_copies: bool, hash_policy: ContentHashPolicy) -> Result<SegmentRead> {
    let mut attempts = Vec::new();
    let mut readable = Vec::<(Vec<u8>, usize, SelectedDataSegment, Option<String>)>::new();
    for PhysicalCandidate {
        devid,
        physical_start,
    } in &segment.candidates
    {
        let Some(device_sources) = sources.get_mut(devid) else {
            attempts.push(DataCandidateAttempt {
                logical_start: segment.logical_start,
                length: segment.length,
                devid: *devid,
                source_label: format!("devid-{devid}"),
                device: "-".to_owned(),
                physical_offset: *physical_start,
                readable: false,
                selected: false,
                content_sha256: None,
                error: Some(format!("no --device mapping was provided for devid {devid}")),
            });
            continue;
        };
        for source in device_sources {
            let file_offset = match source.spec.base_offset.checked_add(*physical_start) {
                Some(value) => value,
                None => {
                    attempts.push(DataCandidateAttempt {
                        logical_start: segment.logical_start,
                        length: segment.length,
                        devid: *devid,
                        source_label: source.spec.label.clone(),
                        device: source.spec.path.display().to_string(),
                        physical_offset: *physical_start,
                        readable: false,
                        selected: false,
                        content_sha256: None,
                        error: Some("base offset + physical offset overflow".to_owned()),
                    });
                    continue;
                }
            };
            let mut attempt = DataCandidateAttempt {
                logical_start: segment.logical_start,
                length: segment.length,
                devid: *devid,
                source_label: source.spec.label.clone(),
                device: source.spec.path.display().to_string(),
                physical_offset: file_offset,
                readable: false,
                selected: false,
                content_sha256: None,
                error: None,
            };
            if let Some(error) = &source.open_error {
                attempt.error = Some(error.clone());
                attempts.push(attempt);
                continue;
            }
            let Some(file) = source.file.as_ref() else {
                attempt.error = Some("source was not opened".to_owned());
                attempts.push(attempt);
                continue;
            };
            let alloc_started = Instant::now();
            let mut bytes = vec![0_u8; usize::try_from(segment.length)?];
            phase_add_allocation(alloc_started.elapsed());
            let pread_started = Instant::now();
            let pread_result = read_exact_at(file, &mut bytes, file_offset);
            phase_add_pread(pread_started.elapsed());
            match pread_result {
                Ok(()) => {
                    attempt.readable = true;
                    // Whether a candidate's content actually gets
                    // fingerprinted is the one thing `content_hash_policy`
                    // governs -- it never changes which candidate is read,
                    // which one is selected (`readable.first()` below,
                    // unconditionally the first successful read), or the
                    // physical read plan itself.
                    let should_hash = match hash_policy {
                        ContentHashPolicy::Full => true,
                        ContentHashPolicy::Copies => verify_copies,
                        ContentHashPolicy::None => false,
                    };
                    let digest = if should_hash {
                        let checksum_started = Instant::now();
                        let computed = sha256_bytes(&bytes);
                        phase_add_checksum(checksum_started.elapsed());
                        attempt.content_sha256 = Some(computed.clone());
                        Some(computed)
                    } else {
                        None
                    };
                    let attempt_index = attempts.len();
                    attempts.push(attempt);
                    readable.push((
                        bytes,
                        attempt_index,
                        SelectedDataSegment {
                            logical_start: segment.logical_start,
                            length: segment.length,
                            devid: *devid,
                            source_label: source.spec.label.clone(),
                            device: source.spec.path.display().to_string(),
                            physical_offset: file_offset,
                        },
                        digest,
                    ));
                    if !verify_copies {
                        break;
                    }
                }
                Err(error) => {
                    attempt.error = Some(format!("failed to read: {error}"));
                    attempts.push(attempt);
                }
            }
        }
        if !verify_copies && !readable.is_empty() {
            break;
        }
    }
    let Some((bytes, attempt_index, selected, selected_digest)) = readable.first().cloned() else {
        let failures = attempts
            .iter()
            .map(|attempt| {
                format!(
                    "devid {} {}: {}",
                    attempt.devid,
                    attempt.source_label,
                    attempt.error.as_deref().unwrap_or("unreadable")
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        bail!(
            "no readable physical candidate for logical {} length {}: {}",
            segment.logical_start,
            segment.length,
            failures
        );
    };
    attempts[attempt_index].selected = true;
    let copy_mismatch = readable
        .iter()
        .skip(1)
        .any(|(_, _, _, digest)| digest != &selected_digest);
    let variants_started = Instant::now();
    let variants = readable
        .iter()
        .map(|(bytes, attempt_index, selected, _)| RangeVariant {
            bytes: bytes.clone(),
            selected: selected.clone(),
            attempt_index: *attempt_index,
        })
        .collect();
    phase_add_buffer_copy(variants_started.elapsed());
    Ok(SegmentRead {
        bytes,
        selected,
        attempts,
        copy_mismatch,
        variants,
    })
}

pub(crate) fn open_sources(
    sources: &HashMap<u64, Vec<DataSourceSpec>>,
) -> HashMap<u64, Vec<OpenedSource>> {
    sources
        .iter()
        .map(|(devid, entries)| {
            let opened = entries
                .iter()
                .cloned()
                .map(|spec| match OpenOptions::new().read(true).open(&spec.path) {
                    Ok(file) => OpenedSource {
                        spec,
                        file: Some(file),
                        open_error: None,
                    },
                    Err(error) => OpenedSource {
                        open_error: Some(format!("failed to open source read-only: {error}")),
                        spec,
                        file: None,
                    },
                })
                .collect();
            (*devid, opened)
        })
        .collect()
}

fn read_exact_at(file: &File, buffer: &mut [u8], offset: u64) -> std::io::Result<()> {
    let mut completed = 0_usize;
    while completed < buffer.len() {
        let read = file.read_at(&mut buffer[completed..], offset + completed as u64)?;
        if read == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "source ended before requested data range",
            ));
        }
        completed += read;
    }
    Ok(())
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}
