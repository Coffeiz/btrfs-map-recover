// SPDX-License-Identifier: GPL-3.0-or-later

use crate::block_dump::payload::{parse_disk_key, parse_payload, raw_payload};
use crate::block_dump::types::*;
use crate::block_read::checksum::{verify_tree_block, ChecksumChoice};
use crate::block_read::header::{TreeHeader, BTRFS_MAX_LEVELS, BTRFS_TREE_HEADER_SIZE};
use anyhow::{bail, Context, Result};
use std::collections::HashSet;

#[derive(Debug, Clone)]
pub struct DumpOptions {
    pub nodesize: usize,
    pub checksum: ChecksumChoice,
    pub raw_items: bool,
    pub hex_limit: usize,
    pub item_type: Option<u8>,
    pub item_type_label: Option<String>,
    pub item_index: Option<usize>,
}

impl Default for DumpOptions {
    fn default() -> Self {
        Self {
            nodesize: 16_384,
            checksum: ChecksumChoice::Auto,
            raw_items: false,
            hex_limit: 128,
            item_type: None,
            item_type_label: None,
            item_index: None,
        }
    }
}

/// Parse exactly one Btrfs tree block.
///
/// The function is intentionally side-effect free so it can be reused by
/// `tree-walk`, tests, and future fuzz/property harnesses.
pub fn parse_tree_block(
    input: &[u8],
    source: DumpSource,
    options: &DumpOptions,
) -> Result<BlockDumpReport> {
    if options.nodesize < 4096
        || options.nodesize > 65_536
        || !options.nodesize.is_power_of_two()
    {
        bail!("nodesize must be a power of two between 4096 and 65536 bytes");
    }

    // If a caller accidentally provides a file with trailing bytes, all
    // structural bounds and the checksum still apply to one nodesize block.
    let block = if input.len() > options.nodesize {
        &input[..options.nodesize]
    } else {
        input
    };

    let checksum = verify_tree_block(block, options.checksum)?;
    // parse_raw (not parse): block-dump must be able to return a diagnostic
    // report for a malformed-but-readable header (e.g. an invalid level),
    // not bail out early -- the level check right below exists precisely
    // to turn that into a reported `level_invalid` structural issue.
    let header = TreeHeader::parse_raw(block)?;
    let mut issues = Vec::new();

    if input.len() != options.nodesize {
        issues.push(StructuralIssue::error(
            "block_size_mismatch",
            format!(
                "expected {} bytes but input contains {} bytes",
                options.nodesize,
                input.len()
            ),
            None,
        ));
    }
    if !checksum.valid {
        issues.push(StructuralIssue::warning(
            "checksum_invalid",
            "tree block checksum does not match any requested checksum algorithm",
            None,
        ));
    }
    if header.level >= BTRFS_MAX_LEVELS {
        issues.push(StructuralIssue::error(
            "level_invalid",
            format!(
                "tree header level {} is invalid; Btrfs levels must be below {}",
                header.level, BTRFS_MAX_LEVELS
            ),
            None,
        ));
    }

    let maximum = header.maximum_nritems(options.nodesize);
    let declared_count = header.nritems as usize;
    if declared_count > maximum {
        issues.push(StructuralIssue::error(
            "nritems_exceeds_capacity",
            format!(
                "header nritems {} exceeds maximum {} for nodesize {} and level {}",
                header.nritems, maximum, options.nodesize, header.level
            ),
            None,
        ));
    }

    let (block_kind, pointers, items) = if header.level > 0 {
        if options.item_type.is_some() || options.item_index.is_some() || options.raw_items {
            issues.push(StructuralIssue::warning(
                "leaf_filter_ignored",
                "--item-type, --item-index, and --raw-items apply only to level-0 leaf items",
                None,
            ));
        }
        let pointers = parse_internal(block, &header, options, &mut issues);
        (BlockKind::Internal, pointers, Vec::new())
    } else {
        let items = parse_leaf(block, &header, options, &mut issues);
        (BlockKind::Leaf, Vec::new(), items)
    };

    let structural_valid = !issues
        .iter()
        .any(|issue| issue.severity == IssueSeverity::Error);
    let source_candidate_valid = source.block_read.as_ref().and_then(|report| {
        report
            .selected_attempt
            .and_then(|index| report.attempts.get(index).map(|attempt| attempt.valid))
    });
    let trusted = checksum.valid && structural_valid && source_candidate_valid.unwrap_or(true);

    Ok(BlockDumpReport {
        schema_version: BLOCK_DUMP_SCHEMA_VERSION,
        source,
        verification: VerificationReport {
            checksum,
            block_size_expected: options.nodesize,
            block_size_actual: input.len(),
            header_parsed: true,
            source_candidate_valid,
        },
        header,
        block_kind,
        pointers,
        items,
        issues,
        structural_valid,
        trusted,
        filter: DumpFilter {
            item_type: options.item_type_label.clone(),
            item_index: options.item_index,
            raw_items: options.raw_items,
            hex_limit: options.hex_limit,
        },
    })
}

fn parse_internal(
    block: &[u8],
    header: &TreeHeader,
    options: &DumpOptions,
    issues: &mut Vec<StructuralIssue>,
) -> Vec<NodePointer> {
    let count = header.nritems as usize;
    let array_size = match count.checked_mul(BTRFS_KEY_PTR_SIZE) {
        Some(value) => value,
        None => {
            issues.push(StructuralIssue::error(
                "pointer_array_overflow",
                "pointer count multiplication overflowed usize",
                None,
            ));
            return Vec::new();
        }
    };
    let array_end = match BTRFS_TREE_HEADER_SIZE.checked_add(array_size) {
        Some(value) => value,
        None => {
            issues.push(StructuralIssue::error(
                "pointer_array_overflow",
                "pointer array end overflowed usize",
                None,
            ));
            return Vec::new();
        }
    };
    if array_end > block.len() {
        issues.push(StructuralIssue::error(
            "pointer_array_out_of_bounds",
            format!(
                "pointer array ends at {array_end}, beyond block length {}",
                block.len()
            ),
            None,
        ));
    }

    let safely_available = block
        .len()
        .saturating_sub(BTRFS_TREE_HEADER_SIZE)
        / BTRFS_KEY_PTR_SIZE;
    let parse_count = count.min(safely_available);
    let mut pointers = Vec::with_capacity(parse_count);
    let mut previous_key = None;
    let alignment = options.nodesize as u64;

    for index in 0..parse_count {
        let offset = BTRFS_TREE_HEADER_SIZE + index * BTRFS_KEY_PTR_SIZE;
        let key = match parse_disk_key(block, offset) {
            Ok(key) => key,
            Err(error) => {
                issues.push(StructuralIssue::error(
                    "pointer_key_out_of_bounds",
                    error.to_string(),
                    Some(index),
                ));
                break;
            }
        };
        let child_bytenr = match read_u64(block, offset + BTRFS_DISK_KEY_SIZE) {
            Ok(value) => value,
            Err(error) => {
                issues.push(StructuralIssue::error(
                    "child_bytenr_out_of_bounds",
                    error.to_string(),
                    Some(index),
                ));
                break;
            }
        };
        let child_generation = match read_u64(block, offset + BTRFS_DISK_KEY_SIZE + 8) {
            Ok(value) => value,
            Err(error) => {
                issues.push(StructuralIssue::error(
                    "child_generation_out_of_bounds",
                    error.to_string(),
                    Some(index),
                ));
                break;
            }
        };

        check_key_order(previous_key, key, index, "pointer", issues);
        previous_key = Some(key);

        let aligned = child_bytenr % alignment == 0;
        if !aligned {
            issues.push(StructuralIssue::error(
                "child_bytenr_unaligned",
                format!(
                    "child bytenr {child_bytenr} is not aligned to nodesize {}",
                    options.nodesize
                ),
                Some(index),
            ));
        }

        let generation_plausible = child_generation > 0 && child_generation <= header.generation;
        if child_generation == 0 {
            issues.push(StructuralIssue::error(
                "child_generation_zero",
                "child generation is zero",
                Some(index),
            ));
        } else if child_generation > header.generation {
            issues.push(StructuralIssue::error(
                "child_generation_newer_than_parent",
                format!(
                    "child generation {child_generation} exceeds parent generation {}",
                    header.generation
                ),
                Some(index),
            ));
        }

        pointers.push(NodePointer {
            index,
            key,
            item_type_name: item_type_name(key.item_type).to_owned(),
            child_bytenr,
            child_generation,
            aligned,
            generation_plausible,
        });
    }

    pointers
}

fn parse_leaf(
    block: &[u8],
    header: &TreeHeader,
    options: &DumpOptions,
    issues: &mut Vec<StructuralIssue>,
) -> Vec<LeafItem> {
    let count = header.nritems as usize;
    let array_size = match count.checked_mul(BTRFS_ITEM_HEADER_SIZE) {
        Some(value) => value,
        None => {
            issues.push(StructuralIssue::error(
                "item_array_overflow",
                "item count multiplication overflowed usize",
                None,
            ));
            return Vec::new();
        }
    };
    let item_array_end = match BTRFS_TREE_HEADER_SIZE.checked_add(array_size) {
        Some(value) => value,
        None => {
            issues.push(StructuralIssue::error(
                "item_array_overflow",
                "item array end overflowed usize",
                None,
            ));
            return Vec::new();
        }
    };
    if item_array_end > block.len() {
        issues.push(StructuralIssue::error(
            "item_array_out_of_bounds",
            format!(
                "item header array ends at {item_array_end}, beyond block length {}",
                block.len()
            ),
            None,
        ));
    }

    let safely_available = block
        .len()
        .saturating_sub(BTRFS_TREE_HEADER_SIZE)
        / BTRFS_ITEM_HEADER_SIZE;
    let parse_count = count.min(safely_available);
    let mut items = Vec::with_capacity(parse_count);
    let mut previous_key = None;
    let mut ranges = Vec::new();
    let mut seen_indices = HashSet::new();
    let mut matching_type_count = 0_usize;

    for index in 0..parse_count {
        let header_offset = BTRFS_TREE_HEADER_SIZE + index * BTRFS_ITEM_HEADER_SIZE;
        let key = match parse_disk_key(block, header_offset) {
            Ok(key) => key,
            Err(error) => {
                issues.push(StructuralIssue::error(
                    "item_key_out_of_bounds",
                    error.to_string(),
                    Some(index),
                ));
                break;
            }
        };
        let data_offset = match read_u32(block, header_offset + BTRFS_DISK_KEY_SIZE) {
            Ok(value) => value,
            Err(error) => {
                issues.push(StructuralIssue::error(
                    "item_data_offset_out_of_bounds",
                    error.to_string(),
                    Some(index),
                ));
                break;
            }
        };
        let data_size = match read_u32(block, header_offset + BTRFS_DISK_KEY_SIZE + 4) {
            Ok(value) => value,
            Err(error) => {
                issues.push(StructuralIssue::error(
                    "item_data_size_out_of_bounds",
                    error.to_string(),
                    Some(index),
                ));
                break;
            }
        };

        check_key_order(previous_key, key, index, "item", issues);
        previous_key = Some(key);

        if options.item_type == Some(key.item_type) {
            matching_type_count += 1;
        }

        // btrfs_item.offset is relative to the leaf data area, whose base is
        // the end of the common tree header.
        let payload_start = usize::try_from(data_offset)
            .ok()
            .and_then(|offset| BTRFS_TREE_HEADER_SIZE.checked_add(offset));
        let payload_end = payload_start.and_then(|start| {
            usize::try_from(data_size)
                .ok()
                .and_then(|size| start.checked_add(size))
        });

        let mut range_is_valid = false;
        if let (Some(start), Some(end)) = (payload_start, payload_end) {
            if start > end {
                issues.push(StructuralIssue::error(
                    "payload_range_invalid",
                    format!("payload range starts at {start} but ends at {end}"),
                    Some(index),
                ));
            }
            if start < item_array_end {
                issues.push(StructuralIssue::error(
                    "payload_overlaps_item_headers",
                    format!(
                        "payload range {start}..{end} begins before item header array end {item_array_end}"
                    ),
                    Some(index),
                ));
            }
            if end > block.len() {
                issues.push(StructuralIssue::error(
                    "payload_out_of_bounds",
                    format!(
                        "payload range {start}..{end} exceeds block length {}",
                        block.len()
                    ),
                    Some(index),
                ));
            }
            if start <= end && end <= block.len() {
                ranges.push((start, end, index));
                range_is_valid = start >= item_array_end;
            }
        } else {
            issues.push(StructuralIssue::error(
                "payload_range_overflow",
                "payload offset or size overflowed host address space",
                Some(index),
            ));
        }

        // Parse every structurally readable payload even when output filters
        // hide it. Filters must never suppress corruption detection.
        let (payload, raw) = if range_is_valid {
            match (payload_start, payload_end) {
                (Some(start), Some(end)) => {
                    let bytes = &block[start..end];
                    let raw = options
                        .raw_items
                        .then(|| raw_payload(bytes, options.hex_limit));
                    match parse_payload(key.item_type, bytes, options.hex_limit) {
                        Ok(payload) => (payload, raw),
                        Err(error) => {
                            issues.push(StructuralIssue::error(
                                "payload_parse_error",
                                format!("{}: {error:#}", item_type_name(key.item_type)),
                                Some(index),
                            ));
                            (
                                ItemPayload::Malformed(MalformedPayload {
                                    item_type_name: item_type_name(key.item_type).to_owned(),
                                    error: format!("{error:#}"),
                                    raw: raw_payload(bytes, options.hex_limit),
                                }),
                                raw,
                            )
                        }
                    }
                }
                _ => (ItemPayload::NotParsed, None),
            }
        } else {
            (ItemPayload::NotParsed, None)
        };

        let should_include = options.item_index.map_or(true, |wanted| wanted == index)
            && options
                .item_type
                .map_or(true, |wanted| wanted == key.item_type);
        if !should_include {
            continue;
        }
        seen_indices.insert(index);

        items.push(LeafItem {
            index,
            key,
            item_type_name: item_type_name(key.item_type).to_owned(),
            data_offset,
            data_size,
            payload_start,
            payload_end,
            payload,
            raw_payload: raw,
        });
    }

    ranges.sort_by_key(|(start, end, _)| (*start, *end));
    for pair in ranges.windows(2) {
        let (_, previous_end, previous_index) = pair[0];
        let (current_start, current_end, current_index) = pair[1];
        if current_start < previous_end {
            issues.push(StructuralIssue::error(
                "payload_overlap",
                format!(
                    "item {previous_index} payload overlaps item {current_index}: current range {current_start}..{current_end} begins before previous end {previous_end}"
                ),
                Some(current_index),
            ));
        }
    }

    if let Some(index) = options.item_index {
        if index >= count {
            issues.push(StructuralIssue::warning(
                "item_filter_not_found",
                format!("requested item index {index} is outside nritems {count}"),
                Some(index),
            ));
        } else if !seen_indices.contains(&index) && options.item_type.is_some() {
            issues.push(StructuralIssue::warning(
                "item_filter_not_found",
                "requested item index exists but does not match --item-type",
                Some(index),
            ));
        }
    } else if options.item_type.is_some() && matching_type_count == 0 {
        issues.push(StructuralIssue::warning(
            "item_filter_not_found",
            "no leaf item matched --item-type",
            None,
        ));
    }

    items
}

fn check_key_order(
    previous: Option<DiskKey>,
    current: DiskKey,
    index: usize,
    kind: &str,
    issues: &mut Vec<StructuralIssue>,
) {
    if let Some(previous) = previous {
        if current <= previous {
            issues.push(StructuralIssue::error(
                "key_order_invalid",
                format!(
                    "{kind} key at index {index} ({current:?}) is not strictly greater than previous key ({previous:?})"
                ),
                Some(index),
            ));
        }
    }
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    let end = offset.checked_add(4).context("u32 range overflow")?;
    let slice = bytes.get(offset..end).with_context(|| {
        format!(
            "u32 range {offset}..{end} exceeds block length {}",
            bytes.len()
        )
    })?;
    let array: [u8; 4] = slice
        .try_into()
        .map_err(|_| anyhow::anyhow!("internal u32 slice length mismatch"))?;
    Ok(u32::from_le_bytes(array))
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    let end = offset.checked_add(8).context("u64 range overflow")?;
    let slice = bytes.get(offset..end).with_context(|| {
        format!(
            "u64 range {offset}..{end} exceeds block length {}",
            bytes.len()
        )
    })?;
    let array: [u8; 8] = slice
        .try_into()
        .map_err(|_| anyhow::anyhow!("internal u64 slice length mismatch"))?;
    Ok(u64::from_le_bytes(array))
}
