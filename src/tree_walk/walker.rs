// SPDX-License-Identifier: GPL-3.0-or-later

use crate::block_dump::{
    parse_tree_block, BlockKind, DumpOptions, DumpSource, DumpSourceMode, DiskKey,
};
use crate::block_read::checksum::ChecksumChoice;
use crate::block_read::reader::{
    execute_indexed_rows_with_block, BlockReadReport, ExpectedHeader,
};
use crate::block_read::source::SourceSpec;
use crate::db::Database;
use crate::model::BlockRow;
use crate::tree_walk::types::*;
use crate::verified_block_cache;
use anyhow::{bail, Context, Result};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::time::Instant;
use serde::Serialize;

#[derive(Debug, Clone)]
pub struct TreeWalkOptions {
    pub database: PathBuf,
    pub owner: u64,
    pub root_bytenr: u64,
    pub root_generation: Option<u64>,
    pub root_level: Option<u8>,
    pub nodesize: usize,
    pub checksum: ChecksumChoice,
    pub sources: HashMap<String, SourceSpec>,
    pub max_blocks: usize,
    pub max_depth: usize,
    pub fail_on_missing: bool,
    pub progress: bool,
    /// Opt-in, constrained: also accept a block whose header.owner equals
    /// this value (never anything else) when every other strict check
    /// (bytenr, generation, level, checksum, structural parse) still holds
    /// exactly. Intended for reading a snapshot's CoW-shared, unmodified
    /// blocks that still carry the origin subvolume's owner stamp. Must be
    /// supplied together with `lineage_evidence`.
    pub snapshot_shared_owner: Option<u64>,
    /// Required together with `snapshot_shared_owner`: a free-text record of
    /// how the caller independently verified that `owner` is really part of
    /// `snapshot_shared_owner`'s snapshot lineage (e.g. a ROOT_REF/ROOT_BACKREF
    /// mount-relations citation). tree-walk does not derive or check this
    /// itself; it only stores it on every block accepted via the relaxed path.
    pub lineage_evidence: Option<String>,
    pub verified_block_cache: Option<PathBuf>,
    pub instrumentation_report: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
struct TreeWalkInstrumentation { schema_version: u32, command: &'static str, total_ms: u128, cache_write: u64, cache_existing: u64, cache_write_failed: u64, cache_store_attempts: u64, peak_rss_bytes: Option<u64> }

fn peak_rss_bytes() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    let kb = text.lines().find_map(|l| l.strip_prefix("VmHWM:")?.split_whitespace().next()?.parse::<u64>().ok())?;
    Some(kb * 1024)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct VisitKey {
    bytenr: u64,
    expected: ExpectedNode,
}

#[derive(Debug, Clone)]
struct WalkTask {
    bytenr: u64,
    expected: ExpectedNode,
    depth: usize,
    parent_edge: Option<usize>,
    ancestry: Vec<u64>,
}

pub fn walk_tree(options: &TreeWalkOptions) -> Result<TreeWalkReport> {
    let started = Instant::now();
    let mut cache_stats = if options.instrumentation_report.is_some() { Some(crate::verified_block_cache::CacheStats { command: "tree-walk".into(), ..Default::default() }) } else { None };
    validate_options(options)?;
    let database = Database::open_read_only(&options.database)?;
    let request_summary = TreeWalkRequestSummary {
        database: options.database.display().to_string(),
        owner: options.owner,
        root_bytenr: options.root_bytenr,
        root_generation: options.root_generation,
        root_level: options.root_level,
        nodesize: options.nodesize,
        checksum: options.checksum,
        max_blocks: options.max_blocks,
        max_depth: options.max_depth,
    };

    let mut report = TreeWalkReport {
        schema_version: TREE_WALK_SCHEMA_VERSION,
        request: request_summary,
        root: RootWalkStatus {
            readable: false,
            block_index: None,
            actual_generation: None,
            actual_level: None,
            error: None,
        },
        summary: TreeWalkSummary::default(),
        blocks: Vec::new(),
        edges: Vec::new(),
        missing_branches: Vec::new(),
        conflicts: Vec::new(),
        key_range_coverage: KeyRangeCoverage::default(),
        completed: true,
        aborted_reason: None,
    };

    let root_expected = ExpectedNode {
        owner: options.owner,
        alt_owner: options.snapshot_shared_owner,
        generation: options.root_generation,
        level: options.root_level,
    };
    let mut stack = vec![WalkTask {
        bytenr: options.root_bytenr,
        expected: root_expected,
        depth: 0,
        parent_edge: None,
        ancestry: Vec::new(),
    }];
    let mut visited = HashMap::<VisitKey, usize>::new();
    let mut conflict_seen = HashSet::<u64>::new();
    let mut processed_since_progress = 0_usize;

    while let Some(task) = stack.pop() {
        if report.blocks.len() >= options.max_blocks {
            let reason = format!(
                "maximum block limit {} reached before reading bytenr {}",
                options.max_blocks, task.bytenr
            );
            mark_task_failure(
                &mut report,
                &task,
                EdgeStatus::BlockLimitReached,
                reason.clone(),
                Vec::new(),
            );
            report.completed = false;
            report.aborted_reason = Some(reason);
            break;
        }

        if task.depth > options.max_depth {
            let reason = format!(
                "maximum depth {} exceeded at bytenr {}",
                options.max_depth, task.bytenr
            );
            mark_task_failure(
                &mut report,
                &task,
                EdgeStatus::DepthLimitReached,
                reason,
                Vec::new(),
            );
            if options.fail_on_missing {
                report.completed = false;
                report.aborted_reason = Some("depth limit reached".to_owned());
                break;
            }
            continue;
        }

        let visit_key = VisitKey {
            bytenr: task.bytenr,
            expected: task.expected,
        };
        if let Some(existing_index) = visited.get(&visit_key).copied() {
            if let Some(edge_index) = task.parent_edge {
                let edge = &mut report.edges[edge_index];
                edge.status = EdgeStatus::AlreadyVisited;
                edge.child_block_index = Some(existing_index);
                edge.message = Some("the same strict bytenr/header expectation was already visited".to_owned());
            }
            continue;
        }

        let rows = database
            .find_bytenr(task.bytenr)
            .with_context(|| format!("failed to query bytenr {}", task.bytenr))?;
        record_conflict(&mut report, &mut conflict_seen, task.bytenr, &rows);

        if rows.is_empty() {
            let reason = format!("no indexed physical candidate for bytenr {}", task.bytenr);
            mark_task_failure(
                &mut report,
                &task,
                EdgeStatus::Missing,
                reason.clone(),
                Vec::new(),
            );
            if task.parent_edge.is_none() {
                report.root.error = Some(reason);
                report.completed = false;
                report.aborted_reason = Some("root block is missing from the scan index".to_owned());
                break;
            }
            if options.fail_on_missing {
                report.completed = false;
                report.aborted_reason = Some("missing branch encountered".to_owned());
                break;
            }
            continue;
        }

        let read_result = execute_indexed_rows_with_block(
            rows,
            task.bytenr,
            ExpectedHeader {
                bytenr: Some(task.bytenr),
                owner: Some(task.expected.owner),
                alt_owner: task.expected.alt_owner,
                generation: task.expected.generation,
                level: task.expected.level,
            },
            options.nodesize,
            options.checksum,
            &options.sources,
            false,
        );

        let read_result = match read_result {
            Ok(result) => result,
            Err(error) => {
                let reason = format!("block-read failed: {error:#}");
                mark_task_failure(
                    &mut report,
                    &task,
                    EdgeStatus::ReadFailure,
                    reason.clone(),
                    Vec::new(),
                );
                if task.parent_edge.is_none() {
                    report.root.error = Some(reason);
                    report.completed = false;
                    report.aborted_reason = Some("root block could not be read".to_owned());
                    break;
                }
                if options.fail_on_missing {
                    report.completed = false;
                    report.aborted_reason = Some("read failure encountered".to_owned());
                    break;
                }
                continue;
            }
        };

        let selected_block = match read_result.selected_block {
            Some(block) => block,
            None => {
                let (status, reason) = classify_failed_read(&read_result.report);
                let attempts = read_result.report.attempts.clone();
                mark_task_failure(&mut report, &task, status, reason.clone(), attempts);
                if task.parent_edge.is_none() {
                    report.root.error = Some(reason);
                    report.completed = false;
                    report.aborted_reason = Some("root has no candidate satisfying strict constraints".to_owned());
                    break;
                }
                if options.fail_on_missing {
                    report.completed = false;
                    report.aborted_reason = Some("strict child validation failed".to_owned());
                    break;
                }
                continue;
            }
        };

        let selected_attempt_index = read_result
            .report
            .selected_attempt
            .context("block-read returned bytes without a selected attempt")?;
        let selected_attempt = read_result
            .report
            .attempts
            .get(selected_attempt_index)
            .context("selected block-read attempt index is out of bounds")?;
        let selected_candidate = selected_candidate(selected_attempt_index, selected_attempt);
        if let Some(cache) = &options.verified_block_cache {
            if let Some(stats) = cache_stats.as_mut() { let _ = verified_block_cache::store_counted(cache, &selected_attempt.source, &dump_header(&selected_block)?, options.nodesize, &selected_block, stats); }
            else { let _ = verified_block_cache::store(cache, &selected_attempt.source, &dump_header(&selected_block)?, options.nodesize, &selected_block); }
        }

        let dump_source = DumpSource {
            mode: DumpSourceMode::BlockRead,
            input: None,
            requested_bytenr: Some(task.bytenr),
            block_read: Some(read_result.report.clone()),
        };
        let dump = parse_tree_block(
            &selected_block,
            dump_source,
            &DumpOptions {
                nodesize: options.nodesize,
                checksum: options.checksum,
                raw_items: false,
                hex_limit: 64,
                item_type: None,
                item_type_label: None,
                item_index: None,
            },
        )
        .with_context(|| format!("failed to parse selected block {}", task.bytenr))?;

        let block_index = report.blocks.len();
        let (key_min, key_max) = block_key_range(&dump);
        let validation_mode = if dump.header.owner == task.expected.owner {
            "exact"
        } else {
            "snapshot_shared"
        };
        let lineage_evidence = if validation_mode == "snapshot_shared" {
            options.lineage_evidence.clone()
        } else {
            None
        };
        let walked = WalkedBlock {
            index: block_index,
            bytenr: task.bytenr,
            depth: task.depth,
            expected: task.expected,
            actual: dump.header.clone(),
            kind: dump.block_kind,
            readable: true,
            structural_valid: dump.structural_valid,
            trusted: dump.trusted,
            selected_candidate,
            candidate_count: read_result.report.candidates_found,
            key_min,
            key_max,
            issue_count: dump.issues.len(),
            issues: dump.issues.clone(),
            validation_mode: validation_mode.to_string(),
            lineage_evidence,
        };
        report.blocks.push(walked);
        visited.insert(visit_key, block_index);

        if let Some(edge_index) = task.parent_edge {
            let edge = &mut report.edges[edge_index];
            edge.child_block_index = Some(block_index);
            if dump.structural_valid {
                edge.status = EdgeStatus::Readable;
            } else {
                edge.status = EdgeStatus::StructuralFailure;
                edge.message = Some("child block passed checksum/header checks but failed structural parsing".to_owned());
                report.missing_branches.push(MissingBranch {
                    edge_index,
                    parent_bytenr: edge.parent_bytenr,
                    child_bytenr: edge.child_bytenr,
                    key_start: edge.key_start,
                    key_end_exclusive: edge.key_end_exclusive,
                    expected: edge.expected,
                    status: EdgeStatus::StructuralFailure,
                    reason: edge.message.clone().unwrap_or_default(),
                    attempts: read_result.report.attempts.clone(),
                });
            }
        } else {
            report.root.readable = true;
            report.root.block_index = Some(block_index);
            report.root.actual_generation = Some(dump.header.generation);
            report.root.actual_level = Some(dump.header.level);
            if !dump.structural_valid {
                report.root.error = Some(
                    "root passed checksum/header checks but failed structural parsing".to_owned(),
                );
                report.completed = false;
                report.aborted_reason = Some("root is structurally invalid".to_owned());
            }
        }

        if !dump.structural_valid {
            if options.fail_on_missing || task.parent_edge.is_none() {
                if report.aborted_reason.is_none() {
                    report.completed = false;
                    report.aborted_reason = Some("structurally invalid block encountered".to_owned());
                }
                break;
            }
            continue;
        }

        if dump.block_kind == BlockKind::Internal {
            let child_level = dump.header.level.checked_sub(1).context(
                "internal block unexpectedly has level zero after successful block-dump parsing",
            )?;
            let mut child_tasks = Vec::with_capacity(dump.pointers.len());
            for (position, pointer) in dump.pointers.iter().enumerate() {
                let key_end_exclusive = dump.pointers.get(position + 1).map(|next| next.key);
                let expected = ExpectedNode {
                    owner: options.owner,
                    alt_owner: options.snapshot_shared_owner,
                    generation: Some(pointer.child_generation),
                    level: Some(child_level),
                };
                let edge_index = report.edges.len();
                report.edges.push(TreeEdge {
                    index: edge_index,
                    parent_block_index: block_index,
                    parent_bytenr: task.bytenr,
                    pointer_index: pointer.index,
                    child_bytenr: pointer.child_bytenr,
                    key_start: pointer.key,
                    key_end_exclusive,
                    expected,
                    status: EdgeStatus::Pending,
                    child_block_index: None,
                    message: None,
                });

                if task.ancestry.contains(&pointer.child_bytenr)
                    || pointer.child_bytenr == task.bytenr
                {
                    mark_edge_without_attempts(
                        &mut report,
                        edge_index,
                        EdgeStatus::Cycle,
                        "child pointer creates an ancestry cycle".to_owned(),
                    );
                    continue;
                }

                let child_visit_key = VisitKey {
                    bytenr: pointer.child_bytenr,
                    expected,
                };
                if let Some(existing_index) = visited.get(&child_visit_key).copied() {
                    let edge = &mut report.edges[edge_index];
                    edge.status = EdgeStatus::AlreadyVisited;
                    edge.child_block_index = Some(existing_index);
                    edge.message = Some("strict child identity was already visited".to_owned());
                    continue;
                }

                if task.depth + 1 > options.max_depth {
                    mark_edge_without_attempts(
                        &mut report,
                        edge_index,
                        EdgeStatus::DepthLimitReached,
                        format!("child depth {} exceeds --max-depth {}", task.depth + 1, options.max_depth),
                    );
                    continue;
                }

                let mut ancestry = task.ancestry.clone();
                ancestry.push(task.bytenr);
                child_tasks.push(WalkTask {
                    bytenr: pointer.child_bytenr,
                    expected,
                    depth: task.depth + 1,
                    parent_edge: Some(edge_index),
                    ancestry,
                });
            }

            // Stack is LIFO; reverse so pointer index zero is processed first.
            for child in child_tasks.into_iter().rev() {
                stack.push(child);
            }
        }

        processed_since_progress += 1;
        if options.progress && processed_since_progress >= 1000 {
            eprintln!(
                "tree-walk: readable={} pending={} missing={} depth={}",
                report.blocks.len(),
                stack.len(),
                report.missing_branches.len(),
                task.depth
            );
            processed_since_progress = 0;
        }
    }

    finalize_report(&mut report);
    if let Some(path) = options.instrumentation_report.as_ref() {
        let s = cache_stats.unwrap_or_default();
        let out = TreeWalkInstrumentation { schema_version: 1, command: "tree-walk", total_ms: started.elapsed().as_millis(), cache_write: s.cache_write, cache_existing: s.cache_existing, cache_write_failed: s.cache_write_failed, cache_store_attempts: s.cache_write + s.cache_existing + s.cache_write_failed, peak_rss_bytes: peak_rss_bytes() };
        if let Err(e) = std::fs::write(path, serde_json::to_vec_pretty(&out)?) { eprintln!("tree-walk instrumentation report write failed: {e}"); }
    }
    Ok(report)
}

fn dump_header(bytes: &[u8]) -> Result<crate::block_read::header::TreeHeader> {
    crate::block_read::header::TreeHeader::parse(bytes).context("failed to parse verified block header")
}

fn validate_options(options: &TreeWalkOptions) -> Result<()> {
    if options.nodesize < 4096
        || options.nodesize > 65536
        || !options.nodesize.is_power_of_two()
    {
        bail!("--nodesize must be a power of two between 4096 and 65536");
    }
    if options.max_blocks == 0 {
        bail!("--max-blocks must be greater than zero");
    }
    if options.max_depth >= 8 {
        bail!("--max-depth must be below the Btrfs maximum level count (8)");
    }
    if let Some(level) = options.root_level {
        if level >= 8 {
            bail!("--root-level must be between 0 and 7");
        }
        if usize::from(level) > options.max_depth {
            bail!("--max-depth is lower than --root-level");
        }
    }
    if options.snapshot_shared_owner.is_some() != options.lineage_evidence.is_some() {
        bail!(
            "--snapshot-shared-owner and --lineage-evidence must be supplied together \
             (constrained snapshot-shared-owner validation requires both the alternate \
             owner and a record of how its snapshot lineage was independently verified)"
        );
    }
    if options.snapshot_shared_owner == Some(options.owner) {
        bail!("--snapshot-shared-owner must not equal --owner (it is only for a *different*, already-verified origin owner)");
    }
    Ok(())
}

fn selected_candidate(
    attempt_index: usize,
    attempt: &crate::block_read::reader::CandidateAttempt,
) -> SelectedCandidate {
    SelectedCandidate {
        attempt_index,
        source: attempt.source.clone(),
        device: attempt.device.clone(),
        lv_offset: attempt.lv_offset,
        base_offset: attempt.base_offset,
        file_offset: attempt.file_offset,
        database_id: attempt.database_id,
        record_type: attempt.record_type,
        checksum_valid: attempt
            .checksum
            .as_ref()
            .map(|checksum| checksum.valid)
            .unwrap_or(false),
        checksum_algorithm: attempt
            .checksum
            .as_ref()
            .and_then(|checksum| checksum.algorithm),
        content_sha256: attempt.content_sha256.clone(),
    }
}

fn block_key_range(dump: &crate::block_dump::BlockDumpReport) -> (Option<DiskKey>, Option<DiskKey>) {
    match dump.block_kind {
        BlockKind::Internal => (
            dump.pointers.first().map(|pointer| pointer.key),
            dump.pointers.last().map(|pointer| pointer.key),
        ),
        BlockKind::Leaf => (
            dump.items.first().map(|item| item.key),
            dump.items.last().map(|item| item.key),
        ),
    }
}

fn record_conflict(
    report: &mut TreeWalkReport,
    seen: &mut HashSet<u64>,
    bytenr: u64,
    rows: &[BlockRow],
) {
    if !seen.insert(bytenr) {
        return;
    }
    let variants = rows
        .iter()
        .map(|row| IndexedVariant {
            owner: row.owner,
            generation: row.generation,
            level: row.level,
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    if variants.len() > 1 {
        report.conflicts.push(BytenrConflict {
            bytenr,
            physical_candidates: rows.len(),
            variants,
        });
    }
}

fn classify_failed_read(report: &BlockReadReport) -> (EdgeStatus, String) {
    let mut checksum_failure = false;
    let mut generation_mismatch = false;
    let mut owner_mismatch = false;
    let mut level_mismatch = false;
    let mut header_mismatch = false;
    let mut read_failure = false;

    for attempt in &report.attempts {
        if !attempt.read_ok {
            read_failure = true;
        }
        if attempt
            .checksum
            .as_ref()
            .map(|checksum| !checksum.valid)
            .unwrap_or(false)
        {
            checksum_failure = true;
        }
        for check in &attempt.checks {
            if check.valid {
                continue;
            }
            header_mismatch = true;
            match check.field.as_str() {
                "generation" => generation_mismatch = true,
                "owner" => owner_mismatch = true,
                "level" => level_mismatch = true,
                _ => {}
            }
        }
    }

    if generation_mismatch {
        return (
            EdgeStatus::GenerationMismatch,
            "indexed candidates exist, but none matches the child generation referenced by the parent".to_owned(),
        );
    }
    if owner_mismatch {
        return (
            EdgeStatus::OwnerMismatch,
            "indexed candidates exist, but none matches the expected tree owner".to_owned(),
        );
    }
    if level_mismatch {
        return (
            EdgeStatus::LevelMismatch,
            "indexed candidates exist, but none matches the expected child level".to_owned(),
        );
    }
    if checksum_failure {
        return (
            EdgeStatus::ChecksumFailure,
            "all otherwise relevant candidates failed checksum validation".to_owned(),
        );
    }
    if header_mismatch {
        return (
            EdgeStatus::HeaderMismatch,
            "all candidates failed one or more strict header constraints".to_owned(),
        );
    }
    if read_failure {
        return (
            EdgeStatus::ReadFailure,
            "all candidates failed read or source resolution".to_owned(),
        );
    }
    (
        EdgeStatus::Missing,
        "no candidate satisfied checksum, header, and structural constraints".to_owned(),
    )
}

fn mark_task_failure(
    report: &mut TreeWalkReport,
    task: &WalkTask,
    status: EdgeStatus,
    reason: String,
    attempts: Vec<crate::block_read::reader::CandidateAttempt>,
) {
    if let Some(edge_index) = task.parent_edge {
        let edge = &mut report.edges[edge_index];
        edge.status = status;
        edge.message = Some(reason.clone());
        report.missing_branches.push(MissingBranch {
            edge_index,
            parent_bytenr: edge.parent_bytenr,
            child_bytenr: edge.child_bytenr,
            key_start: edge.key_start,
            key_end_exclusive: edge.key_end_exclusive,
            expected: edge.expected,
            status,
            reason,
            attempts,
        });
    }
}

fn mark_edge_without_attempts(
    report: &mut TreeWalkReport,
    edge_index: usize,
    status: EdgeStatus,
    reason: String,
) {
    let edge = &mut report.edges[edge_index];
    edge.status = status;
    edge.message = Some(reason.clone());
    report.missing_branches.push(MissingBranch {
        edge_index,
        parent_bytenr: edge.parent_bytenr,
        child_bytenr: edge.child_bytenr,
        key_start: edge.key_start,
        key_end_exclusive: edge.key_end_exclusive,
        expected: edge.expected,
        status,
        reason,
        attempts: Vec::new(),
    });
}

fn finalize_report(report: &mut TreeWalkReport) {
    let pending_edges = report
        .edges
        .iter()
        .filter(|edge| edge.status == EdgeStatus::Pending)
        .map(|edge| edge.index)
        .collect::<Vec<_>>();
    for edge_index in pending_edges {
        let reason = report
            .aborted_reason
            .as_deref()
            .map(|reason| format!("traversal stopped before this child was visited: {reason}"))
            .unwrap_or_else(|| "child was left pending by an incomplete traversal".to_owned());
        mark_edge_without_attempts(
            report,
            edge_index,
            EdgeStatus::BlockLimitReached,
            reason,
        );
    }

    report.summary.blocks_readable = report.blocks.len();
    report.summary.internal_readable = report
        .blocks
        .iter()
        .filter(|block| block.kind == BlockKind::Internal)
        .count();
    report.summary.leaf_readable = report
        .blocks
        .iter()
        .filter(|block| block.kind == BlockKind::Leaf)
        .count();
    report.summary.maximum_depth_reached = report
        .blocks
        .iter()
        .map(|block| block.depth)
        .max()
        .unwrap_or(0);

    let root_level = report
        .root
        .actual_level
        .or(report.request.root_level);
    report.summary.internal_referenced = (if root_level.map(|level| level > 0).unwrap_or(false) {
        1
    } else {
        0
    }) + report
            .edges
            .iter()
            .filter(|edge| edge.expected.level.map(|level| level > 0).unwrap_or(false))
            .count();
    report.summary.leaf_referenced = (if root_level == Some(0) { 1 } else { 0 })
        + report
            .edges
            .iter()
            .filter(|edge| edge.expected.level == Some(0))
            .count();
    report.summary.blocks_referenced = 1 + report.edges.len();
    report.summary.missing_branches = report.missing_branches.len();
    report.summary.structural_failures = report
        .edges
        .iter()
        .filter(|edge| edge.status == EdgeStatus::StructuralFailure)
        .count()
        + (if report.root.readable && report.root.error.is_some() {
            1
        } else {
            0
        });
    report.summary.cycle_references = report
        .edges
        .iter()
        .filter(|edge| edge.status == EdgeStatus::Cycle)
        .count();
    report.summary.repeated_references = report
        .edges
        .iter()
        .filter(|edge| edge.status == EdgeStatus::AlreadyVisited)
        .count();
    report.summary.checksum_failures = report
        .edges
        .iter()
        .filter(|edge| edge.status == EdgeStatus::ChecksumFailure)
        .count();
    report.summary.generation_mismatches = report
        .edges
        .iter()
        .filter(|edge| edge.status == EdgeStatus::GenerationMismatch)
        .count();
    report.summary.owner_mismatches = report
        .edges
        .iter()
        .filter(|edge| edge.status == EdgeStatus::OwnerMismatch)
        .count();
    report.summary.level_mismatches = report
        .edges
        .iter()
        .filter(|edge| edge.status == EdgeStatus::LevelMismatch)
        .count();
    report.summary.conflict_bytenrs = report.conflicts.len();

    if let Some(root_index) = report.root.block_index {
        if let Some(root) = report.blocks.get(root_index) {
            report.key_range_coverage.root_min = root.key_min;
            report.key_range_coverage.root_max = root.key_max;
        }
    }
    report.key_range_coverage.referenced_ranges = report.edges.len();
    report.key_range_coverage.readable_ranges = report
        .edges
        .iter()
        .filter(|edge| matches!(edge.status, EdgeStatus::Readable | EdgeStatus::AlreadyVisited))
        .count();
    report.key_range_coverage.missing_ranges = report
        .edges
        .iter()
        .filter(|edge| edge.status.is_missing())
        .count();
    report.key_range_coverage.incomplete_ranges = report
        .edges
        .iter()
        .filter(|edge| edge.status.is_missing())
        .map(|edge| IncompleteKeyRange {
            edge_index: edge.index,
            parent_bytenr: edge.parent_bytenr,
            child_bytenr: edge.child_bytenr,
            start: edge.key_start,
            end_exclusive: edge.key_end_exclusive,
            status: edge.status,
        })
        .collect();
}
