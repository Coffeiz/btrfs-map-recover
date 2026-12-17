// SPDX-License-Identifier: GPL-3.0-or-later

use anyhow::{bail, Context, Result};
use btrfs_map_recover::block_read::reader::{execute as block_read, execute_with_block, BlockReadReport, ReadRequest};
use btrfs_map_recover::block_read::source::parse_sources;
use btrfs_map_recover::block_dump::{parse_item_type_filter, parse_tree_block, BlockDumpReport, BlockKind, DumpOptions, DumpSource, DumpSourceMode, ItemPayload};
use btrfs_map_recover::cli::{
    BlockDumpArgs, ChainStitchArgs, Command, DirectorySnapshotArgs, DirectorySnapshotAssembleArgs, DirectorySnapshotCommand,
    FileExportArgs, FsMapArgs, NamespaceReconstructArgs, NamespaceReconstructChainArgs, NamespaceReconstructCommand,
    BuildViewArgs, CompareSnapshotsArgs, MergeReadabilityArgs, RecoveryAuditCommand,
    RecoveryComposeArgs, RecoveryCorrelateArgs, RecoveryDeltaAggregateArgs,
    RecoveryPipelineCommand,
    RecoveryDeltaArgs, RecoveryDeltaCommand, RootSelectionCommand, RootSelectionScoreArgs, ScanIndexCommand, InventoryCommand,
    SnapshotMergeArgs, TreeWalkArgs,
};
use btrfs_map_recover::lineage_resolver::write_outputs as write_lineage_outputs;
use btrfs_map_recover::family_ranking::write_ranking;
use btrfs_map_recover::db::Database;
use btrfs_map_recover::directory_snapshot::{
    assemble as assemble_catalog, build as build_directory_snapshot, dry_run_stats, AssembleOptions, AssembleSummary,
    DirectorySnapshotOptions, DirectorySnapshotSummary,
};
use btrfs_map_recover::root_selection::{
    namespace_score, select_primary, tree_gate_score, Candidate, CandidateMetrics, NamespaceScore,
    SelectionResult, TreeGateScore,
};
use btrfs_map_recover::root_family::{adapt_root_family, AdapterMode, RootFamily};
use btrfs_map_recover::fs_map::{build_fs_map, FsMapOptions, FsMapReport};
use btrfs_map_recover::file_export::{export_files, FileExportOptions, FileExportReport};
use btrfs_map_recover::file_export::source::parse_data_sources;
use btrfs_map_recover::namespace_reconstruct::{
    reconstruct_namespace, NamespaceReconstructOptions, NamespaceReconstructSummary,
};
use btrfs_map_recover::namespace_reconstruct_chain::{reconstruct_chain, NamespaceChainOptions, NamespaceChainSummary};
use btrfs_map_recover::recovery_audit::{
    build_view, compare_snapshots, merge_readability, BuildViewOptions, CompareMode,
    CompareSnapshotsOptions, MergeReadabilityOptions,
};
use btrfs_map_recover::chain_stitch::{
    build_family_index, load_fs_map_sources, resolve_chain, ChainOutcome,
};
use btrfs_map_recover::recovery_compose::{compose, RecoveryComposeOptions, RecoveryComposeSummary};
use btrfs_map_recover::recovery_pipeline::run as run_recovery_pipeline;
use btrfs_map_recover::recovery_correlate::{correlate, RecoveryCorrelateOptions};
use btrfs_map_recover::scan_index::importer::{import_logs, ImportOptions};
use btrfs_map_recover::recovery_delta::{
    run as run_recovery_delta_compare_run, run_aggregate, AggregateOptions, RecoveryDeltaOptions,
};
use btrfs_map_recover::snapshot_merge::{merge_snapshots, SnapshotMergeOptions, SnapshotMergeSummary};
use btrfs_map_recover::tree_walk::{walk_tree, TreeWalkOptions, TreeWalkReport};
mod browse;
mod language;
use std::fs::{create_dir_all, OpenOptions};
use std::io::Write;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};

fn main() {
    if let Err(error) = run() {
        eprintln!("{}: {error:#}", if language::chinese() {"错误"} else {"error"});
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = language::parse();
    let chinese = language::chinese();

    match cli.command {
        Command::Browse { catalog, port } => browse::serve(&catalog, port, chinese)?,
        Command::Guide { zh } => print!("{}", if zh || chinese {include_str!("../docs/workflow.zh-CN.md")} else {include_str!("../docs/workflow.md")}),
        Command::Duplicates { directory } => {
            let report = btrfs_map_recover::file_export::duplicates::audit(&directory)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::RecoveryPipeline { command } => match command {
        RecoveryPipelineCommand::Discover(args) => {
                let manifest = btrfs_map_recover::recovery_pipeline::discover(&args.workspace, &args.output)?;
                println!("discovered pipeline manifest: {}", args.output.display());
                println!("missing evidence: {}", manifest.missing.join(", "));
            }
            RecoveryPipelineCommand::Lineage(args) => {
                let audit = btrfs_map_recover::recovery_pipeline::build_lineage(&args.root_tree, &args.output, &args.audit_report)?;
                println!("lineage roots={} relations={} unresolved={}", audit.root_count, audit.relation_count, audit.unresolved_count);
            }
            RecoveryPipelineCommand::Correlate(args) => {
                let audit = btrfs_map_recover::recovery_pipeline::build_correlate(&args.fs_map_dir, &args.lineage, &args.output, &args.audit_report)?;
                println!("correlate owners={} relations={} undecidable={}", audit.owner_count, audit.relation_count, audit.undecidable_count);
            }
            RecoveryPipelineCommand::Chain(args) => {
                let audit = btrfs_map_recover::recovery_pipeline::build_cross_owner_chain(&args.fs_map_dir, &args.lineage, &args.correlate, &args.output, &args.audit_report)?;
                println!("chain owners={} transitions={} reattached={} unresolved={}", audit.owner_count, audit.transition_count, audit.reattached_count, audit.unresolved_count);
            }
            RecoveryPipelineCommand::SourceGroup(args) => {
                let audit = btrfs_map_recover::recovery_pipeline::build_source_groups(&args.fs_map_dir, &args.lineage, &args.correlate, &args.chain, &args.output, &args.audit_report)?;
                println!("source-groups groups={} members={} versions={} aliases={} unresolved={}", audit.group_count, audit.member_count, audit.version_count, audit.alias_count, audit.unresolved_count);
            }
            RecoveryPipelineCommand::Provenance(args) => {
                let audit = btrfs_map_recover::recovery_pipeline::build_provenance(&args.fs_map_dir, &args.lineage, &args.correlate, &args.chain, &args.source_groups, &args.output, &args.audit_report)?;
                println!("provenance records={} groups={} inode_refs={} extent_refs={} unresolved={}", audit.provenance_count, audit.source_group_count, audit.inode_reference_count, audit.extent_reference_count, audit.unresolved_count);
            }
            RecoveryPipelineCommand::BuildEvidence(args) => {
                let report = btrfs_map_recover::recovery_pipeline::build_evidence(&args.manifest, &args.output, args.strict, args.minimal)?;
                println!("evidence chain status={} missing={}", report.status, report.missing.join(","));
            }
            RecoveryPipelineCommand::ComposePlan(args) => {
                let report = btrfs_map_recover::recovery_pipeline::build_compose_plan(&args.manifest, &args.evidence_manifest, &args.compose_policy, &args.output, args.dry_run)?;
                println!("compose plan owners={} ready_for_compose={} output={}", report.owner_count, report.ready_for_compose, args.output.display());
            }
            RecoveryPipelineCommand::Compose(args) => {
                let summary = compose(&RecoveryComposeOptions { spec: args.spec, output_dir: args.output.clone(), force: args.force })?;
                if args.json { println!("{}", serde_json::to_string_pretty(&summary)?); }
                else { println!("compose entries={} output={}", summary.base_entries_total + summary.new_paths_added, args.output.display()); }
            }
            RecoveryPipelineCommand::NamespacePlan(args) => {
                let report = btrfs_map_recover::recovery_pipeline::build_namespace_plan(&args.fs_map, &args.coverage_report, &args.output)?;
                println!("namespace plan candidates={} ready_for_selection={} output={}", report.candidate_count, report.ready_for_selection, args.output.display());
            }
            RecoveryPipelineCommand::FsMapMaterialize(args) => {
                let report = btrfs_map_recover::recovery_pipeline::materialize_fs_maps(&args.tree_artifacts, &args.output, args.scan_database.as_deref(), args.dry_run)?;
                println!("fs-map materialize owners={} dry_run={} output={}", report.owner_count, args.dry_run, args.output.display());
            }
            RecoveryPipelineCommand::BuildFsMap(args) => {
                let report = btrfs_map_recover::recovery_pipeline::build_fs_map_contract(&args.mode, &args.scan_index, &args.tree_artifacts, args.selection.as_deref(), args.block_source.as_deref(), &args.devices, &args.base_offsets, &args.output, args.dry_run)?;
                println!("build-fs-map mode={} owners={} dry_run={} output={}", args.mode, report.owner_count, report.dry_run, args.output.display());
            }
            RecoveryPipelineCommand::OwnerSelection(args) => {
                let report = btrfs_map_recover::owner_selection::run(&args.fs_map_dir, &args.output, &args.audit_report)?;
                println!("owner-selection owners={} candidates={} output={}", report.owners.len(), report.candidate_count, args.output.display());
            }
            RecoveryPipelineCommand::SelectionPlan(args) => {
                let report = btrfs_map_recover::inventory::write_selection_plan(
                    &args.inventory, &args.output, &args.mode,
                    args.large_owner_threshold, args.large_owner_quota,
                )?;
                println!("selection-plan mode={} owners={} available={} selected={} output={}",
                    report["mode"].as_str().unwrap_or(""),
                    report["owner_count"].as_u64().unwrap_or(0),
                    report["available_candidates"].as_u64().unwrap_or(0),
                    report["selected_candidates"].as_u64().unwrap_or(0),
                    args.output.display());
            }
            RecoveryPipelineCommand::CandidateSelection(args) => {
                let report = btrfs_map_recover::candidate_selection::run(
                    &args.inventory, args.fs_map_dir.as_deref(), &args.output, &args.mode,
                    args.large_owner_threshold, args.large_owner_quota, &args.execution_policy,
                )?;
                println!("candidate-selection mode={} status={} output={}", report.mode, report.status, args.output.display());
            }
            RecoveryPipelineCommand::Run(args) => {
                let report = run_recovery_pipeline(&args.manifest, &args.output, args.minimal, args.compose_spec.as_deref(), args.force)?;
                if args.json { println!("{}", serde_json::to_string_pretty(&report)?); }
                else { println!("pipeline mode={} missing={} output={}", report.mode, report.missing.len(), args.output.display()); }
            }
        }
        Command::FamilyRank(args) => write_ranking(&args.input, &args.output, &args.audit_report)?,
        Command::LineageResolve(args) => write_lineage_outputs(&args.evidence, args.owner5_fs_map, args.owner81909_fs_map, &args.output, &args.audit_report)?,
        Command::MetadataIndex { command } => run_scan_index(command)?,
        Command::Inventory { command } => match command {
            InventoryCommand::Build(args) => {
                let summary = btrfs_map_recover::inventory::build(&args.index, &args.output, args.force)?;
                if args.json { println!("{}", serde_json::to_string_pretty(&summary)?); }
                else { println!("candidate inventory written: {}", args.output.display()); }
            }
        },
        Command::SourceSnapshot(args) => {
            let sources = args.sources.iter().map(|value| {
                let (name, path) = value.split_once('=').ok_or_else(|| anyhow::anyhow!("--source must be NAME=PATH: {value}"))?;
                Ok((name.to_owned(), PathBuf::from(path)))
            }).collect::<Result<Vec<_>>>()?;
            let config = btrfs_map_recover::execution_context::ExportSnapshot {
                chunk_map: args.chunk_map.as_ref().map(|p| p.display().to_string()),
                owner_fs_maps: args.fs_maps.clone(),
                base_offsets: args.base_offsets.clone(),
            };
            let record = if config.chunk_map.is_some() || !config.owner_fs_maps.is_empty() || !config.base_offsets.is_empty() {
                btrfs_map_recover::execution_context::capture_source_snapshot_with_export(&sources, &args.output, args.preflight, config)?
            } else {
                btrfs_map_recover::execution_context::capture_source_snapshot(&sources, &args.output, args.preflight)?
            };
            println!("source-snapshot sources={} source_chain_hash={} output={}", sources.len(), record.source_chain_hash, args.output.display());
        }
        Command::Scanner(args) => {
            let summary = btrfs_map_recover::scanner::run(&btrfs_map_recover::scanner::ScanOptions {
                fsid: hex::decode(args.fsid.replace('-', "")).context("invalid hex UUID")?.try_into().map_err(|_| anyhow::anyhow!("expected 16-byte UUID"))?,
                device: args.device,
                base_offset: args.base_offset,
                lv_start: args.lv_start,
                lv_end: args.lv_end,
                output: args.output.clone(),
                tag: args.tag,
            })?;
            println!("scanner bytes={} candidates={} saved={} output={}", summary.bytes_scanned, summary.header_candidates, summary.saved, args.output.display());
        }
        Command::BlockRead(args) => {
            let json = args.json;
            let sources = parse_sources(
                &args.devices,
                &args.base_offsets,
                args.source.as_deref(),
            )?;
            let report = block_read(ReadRequest {
                database: args.db,
                bytenr: args.bytenr,
                source: args.source,
                lv_offset: args.lv_offset,
                expected_bytenr: args.expected_bytenr,
                expected_owner: args.expected_owner,
                expected_generation: args.expected_generation,
                expected_level: args.expected_level,
                nodesize: args.nodesize,
                checksum: args.checksum,
                sources,
                output: args.output,
                force: args.force,
                all_candidates: args.all_candidates,
            })?;

            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_block_read_report(&report);
            }
        }
        Command::BlockDump(args) => run_block_dump(args)?,
        Command::TreeWalk(args) => run_tree_walk(args)?,
        Command::FsMap(args) => run_fs_map(args)?,
        Command::FileExport(args) => run_file_export(args)?,
        Command::DirectorySnapshot { command } => match command {
            DirectorySnapshotCommand::Build(args) => run_directory_snapshot(args)?,
            DirectorySnapshotCommand::Assemble(args) => run_directory_snapshot_assemble(args)?,
        },
        Command::SnapshotMerge(args) => run_snapshot_merge(args)?,
        Command::NamespaceReconstruct { command } => match command {
            NamespaceReconstructCommand::Chain(args) => run_namespace_reconstruct_chain(args)?,
            NamespaceReconstructCommand::Correlate(args) => run_namespace_reconstruct(args)?,
        },
        Command::RecoveryCompose(args) => run_recovery_compose(args)?,
        Command::RecoveryAudit { command } => match command {
            RecoveryAuditCommand::BuildView(args) => run_build_view(args)?,
            RecoveryAuditCommand::MergeReadability(args) => run_merge_readability(args)?,
            RecoveryAuditCommand::CompareSnapshots(args) => run_compare_snapshots(args)?,
        },
        Command::RecoveryDelta { command } => match command {
            RecoveryDeltaCommand::Compare(args) => run_recovery_delta_compare(args)?,
            RecoveryDeltaCommand::Aggregate(args) => run_recovery_delta_aggregate(args)?,
        },
        Command::RootSelection { command } => match command {
            RootSelectionCommand::Score(args) => run_root_selection_score(args)?,
        },
        Command::RecoveryCorrelate(args) => run_recovery_correlate(args)?,
        Command::ChainStitch(args) => run_chain_stitch(args)?,
    }

    Ok(())
}

fn run_scan_index(command: ScanIndexCommand) -> Result<()> {
    match command {
        ScanIndexCommand::Import(args) => {
            if args.batch_size == 0 {
                bail!("--batch-size must be greater than zero");
            }

            let summary = import_logs(
                &args.db,
                &args.logs,
                &ImportOptions {
                    strict: args.strict,
                    batch_size: args.batch_size,
                    quiet_errors: args.json,
                },
            )?;

            if args.json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!("database: {}", args.db.display());
                println!("files: {}", summary.files.len());
                println!("lines read: {}", summary.lines_read);
                println!("inserted: {}", summary.inserted);
                println!("duplicates: {}", summary.duplicates);
                println!("failed: {}", summary.failed);
                println!("blank: {}", summary.blank);
                for file in &summary.files {
                    println!(
                        "  {}: inserted={}, duplicates={}, failed={}, blank={}",
                        file.path, file.inserted, file.duplicates, file.failed, file.blank
                    );
                }
                if !summary.issues.is_empty() {
                    println!("parse issues (first {}):", summary.issues.len());
                    for issue in &summary.issues {
                        println!(
                            "  {}:{}: {} [{}]",
                            issue.file, issue.line, issue.reason, issue.preview
                        );
                    }
                }
            }
        }
        ScanIndexCommand::Stats(args) => {
            let db = Database::open_read_only(&args.db)?;
            let report = db.stats(args.owner)?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                report.print_human();
            }
        }
        ScanIndexCommand::Find(args) => {
            let db = Database::open_read_only(&args.db)?;
            let rows = db.find_bytenr(args.bytenr)?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&rows)?);
            } else if rows.is_empty() {
                println!("no records found for bytenr {}", args.bytenr);
            } else {
                for row in rows {
                    println!(
                        "{}|{}|lv={}|bytenr={}|owner={}|gen={}|level={}|n={}|key={}|{}:{}",
                        row.record_type,
                        row.source,
                        row.physical_offset,
                        row.bytenr,
                        row.owner,
                        row.generation,
                        row.level,
                        row.nritems,
                        row.first_key
                            .map(|value| value.to_string())
                            .unwrap_or_else(|| "-".to_owned()),
                        row.source_file,
                        row.source_line
                    );
                }
            }
        }
        ScanIndexCommand::Roots(args) => {
            let db = Database::open_read_only(&args.db)?;
            let rows = db.roots(args.owner, args.level, args.min_generation, args.limit)?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&rows)?);
            } else if rows.is_empty() {
                println!("no candidate roots found for owner {}", args.owner);
            } else {
                for row in rows {
                    println!(
                        "owner={} level={} gen={} bytenr={} source={} lv={} type={} n={} key={}",
                        row.owner,
                        row.level,
                        row.generation,
                        row.bytenr,
                        row.source,
                        row.physical_offset,
                        row.record_type,
                        row.nritems,
                        row.first_key
                            .map(|value| value.to_string())
                            .unwrap_or_else(|| "-".to_owned())
                    );
                }
            }
        }
    }

    Ok(())
}

fn print_block_read_report(report: &BlockReadReport) {
    println!("mode: {:?}", report.mode);
    if let Some(bytenr) = report.requested_bytenr {
        println!("logical: {bytenr}");
    }
    println!("nodesize: {}", report.nodesize);
    println!("candidates found: {}", report.candidates_found);
    println!("attempts: {}", report.attempts.len());

    if let Some(index) = report.selected_attempt {
        let selected = &report.attempts[index];
        println!("selected candidate: {}", index + 1);
        println!("source: {}", selected.source);
        if let Some(offset) = selected.file_offset {
            println!("physical: {offset}");
        }
        if let Some(checksum) = &selected.checksum {
            println!(
                "checksum: {}{}",
                if checksum.valid { "valid" } else { "invalid" },
                checksum
                    .algorithm
                    .map(|algorithm| format!(" ({algorithm})"))
                    .unwrap_or_default()
            );
        }
        if let Some(header) = &selected.header {
            println!("owner: {}", header.owner);
            println!("generation: {}", header.generation);
            println!("level: {}", header.level);
        }
    } else {
        println!("selected candidate: none");
    }

    for (index, attempt) in report.attempts.iter().enumerate() {
        let marker = if report.selected_attempt == Some(index) {
            "selected"
        } else if attempt.valid {
            "valid"
        } else {
            "failed"
        };
        println!("candidate {} [{}]", index + 1, marker);
        println!("  source: {}", attempt.source);
        println!("  device: {}", attempt.device);
        println!("  lv offset: {}", attempt.lv_offset);
        println!("  base offset: {}", attempt.base_offset);
        if let Some(offset) = attempt.file_offset {
            println!("  physical/file offset: {offset}");
        }
        if let Some(checksum) = &attempt.checksum {
            println!(
                "  checksum: {}{}",
                if checksum.valid { "valid" } else { "invalid" },
                checksum
                    .algorithm
                    .map(|algorithm| format!(" ({algorithm})"))
                    .unwrap_or_default()
            );
        }
        if let Some(header) = &attempt.header {
            println!("  header.bytenr: {}", header.bytenr);
            println!("  owner: {}", header.owner);
            println!("  generation: {}", header.generation);
            println!("  level: {}", header.level);
            println!("  nritems: {}", header.nritems);
        }
        for check in &attempt.checks {
            println!(
                "  {}: {} (expected {}, actual {})",
                check.field,
                if check.valid { "valid" } else { "mismatch" },
                check.expected,
                check.actual
            );
        }
        if let Some(error) = &attempt.error {
            println!("  error: {error}");
        }
    }

    if let Some(output) = &report.output {
        println!("output: {output}");
    }
}


fn run_block_dump(args: BlockDumpArgs) -> Result<()> {
    if args.hex_limit == 0 {
        bail!("--hex-limit must be greater than zero");
    }
    if args.nodesize < 4096 || !args.nodesize.is_power_of_two() || args.nodesize > 65536 {
        bail!("--nodesize must be a power of two between 4096 and 65536");
    }

    let item_type = match args.item_type.as_deref() {
        Some(value) => Some(parse_item_type_filter(value).with_context(|| {
            format!("unknown --item-type `{value}`; use a symbolic name such as EXTENT_DATA or a numeric u8 value")
        })?),
        None => None,
    };
    let options = DumpOptions {
        nodesize: args.nodesize,
        checksum: args.checksum,
        raw_items: args.raw_items,
        hex_limit: args.hex_limit,
        item_type,
        item_type_label: args.item_type.clone(),
        item_index: args.item_index,
    };

    let input_mode = args.input.is_some();
    let read_mode = args.db.is_some()
        || args.bytenr.is_some()
        || args.lv_offset.is_some()
        || !args.devices.is_empty();
    if input_mode == read_mode {
        bail!("choose exactly one source: --input, or block-read arguments (--db + --bytenr + --device, or --source + --lv-offset + --device)");
    }

    let (block, source) = if let Some(input) = args.input {
        let block = std::fs::read(&input)
            .with_context(|| format!("failed to read input block {}", input.display()))?;
        (
            block,
            DumpSource {
                mode: DumpSourceMode::File,
                input: Some(input.display().to_string()),
                requested_bytenr: None,
                block_read: None,
            },
        )
    } else {
        let sources = parse_sources(&args.devices, &args.base_offsets, args.source.as_deref())?;
        let result = execute_with_block(ReadRequest {
            database: args.db,
            bytenr: args.bytenr,
            source: args.source,
            lv_offset: args.lv_offset,
            expected_bytenr: args.expected_bytenr,
            expected_owner: args.expected_owner,
            expected_generation: args.expected_generation,
            expected_level: args.expected_level,
            nodesize: args.nodesize,
            checksum: args.checksum,
            sources,
            output: None,
            force: false,
            all_candidates: false,
        })?;
        let block = result.selected_block.context(
            "block-read found no fully valid candidate; export a specific candidate and use --input for forensic parsing of an invalid block",
        )?;
        let requested_bytenr = result.report.requested_bytenr;
        (
            block,
            DumpSource {
                mode: DumpSourceMode::BlockRead,
                input: None,
                requested_bytenr,
                block_read: Some(result.report),
            },
        )
    };

    let report = parse_tree_block(&block, source, &options)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_block_dump_report(&report);
    }
    Ok(())
}

fn print_block_dump_report(report: &BlockDumpReport) {
    println!("schema: {}", report.schema_version);
    println!("source mode: {:?}", report.source.mode);
    if let Some(input) = &report.source.input {
        println!("input: {input}");
    }
    if let Some(bytenr) = report.source.requested_bytenr {
        println!("requested logical: {bytenr}");
    }
    println!(
        "checksum: {}{}",
        if report.verification.checksum.valid { "valid" } else { "invalid" },
        report
            .verification
            .checksum
            .algorithm
            .map(|algorithm| format!(" ({algorithm})"))
            .unwrap_or_default()
    );
    println!(
        "block size: {} (expected {})",
        report.verification.block_size_actual, report.verification.block_size_expected
    );
    println!("fsid: {}", report.header.fsid);
    println!("bytenr: {}", report.header.bytenr);
    println!("flags: {:#x}", report.header.flags);
    println!("chunk tree uuid: {}", report.header.chunk_tree_uuid);
    println!("generation: {}", report.header.generation);
    println!("owner: {}", report.header.owner);
    println!("nritems: {}", report.header.nritems);
    println!("level: {}", report.header.level);
    println!("kind: {:?}", report.block_kind);
    println!("structural valid: {}", report.structural_valid);
    println!("trusted: {}", report.trusted);

    match report.block_kind {
        BlockKind::Internal => {
            println!("pointers: {}", report.pointers.len());
            for pointer in &report.pointers {
                println!(
                    "  [{}] key=({} {} {}) child={} gen={} aligned={} generation_plausible={}",
                    pointer.index,
                    pointer.key.objectid,
                    pointer.item_type_name,
                    pointer.key.offset,
                    pointer.child_bytenr,
                    pointer.child_generation,
                    pointer.aligned,
                    pointer.generation_plausible
                );
            }
        }
        BlockKind::Leaf => {
            println!("items returned: {}", report.items.len());
            for item in &report.items {
                println!(
                    "  [{}] key=({} {} {}) data={}+{} range={:?}..{:?}",
                    item.index,
                    item.key.objectid,
                    item.item_type_name,
                    item.key.offset,
                    item.data_offset,
                    item.data_size,
                    item.payload_start,
                    item.payload_end
                );
                print_payload_summary(&item.payload, "    ");
            }
        }
    }

    if !report.issues.is_empty() {
        println!("issues: {}", report.issues.len());
        for issue in &report.issues {
            println!(
                "  {:?} {}{}: {}",
                issue.severity,
                issue.code,
                issue
                    .item_index
                    .map(|index| format!(" [item {index}]"))
                    .unwrap_or_default(),
                issue.message
            );
        }
    }
}

fn print_payload_summary(payload: &ItemPayload, indent: &str) {
    match payload {
        ItemPayload::InodeItem(item) => println!(
            "{indent}inode size={} nbytes={} mode={:#o} uid={} gid={} nlink={}",
            item.size, item.nbytes, item.mode, item.uid, item.gid, item.nlink
        ),
        ItemPayload::InodeRef(entries) => {
            for entry in entries {
                println!("{indent}inode ref index={} name={:?}", entry.index, entry.name);
            }
        }
        ItemPayload::DirItem(entries) | ItemPayload::DirIndex(entries) => {
            for entry in entries {
                println!(
                    "{indent}dir entry name={:?} type={} location=({} {} {}) transid={}",
                    entry.name,
                    entry.entry_type_name,
                    entry.location.objectid,
                    entry.location.item_type,
                    entry.location.offset,
                    entry.transid
                );
            }
        }
        ItemPayload::ExtentData(item) => println!(
            "{indent}extent type={} compression={} ram_bytes={} disk_bytenr={:?} disk_num_bytes={:?} extent_offset={:?} num_bytes={:?}",
            item.extent_type_name,
            item.compression_name,
            item.ram_bytes,
            item.disk_bytenr,
            item.disk_num_bytes,
            item.extent_offset,
            item.num_bytes
        ),
        ItemPayload::RootItem(item) => println!(
            "{indent}root bytenr={} generation={} level={} refs={} bytes_used={}",
            item.bytenr, item.generation, item.level, item.refs, item.bytes_used
        ),
        ItemPayload::RootRef(item) => println!(
            "{indent}root ref dirid={} sequence={} name={:?}",
            item.dirid, item.sequence, item.name
        ),
        ItemPayload::Unknown(raw) => println!(
            "{indent}unknown payload size={} hex={}{}",
            raw.size,
            raw.hex,
            if raw.truncated { "..." } else { "" }
        ),
        ItemPayload::Malformed(item) => println!(
            "{indent}malformed {}: {} ({} bytes)",
            item.item_type_name, item.error, item.raw.size
        ),
        ItemPayload::NotParsed => println!("{indent}payload not parsed due to invalid range"),
    }
}

fn run_tree_walk(args: TreeWalkArgs) -> Result<()> {
    let sources = parse_sources(&args.devices, &args.base_offsets, None)?;
    let options = TreeWalkOptions {
        database: args.db,
        owner: args.owner,
        root_bytenr: args.root_bytenr,
        root_generation: args.root_generation,
        root_level: args.root_level,
        nodesize: args.nodesize,
        checksum: args.checksum,
        sources: sources.clone(),
        max_blocks: args.max_blocks,
        max_depth: args.max_depth,
        fail_on_missing: args.fail_on_missing,
        progress: args.progress,
        snapshot_shared_owner: args.snapshot_shared_owner,
        lineage_evidence: args.lineage_evidence,
        verified_block_cache: args.verified_block_cache,
        instrumentation_report: args.instrumentation_report,
    };
    let report = walk_tree(&options)?;
    let generation_label = report
        .root
        .actual_generation
        .or(report.request.root_generation)
        .map(|generation| generation.to_string())
        .unwrap_or_else(|| "unknown".to_owned());
    let output = args.output.unwrap_or_else(|| {
        PathBuf::from("trees").join(format!(
            "owner-{}-gen-{}.json",
            report.request.owner, generation_label
        ))
    });
    write_tree_walk_report(&output, &report, &sources, args.force)?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_tree_walk_report(&report);
        println!("output: {}", output.display());
    }

    if args.fail_on_missing && !report.missing_branches.is_empty() {
        bail!(
            "tree walk found {} missing or invalid branches",
            report.missing_branches.len()
        );
    }
    Ok(())
}


fn run_fs_map(args: FsMapArgs) -> Result<()> {
    let tree_file = std::fs::File::open(&args.tree)
        .with_context(|| format!("failed to open tree report {}", args.tree.display()))?;
    let tree: TreeWalkReport = serde_json::from_reader(tree_file)
        .with_context(|| format!("invalid tree report JSON {}", args.tree.display()))?;
    let generation_label = tree
        .root
        .actual_generation
        .or(tree.request.root_generation)
        .map(|generation| generation.to_string())
        .unwrap_or_else(|| "unknown".to_owned());
    let output = args.output.unwrap_or_else(|| {
        PathBuf::from("maps").join(format!(
            "owner-{}-gen-{}.sqlite",
            tree.request.owner, generation_label
        ))
    });
    let report_output = args.report.unwrap_or_else(|| {
        output.with_file_name(format!(
            "owner-{}-gen-{}.report.json",
            tree.request.owner, generation_label
        ))
    });
    let sources = parse_sources(&args.devices, &args.base_offsets, None)?;
    let report = build_fs_map(&FsMapOptions {
        tree_report: args.tree,
        scan_database: args.db,
        map_database: output.clone(),
        report_output: report_output.clone(),
        sources,
        strict: args.strict,
        progress: args.progress,
        force: args.force,
        verified_block_cache: args.verified_block_cache,
        instrumentation_report: args.instrumentation_report,
    })?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_fs_map_report(&report);
        println!("map database: {}", output.display());
        println!("report: {}", report_output.display());
    }
    Ok(())
}


fn run_file_export(args: FileExportArgs) -> Result<()> {
    let sources = parse_data_sources(&args.devices, &args.base_offsets)?;
    let report_output = args
        .report
        .unwrap_or_else(|| args.output.join("file-export.report.json"));
    let report = export_files(&FileExportOptions {
        map_database: args.map_database,
        chunk_map: args.chunk_map,
        output_root: args.output,
        report_output: report_output.clone(),
        path: args.path,
        inode: args.inode,
        selection: args.selection,
        alias_policy: args.alias_policy,
        recursive: args.recursive,
        include_synthetic: args.include_synthetic,
        allow_partial: args.allow_partial,
        verify_copies: args.verify_copies,
        no_hash: args.no_hash,
        dry_run: args.dry_run,
        strict: args.strict,
        force: args.force,
        progress: args.progress,
        max_files: args.max_files,
        max_extent_bytes: args.max_extent_bytes,
        sources,
        nodesize: args.nodesize,
        force_base_offset: args.force_base_offset,
        phase_timing_report: args.phase_timing_report,
        content_hash_policy: args.content_hash_policy,
    })?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_file_export_report(&report);
        println!("report: {}", report_output.display());
    }
    Ok(())
}

fn run_directory_snapshot(args: DirectorySnapshotArgs) -> Result<()> {
    if args.fs_map_dbs.is_empty() && args.tree_walk_reports.is_empty() {
        bail!("at least one --fs-map or --tree-walk input is required");
    }
    let options = DirectorySnapshotOptions {
        fs_map_dbs: args.fs_map_dbs,
        tree_walk_reports: args.tree_walk_reports,
        manifest: args.manifest,
        output_dir: args.output.clone(),
        dry_run: args.dry_run,
        force: args.force,
        max_placeholder_files_per_owner: args.max_placeholder_files_per_owner,
        tool_commit: args.tool_commit,
    };
    let summary = if args.dry_run {
        dry_run_stats(&options)?
    } else {
        build_directory_snapshot(&options)?
    };
    if args.json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        print_directory_snapshot_summary(&summary);
        if !args.dry_run {
            println!("output: {}", args.output.display());
        }
    }
    Ok(())
}

fn print_directory_snapshot_summary(summary: &DirectorySnapshotSummary) {
    println!("schema: {}", summary.schema_version);
    println!("tool version: {}", summary.tool_version);
    println!("dry_run: {}", summary.dry_run);
    println!("owners processed: {}", summary.owners.len());
    for owner in &summary.owners {
        println!(
            "  owner={} fs_map={} inodes={} resolved={} orphan={} conflicts={} invalid={} content(c/p/m/u)={}/{}/{}/{}",
            owner.owner,
            owner.has_fs_map,
            owner.inode_count,
            owner.resolved_path_count,
            owner.orphan_count,
            owner.conflict_count,
            owner.invalid_entry_count,
            owner.content_complete_count,
            owner.content_partial_count,
            owner.content_missing_count,
            owner.content_unknown_count,
        );
    }
    println!(
        "totals: nodes={} paths={} conflicts={}",
        summary.total_nodes, summary.total_paths, summary.total_conflicts
    );
}

#[derive(serde::Deserialize)]
struct ScoreInputCandidate {
    id: String,
    metrics: CandidateMetrics,
}

#[derive(serde::Deserialize)]
struct ScoreInputOwner {
    owner: u64,
    candidates: Vec<ScoreInputCandidate>,
}

#[derive(serde::Serialize)]
struct ScoreOutputCandidate {
    id: String,
    tree_gate: TreeGateScore,
    /// `None` when this candidate has no fs-map evidence yet -- Stage 2
    /// namespace scoring requires it and cannot run without it.
    namespace: Option<NamespaceScore>,
}

#[derive(serde::Serialize)]
struct ScoreOutputOwner {
    owner: u64,
    candidate_count: usize,
    all_scores: Vec<ScoreOutputCandidate>,
    selection: Option<SelectionResult<String>>,
}

fn run_root_selection_score(args: RootSelectionScoreArgs) -> Result<()> {
    let input_text = std::fs::read_to_string(&args.input)
        .with_context(|| format!("failed to read {}", args.input.display()))?;
    let owners: Vec<ScoreInputOwner> = serde_json::from_str(&input_text)
        .with_context(|| format!("invalid input JSON in {}", args.input.display()))?;

    let mut results = Vec::with_capacity(owners.len());
    for owner_group in owners {
        let candidates: Vec<Candidate<String>> = owner_group
            .candidates
            .iter()
            .map(|c| Candidate { id: c.id.clone(), metrics: c.metrics })
            .collect();
        let all_scores = owner_group
            .candidates
            .iter()
            .map(|c| {
                let has_fs_map =
                    c.metrics.inode_count > 0 || c.metrics.resolved_path_count > 0 || c.metrics.orphan_count > 0;
                ScoreOutputCandidate {
                    id: c.id.clone(),
                    tree_gate: tree_gate_score(&c.metrics),
                    namespace: has_fs_map.then(|| namespace_score(&c.metrics)),
                }
            })
            .collect();
        let selection = select_primary(&candidates);
        results.push(ScoreOutputOwner {
            owner: owner_group.owner,
            candidate_count: candidates.len(),
            all_scores,
            selection,
        });
    }

    let output_json = serde_json::to_string_pretty(&results)?;
    std::fs::write(&args.output, &output_json)
        .with_context(|| format!("failed to write {}", args.output.display()))?;
    if args.json {
        println!("{output_json}");
    } else {
        for owner in &results {
            if let Some(sel) = &owner.selection {
                let historical_count = sel
                    .outcomes
                    .iter()
                    .filter(|(_, o)| *o == btrfs_map_recover::root_selection::CandidateOutcome::Historical)
                    .count();
                println!(
                    "owner={} candidates={} primary={:?} historical={} reason={}",
                    owner.owner,
                    owner.candidate_count,
                    sel.primary,
                    historical_count,
                    sel.selection_reason
                );
            } else {
                println!("owner={} candidates=0 (no candidates to score)", owner.owner);
            }
        }
        println!("output: {}", args.output.display());
    }
    Ok(())
}

fn run_recovery_correlate(args: RecoveryCorrelateArgs) -> Result<()> {
    let summary = correlate(&RecoveryCorrelateOptions {
        left_fs_map: args.left_fs_map,
        left_owner: args.left_owner,
        right_fs_map: args.right_fs_map,
        right_owner: args.right_owner,
        output_dir: args.output.clone(),
        cache_dir: args.cache_dir,
        max_matches_per_fingerprint: args.max_matches_per_fingerprint,
        force: args.force,
    })?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!(
            "left owner={} right owner={}",
            summary.left_owner, summary.right_owner
        );
        println!(
            "only_in_left={} only_in_right={} same_path_same_content={} (physical={} inline={} size_fallback={}) same_path_different_content={} same_path_unknown_content={}",
            summary.only_in_left, summary.only_in_right, summary.same_path_same_content,
            summary.same_path_same_content_by_physical_fingerprint, summary.same_path_same_content_by_inline_hash,
            summary.same_path_same_content_by_size_complete_fallback,
            summary.same_path_different_content, summary.same_path_unknown_content
        );
        println!(
            "same_content_different_path_groups={} partial_to_complete={} fingerprint_groups_total={}",
            summary.same_content_different_path_groups, summary.partial_to_complete, summary.fingerprint_groups_total
        );
        println!(
            "left orphans={} (candidates found={}), right orphans={} (candidates found={})",
            summary.left_orphan_inodes_total, summary.left_orphan_candidates_found,
            summary.right_orphan_inodes_total, summary.right_orphan_candidates_found
        );
        println!("output: {}", args.output.display());
    }
    Ok(())
}

fn run_namespace_reconstruct(args: NamespaceReconstructArgs) -> Result<()> {
    let summary = reconstruct_namespace(&NamespaceReconstructOptions {
        spec: args.spec,
        output_dir: args.output.clone(),
        force: args.force,
    })?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        print_namespace_reconstruct_summary(&summary);
        println!("output: {}", args.output.display());
    }
    Ok(())
}

fn run_build_view(args: BuildViewArgs) -> Result<()> {
    let summary = build_view(&BuildViewOptions {
        owner: args.owner,
        fs_map: args.fs_map,
        output_dir: args.output.clone(),
        force: args.force,
        source_snapshot_owner: args.source_snapshot_owner,
    })?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!(
            "owner={} total_paths={} directories={} regular_files={} symlinks={} empty={} unmapped={} logical_bytes={}",
            summary.owner, summary.total_paths, summary.directories, summary.regular_files,
            summary.symlinks, summary.empty_files, summary.unmapped_files, summary.total_logical_bytes
        );
        println!("output: {}", args.output.display());
    }
    Ok(())
}

fn run_merge_readability(args: MergeReadabilityArgs) -> Result<()> {
    let summary = merge_readability(&MergeReadabilityOptions {
        view: args.view,
        report: args.report,
        output_dir: args.output.clone(),
        force: args.force,
    })?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!(
            "logical_files={} logical_bytes={} really_read_files={} export_ready={}",
            summary.logical_files, summary.logical_bytes, summary.really_read_files, summary.export_ready_count
        );
        for (status, count) in &summary.status_counts {
            println!("  {status}: {count}");
        }
        println!("output: {}", args.output.display());
    }
    Ok(())
}

fn parse_owner_path(spec: &str) -> Result<(u64, std::path::PathBuf)> {
    let (owner_str, path_str) = spec.split_once('=').with_context(|| format!("expected OWNER=path, got `{spec}`"))?;
    let owner: u64 = owner_str.parse().with_context(|| format!("invalid owner in `{spec}`"))?;
    Ok((owner, std::path::PathBuf::from(path_str)))
}

fn run_compare_snapshots(args: CompareSnapshotsArgs) -> Result<()> {
    let primary = parse_owner_path(&args.primary)?;
    let snapshots = args.snapshots.iter().map(|s| parse_owner_path(s)).collect::<Result<Vec<_>>>()?;
    let mode = match args.mode.as_str() {
        "summary" => CompareMode::Summary,
        "strict" => CompareMode::Strict,
        other => bail!("--mode must be `summary` or `strict`, got `{other}`"),
    };
    let summary = compare_snapshots(&CompareSnapshotsOptions {
        primary,
        snapshots,
        mode,
        output_dir: args.output.clone(),
        force: args.force,
    })?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!(
            "mode={} equivalent_files={} different_files={} primary_only={} snapshot_only={} conflicts={}",
            summary.mode, summary.equivalent_files, summary.different_files, summary.primary_only,
            summary.snapshot_only, summary.conflicts
        );
        println!("output: {}", args.output.display());
    }
    Ok(())
}

fn run_recovery_compose(args: RecoveryComposeArgs) -> Result<()> {
    let spec = match (args.spec, args.root_family) {
        (Some(spec), None) => spec,
        (None, Some(manifest)) => {
            let family: RootFamily = serde_json::from_str(&std::fs::read_to_string(&manifest)?)
                .with_context(|| format!("invalid RootFamily manifest {}", manifest.display()))?;
            let plan = adapt_root_family(&family, AdapterMode::Formal)?;
            let template = family.compose_spec_template.clone().ok_or_else(|| anyhow::anyhow!("RootFamily manifest must provide compose_spec_template for formal compose"))?;
            let mut value: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&template)?)?;
            let groups = value.get_mut("source_groups").and_then(|v| v.as_array_mut()).ok_or_else(|| anyhow::anyhow!("compose template has no source_groups[]"))?;
            let group = groups.iter_mut().find(|g| g.get("group_id").and_then(|v| v.as_str()) == Some(&plan.group_id)).ok_or_else(|| anyhow::anyhow!("compose template missing group {}", plan.group_id))?;
            group["lineage_owner"] = serde_json::json!(plan.lineage_owner);
            group["merge_policy"] = serde_json::json!(plan.merge_policy);
            let sources = group.get_mut("sources").and_then(|v| v.as_array_mut()).ok_or_else(|| anyhow::anyhow!("compose group has no sources[]"))?;
            for source in &plan.sources {
                if let Some(existing) = sources.iter_mut().find(|s| s.get("owner").and_then(|v| v.as_u64()) == Some(source.owner)) {
                    existing["role"] = serde_json::json!(source.role);
                } else {
                    sources.push(serde_json::json!({"owner": source.owner, "fs_map": source.fs_map, "role": source.role, "source_snapshot_owner": source.source_snapshot_owner}));
                }
            }
            let generated = args.output.join(".root-family-adapter-spec.json");
            if generated.exists() && !args.force { bail!("refusing to reuse generated RootFamily spec {}; use --force", generated.display()); }
            std::fs::create_dir_all(&args.output)?;
            std::fs::write(&generated, serde_json::to_vec_pretty(&value)?)?;
            generated
        }
        _ => bail!("exactly one of --spec or --root-family is required"),
    };
    let summary = compose(&RecoveryComposeOptions {
        spec,
        output_dir: args.output.clone(),
        force: args.force,
    })?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        print_recovery_compose_summary(&summary);
        println!("output: {}", args.output.display());
    }
    Ok(())
}

fn run_chain_stitch(args: ChainStitchArgs) -> Result<()> {
    if args.output.exists() {
        if args.output.read_dir()?.next().is_some() && !args.force {
            bail!(
                "refusing to overwrite non-empty output directory {} (pass --force)",
                args.output.display()
            );
        }
    } else {
        create_dir_all(&args.output)?;
    }

    let sources = load_fs_map_sources(&args.fs_maps)?;
    let (edges, resolved_paths) = build_family_index(&sources)?;

    #[derive(serde::Deserialize)]
    struct AnchorLine {
        inode: u64,
    }
    let anchors_text = std::fs::read_to_string(&args.anchors)
        .with_context(|| format!("failed to read {}", args.anchors.display()))?;
    let mut anchor_inodes = Vec::new();
    for line in anchors_text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let anchor: AnchorLine = serde_json::from_str(line)
            .with_context(|| format!("failed to parse anchors line: {line}"))?;
        anchor_inodes.push(anchor.inode);
    }
    anchor_inodes.sort_unstable();
    anchor_inodes.dedup();

    let resolved_path = args.output.join("resolved.jsonl");
    let unresolved_path = args.output.join("unresolved.jsonl");
    let conflicts_path = args.output.join("conflicts.jsonl");
    let mut resolved_file = OpenOptions::new().create(true).write(true).truncate(true).open(&resolved_path)?;
    let mut unresolved_file = OpenOptions::new().create(true).write(true).truncate(true).open(&unresolved_path)?;
    let mut conflicts_file = OpenOptions::new().create(true).write(true).truncate(true).open(&conflicts_path)?;

    let mut resolved_count = 0usize;
    let mut unresolved_count = 0usize;
    let mut conflict_count = 0usize;

    for inode in &anchor_inodes {
        let outcome = resolve_chain(*inode, &edges, &resolved_paths);
        let record = serde_json::json!({"anchor_inode": inode, "outcome": &outcome});
        match &outcome {
            ChainOutcome::Resolved { .. } => {
                resolved_count += 1;
                writeln!(resolved_file, "{}", serde_json::to_string(&record)?)?;
            }
            ChainOutcome::Unresolved { .. } => {
                unresolved_count += 1;
                writeln!(unresolved_file, "{}", serde_json::to_string(&record)?)?;
            }
            ChainOutcome::Conflict { .. } => {
                conflict_count += 1;
                writeln!(conflicts_file, "{}", serde_json::to_string(&record)?)?;
            }
        }
    }

    let summary = serde_json::json!({
        "anchors_total": anchor_inodes.len(),
        "resolved": resolved_count,
        "unresolved": unresolved_count,
        "conflicts": conflict_count,
        "fs_maps_used": sources.iter().map(|s| s.owner).collect::<Vec<_>>(),
    });
    std::fs::write(args.output.join("summary.json"), serde_json::to_string_pretty(&summary)?)?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!(
            "chain-stitch: {} anchors, {} resolved, {} unresolved, {} conflicts",
            anchor_inodes.len(), resolved_count, unresolved_count, conflict_count
        );
        println!("output: {}", args.output.display());
    }
    Ok(())
}

fn print_recovery_compose_summary(s: &RecoveryComposeSummary) {
    println!("base_entries_total: {}", s.base_entries_total);
    println!("main_tree_entries_total: {}", s.main_tree_entries_total);
    println!("new_paths_added: {}", s.new_paths_added);
    println!("synthetic_directories: {}", s.synthetic_directories);
    println!("conflicts: {} versions: {}", s.conflicts, s.versions);
    println!("unresolved: {} candidates: {}", s.unresolved, s.candidates);
}

fn run_namespace_reconstruct_chain(args: NamespaceReconstructChainArgs) -> Result<()> {
    let summary = reconstruct_chain(&NamespaceChainOptions {
        fs_map: args.fs_map,
        owner: args.owner,
        output_dir: args.output.clone(),
        force: args.force,
        min_distinct_suffixes_high: args.min_distinct_suffixes_high,
        min_distinct_fingerprints_high: args.min_distinct_fingerprints_high,
    })?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        print_namespace_chain_summary(&summary);
        println!("output: {}", args.output.display());
    }
    Ok(())
}

fn print_namespace_chain_summary(summary: &NamespaceChainSummary) {
    println!("owner: {}", summary.owner);
    println!("total_orphan_inodes_examined: {}", summary.total_orphan_inodes_examined);
    println!("reattached_with_real_path_count (high): {}", summary.reattached_with_real_path_count);
    println!(
        "break_group_count: {} (high={} medium={} low={})",
        summary.break_group_count, summary.break_groups_high, summary.break_groups_medium, summary.break_groups_low
    );
    println!("unresolved_orphan_count: {}", summary.unresolved_orphan_count);
}

fn print_namespace_reconstruct_summary(summary: &NamespaceReconstructSummary) {
    println!("schema: {}", summary.schema_version);
    println!("sources: {}", summary.sources_total);
    println!(
        "mounts: relations={} paths={} cycles={}",
        summary.mount_relations_loaded, summary.mount_paths_total, summary.mount_cycles
    );
    println!(
        "paths: resolved_regular={} fingerprinted={}",
        summary.resolved_regular_paths, summary.fingerprinted_paths
    );
    println!(
        "evidence: shared_fingerprint_groups={} matches={} overcrowded_skipped={}",
        summary.shared_fingerprint_groups,
        summary.evidence_matches,
        summary.overcrowded_fingerprint_groups_skipped
    );
    println!(
        "hypotheses: {} (high: {}, medium: {}, ambiguous: {})",
        summary.prefix_hypotheses,
        summary.high_confidence_hypotheses,
        summary.medium_confidence_hypotheses,
        summary.ambiguous_hypotheses
    );
    for source in &summary.sources {
        println!(
            "  {} owner={} root={} gen={:?} resolved={} fingerprinted={} mounts={}",
            source.id,
            source.owner,
            source.root.root_bytenr,
            source.root.root_generation,
            source.resolved_regular_paths,
            source.fingerprinted_paths,
            if source.mount_paths.is_empty() {
                "(unresolved)".to_owned()
            } else {
                source.mount_paths.join(",")
            }
        );
    }
}

fn run_snapshot_merge(args: SnapshotMergeArgs) -> Result<()> {
    let summary = merge_snapshots(&SnapshotMergeOptions {
        spec: args.spec,
        output_dir: args.output.clone(),
        force: args.force,
    })?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        print_snapshot_merge_summary(&summary);
        println!("output: {}", args.output.display());
    }
    Ok(())
}

fn run_recovery_delta_compare(args: RecoveryDeltaArgs) -> Result<()> {
    let summary = run_recovery_delta_compare_run(&RecoveryDeltaOptions {
        baseline_fs_map: args.baseline,
        baseline_owner: args.baseline_owner,
        candidates_from_owner: args.candidates_from_owner,
        mount_relations: args.mount_relations,
        fs_map_dir: args.fs_map_dir,
        output_dir: args.output.clone(),
        force: args.force,
    })?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!(
            "baseline owner={} candidates_from_owner={} candidates={} ok={} failed={}",
            summary.baseline_owner,
            summary.candidates_from_owner,
            summary.candidates_total,
            summary.candidates_ok,
            summary.candidates_failed
        );
        for candidate in &summary.candidates {
            match candidate.counts {
                Some(counts) => println!(
                    "  owner={} name={:?} status={} unique_inodes={} unique_paths={} orphan_to_resolved={} content_upgrades={} version_conflicts={}",
                    candidate.owner, candidate.snapshot_name, candidate.status,
                    counts.unique_inodes, counts.unique_paths, counts.orphan_to_resolved,
                    counts.content_upgrades, counts.version_conflicts
                ),
                None => println!("  owner={} name={:?} status={}", candidate.owner, candidate.snapshot_name, candidate.status),
            }
        }
        println!("output: {}", args.output.display());
    }
    Ok(())
}

fn run_recovery_delta_aggregate(args: RecoveryDeltaAggregateArgs) -> Result<()> {
    let summary = run_aggregate(&AggregateOptions {
        mount_relations: args.mount_relations,
        container_owner: args.container_owner,
        mount_name_label: args.mount_name,
        fs_map_dir: args.fs_map_dir,
        output_dir: args.output.clone(),
        force: args.force,
    })?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!(
            "container owner={} snapshots={} ok={} failed={}",
            summary.container_owner, summary.snapshots_total, summary.snapshots_ok, summary.snapshots_failed
        );
        if let Some(base) = &summary.recommended_base {
            println!(
                "recommended latest-known base: owner={} snapshot={:?} resolved_paths={}",
                base.owner, base.snapshot_name, base.resolved_paths
            );
        }
        for snap in &summary.snapshots {
            println!(
                "  owner={} name={:?} resolved={} orphan={} complete_files={} unique_paths={}",
                snap.owner, snap.snapshot_name, snap.resolved_paths, snap.orphan_count, snap.complete_files,
                snap.unique_paths
            );
        }
        println!(
            "latest-known entries={} (supplemented={}), historical_versions={}, path_conflicts={}, fingerprint_groups={}",
            summary.latest_known_entries_total, summary.latest_known_supplemented_from_other_snapshots,
            summary.historical_versions_count, summary.path_conflicts_count, summary.fingerprint_groups_count
        );
        println!("output: {}", args.output.display());
    }
    Ok(())
}

fn print_snapshot_merge_summary(summary: &SnapshotMergeSummary) {
    println!("schema: {}", summary.schema_version);
    println!("inputs: {}", summary.inputs_total);
    println!(
        "mounts: {} (resolved: {}, unresolved: {})",
        summary.mounts_total, summary.mounts_resolved, summary.mounts_unresolved
    );
    println!(
        "entries: {} (files: {}, directories: {})",
        summary.entries_total, summary.files_total, summary.directories_total
    );
    println!(
        "synthetic_orphans: {} dangling_paths: {} invalid_paths: {} collisions: {}",
        summary.synthetic_orphan_entries,
        summary.dangling_path_entries,
        summary.invalid_path_entries,
        summary.display_path_collisions
    );
    for source in &summary.sources {
        println!(
            "  {} device={} owner={} root={} gen={:?} role={} nodes={} paths={} placements={}",
            source.id,
            source.source_device,
            source.source_owner,
            source.source_root_bytenr,
            source.source_root_generation,
            source.root_role.as_str(),
            source.nodes_loaded,
            source.source_paths_loaded,
            source.placements,
        );
    }
}

fn run_directory_snapshot_assemble(args: DirectorySnapshotAssembleArgs) -> Result<()> {
    let options = AssembleOptions {
        snapshot_db: args.snapshot_db,
        manifest: args.manifest,
        output_dir: args.output.clone(),
        force: args.force,
    };
    let summary = assemble_catalog(&options)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        print_assemble_summary(&summary);
        println!("output: {}", args.output.display());
    }
    Ok(())
}

fn print_assemble_summary(summary: &AssembleSummary) {
    println!("schema: {}", summary.schema_version);
    println!("owners: {}", summary.owners_total);
    println!(
        "mounts: {} (resolved: {}, target_missing: {})",
        summary.mounts_total, summary.mounts_resolved, summary.mounts_target_missing
    );
    println!("directories: {}", summary.directories_total);
    println!("files: {}", summary.files_total);
    println!(
        "orphan: {} conflict: {} invalid: {}",
        summary.orphan_count, summary.conflict_count, summary.invalid_count
    );
    println!(
        "content complete/partial/missing/unknown: {}/{}/{}/{}",
        summary.content_complete, summary.content_partial, summary.content_missing, summary.content_unknown
    );
    println!(
        "exported files: {} ({:.2} GB)",
        summary.exported_file_count,
        summary.exported_total_size as f64 / 1e9
    );
    println!("\ntop-level directories:");
    for t in &summary.top_level {
        println!(
            "  {} [{}] owners={:?} files={} dirs={} size={:.2}GB",
            t.name,
            t.kind,
            t.owners,
            t.file_count,
            t.directory_count,
            t.total_size as f64 / 1e9
        );
    }
}

fn print_file_export_report(report: &FileExportReport) {
    println!("schema: {}", report.schema_version);
    println!("root owner: {}", report.root.owner);
    if let Some(generation) = report.root.generation {
        println!("root generation: {generation}");
    }
    println!("selected paths: {}", report.summary.selected_paths);
    println!("directories created: {}", report.summary.directories_created);
    println!("files attempted: {}", report.summary.files_attempted);
    println!(
        "complete/partial/failed/skipped: {}/{}/{}/{}",
        report.summary.files_complete,
        report.summary.files_partial,
        report.summary.files_failed,
        report.summary.files_skipped
    );
    println!("logical bytes: {}", report.summary.logical_bytes);
    println!("readable bytes: {}", report.summary.readable_bytes);
    println!("copy mismatches: {}", report.summary.copy_mismatches);
    println!("completed: {}", report.completed);
    for file in report.files.iter().filter(|file| {
        !matches!(
            file.status,
            btrfs_map_recover::file_export::ExportStatus::Complete
                | btrfs_map_recover::file_export::ExportStatus::Directory
        )
    }).take(20) {
        println!(
            "  {:?} {} inode={} coverage={:.2}% output={}",
            file.status,
            file.path,
            file.inode,
            file.coverage * 100.0,
            file.output.as_deref().unwrap_or("-")
        );
        for issue in file.issues.iter().take(3) {
            println!("    {}: {}", issue.code, issue.message);
        }
    }
    print_export_stats(&report.stats);
}

fn print_export_stats(stats: &btrfs_map_recover::file_export::ExportStats) {
    println!();
    println!("Export Statistics");
    println!();
    println!("Files:");
    println!("  total: {}", stats.total_files);
    println!("  completed: {}", stats.completed_files);
    println!("  failed: {}", stats.failed_files);
    println!();
    println!("Data:");
    println!(
        "  logical bytes: {:.3} GB",
        stats.total_logical_bytes as f64 / 1e9
    );
    println!(
        "  readable bytes: {:.3} GB",
        stats.total_read_bytes as f64 / 1e9
    );
    println!();
    println!("IO:");
    println!("  original extents: {}", stats.io.original_read_operations);
    println!("  merged extents: {}", stats.io.merged_extent_count);
    println!("  read operations:");
    println!("      before: {}", stats.io.original_read_operations);
    println!("      after: {}", stats.io.merged_read_operations);
    println!(
        "  merged bytes: {:.3} MB",
        stats.io.merged_bytes as f64 / 1e6
    );
    println!("  merge fallbacks: {}", stats.io.fallback_count);
    println!();
    println!("Performance:");
    println!("  elapsed: {:.3} s", stats.elapsed_seconds);
    println!("  read throughput: {:.2} MB/s", stats.read_throughput_mbps);
    println!(
        "  write throughput: {:.2} MB/s",
        stats.write_throughput_mbps
    );
    println!();
    println!("Strategy:");
    println!(
        "  physical-order: {}",
        if stats.physical_order_enabled { "enabled" } else { "disabled" }
    );
    println!(
        "  extent-merge: {}",
        if stats.extent_merge_enabled { "enabled" } else { "disabled" }
    );
}

fn print_fs_map_report(report: &FsMapReport) {
    println!("schema: {}", report.schema_version);
    println!("owner: {}", report.root.owner);
    println!("root bytenr: {}", report.root.bytenr);
    if let Some(generation) = report.root.generation {
        println!("root generation: {generation}");
    }
    if let Some(inode) = report.root.root_inode {
        println!("root inode: {inode}");
    }
    println!("tree completed: {}", report.root.tree_completed);
    println!("tree missing branches: {}", report.root.tree_missing_branches);
    println!(
        "leaf blocks mapped/referenced: {}/{}",
        report.summary.leaf_blocks_mapped, report.summary.leaf_blocks_referenced
    );
    println!("leaf blocks failed: {}", report.summary.leaf_blocks_failed);
    println!("items seen: {}", report.summary.items_seen);
    println!("inode items / unique inodes: {} / {}", report.summary.inode_items, report.summary.unique_inodes);
    println!("paths: {}", report.summary.paths);
    println!("synthetic orphan paths: {}", report.summary.synthetic_orphan_paths);
    println!("extents: {}", report.summary.extent_items);
    println!("conflicts: {}", report.summary.conflicts);
    println!(
        "status complete/metadata-only/missing/partial/conflict: {}/{}/{}/{}/{}",
        report.summary.files_complete,
        report.summary.files_metadata_only,
        report.summary.files_missing_extent,
        report.summary.files_partial,
        report.summary.files_conflict
    );
    println!("issues in report: {}", report.issues.len());
    if report.issues_truncated {
        println!("issues truncated: true");
    }
    for issue in report.issues.iter().take(20) {
        println!(
            "  {:?} {}: {} leaf={:?} item={:?} inode={:?}",
            issue.severity,
            issue.code,
            issue.message,
            issue.leaf_bytenr,
            issue.item_index,
            issue.inode
        );
    }
}

fn print_tree_walk_report(report: &TreeWalkReport) {
    println!("schema: {}", report.schema_version);
    println!("owner: {}", report.request.owner);
    println!("root bytenr: {}", report.request.root_bytenr);
    println!("root readable: {}", report.root.readable);
    if let Some(generation) = report.root.actual_generation {
        println!("root generation: {generation}");
    }
    if let Some(level) = report.root.actual_level {
        println!("root level: {level}");
    }
    if let Some(error) = &report.root.error {
        println!("root error: {error}");
    }
    println!("completed: {}", report.completed);
    if let Some(reason) = &report.aborted_reason {
        println!("aborted: {reason}");
    }
    println!("blocks referenced: {}", report.summary.blocks_referenced);
    println!("blocks readable: {}", report.summary.blocks_readable);
    println!(
        "internal referenced/readable: {}/{}",
        report.summary.internal_referenced, report.summary.internal_readable
    );
    println!(
        "leaf referenced/readable: {}/{}",
        report.summary.leaf_referenced, report.summary.leaf_readable
    );
    println!("checksum failures: {}", report.summary.checksum_failures);
    println!(
        "generation mismatches: {}",
        report.summary.generation_mismatches
    );
    println!("owner mismatches: {}", report.summary.owner_mismatches);
    println!("level mismatches: {}", report.summary.level_mismatches);
    println!("structural failures: {}", report.summary.structural_failures);
    println!("missing branches: {}", report.summary.missing_branches);
    println!("cycle references: {}", report.summary.cycle_references);
    println!(
        "repeated references: {}",
        report.summary.repeated_references
    );
    println!("conflict bytenrs: {}", report.summary.conflict_bytenrs);
    println!(
        "key ranges readable/referenced: {}/{}",
        report.key_range_coverage.readable_ranges,
        report.key_range_coverage.referenced_ranges
    );
    if let Some(minimum) = report.key_range_coverage.root_min {
        println!(
            "root key minimum: ({} {} {})",
            minimum.objectid, minimum.item_type, minimum.offset
        );
    }
    if let Some(maximum) = report.key_range_coverage.root_max {
        println!(
            "root key maximum: ({} {} {})",
            maximum.objectid, maximum.item_type, maximum.offset
        );
    }

    for branch in report.missing_branches.iter().take(20) {
        println!(
            "missing edge {}: parent={} child={} status={:?} key=({} {} {}) reason={}",
            branch.edge_index,
            branch.parent_bytenr,
            branch.child_bytenr,
            branch.status,
            branch.key_start.objectid,
            branch.key_start.item_type,
            branch.key_start.offset,
            branch.reason
        );
    }
    if report.missing_branches.len() > 20 {
        println!(
            "... {} additional missing branches are in the JSON report",
            report.missing_branches.len() - 20
        );
    }
}

fn write_tree_walk_report(
    output: &Path,
    report: &TreeWalkReport,
    sources: &std::collections::HashMap<String, btrfs_map_recover::block_read::source::SourceSpec>,
    force: bool,
) -> Result<()> {
    let output_absolute = absolute_output_path(output)?;
    for source in sources.values() {
        let source_absolute = absolute_output_path(&source.path)?;
        if output_absolute == source_absolute {
            bail!(
                "refusing to write tree report over source device/image {}",
                source.path.display()
            );
        }
    }

    if output.exists() {
        let file_type = output
            .metadata()
            .with_context(|| format!("failed to inspect output {}", output.display()))?
            .file_type();
        if file_type.is_block_device()
            || file_type.is_char_device()
            || file_type.is_fifo()
            || file_type.is_socket()
        {
            bail!("refusing to use special file {} as report output", output.display());
        }
    }
    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() {
            create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
    }

    let mut open = OpenOptions::new();
    open.write(true);
    if force {
        open.create(true).truncate(true);
    } else {
        open.create_new(true);
    }
    let mut file = open.open(output).with_context(|| {
        if force {
            format!("failed to create or replace {}", output.display())
        } else {
            format!(
                "failed to create {}; use --force to replace an existing report",
                output.display()
            )
        }
    })?;
    serde_json::to_writer_pretty(&mut file, report)
        .with_context(|| format!("failed to serialize report to {}", output.display()))?;
    file.write_all(b"\n")?;
    file.sync_all()
        .with_context(|| format!("failed to sync {}", output.display()))
}

fn absolute_output_path(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()
            .context("failed to determine current directory")?
            .join(path))
    }
}
