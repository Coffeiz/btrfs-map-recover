// SPDX-License-Identifier: GPL-3.0-or-later

//! recovery-compose v1: a read-only, auditable, revisable final recovery
//! catalog view. Consumes already-computed base fs-maps, namespace-reconstruct
//! chain outputs, and correlate outputs; never rescans, never writes a block
//! device, never exports file bytes, never mixes different owner/generation
//! tree blocks, never overwrites a base path, never guesses a missing
//! directory or mount-share name.
//!
//! This module is split by responsibility (pure reorganization, no behavior
//! change from the pre-split single file):
//! - [`spec`] -- everything a spec JSON file deserializes into.
//! - [`model`] -- the final catalog entry shape and every record/summary type.
//! - [`evidence`] -- readability/fingerprint evidence loading, shared by the
//!   3 hard-wired primary owners and by generic source-group members.
//! - [`base_pipeline`] -- the original v1-v4 pipeline for owner=256/259/81900.
//! - [`source_groups`] -- generic, spec-driven source-group ingestion and
//!   candidate classification (duplicate/alias/version/conflict).
//! - [`output`] -- JSONL/tree/sqlite writers, validation, summary rendering.
//!
//! `compose()` itself is the flow: prepare_output -> load_spec ->
//! compose_base_pipeline -> seed_candidate_indexes -> ingest_source_groups ->
//! ingest_historical_records -> normalize_and_sort -> write_outputs ->
//! validate -> write_summary.

mod base_pipeline;
mod evidence;
mod model;
mod output;
mod source_groups;
mod spec;
#[cfg(test)]
mod tests;

pub use model::{
    CatalogEntry, ChainStitchStats, ConflictRecord, EvidenceLink, OwnerAudit, ProvenanceRecord, RecoveryComposeSummary, SourceGroupStats, SyntheticDirectoryRecord, UnresolvedRecord,
    VersionRecord,
};
pub use spec::{EvidenceSourceSpec, RecoveryComposeOptions, RecoveryComposeOwnerSpec, RecoveryComposeSpec, SnapshotSharedFsMapSpec, SourceGroupMember, SourceGroupSpec};

use anyhow::{bail, Context, Result};
use output::{read_jsonl, run_validation, write_outputs};
use std::fs;

/// Prepares (or clears, with `--force`) the output directory tree.
fn prepare_output(options: &RecoveryComposeOptions) -> Result<()> {
    if options.output_dir.exists() {
        if options.output_dir.read_dir()?.next().is_some() && !options.force {
            bail!("output directory {} is not empty; pass --force to rebuild", options.output_dir.display());
        }
        if options.force {
            fs::remove_dir_all(&options.output_dir).ok();
        }
    }
    fs::create_dir_all(&options.output_dir)?;
    fs::create_dir_all(options.output_dir.join("candidates"))?;
    fs::create_dir_all(options.output_dir.join("unresolved"))?;
    Ok(())
}

/// Reads and parses the spec JSON file.
fn load_spec(options: &RecoveryComposeOptions) -> Result<RecoveryComposeSpec> {
    let spec_text = fs::read_to_string(&options.spec).with_context(|| format!("failed to read spec {}", options.spec.display()))?;
    serde_json::from_str(&spec_text).context("failed to parse recovery-compose spec")
}

/// Reads and applies the `historical_dir` (owner=265 chain) versions/
/// conflicts, exactly as the pre-split inline code did. Not part of
/// `base_pipeline` or `source_groups` -- it's a distinct, legacy,
/// read-only ingestion step of its own.
fn ingest_historical_records(
    historical_dir: Option<&std::path::Path>,
    versions: &mut Vec<VersionRecord>,
    conflicts: &mut Vec<ConflictRecord>,
    content_upgrades: &mut Vec<serde_json::Value>,
    version_group_seq: &mut u64,
    conflict_seq: &mut u64,
) -> Result<()> {
    let Some(hist_dir) = historical_dir else {
        return Ok(());
    };
    for (file_name, category) in [
        ("historical-versions-metadata_only.jsonl", "metadata_only"),
        ("historical-versions-size_change.jsonl", "size_change"),
        ("historical-versions-true_content_version.jsonl", "true_content_version"),
        ("historical-versions-partial_to_complete.jsonl", "partial_to_complete"),
        ("historical-versions-extent_change.jsonl", "extent_change"),
    ] {
        let path = hist_dir.join(file_name);
        if !path.exists() {
            continue;
        }
        let records: Vec<serde_json::Value> = read_jsonl(&path)?;
        for rec in records {
            *version_group_seq += 1;
            let path_str = rec.get("path").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if category == "partial_to_complete" {
                content_upgrades.push(rec.clone());
                continue;
            }
            versions.push(VersionRecord {
                version_group_id: format!("ver-{version_group_seq:08}"),
                path: path_str,
                category: category.to_string(),
                versions: rec.get("versions").cloned().unwrap_or(serde_json::Value::Null),
            });
        }
    }

    let conflict_path = hist_dir.join("path-conflicts-expanded.jsonl");
    if conflict_path.exists() {
        let records: Vec<serde_json::Value> = read_jsonl(&conflict_path)?;
        for rec in records {
            *conflict_seq += 1;
            let path_str = rec.get("path").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let kind = if path_str == "/" || path_str == "/.." {
                "directory_metadata_conflict"
            } else if path_str == "/@appmeta/trim.photos/data" {
                "confirmed_content_conflict"
            } else {
                "unclassified_conflict"
            };
            conflicts.push(ConflictRecord {
                conflict_id: format!("conf-{conflict_seq:08}"),
                path: path_str,
                kind: kind.to_string(),
                versions: rec.get("versions").cloned().unwrap_or(serde_json::Value::Null),
            });
        }
    }
    Ok(())
}

/// Builds the legacy-shaped `OwnerAudit` from a generic
/// `BaseNamespaceResult` (or all-zero if this owner has no matching
/// namespace in this run). Pure output-compatibility mapping -- see the
/// comment at its call site in `compose()`.
fn owner_audit_from_namespace_result(result: Option<&base_pipeline::BaseNamespaceResult>, owner: u64) -> OwnerAudit {
    match result {
        None => OwnerAudit { owner, ..Default::default() },
        Some(r) => OwnerAudit {
            owner: r.owner,
            base_entries: r.base_count,
            chain_reattached_applied: r.chain_applied,
            high_synthetic_dirs_created: r.syn_dirs_created,
            high_synthetic_members_applied: r.syn_members_applied,
            medium_candidates: r.medium_candidates_len,
            low_candidates: r.low_candidates_len,
            prefix_high_applied_groups: r.correlate.as_ref().map(|c| c.prefix_high_applied_groups),
            prefix_high_applied_paths: r.correlate.as_ref().map(|c| c.prefix_high_applied_paths),
            prefix_medium_candidates: r.correlate.as_ref().map(|c| c.medium_prefix_len),
            prefix_ambiguous_unresolved: r.correlate.as_ref().map(|c| c.ambiguous_len),
            prefix_no_evidence_unresolved: r.correlate.as_ref().map(|c| c.no_evidence_len),
            skipped_base_exists: r.skipped_base_exists,
        },
    }
}

pub fn compose(options: &RecoveryComposeOptions) -> Result<RecoveryComposeSummary> {
    prepare_output(options)?;
    let raw_spec = load_spec(options)?;
    let normalized = spec::normalize_legacy_spec(&raw_spec)?;

    // ---- base pipeline: generic base_namespaces[] (no owner literal anywhere
    // in this call or in base_pipeline itself -- see normalize_legacy_spec
    // for the one place 256/259/81900/81891 are allowed to appear) ----
    let base = base_pipeline::compose_base_pipeline(&normalized.base_namespaces, &options.output_dir)?;
    let mut all_entries = base.all_entries;
    let mut provenance = base.provenance;
    let mut evidence = base.evidence;
    let mut synthetic_dirs = base.synthetic_dirs;
    let mut prov_seq = base.prov_seq;
    let skipped_base_exists_total: usize = base.namespace_results.iter().map(|r| r.skipped_base_exists).sum();
    let skipped_insufficient_evidence_total: usize = base.namespace_results.iter().filter_map(|r| r.correlate.as_ref()).map(|c| c.skipped_insufficient_evidence).sum();

    // ---- generic source-group ingestion (owner=5 / 1003 / owner=256-clusters
    // / any future snapshot-shared group -- entirely spec-driven) ----
    let (mut identity_index, mut path_index, mut entry_index_by_path) = source_groups::seed_candidate_indexes(&normalized.base_namespaces, &all_entries)?;

    let mut versions: Vec<VersionRecord> = Vec::new();
    let mut conflicts: Vec<ConflictRecord> = Vec::new();
    let mut version_group_seq = 0u64;
    let mut conflict_seq = 0u64;

    let source_group_stats = source_groups::ingest_all_source_groups(
        &normalized.source_groups,
        &options.output_dir,
        &mut all_entries,
        &mut identity_index,
        &mut path_index,
        &mut entry_index_by_path,
        &mut provenance,
        &mut prov_seq,
        &mut versions,
        &mut version_group_seq,
        &mut conflicts,
        &mut conflict_seq,
    )?;

    // ---- historical versions / conflicts (owner=265 chain, read-only ingestion) ----
    let mut content_upgrades: Vec<serde_json::Value> = Vec::new();
    ingest_historical_records(normalized.historical_dir.as_deref(), &mut versions, &mut conflicts, &mut content_upgrades, &mut version_group_seq, &mut conflict_seq)?;

    // ---- normalize + sort, then write every output file ----
    output::normalize_and_sort_entries(&mut all_entries, &mut provenance, &mut evidence, &mut synthetic_dirs, &mut versions, &mut conflicts);

    let unresolved: Vec<UnresolvedRecord> = Vec::new();
    write_outputs(&options.output_dir, &all_entries, &provenance, &evidence, &synthetic_dirs, &versions, &conflicts, &content_upgrades, &unresolved)?;

    // ---- audit ----
    // RecoveryComposeSummary keeps its historical fixed-owner shape
    // (owner_256/259/81900 + chain_stitch_256/259/81900) so summary.json
    // stays byte-identical for existing tooling/golden comparisons
    // regardless of whether the spec used the legacy fixed slots or the
    // generic base_namespaces[] -- this lookup-by-owner-value is the ONE
    // place outside `normalize_legacy_spec` a literal owner number is
    // compared, and it is purely an output-compatibility shim: nothing
    // about how a namespace was composed depends on it.
    let namespace_by_owner = |owner: u64| base.namespace_results.iter().find(|r| r.owner == owner);
    let owner_256_audit = owner_audit_from_namespace_result(namespace_by_owner(256), 256);
    let owner_259_audit = owner_audit_from_namespace_result(namespace_by_owner(259), 259);
    let owner_81900_audit = owner_audit_from_namespace_result(namespace_by_owner(81900), 81900);
    let chain_stitch_256 = namespace_by_owner(256).map(|r| r.chain_stitch.clone()).unwrap_or_default();
    let chain_stitch_259 = namespace_by_owner(259).map(|r| r.chain_stitch.clone()).unwrap_or_default();
    let chain_stitch_81900 = namespace_by_owner(81900).map(|r| r.chain_stitch.clone()).unwrap_or_default();

    let base_entries_total: usize = base.namespace_results.iter().map(|r| r.base_count).sum();
    let new_paths_added = all_entries.len() - base_entries_total;
    let candidates_total: usize = base.namespace_results.iter().map(|r| r.medium_candidates_len + r.low_candidates_len + r.correlate.as_ref().map(|c| c.medium_prefix_len).unwrap_or(0)).sum();
    let correlate_unresolved_total: usize = base.namespace_results.iter().filter_map(|r| r.correlate.as_ref()).map(|c| c.ambiguous_len + c.no_evidence_len).sum();

    let validation = run_validation(&all_entries, &synthetic_dirs, &provenance, &evidence);

    let summary = RecoveryComposeSummary {
        base_entries_total,
        main_tree_entries_total: all_entries.len(),
        new_paths_added,
        provenance_records: provenance.len(),
        synthetic_roots: 2, // owner-259 has no synthetic root marker distinct from owner-256; both are logical-root-only
        synthetic_directories: synthetic_dirs.len(),
        conflicts: conflicts.len(),
        versions: versions.len(),
        unresolved: unresolved.len() + correlate_unresolved_total,
        candidates: candidates_total,
        skipped_base_exists_total,
        skipped_insufficient_evidence_total,
        owner_256: owner_256_audit,
        owner_259: owner_259_audit,
        owner_81900: owner_81900_audit,
        validation,
        chain_stitch_256,
        chain_stitch_259,
        chain_stitch_81900,
        source_groups: source_group_stats,
    };

    fs::write(options.output_dir.join("validation.json"), serde_json::to_string_pretty(&summary.validation)?)?;
    fs::write(options.output_dir.join("summary.json"), serde_json::to_string_pretty(&summary)?)?;
    fs::write(options.output_dir.join("summary.md"), output::render_summary_markdown(&summary))?;

    Ok(summary)
}
