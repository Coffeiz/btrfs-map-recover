// SPDX-License-Identifier: GPL-3.0-or-later

//! JSONL read/write helpers, path normalization, `tree.json`/`catalog.sqlite`
//! writers, output validation, and summary markdown rendering -- everything
//! that turns the composed in-memory records into the final on-disk output.

use super::model::{CatalogEntry, ConflictRecord, EvidenceLink, ProvenanceRecord, RecoveryComposeSummary, SyntheticDirectoryRecord, UnresolvedRecord, VersionRecord};
use anyhow::{Context, Result};
use rusqlite::Connection as SqliteConnection;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::Path;

/// Path normalization (double slashes only) then deterministic sort of
/// every output collection, applied once at the very end -- never earlier,
/// so any real double-slash-producing bug upstream stays visible in review
/// instead of being silently papered over mid-pipeline.
pub(crate) fn normalize_and_sort_entries(
    all_entries: &mut [CatalogEntry],
    provenance: &mut [ProvenanceRecord],
    evidence: &mut [EvidenceLink],
    synthetic_dirs: &mut [SyntheticDirectoryRecord],
    versions: &mut [VersionRecord],
    conflicts: &mut [ConflictRecord],
) {
    for entry in all_entries.iter_mut() {
        entry.composed_path = normalize_double_slashes(&entry.composed_path);
    }
    all_entries.sort_by(|a, b| a.composed_path.cmp(&b.composed_path));
    provenance.sort_by(|a, b| a.provenance_id.cmp(&b.provenance_id));
    evidence.sort_by(|a, b| a.evidence_id.cmp(&b.evidence_id));
    synthetic_dirs.sort_by(|a, b| a.synthetic_path.cmp(&b.synthetic_path));
    versions.sort_by(|a, b| a.version_group_id.cmp(&b.version_group_id));
    conflicts.sort_by(|a, b| a.conflict_id.cmp(&b.conflict_id));
}

/// Writes every JSONL/tree/sqlite output file. Same file set, same order,
/// as the pre-split code.
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_outputs(
    output_dir: &Path,
    all_entries: &[CatalogEntry],
    provenance: &[ProvenanceRecord],
    evidence: &[EvidenceLink],
    synthetic_dirs: &[SyntheticDirectoryRecord],
    versions: &[VersionRecord],
    conflicts: &[ConflictRecord],
    content_upgrades: &[serde_json::Value],
    unresolved: &[UnresolvedRecord],
) -> Result<()> {
    write_jsonl(&output_dir.join("entries.jsonl"), all_entries)?;
    write_jsonl(&output_dir.join("provenance.jsonl"), provenance)?;
    write_jsonl(&output_dir.join("evidence-links.jsonl"), evidence)?;
    write_jsonl(&output_dir.join("synthetic-directories.jsonl"), synthetic_dirs)?;
    write_jsonl(&output_dir.join("versions.jsonl"), versions)?;
    write_jsonl(&output_dir.join("conflicts.jsonl"), conflicts)?;
    write_jsonl(&output_dir.join("content-upgrades.jsonl"), content_upgrades)?;
    write_jsonl(&output_dir.join("unresolved.jsonl"), unresolved)?;

    write_tree_json(&output_dir.join("tree.json"), all_entries)?;
    write_catalog_sqlite(&output_dir.join("catalog.sqlite"), all_entries)?;
    Ok(())
}

pub(crate) fn join_root(logical_root: &str, path: &str) -> String {
    let root = logical_root.trim_end_matches('/');
    if path == "/" {
        return root.to_string();
    }
    format!("{root}{path}")
}

pub(crate) fn read_jsonl<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Vec<T>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let reader = BufReader::new(fs::File::open(path)?);
    let mut out = Vec::new();
    for (index, line) in reader.lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        out.push(serde_json::from_str(&line).with_context(|| format!("{}:{}", path.display(),index+1))?);
    }
    Ok(out)
}

pub(crate) fn write_jsonl<T: Serialize>(path: &Path, records: &[T]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file = fs::File::create(path).with_context(|| format!("failed to create {}", path.display()))?;
    let mut writer = BufWriter::new(file);
    for record in records {
        serde_json::to_writer(&mut writer, record)?;
        writer.write_all(b"\n")?;
    }
    writer.flush()?;
    Ok(())
}


/// Collapses any accidental "//" produced by path assembly (e.g. joining
/// a logical_root ending in "/" with a suffix starting in "/") into a
/// single "/", leaving a legitimate leading "/" alone. Applied once, at
/// the very end, over every entry's final composed_path -- never during
/// intermediate assembly, so it can't mask a real double-slash bug
/// upstream from being noticed in review.
pub(crate) fn normalize_double_slashes(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut prev_was_slash = false;
    for ch in path.chars() {
        if ch == '/' {
            if prev_was_slash {
                continue;
            }
            prev_was_slash = true;
        } else {
            prev_was_slash = false;
        }
        out.push(ch);
    }
    out
}

pub(crate) fn write_tree_json(path: &Path, entries: &[CatalogEntry]) -> Result<()> {
    let mut roots: BTreeMap<&str, usize> = BTreeMap::new();
    for e in entries {
        *roots.entry(&e.logical_root).or_default() += 1;
    }
    let value: serde_json::Value = serde_json::json!({
        "logical_roots": roots.keys().collect::<Vec<_>>(),
        "entry_counts_by_root": roots,
    });
    fs::write(path, serde_json::to_string_pretty(&value)?)?;
    Ok(())
}

pub(crate) fn write_catalog_sqlite(path: &Path, entries: &[CatalogEntry]) -> Result<()> {
    if path.exists() {
        fs::remove_file(path)?;
    }
    let mut conn = SqliteConnection::open(path)?;
    conn.pragma_update(None, "synchronous", "OFF")?;
    conn.pragma_update(None, "journal_mode", "MEMORY")?;
    conn.execute_batch(
        "CREATE TABLE entries (
            -- A composed path is not globally unique when several
            -- namespaces are mounted at the same logical root.  Keep the
            -- legacy column and query shape, but use SQLite's implicit rowid
            -- as the record identity so evidence-bearing variants can be
            -- retained instead of failing with UNIQUE(composed_path).
            composed_path TEXT NOT NULL,
            logical_root TEXT,
            owner INTEGER,
            inode INTEGER,
            file_type TEXT,
            size INTEGER,
            completeness TEXT,
            source_root INTEGER,
            source_generation INTEGER,
            source_path TEXT,
            resolution_method TEXT,
            confidence TEXT,
            physical_fingerprint TEXT,
            inline_hash TEXT,
            synthetic_root INTEGER,
            synthetic_path_component INTEGER,
            missing_directory_inode INTEGER,
            anchor_inode INTEGER,
            original_directory_name TEXT,
            visible_mount_name TEXT,
            btrfs_internal_name TEXT,
            reference_owner INTEGER,
            provenance_ids TEXT,
            evidence_ids TEXT,
            conflict_id TEXT,
            version_group_id TEXT,
            candidate_status TEXT
        );",
    )?;
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare(
            "INSERT INTO entries VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27)",
        )?;
        for e in entries {
            stmt.execute(rusqlite::params![
                e.composed_path,
                e.logical_root,
                e.owner as i64,
                e.inode as i64,
                e.file_type,
                e.size,
                e.completeness,
                e.source_root,
                e.source_generation,
                e.source_path,
                e.resolution_method,
                e.confidence,
                e.physical_fingerprint,
                e.inline_hash,
                e.synthetic_root as i64,
                e.synthetic_path_component as i64,
                e.missing_directory_inode,
                e.anchor_inode,
                e.original_directory_name,
                e.visible_mount_name,
                e.btrfs_internal_name,
                e.reference_owner,
                serde_json::to_string(&e.provenance_ids)?,
                serde_json::to_string(&e.evidence_ids)?,
                e.conflict_id,
                e.version_group_id,
                e.candidate_status,
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}

pub(crate) fn run_validation(
    entries: &[CatalogEntry],
    synthetic_dirs: &[SyntheticDirectoryRecord],
    provenance: &[ProvenanceRecord],
    evidence: &[EvidenceLink],
) -> BTreeMap<String, bool> {
    let mut v = BTreeMap::new();

    // 1. composed_path unique within logical root
    let mut seen: HashMap<(&str, &str), usize> = HashMap::new();
    for e in entries {
        *seen.entry((e.logical_root.as_str(), e.composed_path.as_str())).or_insert(0) += 1;
    }
    v.insert("composed_path_unique_per_logical_root".to_string(), seen.values().all(|&c| c == 1));

    // 4. one synthetic dir per anchor
    let mut anchor_dirs: HashMap<_, usize> = HashMap::new();
    for d in synthetic_dirs {
        *anchor_dirs.entry((d.owner, &d.logical_root, d.missing_directory_inode)).or_insert(0) += 1;
    }
    v.insert("one_synthetic_directory_per_anchor".to_string(), anchor_dirs.values().all(|&c| c == 1));

    // 5. every non-base entry has provenance/evidence
    let has_prov_ev = entries
        .iter()
        .filter(|e| e.resolution_method != "primary_base")
        .all(|e| !e.provenance_ids.is_empty() && !e.evidence_ids.is_empty());
    v.insert("non_base_entries_have_provenance_and_evidence".to_string(), has_prov_ev);
    let _ = (provenance.len(), evidence.len());

    v.insert("paths_have_no_parent_traversal".into(), entries.iter().all(|e|
        !e.composed_path.split('/').any(|part| part == ".." || part == ".")));

    // 17. all synthetic components marked
    let all_marked = entries
        .iter()
        .filter(|e| e.composed_path.contains("__missing_dir_inode_") || e.composed_path.contains("__unresolved_anchor_inode_"))
        .all(|e| e.synthetic_path_component);
    v.insert("synthetic_path_components_marked".to_string(), all_marked);


    v
}

pub(crate) fn render_summary_markdown(s: &RecoveryComposeSummary) -> String {
    format!(
        "# recovery-compose v1 summary\n\n\
        - base_entries_total: {}\n\
        - main_tree_entries_total: {}\n\
        - new_paths_added: {}\n\
        - provenance_records: {}\n\
        - synthetic_directories: {}\n\
        - conflicts: {}\n\
        - versions: {}\n\
        - unresolved: {}\n\
        - candidates: {}\n\
        - skipped_base_exists_total: {}\n\
        - skipped_insufficient_evidence_total: {}\n\n\
        ## owner=256\n\
        base={} chain_reattached={} synthetic_dirs={} synthetic_members={} medium_candidates={} low_candidates={}\n\n\
        ## owner=259\n\
        base={} unresolved_dirs={} unresolved_members={}\n\n\
        ## owner=81900\n\
        base={} chain_reattached={} prefix_high_groups={:?} prefix_high_paths={:?} prefix_medium={:?} ambiguous={:?} no_evidence={:?}\n",
        s.base_entries_total, s.main_tree_entries_total, s.new_paths_added, s.provenance_records,
        s.synthetic_directories, s.conflicts, s.versions, s.unresolved, s.candidates,
        s.skipped_base_exists_total, s.skipped_insufficient_evidence_total,
        s.owner_256.base_entries, s.owner_256.chain_reattached_applied, s.owner_256.high_synthetic_dirs_created,
        s.owner_256.high_synthetic_members_applied, s.owner_256.medium_candidates, s.owner_256.low_candidates,
        s.owner_259.base_entries, s.owner_259.high_synthetic_dirs_created, s.owner_259.high_synthetic_members_applied,
        s.owner_81900.base_entries, s.owner_81900.chain_reattached_applied, s.owner_81900.prefix_high_applied_groups,
        s.owner_81900.prefix_high_applied_paths, s.owner_81900.prefix_medium_candidates,
        s.owner_81900.prefix_ambiguous_unresolved, s.owner_81900.prefix_no_evidence_unresolved,
    )
}
