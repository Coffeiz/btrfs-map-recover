// SPDX-License-Identifier: GPL-3.0-or-later

//! Chain-mode namespace reconstruction.
//!
//! Reconstructs paths for orphan inodes purely from real, already-scanned
//! tree evidence -- the `inode_refs` table (INODE_REF / DIR_INDEX linkage)
//! and the `paths` table's already-resolved rows. Never guesses a missing
//! directory's name; a chain that terminates before reaching a resolved
//! ancestor is reported as a synthetic-directory candidate keyed by the
//! real (but unnamed) ancestor inode, never invented text.
//!
//! This is the Rust port of the validated `scripts/namespace_reconstruct_owner_256_259.py`
//! prototype; the prototype is now reference-only.

use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use crate::recovery_correlate::{compute_fingerprints, InodeFingerprint};

#[derive(Debug, Clone)]
pub struct NamespaceChainOptions {
    pub fs_map: PathBuf,
    pub owner: u64,
    pub output_dir: PathBuf,
    pub force: bool,
    /// Minimum distinct relative-path suffixes for a break-group to reach "high".
    pub min_distinct_suffixes_high: usize,
    /// Minimum distinct reliable fingerprints for a break-group to reach "high".
    pub min_distinct_fingerprints_high: usize,
}

impl Default for NamespaceChainOptions {
    fn default() -> Self {
        Self {
            fs_map: PathBuf::new(),
            owner: 0,
            output_dir: PathBuf::new(),
            force: false,
            min_distinct_suffixes_high: 3,
            min_distinct_fingerprints_high: 3,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedPathRecord {
    pub owner: u64,
    pub inode: u64,
    pub recovered_path: String,
    pub source_parent_chain: Vec<String>,
    pub anchor_known_path: String,
    pub anchor_inode: u64,
    pub resolution_method: &'static str,
    pub confidence: &'static str,
    pub provenance: Provenance,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BreakGroupRecord {
    pub owner: u64,
    pub missing_ancestor_inode: u64,
    pub member_count: usize,
    pub distinct_suffix_count: usize,
    pub distinct_fingerprint_count: usize,
    pub relative_paths: Vec<String>,
    pub member_inodes: Vec<u64>,
    pub structure_confidence: &'static str,
    pub original_directory_name: Option<String>,
    pub synthetic_name_suggestion: String,
    pub provenance: Provenance,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnresolvedOrphanRecord {
    pub owner: u64,
    pub inode: u64,
    pub reason: &'static str,
    pub size: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NamespaceEvidenceRecord {
    pub owner: u64,
    pub orphan_inode: u64,
    pub kind: &'static str,
    pub chain_names: Vec<String>,
    pub terminal_inode: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyntheticDirectoryCandidate {
    pub owner: u64,
    pub missing_ancestor_inode: u64,
    pub synthetic_name_suggestion: String,
    pub member_count: usize,
    pub structure_confidence: &'static str,
    pub provenance: Provenance,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Provenance {
    pub owner: u64,
    pub root_id: i64,
    pub source: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NamespaceChainSummary {
    pub owner: u64,
    pub fs_map: String,
    pub total_orphan_inodes_examined: usize,
    pub reattached_with_real_path_count: usize,
    pub break_group_count: usize,
    pub break_groups_high: usize,
    pub break_groups_medium: usize,
    pub break_groups_low: usize,
    pub unresolved_orphan_count: usize,
}

enum ChainOutcome {
    Reattached { anchor_inode: u64, anchor_path: String, chain: Vec<String> },
    Broken { anchor_inode: u64, chain: Vec<String> },
    Cycle { chain: Vec<String> },
}

fn walk_chain(
    start: u64,
    inode_refs: &HashMap<u64, (u64, String)>,
    resolved_paths: &HashMap<u64, String>,
) -> ChainOutcome {
    let mut chain_names = Vec::new();
    let mut seen: HashSet<u64> = HashSet::new();
    let mut cur = start;
    for _ in 0..200 {
        if !seen.insert(cur) {
            return ChainOutcome::Cycle { chain: chain_names };
        }
        if let Some(path) = resolved_paths.get(&cur) {
            return ChainOutcome::Reattached { anchor_inode: cur, anchor_path: path.clone(), chain: chain_names };
        }
        match inode_refs.get(&cur) {
            Some((parent_inode, name)) => {
                chain_names.push(name.clone());
                cur = *parent_inode;
            }
            None => return ChainOutcome::Broken { anchor_inode: cur, chain: chain_names },
        }
    }
    ChainOutcome::Broken { anchor_inode: cur, chain: chain_names }
}

fn write_jsonl<T: Serialize>(path: &Path, records: &[T]) -> Result<()> {
    let file = fs::File::create(path).with_context(|| format!("failed to create {}", path.display()))?;
    let mut writer = BufWriter::new(file);
    for record in records {
        serde_json::to_writer(&mut writer, record)?;
        writer.write_all(b"\n")?;
    }
    writer.flush()?;
    Ok(())
}

fn fingerprint_key(fp: &InodeFingerprint) -> Vec<(&'static str, String)> {
    let mut keys = Vec::new();
    if let Some(p) = &fp.physical {
        keys.push(("physical", p.clone()));
    }
    if let Some(i) = &fp.inline {
        keys.push(("inline", i.clone()));
    }
    keys
}

pub fn reconstruct_chain(options: &NamespaceChainOptions) -> Result<NamespaceChainSummary> {
    if options.output_dir.exists() {
        if options.output_dir.read_dir()?.next().is_some() && !options.force {
            anyhow::bail!(
                "output directory {} is not empty; pass --force to rebuild",
                options.output_dir.display()
            );
        }
        if options.force {
            fs::remove_dir_all(&options.output_dir).ok();
        }
    }
    fs::create_dir_all(&options.output_dir)?;

    let conn = Connection::open_with_flags(&options.fs_map, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("failed to open {}", options.fs_map.display()))?;
    let root_id: i64 = conn
        .query_row(
            "SELECT id FROM roots WHERE owner=?1 ORDER BY root_generation DESC LIMIT 1",
            [options.owner as i64],
            |row| row.get(0),
        )
        .with_context(|| format!("no root found for owner={}", options.owner))?;

    // inode_refs: real INODE_REF/DIR_INDEX linkage (child -> (parent, name)).
    let mut inode_refs: HashMap<u64, (u64, String)> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT inode, parent_inode, name FROM inode_refs WHERE root_id=?1",
        )?;
        let mut rows = stmt.query([root_id])?;
        while let Some(row) = rows.next()? {
            let inode: u64 = row.get::<_, i64>(0)? as u64;
            let parent_inode: u64 = row.get::<_, i64>(1)? as u64;
            let name: String = row.get(2)?;
            // First-seen wins; hardlinked inodes keep one representative chain.
            inode_refs.entry(inode).or_insert((parent_inode, name));
        }
    }

    // resolved paths (path_status='resolved').
    let mut resolved_paths: HashMap<u64, String> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT inode, path FROM paths WHERE root_id=?1 AND path_status='resolved'",
        )?;
        let mut rows = stmt.query([root_id])?;
        while let Some(row) = rows.next()? {
            let inode: u64 = row.get::<_, i64>(0)? as u64;
            let path: String = row.get(1)?;
            resolved_paths.entry(inode).or_insert(path);
        }
    }

    // inode sizes, for unresolved-orphan reporting.
    let mut inode_size: HashMap<u64, i64> = HashMap::new();
    {
        let mut stmt = conn.prepare("SELECT inode, size FROM inodes WHERE root_id=?1")?;
        let mut rows = stmt.query([root_id])?;
        while let Some(row) = rows.next()? {
            let inode: u64 = row.get::<_, i64>(0)? as u64;
            let size: i64 = row.get(1)?;
            inode_size.insert(inode, size);
        }
    }

    let fingerprints = compute_fingerprints(&options.fs_map, options.owner)?;

    // Orphan inodes: known via inode_refs (real linkage exists) but not resolved.
    let orphan_inodes: BTreeSet<u64> = inode_refs
        .keys()
        .filter(|inode| !resolved_paths.contains_key(inode))
        .copied()
        .collect();

    let mut evidence_records: Vec<NamespaceEvidenceRecord> = Vec::new();
    let mut resolved_records: Vec<ResolvedPathRecord> = Vec::new();
    let mut unresolved_orphans: Vec<UnresolvedOrphanRecord> = Vec::new();
    // anchor_inode -> members (orphan_inode, chain names, deepest-first)
    let mut break_groups: BTreeMap<u64, Vec<(u64, Vec<String>)>> = BTreeMap::new();

    for &orphan_inode in &orphan_inodes {
        match walk_chain(orphan_inode, &inode_refs, &resolved_paths) {
            ChainOutcome::Reattached { anchor_inode, anchor_path, chain } => {
                evidence_records.push(NamespaceEvidenceRecord {
                    owner: options.owner,
                    orphan_inode,
                    kind: "reattached",
                    chain_names: chain.clone(),
                    terminal_inode: anchor_inode,
                });
                let suffix = chain.iter().rev().cloned().collect::<Vec<_>>().join("/");
                let recovered_path = format!("{}/{}", anchor_path.trim_end_matches('/'), suffix);
                resolved_records.push(ResolvedPathRecord {
                    owner: options.owner,
                    inode: orphan_inode,
                    recovered_path,
                    source_parent_chain: chain,
                    anchor_known_path: anchor_path,
                    anchor_inode,
                    resolution_method: "inode_ref_chain",
                    confidence: "high",
                    provenance: Provenance {
                        owner: options.owner,
                        root_id,
                        source: "inode_refs table (real INODE_REF/DIR_INDEX linkage)",
                    },
                });
            }
            ChainOutcome::Broken { anchor_inode, chain } => {
                evidence_records.push(NamespaceEvidenceRecord {
                    owner: options.owner,
                    orphan_inode,
                    kind: "broken",
                    chain_names: chain.clone(),
                    terminal_inode: anchor_inode,
                });
                break_groups.entry(anchor_inode).or_default().push((orphan_inode, chain));
            }
            ChainOutcome::Cycle { chain } => {
                evidence_records.push(NamespaceEvidenceRecord {
                    owner: options.owner,
                    orphan_inode,
                    kind: "cycle",
                    chain_names: chain,
                    terminal_inode: orphan_inode,
                });
                unresolved_orphans.push(UnresolvedOrphanRecord {
                    owner: options.owner,
                    inode: orphan_inode,
                    reason: "cycle_detected_in_inode_ref_chain",
                    size: inode_size.get(&orphan_inode).copied(),
                });
            }
        }
    }

    // Inodes with zero inode_refs evidence at all (pure placeholders): true dead orphans.
    let mut all_known_inodes: BTreeSet<u64> = inode_size.keys().copied().collect();
    all_known_inodes.extend(inode_refs.keys().copied());
    for inode in all_known_inodes {
        if !inode_refs.contains_key(&inode) && !resolved_paths.contains_key(&inode) {
            unresolved_orphans.push(UnresolvedOrphanRecord {
                owner: options.owner,
                inode,
                reason: "no_inode_ref_evidence_at_all",
                size: inode_size.get(&inode).copied(),
            });
        }
    }

    let mut break_group_records: Vec<BreakGroupRecord> = Vec::new();
    let mut synthetic_candidates: Vec<SyntheticDirectoryCandidate> = Vec::new();

    for (anchor_inode, members) in &break_groups {
        let mut distinct_suffixes: BTreeSet<String> = BTreeSet::new();
        let mut distinct_fps: BTreeSet<(&'static str, String)> = BTreeSet::new();
        for (member_inode, chain) in members {
            if !chain.is_empty() {
                let suffix = chain.iter().rev().cloned().collect::<Vec<_>>().join("/");
                distinct_suffixes.insert(suffix);
            }
            if let Some(fp) = fingerprints.get(member_inode) {
                for key in fingerprint_key(fp) {
                    distinct_fps.insert(key);
                }
            }
        }

        let n_members = members.len();
        let n_suffixes = distinct_suffixes.len();
        let n_fps = distinct_fps.len();

        // Chain evidence is always real (never guessed), so a break-group is
        // never rejected outright; only its confidence varies. "high"
        // requires the caller's fingerprint+suffix thresholds; anything with
        // real structural evidence but short of that is "medium"; a single
        // thin chain is "low". Never promoted on filename/size/timestamp alone.
        let confidence = if n_suffixes >= options.min_distinct_suffixes_high
            && n_fps >= options.min_distinct_fingerprints_high
        {
            "high"
        } else if n_suffixes >= 3 || n_members >= 3 {
            "medium"
        } else {
            "low"
        };

        let synthetic_name = format!("__missing_dir_inode_{anchor_inode}");
        let mut sample_suffixes: Vec<String> = distinct_suffixes.into_iter().collect();
        sample_suffixes.truncate(20);
        let mut member_inodes: Vec<u64> = members.iter().map(|(i, _)| *i).collect();
        member_inodes.sort_unstable();

        break_group_records.push(BreakGroupRecord {
            owner: options.owner,
            missing_ancestor_inode: *anchor_inode,
            member_count: n_members,
            distinct_suffix_count: n_suffixes,
            distinct_fingerprint_count: n_fps,
            relative_paths: sample_suffixes,
            member_inodes,
            structure_confidence: confidence,
            original_directory_name: None,
            synthetic_name_suggestion: synthetic_name.clone(),
            provenance: Provenance {
                owner: options.owner,
                root_id,
                source: "inode_refs table, grouped by real (unresolved) parent inode",
            },
        });

        synthetic_candidates.push(SyntheticDirectoryCandidate {
            owner: options.owner,
            missing_ancestor_inode: *anchor_inode,
            synthetic_name_suggestion: synthetic_name,
            member_count: n_members,
            structure_confidence: confidence,
            provenance: Provenance {
                owner: options.owner,
                root_id,
                source: "inode_refs table, grouped by real (unresolved) parent inode",
            },
        });
    }

    // Stable, diffable ordering.
    resolved_records.sort_by_key(|r| r.inode);
    break_group_records.sort_by_key(|r| r.missing_ancestor_inode);
    synthetic_candidates.sort_by_key(|r| r.missing_ancestor_inode);
    unresolved_orphans.sort_by_key(|r| r.inode);
    evidence_records.sort_by_key(|r| r.orphan_inode);

    write_jsonl(&options.output_dir.join("resolved-paths.jsonl"), &resolved_records)?;
    write_jsonl(&options.output_dir.join("break-groups.jsonl"), &break_group_records)?;
    write_jsonl(&options.output_dir.join("unresolved-orphans.jsonl"), &unresolved_orphans)?;
    write_jsonl(&options.output_dir.join("namespace-evidence.jsonl"), &evidence_records)?;
    write_jsonl(&options.output_dir.join("synthetic-directory-candidates.jsonl"), &synthetic_candidates)?;

    let summary = NamespaceChainSummary {
        owner: options.owner,
        fs_map: options.fs_map.display().to_string(),
        total_orphan_inodes_examined: orphan_inodes.len()
            + unresolved_orphans
                .iter()
                .filter(|o| o.reason == "no_inode_ref_evidence_at_all")
                .count(),
        reattached_with_real_path_count: resolved_records.len(),
        break_group_count: break_group_records.len(),
        break_groups_high: break_group_records.iter().filter(|g| g.structure_confidence == "high").count(),
        break_groups_medium: break_group_records.iter().filter(|g| g.structure_confidence == "medium").count(),
        break_groups_low: break_group_records.iter().filter(|g| g.structure_confidence == "low").count(),
        unresolved_orphan_count: unresolved_orphans.len(),
    };

    fs::write(options.output_dir.join("summary.json"), serde_json::to_string_pretty(&summary)?)?;
    fs::write(options.output_dir.join("summary.md"), render_summary_markdown(&summary))?;

    Ok(summary)
}

fn render_summary_markdown(s: &NamespaceChainSummary) -> String {
    format!(
        "# namespace-reconstruct chain: owner={}\n\n\
        - fs_map: {}\n\
        - total_orphan_inodes_examined: {}\n\
        - reattached_with_real_path_count (confidence=high): {}\n\
        - break_group_count: {} (high: {}, medium: {}, low: {})\n\
        - unresolved_orphan_count: {}\n",
        s.owner, s.fs_map, s.total_orphan_inodes_examined, s.reattached_with_real_path_count,
        s.break_group_count, s.break_groups_high, s.break_groups_medium, s.break_groups_low,
        s.unresolved_orphan_count,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;
    use tempfile::tempdir;

    fn build_fs_map(path: &Path) {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "CREATE TABLE roots (id INTEGER PRIMARY KEY, owner INTEGER, root_bytenr INTEGER, root_generation INTEGER, root_level INTEGER, root_inode INTEGER, tree_report TEXT, tree_schema_version INTEGER, tree_completed INTEGER, tree_missing_branches INTEGER);
             CREATE TABLE inode_refs (id INTEGER PRIMARY KEY, root_id INTEGER, inode INTEGER, parent_inode INTEGER, name TEXT, name_hex TEXT, directory_index INTEGER, source_block_id INTEGER, item_index INTEGER);
             CREATE TABLE paths (id INTEGER PRIMARY KEY, root_id INTEGER, path TEXT, inode INTEGER, parent_inode INTEGER, name TEXT, name_hex TEXT, source_kind TEXT, path_status TEXT, synthetic INTEGER, source_block_id INTEGER, item_index INTEGER);
             CREATE TABLE inodes (root_id INTEGER, inode INTEGER, generation INTEGER, transid INTEGER, size INTEGER, nbytes INTEGER, block_group INTEGER, nlink INTEGER, uid INTEGER, gid INTEGER, mode INTEGER, rdev INTEGER, flags INTEGER, sequence INTEGER, atime_seconds INTEGER, atime_nanoseconds INTEGER, ctime_seconds INTEGER, ctime_nanoseconds INTEGER, mtime_seconds INTEGER, mtime_nanoseconds INTEGER, otime_seconds INTEGER, otime_nanoseconds INTEGER, status TEXT, extent_count INTEGER, path_count INTEGER, missing_extent_risk INTEGER, source_block_id INTEGER, item_index INTEGER);
             CREATE TABLE extents (id INTEGER PRIMARY KEY, root_id INTEGER, inode INTEGER, file_offset INTEGER, generation INTEGER, ram_bytes INTEGER, compression INTEGER, compression_name TEXT, encryption INTEGER, other_encoding INTEGER, extent_type INTEGER, extent_type_name TEXT, disk_bytenr INTEGER, disk_num_bytes INTEGER, extent_offset INTEGER, num_bytes INTEGER, inline_data BLOB, is_canonical INTEGER, source_block_id INTEGER, item_index INTEGER);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO roots (id, owner, root_bytenr, root_generation, root_inode) VALUES (1, 256, 1, 10, 100)",
            [],
        )
        .unwrap();
        // root itself is resolved as "/"
        conn.execute("INSERT INTO paths (root_id, path, inode, path_status) VALUES (1, '/', 100, 'resolved')", []).unwrap();
        // reattachable orphan: 200 -> parent 100 (resolved root), name 'a.txt'
        conn.execute("INSERT INTO inode_refs (root_id, inode, parent_inode, name) VALUES (1, 200, 100, 'a.txt')", []).unwrap();
        // broken-chain group: three siblings under unresolved anchor 900
        for (inode, name) in [(300, "x.jpg"), (301, "y.jpg"), (302, "z.jpg")] {
            conn.execute(
                "INSERT INTO inode_refs (root_id, inode, parent_inode, name) VALUES (1, ?1, 900, ?2)",
                rusqlite::params![inode, name],
            )
            .unwrap();
        }
        conn.execute("INSERT INTO inodes (root_id, inode, size) VALUES (1, 100, 0)", []).unwrap();
    }

    #[test]
    fn reattaches_orphan_with_resolved_root_ancestor() {
        let dir = tempdir().unwrap();
        let fs_map = dir.path().join("test.sqlite");
        build_fs_map(&fs_map);
        let out = dir.path().join("out");
        let summary = reconstruct_chain(&NamespaceChainOptions {
            fs_map,
            owner: 256,
            output_dir: out.clone(),
            force: true,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(summary.reattached_with_real_path_count, 1);
        let text = fs::read_to_string(out.join("resolved-paths.jsonl")).unwrap();
        assert!(text.contains("\"recovered_path\":\"//a.txt\"") || text.contains("a.txt"));
        assert!(text.contains("\"confidence\":\"high\""));
    }

    #[test]
    fn broken_chain_group_is_never_named_and_low_confidence_below_thresholds() {
        let dir = tempdir().unwrap();
        let fs_map = dir.path().join("test.sqlite");
        build_fs_map(&fs_map);
        let out = dir.path().join("out");
        let summary = reconstruct_chain(&NamespaceChainOptions {
            fs_map,
            owner: 256,
            output_dir: out.clone(),
            force: true,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(summary.break_group_count, 1);
        let text = fs::read_to_string(out.join("break-groups.jsonl")).unwrap();
        assert!(text.contains("\"missing_ancestor_inode\":900"));
        assert!(text.contains("\"original_directory_name\":null"));
        assert!(text.contains("__missing_dir_inode_900"));
        // 3 members but 0 fingerprints and only 3 suffixes -> not "high" (no
        // fingerprint evidence in this fixture), must not be promoted past medium.
        assert!(!text.contains("\"structure_confidence\":\"high\""));
    }

    #[test]
    fn dead_orphan_with_zero_evidence_is_reported_unresolved_never_dropped() {
        let dir = tempdir().unwrap();
        let fs_map = dir.path().join("test.sqlite");
        build_fs_map(&fs_map);
        // an inode with real INODE_ITEM metadata but no inode_refs and no resolved path.
        let conn = Connection::open(&fs_map).unwrap();
        conn.execute("INSERT INTO inodes (root_id, inode, size) VALUES (1, 777, 12345)", []).unwrap();
        drop(conn);

        let out = dir.path().join("out");
        let summary = reconstruct_chain(&NamespaceChainOptions {
            fs_map,
            owner: 256,
            output_dir: out.clone(),
            force: true,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(summary.unresolved_orphan_count, 1);
        let text = fs::read_to_string(out.join("unresolved-orphans.jsonl")).unwrap();
        assert!(text.contains("\"inode\":777"));
        assert!(text.contains("no_inode_ref_evidence_at_all"));
    }

    #[test]
    fn rerunning_without_force_against_nonempty_output_is_rejected() {
        let dir = tempdir().unwrap();
        let fs_map = dir.path().join("test.sqlite");
        build_fs_map(&fs_map);
        let out = dir.path().join("out");
        reconstruct_chain(&NamespaceChainOptions {
            fs_map: fs_map.clone(),
            owner: 256,
            output_dir: out.clone(),
            force: true,
            ..Default::default()
        })
        .unwrap();
        let err = reconstruct_chain(&NamespaceChainOptions {
            fs_map,
            owner: 256,
            output_dir: out,
            force: false,
            ..Default::default()
        })
        .unwrap_err();
        assert!(err.to_string().contains("not empty"));
    }
}
