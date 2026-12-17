// SPDX-License-Identifier: GPL-3.0-or-later

//! Cross-owner, same-lineage multi-hop parent-chain resolution for
//! `recovery-compose`'s `__missing_dir_inode_*` anchors.
//!
//! A `missing_dir_inode` anchor is a directory whose own parent chain
//! couldn't be resolved using a single owner's fs-map alone -- some leaf in
//! that owner's own tree-walk never turned up (a real missing_branch), even
//! though the SAME real DIR_ITEM/DIR_INDEX record (proving the directory's
//! true parent and name) may have been captured by a *different* owner in
//! the same btrfs lineage (a snapshot of the same subvolume, at a different
//! generation). This module collects real DIR_ITEM/DIR_INDEX edges
//! (`directory_entries`) from every fs-map the caller supplies, and walks
//! each anchor upward, hopping between owners' evidence hop-by-hop, until
//! it reaches an inode with an already-resolved real path, or runs out of
//! evidence, or finds two owners asserting *different* parents for the same
//! child (a genuine conflict -- never auto-merged).
//!
//! Every hop's provenance (source owner, source generation, evidence kind)
//! is preserved. Never crosses between different lineages (the caller is
//! responsible for only ever supplying fs-maps from the same family). Never
//! guesses a link from name/size -- only a real `directory_entries` row
//! (type=DIR) counts as evidence.

use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
#[cfg(test)] use std::path::Path;

#[derive(Debug, Clone)]
pub struct FsMapSource {
    pub owner: u64,
    pub path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirEdge {
    pub child_inode: u64,
    pub parent_inode: u64,
    pub name: String,
    pub source_owner: u64,
    pub source_generation: Option<u64>,
    pub evidence_kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceRecord {
    pub source_owner: u64,
    pub source_generation: Option<u64>,
    pub evidence_kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedHop {
    pub inode: u64,
    pub name: String,
    /// Primary (lowest-owner-number, deterministic) attestation, kept for
    /// simple/backward-compatible consumers.
    pub source_owner: u64,
    pub source_generation: Option<u64>,
    pub evidence_kind: String,
    /// "dir_item" | "inode_ref" | "dir_item+inode_ref" -- which evidence
    /// type(s) support this hop. "+" means both independently agreed on
    /// the same parent (possibly from different owners) and were merged;
    /// a single kind means only one side ever had evidence for this hop.
    pub edge_source: String,
    /// Every individual edge (across every owner and evidence kind) that
    /// agreed on this exact hop -- full provenance, never collapsed away.
    pub all_evidence: Vec<EvidenceRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ChainOutcome {
    Resolved {
        hops: Vec<ResolvedHop>,
        terminal_inode: u64,
        terminal_resolved_path: String,
        full_path: String,
    },
    Unresolved {
        hops_so_far: Vec<ResolvedHop>,
        stuck_at_inode: u64,
    },
    Conflict {
        hops_so_far: Vec<ResolvedHop>,
        conflicted_child_inode: u64,
        candidates: Vec<ConflictCandidate>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConflictCandidate {
    pub parent_inode: u64,
    pub name: String,
    pub source_owner: u64,
    pub source_generation: Option<u64>,
    pub evidence_kind: String,
}

/// Reads every real DIR_ITEM/DIR_INDEX edge (`directory_entries`,
/// type=DIR) from one fs-map, tagged with that fs-map's owner and root
/// generation. Read-only; never writes to the fs-map.
pub fn collect_edges(source: &FsMapSource) -> Result<Vec<DirEdge>> {
    let conn = Connection::open_with_flags(&source.path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("failed to open fs-map {}", source.path.display()))?;
    let generation: Option<i64> = conn
        .query_row(
            "SELECT root_generation FROM roots WHERE owner=?1 LIMIT 1",
            [source.owner as i64],
            |row| row.get(0),
        )
        .ok()
        .flatten();

    let mut stmt = conn.prepare(
        "SELECT parent_inode, target_inode, name FROM directory_entries WHERE entry_type_name='DIR'",
    )?;
    let mut rows = stmt.query([])?;
    let mut edges = Vec::new();
    let mut seen = std::collections::HashSet::new();
    while let Some(row) = rows.next()? {
        let parent_inode = row.get::<_, i64>(0)? as u64;
        let target_inode = row.get::<_, i64>(1)? as u64;
        let name: String = row.get(2)?;
        // directory_entries rows are frequently duplicated (once per
        // DIR_ITEM + once per DIR_INDEX referencing the same edge) --
        // collapse to one edge per (child, parent, name) so a duplicate
        // row is never mistaken for two owners' independent evidence.
        let key = (target_inode, parent_inode, name.clone());
        if !seen.insert(key) {
            continue;
        }
        edges.push(DirEdge {
            child_inode: target_inode,
            parent_inode,
            name,
            source_owner: source.owner,
            source_generation: generation.map(|v| v as u64),
            evidence_kind: "dir_item".to_string(),
        });
    }
    Ok(edges)
}

/// Reads every real INODE_REF/INODE_EXTREF edge (`inode_refs`) from one
/// fs-map. Unlike `directory_entries` (parent -> child, read from the
/// parent's own DIR_ITEM/DIR_INDEX listing), `inode_refs` is already
/// child -> parent + name (the child inode's own back-reference to its
/// parent) -- a structurally independent evidence source that can exist
/// even when the parent's own directory listing leaf was never found, and
/// vice versa.
pub fn collect_inode_ref_edges(source: &FsMapSource) -> Result<Vec<DirEdge>> {
    let conn = Connection::open_with_flags(&source.path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("failed to open fs-map {}", source.path.display()))?;
    let generation: Option<i64> = conn
        .query_row(
            "SELECT root_generation FROM roots WHERE owner=?1 LIMIT 1",
            [source.owner as i64],
            |row| row.get(0),
        )
        .ok()
        .flatten();

    let mut stmt = conn.prepare("SELECT inode, parent_inode, name FROM inode_refs")?;
    let mut rows = stmt.query([])?;
    let mut edges = Vec::new();
    let mut seen = std::collections::HashSet::new();
    while let Some(row) = rows.next()? {
        let child_inode = row.get::<_, i64>(0)? as u64;
        let parent_inode = row.get::<_, i64>(1)? as u64;
        let name: String = row.get(2)?;
        // A directory can legitimately have multiple hardlinked names/refs
        // in rare cases, and duplicate rows (e.g. repeated across
        // duplicate leaf scans) are common -- collapse to one edge per
        // (child, parent, name), exactly like directory_entries.
        let key = (child_inode, parent_inode, name.clone());
        if !seen.insert(key) {
            continue;
        }
        edges.push(DirEdge {
            child_inode,
            parent_inode,
            name,
            source_owner: source.owner,
            source_generation: generation.map(|v| v as u64),
            evidence_kind: "inode_ref".to_string(),
        });
    }
    Ok(edges)
}

/// Real, already-resolved (non-synthetic) paths from one fs-map, keyed by
/// inode -- the terminal condition for a successful chain walk. Only
/// `path_status='resolved' AND synthetic=0` rows count; an orphan
/// placeholder is never treated as "resolved".
pub fn collect_resolved_paths(source: &FsMapSource) -> Result<HashMap<u64, String>> {
    let mut paths = HashMap::new();
    merge_paths(source, &mut paths, &mut Default::default())?;
    Ok(paths)
}

fn merge_paths(source: &FsMapSource, out: &mut HashMap<u64,String>, ambiguous: &mut std::collections::HashSet<u64>) -> Result<()> {
    let conn = Connection::open_with_flags(&source.path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("failed to open fs-map {}", source.path.display()))?;
    let mut stmt =
        conn.prepare("SELECT inode, path FROM paths WHERE path_status='resolved' AND synthetic=0")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let inode = row.get::<_, i64>(0)? as u64;
        let path: String = row.get(1)?;
        if path == "/.." || path == "/." { continue; }
        if ambiguous.contains(&inode) { continue; }
        if out.get(&inode).is_some_and(|old| old != &path) {
            ambiguous.insert(inode);
            out.remove(&inode);
        } else {
            out.entry(inode).or_insert(path);
        }
    }
    Ok(())
}

/// Walks `anchor_inode` upward through `edges` (already merged from every
/// fs-map in the lineage family) until it reaches an inode present in
/// `resolved_paths`, runs out of evidence, or hits a real conflict (two
/// different owners asserting two different parents for the same child).
pub fn resolve_chain(
    anchor_inode: u64,
    edges_by_child: &HashMap<u64, Vec<DirEdge>>,
    resolved_paths: &HashMap<u64, String>,
) -> ChainOutcome {
    const MAX_HOPS: usize = 64;
    let mut hops: Vec<ResolvedHop> = Vec::new();
    let mut current = anchor_inode;
    let mut visited = std::collections::HashSet::new();

    loop {
        if let Some(path) = resolved_paths.get(&current) {
            let mut full = path.clone();
            for hop in hops.iter().rev() {
                if full.ends_with('/') {
                    full.push_str(&hop.name);
                } else {
                    full.push('/');
                    full.push_str(&hop.name);
                }
            }
            return ChainOutcome::Resolved {
                hops,
                terminal_inode: current,
                terminal_resolved_path: path.clone(),
                full_path: full,
            };
        }
        if !visited.insert(current) || hops.len() >= MAX_HOPS {
            return ChainOutcome::Unresolved {
                hops_so_far: hops,
                stuck_at_inode: current,
            };
        }
        let Some(candidates) = edges_by_child.get(&current) else {
            return ChainOutcome::Unresolved {
                hops_so_far: hops,
                stuck_at_inode: current,
            };
        };
        let Some(first) = candidates.first() else {
            return ChainOutcome::Unresolved { hops_so_far: hops, stuck_at_inode: current };
        };
        if candidates.iter().any(|e| (e.parent_inode, &e.name) != (first.parent_inode, &first.name)) {
            let mut sorted: Vec<_> = candidates.iter().collect();
            sorted.sort_by_key(|e| (e.parent_inode, &e.name, e.source_owner, e.source_generation, &e.evidence_kind));
            sorted.dedup_by_key(|e| (e.parent_inode, &e.name));
            return ChainOutcome::Conflict {
                hops_so_far: hops,
                conflicted_child_inode: current,
                candidates: sorted
                    .into_iter()
                    .map(|e| ConflictCandidate {
                        parent_inode: e.parent_inode,
                        name: e.name.clone(),
                        source_owner: e.source_owner,
                        source_generation: e.source_generation,
                        evidence_kind: e.evidence_kind.clone(),
                    })
                    .collect(),
            };
        }
        // Exactly one distinct parent -- possibly attested by more than
        // one owner and/or more than one evidence kind (dir_item AND
        // inode_ref agreeing is a *stronger* confirmation, never treated
        // as ambiguity). Every agreeing edge is preserved as provenance;
        // the "chosen" primary attestation is the lowest-owner-number one,
        // deterministically.
        let mut same_parent: Vec<_> = candidates.iter().collect();
        same_parent.sort_by_key(|e| (e.source_owner, &e.evidence_kind, e.source_generation));
        let chosen = same_parent[0];
        let mut kinds: Vec<&str> = same_parent.iter().map(|e| e.evidence_kind.as_str()).collect();
        kinds.sort_unstable();
        kinds.dedup();
        let edge_source = kinds.join("+");
        hops.push(ResolvedHop {
            inode: current,
            name: chosen.name.clone(),
            source_owner: chosen.source_owner,
            source_generation: chosen.source_generation,
            evidence_kind: chosen.evidence_kind.clone(),
            edge_source,
            all_evidence: same_parent
                .iter()
                .map(|e| EvidenceRecord {
                    source_owner: e.source_owner,
                    source_generation: e.source_generation,
                    evidence_kind: e.evidence_kind.clone(),
                })
                .collect(),
        });
        current = chosen.parent_inode;
    }
}

/// Convenience: builds the child->edges index once from a flat edge list.
pub fn index_edges(edges: &[DirEdge]) -> HashMap<u64, Vec<DirEdge>> {
    let mut map: HashMap<u64, Vec<DirEdge>> = HashMap::new();
    for edge in edges {
        map.entry(edge.child_inode).or_default().push(edge.clone());
    }
    map
}

/// Collects edges and resolved paths from every fs-map source in one
/// lineage family, in one pass -- the normal entry point for callers that
/// just want "give me everything I need to resolve N anchors in this
/// family."
pub fn build_family_index(
    sources: &[FsMapSource],
) -> Result<(HashMap<u64, Vec<DirEdge>>, HashMap<u64, String>)> {
    let mut edges = HashMap::<u64, Vec<DirEdge>>::new();
    let mut resolved_paths: HashMap<u64, String> = HashMap::new();
    let mut ambiguous = std::collections::HashSet::new();
    for source in sources {
        for edge in collect_edges(source)?.into_iter().chain(collect_inode_ref_edges(source)?) {
            edges.entry(edge.child_inode).or_default().push(edge);
        }
        merge_paths(source, &mut resolved_paths, &mut ambiguous)?;
    }
    // A disputed terminal path cannot be used as a shortcut or reconstructed
    // from whichever partial edge happens to remain in the family.
    for inode in ambiguous {
        edges.remove(&inode);
    }
    Ok((edges, resolved_paths))
}

pub fn load_fs_map_sources(values: &[String]) -> Result<Vec<FsMapSource>> {
    let mut sources = Vec::new();
    for value in values {
        let (owner_str, path_str) = value.split_once('=').with_context(|| {
            format!("invalid --fs-map `{value}`; expected OWNER=PATH")
        })?;
        let owner: u64 = owner_str
            .parse()
            .with_context(|| format!("invalid owner `{owner_str}` in --fs-map"))?;
        sources.push(FsMapSource {
            owner,
            path: PathBuf::from(path_str),
        });
    }
    Ok(sources)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection as TestConnection;
    use tempfile::tempdir;

    fn make_fs_map(path: &Path, owner: u64, generation: i64) {
        let conn = TestConnection::open(path).unwrap();
        conn.execute_batch(
            "CREATE TABLE roots (id INTEGER PRIMARY KEY, owner INTEGER, root_generation INTEGER);
             CREATE TABLE paths (id INTEGER PRIMARY KEY, path TEXT, inode INTEGER, path_status TEXT, synthetic INTEGER);
             CREATE TABLE directory_entries (id INTEGER PRIMARY KEY, parent_inode INTEGER, target_inode INTEGER, entry_type_name TEXT, name TEXT);
             CREATE TABLE inode_refs (id INTEGER PRIMARY KEY, inode INTEGER, parent_inode INTEGER, name TEXT);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO roots (owner, root_generation) VALUES (?1, ?2)",
            rusqlite::params![owner as i64, generation],
        )
        .unwrap();
    }

    fn add_resolved_path(path: &Path, inode: u64, resolved_path: &str) {
        let conn = TestConnection::open(path).unwrap();
        conn.execute(
            "INSERT INTO paths (path, inode, path_status, synthetic) VALUES (?1, ?2, 'resolved', 0)",
            rusqlite::params![resolved_path, inode as i64],
        )
        .unwrap();
    }

    fn add_dir_edge(path: &Path, parent: u64, child: u64, name: &str) {
        let conn = TestConnection::open(path).unwrap();
        conn.execute(
            "INSERT INTO directory_entries (parent_inode, target_inode, entry_type_name, name) VALUES (?1, ?2, 'DIR', ?3)",
            rusqlite::params![parent as i64, child as i64, name],
        )
        .unwrap();
    }

    fn add_inode_ref_edge(path: &Path, child: u64, parent: u64, name: &str) {
        let conn = TestConnection::open(path).unwrap();
        conn.execute(
            "INSERT INTO inode_refs (inode, parent_inode, name) VALUES (?1, ?2, ?3)",
            rusqlite::params![child as i64, parent as i64, name],
        )
        .unwrap();
    }

    #[test]
    fn inode_ref_only_evidence_resolves_and_is_tagged() {
        // No directory_entries evidence anywhere -- only the child's own
        // INODE_REF back-reference. Must still resolve, tagged
        // edge_source="inode_ref".
        let dir = tempdir().unwrap();
        let map = dir.path().join("owner.sqlite");
        make_fs_map(&map, 300, 10);
        add_resolved_path(&map, 100, "/root");
        add_inode_ref_edge(&map, 200, 100, "child");

        let sources = vec![FsMapSource { owner: 300, path: map }];
        let (edges, resolved) = build_family_index(&sources).unwrap();
        match resolve_chain(200, &edges, &resolved) {
            ChainOutcome::Resolved { hops, full_path, .. } => {
                assert_eq!(full_path, "/root/child");
                assert_eq!(hops[0].edge_source, "inode_ref");
                assert_eq!(hops[0].evidence_kind, "inode_ref");
            }
            other => panic!("expected Resolved, got {other:?}"),
        }
    }

    #[test]
    fn dir_item_and_inode_ref_agreement_merges_with_full_provenance() {
        // Both evidence types (possibly from different owners) agree on
        // the same parent -- must merge into one hop, edge_source
        // reflecting both, and all_evidence keeping every contributing
        // record (never collapsing away corroboration).
        let dir = tempdir().unwrap();
        let map_a = dir.path().join("owner-a.sqlite");
        let map_b = dir.path().join("owner-b.sqlite");
        make_fs_map(&map_a, 100, 1);
        make_fs_map(&map_b, 200, 2);
        add_resolved_path(&map_a, 1000, "/root");
        add_dir_edge(&map_a, 1000, 2000, "child");
        add_inode_ref_edge(&map_b, 2000, 1000, "child");

        let sources = vec![
            FsMapSource { owner: 100, path: map_a },
            FsMapSource { owner: 200, path: map_b },
        ];
        let (edges, resolved) = build_family_index(&sources).unwrap();
        match resolve_chain(2000, &edges, &resolved) {
            ChainOutcome::Resolved { hops, .. } => {
                assert_eq!(hops[0].edge_source, "dir_item+inode_ref");
                assert_eq!(hops[0].all_evidence.len(), 2);
                let kinds: Vec<&str> = hops[0].all_evidence.iter().map(|e| e.evidence_kind.as_str()).collect();
                assert!(kinds.contains(&"dir_item"));
                assert!(kinds.contains(&"inode_ref"));
            }
            other => panic!("expected Resolved, got {other:?}"),
        }
    }

    #[test]
    fn dir_item_and_inode_ref_disagreement_is_a_conflict_never_merged() {
        // dir_item says parent=A, inode_ref (a structurally independent
        // evidence source) says parent=B for the SAME child -- must be a
        // conflict, never silently prefer one evidence type over the
        // other.
        let dir = tempdir().unwrap();
        let map = dir.path().join("owner.sqlite");
        make_fs_map(&map, 100, 1);
        add_dir_edge(&map, 1000, 2000, "child");
        add_inode_ref_edge(&map, 2000, 9999, "child");

        let sources = vec![FsMapSource { owner: 100, path: map }];
        let (edges, resolved) = build_family_index(&sources).unwrap();
        match resolve_chain(2000, &edges, &resolved) {
            ChainOutcome::Conflict { candidates, .. } => {
                assert_eq!(candidates.len(), 2);
                let kinds: Vec<&str> = candidates.iter().map(|c| c.evidence_kind.as_str()).collect();
                assert!(kinds.contains(&"dir_item"));
                assert!(kinds.contains(&"inode_ref"));
            }
            other => panic!("expected Conflict, got {other:?}"),
        }
    }

    #[test]
    fn no_evidence_of_either_kind_stays_unresolved_like_162678() {
        // Reproduces the real inode=162678 case: zero directory_entries
        // AND zero inode_refs anywhere -- must stay unresolved, not
        // fabricate a chain.
        let dir = tempdir().unwrap();
        let map = dir.path().join("owner.sqlite");
        make_fs_map(&map, 256, 1);
        let sources = vec![FsMapSource { owner: 256, path: map }];
        let (edges, resolved) = build_family_index(&sources).unwrap();
        assert!(matches!(
            resolve_chain(162678, &edges, &resolved),
            ChainOutcome::Unresolved { .. }
        ));
    }

    #[test]
    fn real_case_59243_resolves_across_two_owners() {
        // Reproduces the real owner=256/81937 case that motivated this
        // module: 59317 (电视剧) -> 2718 (示例系列) ->
        // 59243 (Season 7). The top hop's evidence lives ONLY in owner
        // 81937 (a snapshot); the bottom hop's evidence lives in owner
        // 256 (the live share); 59317's own resolved path only exists in
        // owner 256.
        let dir = tempdir().unwrap();
        let map_256 = dir.path().join("owner-256.sqlite");
        let map_81937 = dir.path().join("owner-81937.sqlite");
        make_fs_map(&map_256, 256, 3360372);
        make_fs_map(&map_81937, 81937, 3360400);

        add_resolved_path(&map_256, 59317, "/媒体/电视剧");
        add_dir_edge(&map_256, 2718, 59243, "Season 7");
        add_dir_edge(&map_81937, 59317, 2718, "示例系列");

        let sources = vec![
            FsMapSource { owner: 256, path: map_256 },
            FsMapSource { owner: 81937, path: map_81937 },
        ];
        let (edges, resolved) = build_family_index(&sources).unwrap();
        let outcome = resolve_chain(59243, &edges, &resolved);

        match outcome {
            ChainOutcome::Resolved { full_path, hops, .. } => {
                assert_eq!(full_path, "/媒体/电视剧/示例系列/Season 7");
                assert_eq!(hops.len(), 2);
                assert_eq!(hops[0].inode, 59243);
                assert_eq!(hops[0].name, "Season 7");
                assert_eq!(hops[0].source_owner, 256);
                assert_eq!(hops[1].inode, 2718);
                assert_eq!(hops[1].name, "示例系列");
                assert_eq!(hops[1].source_owner, 81937);
            }
            other => panic!("expected Resolved, got {other:?}"),
        }
    }

    #[test]
    fn single_owner_alone_stays_unresolved() {
        // Only owner=256's evidence (the bottom hop) is available -- the
        // top hop (59317->2718) is missing entirely, exactly like
        // compose-v1's original, pre-fix state. Must stay unresolved, not
        // guess.
        let dir = tempdir().unwrap();
        let map_256 = dir.path().join("owner-256.sqlite");
        make_fs_map(&map_256, 256, 3360372);
        add_resolved_path(&map_256, 59317, "/媒体/电视剧");
        add_dir_edge(&map_256, 2718, 59243, "Season 7");

        let sources = vec![FsMapSource { owner: 256, path: map_256 }];
        let (edges, resolved) = build_family_index(&sources).unwrap();
        let outcome = resolve_chain(59243, &edges, &resolved);

        match outcome {
            ChainOutcome::Unresolved { stuck_at_inode, hops_so_far } => {
                assert_eq!(stuck_at_inode, 2718);
                assert_eq!(hops_so_far.len(), 1);
            }
            other => panic!("expected Unresolved, got {other:?}"),
        }
    }

    #[test]
    fn cross_owner_same_lineage_resolves() {
        let dir = tempdir().unwrap();
        let map_256 = dir.path().join("owner-256.sqlite");
        let map_81937 = dir.path().join("owner-81937.sqlite");
        make_fs_map(&map_256, 256, 3360372);
        make_fs_map(&map_81937, 81937, 3360400);
        add_resolved_path(&map_256, 59317, "/媒体/电视剧");
        add_dir_edge(&map_256, 2718, 59243, "Season 7");
        add_dir_edge(&map_81937, 59317, 2718, "示例系列");

        let sources = vec![
            FsMapSource { owner: 256, path: map_256 },
            FsMapSource { owner: 81937, path: map_81937 },
        ];
        let (edges, resolved) = build_family_index(&sources).unwrap();
        assert!(matches!(resolve_chain(59243, &edges, &resolved), ChainOutcome::Resolved { .. }));
    }

    #[test]
    fn conflicting_parents_from_different_owners_are_never_merged() {
        // Two owners disagree about 59243's parent -- must be reported as
        // a conflict, never silently picked one way or the other.
        let dir = tempdir().unwrap();
        let map_a = dir.path().join("owner-a.sqlite");
        let map_b = dir.path().join("owner-b.sqlite");
        make_fs_map(&map_a, 100, 1);
        make_fs_map(&map_b, 200, 2);
        add_dir_edge(&map_a, 2718, 59243, "Season 7");
        add_dir_edge(&map_b, 9999, 59243, "Season 7 (Alt)");

        let sources = vec![
            FsMapSource { owner: 100, path: map_a },
            FsMapSource { owner: 200, path: map_b },
        ];
        let (edges, resolved) = build_family_index(&sources).unwrap();
        let outcome = resolve_chain(59243, &edges, &resolved);
        match outcome {
            ChainOutcome::Conflict { candidates, conflicted_child_inode, .. } => {
                assert_eq!(conflicted_child_inode, 59243);
                assert_eq!(candidates.len(), 2);
            }
            other => panic!("expected Conflict, got {other:?}"),
        }
    }

    #[test]
    fn same_name_different_owner_and_different_parent_is_a_conflict_not_a_guess() {
        // Same directory *name* asserted under two different parents by
        // two different owners must never be treated as "probably the
        // same folder" -- name similarity is explicitly not evidence.
        let dir = tempdir().unwrap();
        let map_a = dir.path().join("owner-a.sqlite");
        let map_b = dir.path().join("owner-b.sqlite");
        make_fs_map(&map_a, 100, 1);
        make_fs_map(&map_b, 200, 2);
        add_dir_edge(&map_a, 111, 59243, "Season 7");
        add_dir_edge(&map_b, 222, 59243, "Season 7");

        let sources = vec![
            FsMapSource { owner: 100, path: map_a },
            FsMapSource { owner: 200, path: map_b },
        ];
        let (edges, resolved) = build_family_index(&sources).unwrap();
        assert!(matches!(
            resolve_chain(59243, &edges, &resolved),
            ChainOutcome::Conflict { .. }
        ));
    }

    #[test]
    fn no_evidence_anywhere_stays_unresolved_not_guessed() {
        let dir = tempdir().unwrap();
        let map_a = dir.path().join("owner-a.sqlite");
        make_fs_map(&map_a, 100, 1);
        let sources = vec![FsMapSource { owner: 100, path: map_a }];
        let (edges, resolved) = build_family_index(&sources).unwrap();
        assert!(matches!(
            resolve_chain(424242, &edges, &resolved),
            ChainOutcome::Unresolved { .. }
        ));
    }

    #[test]
    fn terminal_paths_must_agree_across_snapshots() {
        let dir = tempdir().unwrap();
        let mut sources = Vec::new();
        for (owner, name) in [(10,"/a"),(11,"/b"),(12,"/a")] {
            let path = dir.path().join(owner.to_string());
            make_fs_map(&path,owner,1);
            add_resolved_path(&path,7,name);
            sources.push(FsMapSource{owner,path});
        }
        for _ in 0..2 {
            let (edges, paths) = build_family_index(&sources).unwrap();
            assert!(matches!(resolve_chain(7,&edges,&paths),ChainOutcome::Unresolved{..}));
            sources.reverse();
        }
    }

    #[test]
    fn renamed_directory_is_ambiguous_even_with_one_parent() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("map");
        make_fs_map(&path, 100, 1);
        add_dir_edge(&path, 5, 7, "old");
        add_inode_ref_edge(&path, 7, 5, "new");
        add_resolved_path(&path, 5, "/");
        let (edges, paths) = build_family_index(&[FsMapSource {owner:100, path}]).unwrap();
        assert!(matches!(resolve_chain(7, &edges, &paths), ChainOutcome::Conflict { .. }));
    }

    #[test]
    fn duplicate_dir_item_and_dir_index_rows_for_the_same_edge_do_not_look_like_a_conflict() {
        // directory_entries commonly has two rows per real edge (one from
        // DIR_ITEM, one from DIR_INDEX). Must collapse to one edge, not be
        // mistaken for two owners disagreeing.
        let dir = tempdir().unwrap();
        let map_a = dir.path().join("owner-a.sqlite");
        make_fs_map(&map_a, 100, 1);
        add_dir_edge(&map_a, 2718, 59243, "Season 7");
        add_dir_edge(&map_a, 2718, 59243, "Season 7"); // duplicate row
        add_resolved_path(&map_a, 2718, "/tv/show");

        let sources = vec![FsMapSource { owner: 100, path: map_a }];
        let (edges, resolved) = build_family_index(&sources).unwrap();
        match resolve_chain(59243, &edges, &resolved) {
            ChainOutcome::Resolved { full_path, .. } => assert_eq!(full_path, "/tv/show/Season 7"),
            other => panic!("expected Resolved, got {other:?}"),
        }
    }
}
