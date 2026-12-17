//! Generic snapshot-shared evidence.
//!
//! This module records only explicit cross-snapshot facts.  It does not
//! infer relations from owner numbers, generation ordering, names, or paths.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use rusqlite::{Connection, OpenFlags};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotSharedMember {
    pub owner: u64,
    pub role: String,
    pub source_paths: Vec<String>,
    pub inode_refs: Vec<u64>,
    pub extent_refs: Vec<String>,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotSharedGroup {
    pub group_id: String,
    pub members: Vec<SnapshotSharedMember>,
    pub confidence: String,
    pub evidence_sources: Vec<String>,
}

/// Build groups from already-confirmed relations.  The input relation shape
/// is intentionally generic: only numeric owner pairs and explicit evidence
/// source names are consumed.
pub fn build_groups(lineage: &Value, correlate: &Value, chain: &Value) -> Vec<SnapshotSharedGroup> {
    let mut pairs = BTreeSet::new();
    let mut sources = BTreeSet::new();
    for doc in [lineage, correlate, chain] {
        collect_pairs(doc, &mut pairs, &mut sources);
    }
    if pairs.is_empty() { return Vec::new(); }
    let owners: BTreeSet<u64> = pairs.iter().flat_map(|(a,b)| [*a,*b]).collect();
    let members = owners.into_iter().map(|owner| SnapshotSharedMember {
        owner,
        role: "unresolved".into(),
        source_paths: Vec::new(),
        inode_refs: Vec::new(),
        extent_refs: Vec::new(),
        evidence: sources.iter().cloned().collect(),
    }).collect();
    vec![SnapshotSharedGroup {
        group_id: "explicit-lineage-shared-0".into(),
        members,
        confidence: "supporting".into(),
        evidence_sources: sources.into_iter().collect(),
    }]
}

/// Read only the already-materialized namespace facts for an owner.  This is
/// deliberately a projection, not a reconstruction step.
pub fn read_owner_facts(fs_map_dir: &Path, owner: u64) -> Option<(PathBuf, Vec<String>, u64, u64)> {
    let mut files = Vec::new(); collect_sqlite(fs_map_dir, &mut files);
    for path in files {
        if !path.to_string_lossy().contains(&format!("owner-{}", owner)) { continue; }
        let conn = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
        let tables: BTreeSet<String> = conn.prepare("select name from sqlite_master where type='table'").ok()?
            .query_map([], |r| r.get::<_, String>(0)).ok()?.flatten().collect();
        if !tables.contains("paths") { continue; }
        let paths = conn.prepare("select path from paths where path_status='resolved' and path is not null")
            .ok()?.query_map([], |r| r.get::<_, String>(0)).ok()?.flatten().collect();
        let inodes = if tables.contains("inodes") { conn.query_row("select count(*) from inodes", [], |r| r.get::<_, i64>(0)).unwrap_or(0) as u64 } else { 0 };
        let extents = if tables.contains("extents") { conn.query_row("select count(*) from extents", [], |r| r.get::<_, i64>(0)).unwrap_or(0) as u64 } else { 0 };
        return Some((path, paths, inodes, extents));
    }
    None
}

fn collect_sqlite(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() { collect_sqlite(&p, out); }
        else if p.file_name().and_then(|x| x.to_str()) == Some("fs-map.sqlite") { out.push(p); }
    }
}

fn collect_pairs(doc: &Value, pairs: &mut BTreeSet<(u64,u64)>, sources: &mut BTreeSet<String>) {
    let mut add = |item: &Value| {
        let a = item.get("parent_owner").or_else(|| item.get("owner_a")).and_then(Value::as_u64);
        let b = item.get("child_owner").or_else(|| item.get("owner_b")).and_then(Value::as_u64);
        if let (Some(a), Some(b)) = (a,b) { pairs.insert((a,b)); }
        if let Some(arr) = item.get("evidence_source").and_then(Value::as_str) { sources.insert(arr.into()); }
        if let Some(arr) = item.get("evidence_sources").and_then(Value::as_array) {
            for x in arr.iter().filter_map(Value::as_str) { sources.insert(x.into()); }
        }
    };
    for key in ["relations", "reattached_relations", "transitions"] {
        if let Some(items) = doc.get(key).and_then(Value::as_array) { for item in items { add(item); } }
    }
    if let Some(families) = doc.get("families").and_then(Value::as_array) {
        for family in families {
            if let Some(items) = family.get("transitions").and_then(Value::as_array) { for item in items { add(item); } }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_explicit_pairs_create_group() {
        let groups = build_groups(
            &json!({"relations":[{"parent_owner":266,"child_owner":81883,"evidence_source":"ROOT_REF"}]}),
            &json!({}), &json!({}),
        );
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].members.len(), 2);
        assert_eq!(groups[0].confidence, "supporting");
    }

    #[test]
    fn empty_evidence_does_not_invent_group() {
        assert!(build_groups(&json!({}), &json!({}), &json!({})).is_empty());
    }
}
