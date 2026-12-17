// SPDX-License-Identifier: GPL-3.0-or-later

//! Evidence loading: readability reports, reused `compare_snapshots`
//! fingerprint output, and validation-mode overrides -- shared identically
//! by `RecoveryComposeOwnerSpec` (the 3 hard-wired primary owners) and
//! `SourceGroupMember` via `EvidenceSourceSpec`/`load_entry_evidence`, so
//! both sides of a candidate comparison use the exact same evidence rules.

use super::model::{Candidate, ContentEquivalenceTier, ContentFingerprintFact};
use super::output::read_jsonl;
use super::spec::EvidenceSourceSpec;
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

/// Evidence loaded from one `EvidenceSourceSpec`, ready for lookup by
/// inode / (owner, inode). All three are `None` when the spec configured
/// none of the corresponding report paths.
#[derive(Debug, Default)]
pub(crate) struct LoadedEvidence {
    pub(crate) readability: Option<HashMap<u64, (String, Option<i64>)>>,
    pub(crate) content_facts: Option<HashMap<(u64, u64), Vec<ContentFingerprintFact>>>,
    pub(crate) validation_overrides: Option<HashMap<u64, String>>,
}

pub(crate) fn load_entry_evidence(spec: &EvidenceSourceSpec) -> Result<LoadedEvidence> {
    Ok(LoadedEvidence {
        readability: match &spec.readability_report {
            Some(p) => Some(load_readability_by_inode(p)?),
            None => None,
        },
        content_facts: match &spec.content_fingerprint_report {
            Some(p) => Some(load_content_fingerprint_facts(p)?),
            None => None,
        },
        validation_overrides: match &spec.validation_report {
            Some(p) => Some(load_validation_overrides(p)?),
            None => None,
        },
    })
}

/// Loads a readability report keyed by inode. Two shapes are accepted,
/// distinguished purely by file extension: `.jsonl` (one JSON object per
/// line) or `.json` (a `{"files": [...]}` wrapper) -- in both cases only
/// per-file records are trusted (`inode`, `status`/`readability_status`,
/// `readable_bytes`), never any top-level/summary aggregate field, per the
/// project rule that summary counters must never be trusted over per-file
/// status.
pub(crate) fn load_readability_by_inode(path: &Path) -> Result<HashMap<u64, (String, Option<i64>)>> {
    let mut out = HashMap::new();
    let records: Vec<serde_json::Value> = if path.extension().and_then(|e| e.to_str()) == Some("jsonl") {
        read_jsonl(path)?
    } else {
        let text = fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
        let root: serde_json::Value = serde_json::from_str(&text)?;
        root.get("files")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default()
    };
    for rec in records {
        let Some(inode) = rec.get("inode").and_then(|v| v.as_u64()) else {
            continue;
        };
        let status = rec
            .get("status")
            .or_else(|| rec.get("readability_status"))
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        let readable_bytes = rec.get("readable_bytes").and_then(|v| v.as_i64());
        out.insert(inode, (status, readable_bytes));
    }
    Ok(out)
}

/// Reuses an existing `recovery_audit::compare_snapshots` (strict mode)
/// output directory -- never re-reads the disk, never recomputes
/// fingerprints. Reads `snapshot-summary.json` for `primary_owner`, then
/// `equivalent-files.jsonl` (fingerprint_comparable -> StrongEqual, else
/// MetadataOnlyEqual), `different-files.jsonl` and `conflicts.jsonl`
/// ("same size, differing fingerprint" -- real disagreement) -> both
/// StrongDifferent. Each row names both the primary side's (owner, inode)
/// and the compared snapshot's (owner, inode), so both directions are
/// indexed -- a candidate from either owner can look itself up directly.
/// Retain every pair so contradictory comparisons remain visible.
pub(crate) fn load_content_fingerprint_facts(dir: &Path) -> Result<HashMap<(u64, u64), Vec<ContentFingerprintFact>>> {
    let summary_text = fs::read_to_string(dir.join("snapshot-summary.json"))
        .with_context(|| format!("failed to read {}/snapshot-summary.json", dir.display()))?;
    let summary: serde_json::Value = serde_json::from_str(&summary_text)?;
    let primary_owner = summary
        .get("primary_owner")
        .and_then(|v| v.as_u64())
        .with_context(|| format!("{}/snapshot-summary.json missing primary_owner", dir.display()))?;

    let mut out: HashMap<(u64, u64), Vec<ContentFingerprintFact>> = HashMap::new();
    let mut record = |a: (u64,u64), b: (u64,u64), tier, source: &str| {
        for (key, other) in [(a,b),(b,a)] {
            out.entry(key).or_default().push(ContentFingerprintFact {
                tier, matched_owner:other.0, matched_inode:other.1, source:source.into()
            });
        }
    };

    let equivalent: Vec<serde_json::Value> = read_jsonl(&dir.join("equivalent-files.jsonl"))?;
    for row in &equivalent {
        let primary_inode = row.get("primary_inode").and_then(|v| v.as_u64()).context("missing numeric identity in fingerprint evidence")?;
        let snapshot_owner = row.get("snapshot_owner").and_then(|v| v.as_u64()).context("missing numeric identity in fingerprint evidence")?;
        let snapshot_inode = row.get("snapshot_inode").and_then(|v| v.as_u64()).context("missing numeric identity in fingerprint evidence")?;
        let fp_comparable = row.get("fingerprint_comparable").and_then(|v| v.as_bool()).unwrap_or(false);
        let tier = if fp_comparable {
            ContentEquivalenceTier::StrongEqual
        } else {
            ContentEquivalenceTier::MetadataOnlyEqual
        };
        record((primary_owner,primary_inode),(snapshot_owner,snapshot_inode),tier,"compare_snapshots_equivalent_files");
    }
    let different: Vec<serde_json::Value> = read_jsonl(&dir.join("different-files.jsonl"))?;
    for row in &different {
        let snapshot_owner = row.get("snapshot_owner").and_then(|v| v.as_u64()).context("missing numeric identity in fingerprint evidence")?;
        let primary_inode = row.get("primary").and_then(|p| p.get("inode")).and_then(|v| v.as_u64()).context("missing numeric identity in fingerprint evidence")?;
        let snapshot_inode = row.get("snapshot").and_then(|s| s.get("inode")).and_then(|v| v.as_u64()).context("missing numeric identity in fingerprint evidence")?;
        record((primary_owner,primary_inode),(snapshot_owner,snapshot_inode),ContentEquivalenceTier::StrongDifferent,"compare_snapshots_different_files");
    }
    let conflicts: Vec<serde_json::Value> = read_jsonl(&dir.join("conflicts.jsonl"))?;
    for row in &conflicts {
        let primary_inode = row.get("primary_inode").and_then(|v| v.as_u64()).context("missing numeric identity in fingerprint evidence")?;
        let snapshot_owner = row.get("snapshot_owner").and_then(|v| v.as_u64()).context("missing numeric identity in fingerprint evidence")?;
        let snapshot_inode = row.get("snapshot_inode").and_then(|v| v.as_u64()).context("missing numeric identity in fingerprint evidence")?;
        record((primary_owner,primary_inode),(snapshot_owner,snapshot_inode),ContentEquivalenceTier::StrongDifferent,"compare_snapshots_conflicts_same_size_differing_fingerprint");
    }
    Ok(out)
}

/// Loads an inode -> validation_mode override, purely for audit-trail
/// display. `.jsonl` with `{"inode":N,"validation_mode":"..."}` rows.
pub(crate) fn load_validation_overrides(path: &Path) -> Result<HashMap<u64, String>> {
    let mut out = HashMap::new();
    let records: Vec<serde_json::Value> = read_jsonl(path)?;
    for rec in records {
        let Some(inode) = rec.get("inode").and_then(|v| v.as_u64()) else {
            continue;
        };
        if let Some(mode) = rec.get("validation_mode").and_then(|v| v.as_str()) {
            out.insert(inode, mode.to_string());
        }
    }
    Ok(out)
}

/// Require a matching pair. Readability alone cannot identify a version.
pub(crate) fn content_signature_equal(a: &Candidate, b: &Candidate) -> Option<bool> {
    if a.file_type != b.file_type || matches!((a.size,b.size),(Some(x),Some(y)) if x!=y) {
        return Some(false);
    }
    let mut equal=false;
    let mut different=false;
    for (left,right) in [(a,b),(b,a)] {
        for fact in &left.facts {
            if (fact.matched_owner,fact.matched_inode)!=(right.source_owner,right.inode) {continue;}
            match fact.tier {
                ContentEquivalenceTier::StrongEqual => equal=true,
                ContentEquivalenceTier::StrongDifferent => different=true,
                ContentEquivalenceTier::MetadataOnlyEqual => {}
            }
        }
    }
    match (equal,different) {
        (true,false) if a.size.is_some() && a.size==b.size => Some(true),
        (false,true) => Some(false),
        _ => None,
    }
}
