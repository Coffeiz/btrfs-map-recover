//! Read-only lineage evidence resolver. It emits RootFamily manifests but
//! never selects a representative.

use crate::root_family::{RootFamily, RootFamilyMember, RootFamilyMemberKind};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LineageEvidenceInput {
    pub family_id: String,
    pub role: String,
    pub root: u64,
    pub owner: u64,
    pub snapshot_owner: u64,
    pub snapshot_container_owner: u64,
    pub root_ref_backref_verified: bool,
    #[serde(default)]
    pub shared_paths: Option<u64>,
    #[serde(default)]
    pub inode_identity_matches: Option<u64>,
    #[serde(default)]
    pub generation_note: Option<String>,
    pub mount: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LineageAudit {
    pub family_count: usize,
    pub confidence: String,
    pub verified_evidence: Vec<String>,
    pub supporting_evidence: Vec<String>,
    pub missing_evidence: Vec<String>,
    pub representative_selected: bool,
}

pub fn resolve(input: &LineageEvidenceInput, owner5_fs_map: impl Into<std::path::PathBuf>, owner81909_fs_map: impl Into<std::path::PathBuf>) -> (RootFamily, LineageAudit) {
    let mut verified = Vec::new();
    let mut supporting = Vec::new();
    if input.root_ref_backref_verified {
        verified.push(format!("ROOT_REF/ROOT_BACKREF verified: owner={} -> owner={} -> owner={}", input.owner, input.snapshot_container_owner, input.snapshot_owner));
    }
    if let Some(n) = input.shared_paths {
        supporting.push(format!("shared namespace paths: {n}"));
    }
    if let Some(n) = input.inode_identity_matches {
        supporting.push(format!("same-path inode identity matches: {n}"));
    }
    if let Some(note) = &input.generation_note {
        supporting.push(format!("generation chronology: {note}"));
    }
    let missing = vec![
        "root UUID / parent UUID / received UUID".to_string(),
        "pairwise extent/bytenr overlap".to_string(),
        "complete pairwise content fingerprint".to_string(),
    ];
    let confidence = if input.root_ref_backref_verified { "strong_structural_evidence_but_not_fully_proven" } else if !supporting.is_empty() { "supporting_only" } else { "unresolved" };
    let family = RootFamily {
        id: input.family_id.clone(), role: input.role.clone(), root: input.root,
        members: vec![
            RootFamilyMember { owner: input.owner, kind: RootFamilyMemberKind::Candidate, verified: false, lineage_owner: Some(input.owner), fs_map: Some(owner5_fs_map.into()), source_snapshot_owner: None, provenance: supporting.clone() },
            RootFamilyMember { owner: input.snapshot_owner, kind: RootFamilyMemberKind::Snapshot, verified: input.root_ref_backref_verified, lineage_owner: Some(input.owner), fs_map: Some(owner81909_fs_map.into()), source_snapshot_owner: Some(input.snapshot_container_owner), provenance: verified.clone() },
        ],
        primary: None, confidence: confidence.to_string(), evidence: verified.clone().into_iter().chain(supporting.clone()).collect(), mount: input.mount.clone(), merge_policy: "primary_only".into(), compose_spec_template: None,
    };
    let audit = LineageAudit { family_count: 1, confidence: confidence.into(), verified_evidence: verified, supporting_evidence: supporting, missing_evidence: missing, representative_selected: false };
    (family, audit)
}

pub fn write_outputs(input_path: &Path, owner5_fs_map: std::path::PathBuf, owner81909_fs_map: std::path::PathBuf, output: &Path, audit_path: &Path) -> Result<()> {
    let input: LineageEvidenceInput = serde_json::from_str(&std::fs::read_to_string(input_path)?)
        .with_context(|| format!("invalid lineage evidence input {}", input_path.display()))?;
    let (family, audit) = resolve(&input, owner5_fs_map, owner81909_fs_map);
    std::fs::write(output, serde_json::to_vec_pretty(&family)?)?;
    std::fs::write(audit_path, serde_json::to_vec_pretty(&audit)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn input(verified: bool) -> LineageEvidenceInput { LineageEvidenceInput { family_id: "system-root".into(), role: "system".into(), root: 265, owner: 5, snapshot_owner: 81909, snapshot_container_owner: 265, root_ref_backref_verified: verified, shared_paths: Some(10), inode_identity_matches: Some(8), generation_note: Some("chronology only".into()), mount: "/root-snapshot".into() } }
    #[test] fn verified_relation_never_selects_primary() { let (f,a)=resolve(&input(true),"5.sqlite","81909.sqlite"); assert_eq!(f.primary,None); assert_eq!(a.family_count,1); assert!(!a.verified_evidence.is_empty()); }
    #[test] fn paths_only_are_supporting() { let (f,a)=resolve(&input(false),"5.sqlite","81909.sqlite"); assert_eq!(f.primary,None); assert_eq!(a.confidence,"supporting_only"); assert!(a.verified_evidence.is_empty()); }
    #[test] fn missing_evidence_is_explicit() { let (_,a)=resolve(&input(true),"5.sqlite","81909.sqlite"); assert_eq!(a.missing_evidence.len(),3); }
}
