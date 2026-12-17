//! Selection-to-compose boundary types.
//!
//! This module validates and adapts an evidence-backed RootFamily into the
//! existing generic compose source-group shape. It deliberately does not
//! merge catalog entries or classify paths.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RootFamily {
    pub id: String,
    pub role: String,
    pub root: u64,
    pub members: Vec<RootFamilyMember>,
    pub primary: Option<u64>,
    pub confidence: String,
    pub evidence: Vec<String>,
    pub mount: String,
    pub merge_policy: String,
    #[serde(default)]
    pub compose_spec_template: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RootFamilyMember {
    pub owner: u64,
    pub kind: RootFamilyMemberKind,
    pub verified: bool,
    #[serde(default)]
    pub lineage_owner: Option<u64>,
    #[serde(default)]
    pub fs_map: Option<PathBuf>,
    #[serde(default)]
    pub source_snapshot_owner: Option<u64>,
    #[serde(default)]
    pub provenance: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RootFamilyMemberKind {
    Candidate,
    Snapshot,
    Corroborating,
    Excluded,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComposeAdapterPlan {
    pub group_id: String,
    pub group_type: String,
    pub lineage_owner: u64,
    pub mount_path_prefix: String,
    pub mount_path_prefix_by_role: BTreeMap<String, String>,
    pub merge_policy: String,
    pub sources: Vec<ComposeAdapterSource>,
    pub primary: Option<u64>,
    pub unresolved: bool,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComposeAdapterSource {
    pub owner: u64,
    pub fs_map: PathBuf,
    pub role: String,
    #[serde(default)]
    pub source_snapshot_owner: Option<u64>,
    pub provenance: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterMode {
    Formal,
    Audit,
}

pub fn adapt_root_family(family: &RootFamily, mode: AdapterMode) -> Result<ComposeAdapterPlan> {
    validate_family(family, mode)?;
    let mut sources = Vec::new();
    for member in &family.members {
        if member.kind == RootFamilyMemberKind::Excluded {
            continue;
        }
        let fs_map = member
            .fs_map
            .clone()
            .ok_or_else(|| anyhow::anyhow!("member owner={} has no fs_map", member.owner))?;
        let role = if Some(member.owner) == family.primary {
            "primary"
        } else {
            match member.kind {
                RootFamilyMemberKind::Snapshot => "historical",
                RootFamilyMemberKind::Corroborating => "corroborating",
                RootFamilyMemberKind::Candidate => "corroborating",
                RootFamilyMemberKind::Excluded => unreachable!(),
            }
        };
        sources.push(ComposeAdapterSource {
            owner: member.owner,
            fs_map,
            role: role.to_string(),
            source_snapshot_owner: member.source_snapshot_owner,
            provenance: member.provenance.clone(),
        });
    }
    Ok(ComposeAdapterPlan {
        group_id: family.id.clone(),
        group_type: family.role.clone(),
        // Existing compose uses lineage_owner as the inode/dedup family key;
        // the RootFamily `root` field remains the snapshot container/root
        // identity and is not silently substituted for that key.
        lineage_owner: family.primary.unwrap_or(family.root),
        mount_path_prefix: family.mount.clone(),
        mount_path_prefix_by_role: BTreeMap::new(),
        merge_policy: family.merge_policy.clone(),
        sources,
        primary: family.primary,
        unresolved: family.primary.is_none(),
        evidence: family.evidence.clone(),
    })
}

fn validate_family(family: &RootFamily, mode: AdapterMode) -> Result<()> {
    if family.mount.is_empty() || family.id.is_empty() {
        bail!("root family id and mount are required")
    }
    let primary_count = family
        .members
        .iter()
        .filter(|m| Some(m.owner) == family.primary && m.kind != RootFamilyMemberKind::Excluded)
        .count();
    if primary_count > 1 {
        bail!("root family {} has multiple primary members", family.id)
    }
    if family.primary.is_none() && mode == AdapterMode::Formal {
        bail!("formal compose requires an explicit primary for root family {}", family.id)
    }
    if let Some(primary) = family.primary {
        if !family.members.iter().any(|m| m.owner == primary && m.kind != RootFamilyMemberKind::Excluded) {
            bail!("primary owner={} is not an active family member", primary)
        }
    }
    if family.merge_policy != "primary_only" && family.merge_policy != "sequential_first_wins" {
        bail!("unsupported merge policy {:?}", family.merge_policy)
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn family(primary: Option<u64>) -> RootFamily {
        RootFamily {
            id: "system-root".into(), role: "system".into(), root: 265,
            members: vec![
                RootFamilyMember { owner: 5, kind: RootFamilyMemberKind::Candidate, verified: false, lineage_owner: Some(5), fs_map: Some("owner5.sqlite".into()), source_snapshot_owner: None, provenance: vec!["selection".into()] },
                RootFamilyMember { owner: 81909, kind: RootFamilyMemberKind::Snapshot, verified: true, lineage_owner: Some(5), fs_map: Some("owner81909.sqlite".into()), source_snapshot_owner: Some(265), provenance: vec!["root_ref".into()] },
            ], primary, confidence: "high".into(), evidence: vec!["root_ref+root_backref".into()], mount: "/".into(), merge_policy: "primary_only".into(), compose_spec_template: None,
        }
    }

    #[test]
    fn primary_81909_is_adapted_and_candidate_is_corrob() {
        let plan = adapt_root_family(&family(Some(81909)), AdapterMode::Formal).unwrap();
        assert_eq!(plan.lineage_owner, 81909);
        assert_eq!(plan.sources[0].role, "corroborating");
        assert_eq!(plan.sources[1].role, "primary");
    }

    #[test]
    fn primary_5_is_allowed_without_changing_engine() {
        let plan = adapt_root_family(&family(Some(5)), AdapterMode::Formal).unwrap();
        assert_eq!(plan.primary, Some(5));
        assert_eq!(plan.sources[0].role, "primary");
    }

    #[test]
    fn null_primary_only_audit_is_allowed() {
        assert!(adapt_root_family(&family(None), AdapterMode::Formal).is_err());
        assert!(adapt_root_family(&family(None), AdapterMode::Audit).unwrap().unresolved);
    }

    #[test]
    fn duplicate_primary_and_missing_primary_are_rejected() {
        let mut f = family(Some(81909));
        f.members.push(RootFamilyMember { owner: 81909, kind: RootFamilyMemberKind::Corroborating, verified: false, lineage_owner: Some(5), fs_map: Some("other.sqlite".into()), source_snapshot_owner: None, provenance: vec![] });
        assert!(adapt_root_family(&f, AdapterMode::Formal).is_err());
        let mut missing = family(Some(5)); missing.primary = Some(7);
        assert!(adapt_root_family(&missing, AdapterMode::Formal).is_err());
    }
}
