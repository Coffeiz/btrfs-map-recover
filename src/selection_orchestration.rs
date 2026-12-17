// SPDX-License-Identifier: GPL-3.0-or-later
//! Candidate-set orchestration only.
//!
//! This module deliberately does not walk trees, build fs-maps, calculate
//! CandidateMetrics, or score candidates. It turns the existing SDA-v2
//! prefilter policy into a reusable Rust decision layer for callers that run
//! the existing recovery commands.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SelectionMode {
    #[default]
    Fast,
    Full,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectionCandidate {
    pub owner: u64,
    pub bytenr: u64,
    pub generation: u64,
    pub level: u8,
    #[serde(default)]
    pub root_tree_referenced: bool,
}

impl SelectionCandidate {
    pub fn identity(&self) -> CandidateIdentity {
        CandidateIdentity {
            owner: self.owner,
            bytenr: self.bytenr,
            generation: self.generation,
            level: self.level,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CandidateIdentity {
    pub owner: u64,
    pub bytenr: u64,
    pub generation: u64,
    pub level: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectionPolicy {
    pub mode: SelectionMode,
    pub large_owner_threshold: usize,
    pub large_owner_quota: usize,
}

impl Default for SelectionPolicy {
    fn default() -> Self {
        Self {
            mode: SelectionMode::Fast,
            large_owner_threshold: 15,
            large_owner_quota: 15,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerSelection {
    pub owner: u64,
    pub available_candidates: usize,
    pub selected_candidates: Vec<SelectionCandidate>,
    pub quota: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectionPlan {
    pub mode: SelectionMode,
    pub policy: SelectionPolicy,
    pub owners: Vec<OwnerSelection>,
}

/// Apply the existing SDA-v2 policy: root-tree-referenced candidates first,
/// then generation descending and level descending. No quality score or new
/// pruning rule is introduced here.
pub fn build_plan(candidates: &[SelectionCandidate], policy: &SelectionPolicy) -> SelectionPlan {
    let mut grouped: BTreeMap<u64, Vec<SelectionCandidate>> = BTreeMap::new();
    for candidate in candidates {
        grouped.entry(candidate.owner).or_default().push(candidate.clone());
    }

    let owners = grouped
        .into_iter()
        .map(|(owner, mut rows)| {
            rows.sort_by(|a, b| {
                b.root_tree_referenced
                    .cmp(&a.root_tree_referenced)
                    .then_with(|| b.generation.cmp(&a.generation))
                    .then_with(|| b.level.cmp(&a.level))
            });
            let available = rows.len();
            let quota = match policy.mode {
                SelectionMode::Full => None,
                SelectionMode::Fast if available > policy.large_owner_threshold => {
                    Some(policy.large_owner_quota)
                }
                SelectionMode::Fast => Some(available),
            };
            let selected_candidates = match quota {
                Some(limit) => rows.into_iter().take(limit).collect(),
                None => rows,
            };
            OwnerSelection { owner, available_candidates: available, selected_candidates, quota }
        })
        .collect();

    SelectionPlan { mode: policy.mode, policy: policy.clone(), owners }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactIdentity {
    pub candidate: CandidateIdentity,
    pub inventory_sha256: String,
    pub scan_database_sha256: String,
    pub tool_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRecord {
    pub identity: ArtifactIdentity,
    pub tree_report: String,
    pub fs_map: String,
    pub fs_report: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactReuseDecision {
    Hit,
    Missing,
    IdentityMismatch,
}

/// Artifact reuse is valid only when the complete candidate/tool/input
/// identity matches. The orchestration layer may then copy/refer to the
/// artifact; it never changes recovery semantics.
pub fn reusable_artifact(expected: &ArtifactIdentity, record: &ArtifactRecord) -> bool {
    expected == &record.identity
}

pub fn artifact_reuse_decision(
    expected: &ArtifactIdentity,
    record: Option<&ArtifactRecord>,
) -> ArtifactReuseDecision {
    match record {
        None => ArtifactReuseDecision::Missing,
        Some(record) if reusable_artifact(expected, record) => ArtifactReuseDecision::Hit,
        Some(_) => ArtifactReuseDecision::IdentityMismatch,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(owner: u64, generation: u64, level: u8, root_tree_referenced: bool) -> SelectionCandidate {
        SelectionCandidate { owner, bytenr: generation * 4096, generation, level, root_tree_referenced }
    }

    #[test]
    fn fast_prefers_root_tree_then_generation_and_level() {
        let rows = vec![candidate(2, 100, 1, false), candidate(2, 1, 3, true), candidate(2, 200, 1, false)];
        let mut policy = SelectionPolicy::default();
        policy.large_owner_threshold = 0;
        policy.large_owner_quota = 2;
        let selected = &build_plan(&rows, &policy).owners[0].selected_candidates;
        assert_eq!(selected[0].generation, 1);
        assert_eq!(selected[1].generation, 200);
    }

    #[test]
    fn full_keeps_every_candidate() {
        let rows = (0..40).map(|g| candidate(5, g, 1, false)).collect::<Vec<_>>();
        let mut policy = SelectionPolicy::default();
        policy.mode = SelectionMode::Full;
        let owner = &build_plan(&rows, &policy).owners[0];
        assert_eq!(owner.available_candidates, 40);
        assert_eq!(owner.selected_candidates.len(), 40);
        assert_eq!(owner.quota, None);
    }

    #[test]
    fn artifact_requires_exact_identity() {
        let identity = ArtifactIdentity { candidate: candidate(7, 9, 1, false).identity(), inventory_sha256: "a".into(), scan_database_sha256: "b".into(), tool_sha256: "c".into() };
        let record = ArtifactRecord { identity: identity.clone(), tree_report: "tree".into(), fs_map: "map".into(), fs_report: "report".into() };
        assert!(reusable_artifact(&identity, &record));
        let mut changed = identity.clone(); changed.tool_sha256 = "changed".into();
        assert!(!reusable_artifact(&changed, &record));
        assert_eq!(artifact_reuse_decision(&identity, Some(&record)), ArtifactReuseDecision::Hit);
        assert_eq!(artifact_reuse_decision(&changed, Some(&record)), ArtifactReuseDecision::IdentityMismatch);
        assert_eq!(artifact_reuse_decision(&identity, None), ArtifactReuseDecision::Missing);
    }

    #[test]
    fn fast_preserves_inventory_order_for_generation_level_ties() {
        let rows = vec![
            candidate(7, 100, 2, false),
            candidate(7, 100, 2, false),
            candidate(7, 99, 2, false),
        ];
        let mut policy = SelectionPolicy::default();
        policy.large_owner_threshold = 2;
        policy.large_owner_quota = 2;
        let selected = &build_plan(&rows, &policy).owners[0].selected_candidates;
        assert_eq!(selected[0].bytenr, 100 * 4096);
        assert_eq!(selected[1].bytenr, 100 * 4096);
    }
}
