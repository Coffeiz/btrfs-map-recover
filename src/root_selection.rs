// SPDX-License-Identifier: GPL-3.0-or-later

//! Deterministic root-candidate ranking, shared by every place that must
//! pick which of several tree-walk/fs-map results for the *same owner* to
//! treat as primary. Never blends branches from different candidates --
//! each candidate is scored from its own independent tree-walk/fs-map
//! results only.
//!
//! Selection is a **two-stage** process, not one blended score:
//!
//! - **Stage 1 (tree gate, [`tree_gate_score`])** looks only at tree-walk
//!   evidence (blocks referenced/readable, missing branches, owner/
//!   generation mismatches). Its only job is to reject candidates that are
//!   obviously unusable (unreadable, empty). It classifies survivors as
//!   `front_runner` (highest tree score) or `shortlisted`, but **a tree
//!   gate result alone can never become a formal `primary`** -- real
//!   evidence (owner=81891) showed a tiny, structurally "clean" candidate
//!   (494 blocks, 0 mismatches, 100% readable) that turned out to have
//!   zero resolved paths and 12,229 orphan inodes when fs-mapped. Tree-only
//!   scoring cannot see that a candidate's namespace is empty.
//!
//! - **Stage 2 (namespace ranking, [`namespace_score`])** requires
//!   lightweight fs-map evidence (resolved paths, orphans, conflicts,
//!   recovered content) and is what actually decides `primary`. A
//!   candidate with `resolved_path_count == 0` and a near-total orphan
//!   ratio can never be primary, regardless of how "clean" its tree walk
//!   was. Generation number is never read by either stage -- it is not a
//!   quality signal (real evidence: owner=81900's much older-generation
//!   candidate is the structurally complete one).
//!
//! When namespace scores are close between two candidates (owner=256:
//! 3,200 vs 3,468 resolved paths, ~8% apart), the tree gate's defect ratio
//! is used only as a tiebreaker -- it never overrides a namespace result
//! that isn't close.

use serde::{Deserialize, Serialize};

/// Raw, independently-measured facts about one root candidate. Every field
/// comes from exactly one tree-walk (+ optionally one fs-map) run against
/// that candidate alone.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CandidateMetrics {
    // --- Tree-walk-derived (Stage 1 input) ---
    pub blocks_referenced: u64,
    pub blocks_readable: u64,
    pub missing_branches: u64,
    pub generation_mismatches: u64,
    pub owner_mismatches: u64,
    pub structural_failures: u64,
    pub cycle_references: u64,

    // --- fs-map-derived (Stage 2 input). All fields default to 0 when no
    // fs-map has been built for this candidate yet -- callers detect that
    // state by checking whether any of inode_count/resolved_path_count/
    // orphan_count is non-zero. ---
    pub inode_count: u64,
    pub directory_count: u64,
    pub file_count: u64,
    pub resolved_path_count: u64,
    pub orphan_count: u64,
    pub conflict_count: u64,
    pub invalid_count: u64,
    pub path_target_without_inode_count: u64,
    pub inode_ref_count: u64,
    pub content_complete_files: u64,
    pub content_complete_bytes: u64,
}

/// Whether a root's pointer situation lets it be used, and if not, why.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RootPointerStatus {
    /// The ROOT_TREE-recorded pointer resolves to a readable block.
    RootTreePointerReadable,
    /// ROOT_TREE's own pointer is unreadable/absent from the scan index,
    /// but at least one other candidate for the same owner is readable.
    RootPointerStaleWithRecoverableCandidate,
    /// ROOT_TREE's pointer is unreadable AND no scan record for this owner
    /// exists at all. Not the same as "unrecoverable forever": a
    /// checksum-damaged block or sdb-only copy can't be ruled out from
    /// sda-only evidence.
    RootKnownBlocksMissing,
}

/// Below this readable ratio, a candidate is rejected outright at the tree
/// gate -- it isn't a real contender no matter how "clean" its remaining
/// blocks look.
const TREE_GATE_REJECT_READABLE_RATIO: f64 = 0.01;

/// A candidate's namespace is effectively empty and can never be primary
/// once its orphan ratio reaches this level (while resolving zero paths).
const NAMESPACE_HARD_FAIL_ORPHAN_RATIO: f64 = 0.9;

/// Two namespace scores within this relative gap of each other are
/// considered a close race, resolved by tree-gate defect ratio instead of
/// the (noisy, close) namespace score difference alone.
const CLOSE_RACE_RELATIVE_GAP: f64 = 0.05;

/// Stage 1 classification of one candidate: reject, or keep as a
/// contender for Stage 2. Never itself a final selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TreeGateStatus {
    /// Highest tree_score among non-rejected candidates. Still not a
    /// primary -- only Stage 2 (namespace evidence) can promote it.
    FrontRunner,
    /// Passed the gate but isn't the top tree-score candidate.
    Shortlisted,
    /// Obviously unusable at the tree level (empty or unreadable).
    Rejected,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct TreeGateScore {
    pub readable_ratio: f64,
    /// Weighted blend of missing_branches/owner_mismatches/
    /// generation_mismatches/structural_failures/cycle_references, each
    /// expressed as a *ratio* of blocks_referenced -- never an absolute
    /// count. Absolute-count-capped penalties were tried first and
    /// rejected: real evidence from owner=81891 showed a 27,860-block real
    /// candidate (13.6% owner_mismatch rate) losing to a 494-block, 0-
    /// mismatch candidate purely because absolute defect counts scale with
    /// tree size even when the relative rate is fine.
    pub defect_ratio: f64,
    /// Weak absolute-size feature (log10 of blocks_referenced) so a tiny
    /// candidate doesn't win the tree gate purely by being "clean" of a
    /// near-empty universe -- see the module doc comment.
    pub size_bonus: f64,
    pub tree_score: f64,
    pub rejected: bool,
}

pub fn tree_gate_score(metrics: &CandidateMetrics) -> TreeGateScore {
    if metrics.blocks_referenced == 0 {
        return TreeGateScore {
            readable_ratio: 0.0,
            defect_ratio: 1.0,
            size_bonus: 0.0,
            tree_score: f64::MIN,
            rejected: true,
        };
    }

    let denom = metrics.blocks_referenced as f64;
    let readable_ratio = metrics.blocks_readable as f64 / denom;

    let missing_ratio = (metrics.missing_branches as f64 / denom).min(1.0);
    let owner_ratio = (metrics.owner_mismatches as f64 / denom).min(1.0);
    let generation_ratio = (metrics.generation_mismatches as f64 / denom).min(1.0);
    let structural_ratio = (metrics.structural_failures as f64 / denom).min(1.0);
    let cycle_ratio = (metrics.cycle_references as f64 / denom).min(1.0);
    let defect_ratio = missing_ratio * 0.4
        + owner_ratio * 0.3
        + generation_ratio * 0.15
        + structural_ratio * 0.1
        + cycle_ratio * 0.05;

    let size_bonus = (1.0 + metrics.blocks_referenced as f64).log10() * 0.3;
    let tree_score = readable_ratio * 10.0 - defect_ratio * 10.0 + size_bonus;
    let rejected = readable_ratio < TREE_GATE_REJECT_READABLE_RATIO;

    TreeGateScore { readable_ratio, defect_ratio, size_bonus, tree_score, rejected: rejected || tree_score.is_nan() }
}

/// Stage 1 classification for a whole owner's candidate set. Exposed
/// standalone (in addition to being used inside [`select_primary`]) so
/// callers/reports can show `tree_stage_front_runner` / `shortlisted` /
/// `rejected` even before any fs-map exists.
pub fn tree_gate<Id: Clone>(candidates: &[Candidate<Id>]) -> Vec<(Id, TreeGateScore, TreeGateStatus)> {
    let scores: Vec<TreeGateScore> = candidates.iter().map(|c| tree_gate_score(&c.metrics)).collect();

    let front_runner_index = scores
        .iter()
        .enumerate()
        .filter(|(_, s)| !s.rejected)
        .max_by(|a, b| a.1.tree_score.partial_cmp(&b.1.tree_score).unwrap())
        .map(|(i, _)| i);

    candidates
        .iter()
        .zip(scores.iter())
        .enumerate()
        .map(|(i, (c, score))| {
            let status = if score.rejected {
                TreeGateStatus::Rejected
            } else if Some(i) == front_runner_index {
                TreeGateStatus::FrontRunner
            } else {
                TreeGateStatus::Shortlisted
            };
            (c.id.clone(), *score, status)
        })
        .collect()
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct NamespaceScore {
    pub resolved_path_ratio: f64,
    pub orphan_ratio: f64,
    pub conflict_ratio: f64,
    pub path_target_without_inode_ratio: f64,
    pub final_score: f64,
    /// `true` when this candidate's namespace is empty enough that it can
    /// never be primary: zero resolved paths with near-total orphans.
    pub hard_failed: bool,
}

/// Stage 2 scoring. Requires fs-map evidence -- generation number is never
/// read here, and tree-level readable_ratio is deliberately not an input:
/// a 100%-readable tree can still have a completely broken namespace.
pub fn namespace_score(metrics: &CandidateMetrics) -> NamespaceScore {
    let total_paths = (metrics.resolved_path_count + metrics.orphan_count).max(1) as f64;
    let resolved_path_ratio = metrics.resolved_path_count as f64 / total_paths;
    let orphan_ratio = metrics.orphan_count as f64 / total_paths;

    // Ratios, not absolute counts: a small owner (few inodes) must not be
    // condemned just because its conflict *count* looks large next to a
    // huge owner's conflict count.
    let inode_denom = metrics.inode_count.max(1) as f64;
    let conflict_ratio = (metrics.conflict_count as f64 / inode_denom).min(1.0);
    let path_target_without_inode_ratio =
        (metrics.path_target_without_inode_count as f64 / total_paths).min(1.0);

    let hard_failed = metrics.resolved_path_count == 0
        && metrics.orphan_count > 0
        && orphan_ratio >= NAMESPACE_HARD_FAIL_ORPHAN_RATIO;

    let final_score = resolved_path_ratio * 10.0
        + (1.0 + metrics.resolved_path_count as f64).log10() * 6.0
        - orphan_ratio * 6.0
        - conflict_ratio * 4.0
        - path_target_without_inode_ratio * 4.0
        + (1.0 + metrics.content_complete_files as f64).log10() * 2.0
        + (1.0 + metrics.content_complete_bytes as f64).log10() * 1.0
        + (1.0 + metrics.inode_ref_count as f64).log10() * 1.0
        + (1.0 + metrics.directory_count as f64).log10() * 0.5
        + (1.0 + metrics.file_count as f64).log10() * 0.5;

    NamespaceScore {
        resolved_path_ratio,
        orphan_ratio,
        conflict_ratio,
        path_target_without_inode_ratio,
        final_score,
        hard_failed,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Candidate<Id> {
    pub id: Id,
    pub metrics: CandidateMetrics,
}

/// Final classification of a candidate after both selection stages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateOutcome {
    /// Chosen root for this owner.
    Primary,
    /// Not primary, but kept -- may hold unique content the primary lacks.
    /// Never dropped.
    Historical,
    /// No candidate has fs-map evidence yet (namespace unproven), or every
    /// fs-mapped candidate failed namespace validation: the tree-gate
    /// front runner is retained as a best-effort root, not a real primary.
    BestAvailableRoot,
    /// This specific candidate has fs-map evidence proving its namespace
    /// is empty (zero resolved paths, near-total orphans). Excluded from
    /// primary consideration regardless of tree-level readable_ratio.
    NamespaceValidationFailed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelectionResult<Id> {
    /// `None` when no candidate has passed both stages -- see
    /// `selection_reason` and `outcomes` for why.
    pub primary: Option<Id>,
    pub primary_namespace_score: Option<NamespaceScore>,
    /// Every candidate that was considered, tagged with its final outcome.
    /// Nothing is ever silently dropped.
    pub outcomes: Vec<(Id, CandidateOutcome)>,
    pub selection_reason: String,
}

/// Picks the primary candidate for one owner via the two-stage process
/// documented at module level. Never by generation, never by tree-walk
/// evidence alone. Every candidate is accounted for in `outcomes`, never
/// silently dropped.
pub fn select_primary<Id: Clone>(candidates: &[Candidate<Id>]) -> Option<SelectionResult<Id>> {
    if candidates.is_empty() {
        return None;
    }

    let gate: Vec<TreeGateScore> = candidates.iter().map(|c| tree_gate_score(&c.metrics)).collect();
    let best_tree_index = gate
        .iter()
        .enumerate()
        .filter(|(_, s)| !s.rejected)
        .max_by(|a, b| a.1.tree_score.partial_cmp(&b.1.tree_score).unwrap())
        .map(|(i, _)| i);

    let Some(best_tree_index) = best_tree_index else {
        // Everything failed the tree gate -- nothing is even worth fs-mapping.
        let outcomes = candidates
            .iter()
            .map(|c| (c.id.clone(), CandidateOutcome::NamespaceValidationFailed))
            .collect();
        return Some(SelectionResult {
            primary: None,
            primary_namespace_score: None,
            outcomes,
            selection_reason: "all candidates rejected at the tree gate (unreadable or empty)".to_string(),
        });
    };

    let has_fs_map = |m: &CandidateMetrics| m.inode_count > 0 || m.resolved_path_count > 0 || m.orphan_count > 0;

    let fs_mapped_indices: Vec<usize> = (0..candidates.len())
        .filter(|&i| !gate[i].rejected && has_fs_map(&candidates[i].metrics))
        .collect();

    if fs_mapped_indices.is_empty() {
        // Tree gate alone is never enough to declare a formal primary.
        let outcomes = candidates
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let outcome = if gate[i].rejected {
                    CandidateOutcome::NamespaceValidationFailed
                } else if i == best_tree_index {
                    CandidateOutcome::BestAvailableRoot
                } else {
                    CandidateOutcome::Historical
                };
                (c.id.clone(), outcome)
            })
            .collect();
        return Some(SelectionResult {
            primary: None,
            primary_namespace_score: None,
            outcomes,
            selection_reason: "no candidate has fs-map evidence yet; tree_stage_front_runner held as best_available_root, not promoted to primary".to_string(),
        });
    }

    let namespace_scores: Vec<(usize, NamespaceScore)> = fs_mapped_indices
        .iter()
        .map(|&i| (i, namespace_score(&candidates[i].metrics)))
        .collect();

    let mut valid: Vec<(usize, NamespaceScore)> =
        namespace_scores.iter().copied().filter(|(_, s)| !s.hard_failed).collect();
    let hard_failed_indices: Vec<usize> =
        namespace_scores.iter().filter(|(_, s)| s.hard_failed).map(|(i, _)| *i).collect();

    if valid.is_empty() {
        // Every fs-mapped candidate proved namespace-empty.
        let outcomes = candidates
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let outcome = if hard_failed_indices.contains(&i) {
                    CandidateOutcome::NamespaceValidationFailed
                } else if i == best_tree_index {
                    CandidateOutcome::BestAvailableRoot
                } else {
                    CandidateOutcome::Historical
                };
                (c.id.clone(), outcome)
            })
            .collect();
        return Some(SelectionResult {
            primary: None,
            primary_namespace_score: None,
            outcomes,
            selection_reason: "all fs-mapped candidates failed namespace validation (resolved_path_count=0 with near-total orphan ratio); best_available_root is a best-effort fallback, not a validated primary".to_string(),
        });
    }

    valid.sort_by(|a, b| b.1.final_score.partial_cmp(&a.1.final_score).unwrap());
    let mut primary_index = valid[0].0;
    if let Some(&(second_index, _)) = valid.get(1) {
        let top_score = valid[0].1.final_score;
        let second_score = valid[1].1.final_score;
        let gap = (top_score - second_score).abs();
        let relative_gap = gap / top_score.abs().max(1.0);
        if relative_gap < CLOSE_RACE_RELATIVE_GAP && gate[second_index].defect_ratio < gate[primary_index].defect_ratio {
            primary_index = second_index;
        }
    }

    let primary_namespace_score = namespace_score(&candidates[primary_index].metrics);

    let outcomes = candidates
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let outcome = if i == primary_index {
                CandidateOutcome::Primary
            } else if hard_failed_indices.contains(&i) {
                CandidateOutcome::NamespaceValidationFailed
            } else {
                CandidateOutcome::Historical
            };
            (c.id.clone(), outcome)
        })
        .collect();

    let reason = format!(
        "namespace final_score={:.2} (resolved_path_ratio={:.2} orphan_ratio={:.2} conflict_ratio={:.2}) was best among {} fs-mapped candidate(s); tree defect_ratio used only as a close-race tiebreaker, never as the primary signal",
        primary_namespace_score.final_score,
        primary_namespace_score.resolved_path_ratio,
        primary_namespace_score.orphan_ratio,
        primary_namespace_score.conflict_ratio,
        fs_mapped_indices.len(),
    );

    Some(SelectionResult {
        primary: Some(candidates[primary_index].id.clone()),
        primary_namespace_score: Some(primary_namespace_score),
        outcomes,
        selection_reason: reason,
    })
}

/// Classifies an owner's ROOT_TREE pointer situation. `root_tree_pointer_readable`
/// is `None` when the owner has no ROOT_ITEM at all (not this function's concern --
/// callers only call this once a ROOT_ITEM is known to exist).
pub fn classify_root_pointer(
    root_tree_pointer_readable: bool,
    any_alternative_candidate_exists: bool,
) -> RootPointerStatus {
    if root_tree_pointer_readable {
        RootPointerStatus::RootTreePointerReadable
    } else if any_alternative_candidate_exists {
        RootPointerStatus::RootPointerStaleWithRecoverableCandidate
    } else {
        RootPointerStatus::RootKnownBlocksMissing
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome_of<Id: PartialEq + Clone>(result: &SelectionResult<Id>, id: &Id) -> CandidateOutcome {
        result.outcomes.iter().find(|(i, _)| i == id).map(|(_, o)| *o).unwrap()
    }

    #[test]
    fn root_tree_pointer_unreadable_with_alternative_is_stale_not_fatal() {
        let status = classify_root_pointer(false, true);
        assert_eq!(status, RootPointerStatus::RootPointerStaleWithRecoverableCandidate);
    }

    #[test]
    fn root_tree_pointer_unreadable_with_no_alternative_is_known_blocks_missing() {
        let status = classify_root_pointer(false, false);
        assert_eq!(status, RootPointerStatus::RootKnownBlocksMissing);
    }

    #[test]
    fn tree_gate_alone_never_produces_a_primary_when_no_candidate_has_fs_map_data() {
        let a = Candidate {
            id: "a",
            metrics: CandidateMetrics { blocks_referenced: 100, blocks_readable: 100, ..Default::default() },
        };
        let b = Candidate {
            id: "b",
            metrics: CandidateMetrics { blocks_referenced: 50, blocks_readable: 10, ..Default::default() },
        };
        let result = select_primary(&[a, b]).unwrap();
        assert!(result.primary.is_none());
        assert_eq!(outcome_of(&result, &"a"), CandidateOutcome::BestAvailableRoot);
        assert_eq!(outcome_of(&result, &"b"), CandidateOutcome::Historical);
    }

    #[test]
    fn zero_resolved_paths_with_total_orphans_can_never_be_primary_even_at_100pct_readable() {
        let namespace_empty = Candidate {
            id: "namespace_empty",
            metrics: CandidateMetrics {
                blocks_referenced: 494,
                blocks_readable: 494,
                inode_count: 12229,
                resolved_path_count: 0,
                orphan_count: 12229,
                conflict_count: 1,
                ..Default::default()
            },
        };
        let real = Candidate {
            id: "real",
            metrics: CandidateMetrics {
                blocks_referenced: 27860,
                blocks_readable: 24085,
                owner_mismatches: 3776,
                inode_count: 507972,
                directory_count: 43936,
                file_count: 464036,
                resolved_path_count: 522853,
                orphan_count: 0,
                conflict_count: 1804,
                path_target_without_inode_count: 1782,
                inode_ref_count: 521076,
                content_complete_files: 18960,
                content_complete_bytes: 695378558,
                ..Default::default()
            },
        };
        let result = select_primary(&[namespace_empty, real]).unwrap();
        assert_eq!(result.primary, Some("real"));
        assert_eq!(outcome_of(&result, &"namespace_empty"), CandidateOutcome::NamespaceValidationFailed);
        assert_eq!(outcome_of(&result, &"real"), CandidateOutcome::Primary);
    }

    #[test]
    fn real_owner_81891_namespace_validated_candidate_beats_tree_only_false_positive() {
        // owner=81891: the tree-only "best" candidate (root=2191649292288,
        // gen=2845409) was 494 blocks / 0 mismatches / 100% readable, but
        // fs-mapping it found 0 resolved paths and 12,229 orphan inodes --
        // completely empty. The namespace-quality pass found the real
        // primary at root=790054666240, gen=3359768: 507,972 inodes,
        // 522,853 resolved paths, 0 orphans.
        let gen_2845409_tree_only_false_positive = Candidate {
            id: "gen_2845409",
            metrics: CandidateMetrics {
                blocks_referenced: 494,
                blocks_readable: 494,
                inode_count: 12229,
                resolved_path_count: 0,
                orphan_count: 12229,
                conflict_count: 1,
                ..Default::default()
            },
        };
        let gen_3359768_real_primary = Candidate {
            id: "gen_3359768",
            metrics: CandidateMetrics {
                blocks_referenced: 27860,
                blocks_readable: 24085,
                owner_mismatches: 3776,
                inode_count: 507972,
                directory_count: 43936,
                file_count: 464036,
                resolved_path_count: 522853,
                orphan_count: 0,
                conflict_count: 1804,
                path_target_without_inode_count: 1782,
                inode_ref_count: 521076,
                content_complete_files: 18960,
                content_complete_bytes: 695378558,
                ..Default::default()
            },
        };
        let result =
            select_primary(&[gen_2845409_tree_only_false_positive, gen_3359768_real_primary]).unwrap();
        assert_eq!(result.primary, Some("gen_3359768"));
        assert_eq!(outcome_of(&result, &"gen_2845409"), CandidateOutcome::NamespaceValidationFailed);
        assert_eq!(outcome_of(&result, &"gen_3359768"), CandidateOutcome::Primary);
    }

    #[test]
    fn real_owner_81900_old_generation_with_real_paths_beats_high_generation_with_one_path() {
        // owner=81900: the much-older-generation candidate is the
        // structurally complete one (26,617 real resolved paths); a
        // higher-generation candidate for the same owner resolves almost
        // nothing (1 path) despite being 100% readable at the tree level.
        // Generation number itself never enters either stage's scoring.
        let old_generation_real_content = Candidate {
            id: "old_generation",
            metrics: CandidateMetrics {
                blocks_referenced: 500,
                blocks_readable: 480,
                missing_branches: 20,
                inode_count: 26700,
                resolved_path_count: 26617,
                orphan_count: 83,
                ..Default::default()
            },
        };
        let high_generation_near_empty = Candidate {
            id: "high_generation",
            metrics: CandidateMetrics {
                blocks_referenced: 500,
                blocks_readable: 500,
                inode_count: 5000,
                resolved_path_count: 1,
                orphan_count: 4999,
                ..Default::default()
            },
        };
        let result = select_primary(&[old_generation_real_content, high_generation_near_empty]).unwrap();
        assert_eq!(result.primary, Some("old_generation"));
        assert_eq!(outcome_of(&result, &"old_generation"), CandidateOutcome::Primary);
    }

    #[test]
    fn real_owner_256_close_namespace_scores_fall_back_to_tree_defect_ratio() {
        // Real numbers from tree-walking both owner=256 root candidates.
        // gen=3360376 resolved marginally more paths (3,468 vs 3,200, ~8%
        // more) but also has proportionally more missing branches (41 vs
        // 25) and 2 generation mismatches gen=3360372 doesn't have. The
        // namespace gap is close enough (<5% relative) that the lower-risk
        // tree gate result (gen=3360372) wins the tiebreak -- matching the
        // pipeline's own pinned choice of gen=3360372 as primary for this
        // owner. gen=3360376 is kept as historical, never discarded.
        let gen_3360372 = Candidate {
            id: "gen_3360372",
            metrics: CandidateMetrics {
                blocks_referenced: 7701,
                blocks_readable: 7676,
                missing_branches: 25,
                inode_count: 103350,
                resolved_path_count: 3200,
                content_complete_files: 103335,
                ..Default::default()
            },
        };
        let gen_3360376 = Candidate {
            id: "gen_3360376",
            metrics: CandidateMetrics {
                blocks_referenced: 8385,
                blocks_readable: 8344,
                missing_branches: 41,
                generation_mismatches: 2,
                inode_count: 105061,
                resolved_path_count: 3468,
                content_complete_files: 105037,
                ..Default::default()
            },
        };
        let result = select_primary(&[gen_3360372, gen_3360376]).unwrap();
        assert_eq!(result.primary, Some("gen_3360372"));
        assert_eq!(outcome_of(&result, &"gen_3360376"), CandidateOutcome::Historical);
    }

    #[test]
    fn real_owner_259_small_owner_not_killed_by_high_absolute_conflict_count() {
        // owner=259: a genuinely small owner (2 inodes) with 197 resolved
        // paths but 197 conflicts -- conflict *count* looks huge next to
        // its own inode_count, but the ratio-based scoring must not treat
        // that as disqualifying the way an absolute-count cap would. A
        // second, genuinely empty 259 candidate (0 resolved, all orphan)
        // must still fail namespace validation, showing the two cases are
        // told apart correctly (likely cross-owner mount dependency, not a
        // recoverable local root).
        let small_real_namespace = Candidate {
            id: "small_real",
            metrics: CandidateMetrics {
                blocks_referenced: 50,
                blocks_readable: 50,
                inode_count: 2,
                directory_count: 1,
                file_count: 1,
                resolved_path_count: 197,
                orphan_count: 1,
                conflict_count: 197,
                path_target_without_inode_count: 196,
                content_complete_files: 2,
                content_complete_bytes: 191760,
                ..Default::default()
            },
        };
        let empty_stub = Candidate {
            id: "empty_stub",
            metrics: CandidateMetrics {
                blocks_referenced: 1,
                blocks_readable: 1,
                inode_count: 7,
                resolved_path_count: 0,
                orphan_count: 7,
                ..Default::default()
            },
        };
        let result = select_primary(&[small_real_namespace, empty_stub]).unwrap();
        assert_eq!(result.primary, Some("small_real"));
        assert_eq!(outcome_of(&result, &"small_real"), CandidateOutcome::Primary);
        assert_eq!(outcome_of(&result, &"empty_stub"), CandidateOutcome::NamespaceValidationFailed);
    }

    #[test]
    fn non_primary_candidates_are_always_kept_as_historical_never_dropped() {
        let a = Candidate {
            id: "a",
            metrics: CandidateMetrics {
                blocks_referenced: 100,
                blocks_readable: 100,
                inode_count: 10,
                resolved_path_count: 10,
                ..Default::default()
            },
        };
        let b = Candidate {
            id: "b",
            metrics: CandidateMetrics {
                blocks_referenced: 50,
                blocks_readable: 50,
                inode_count: 5,
                resolved_path_count: 5,
                ..Default::default()
            },
        };
        let c = Candidate {
            id: "c",
            metrics: CandidateMetrics {
                blocks_referenced: 10,
                blocks_readable: 10,
                inode_count: 1,
                resolved_path_count: 1,
                ..Default::default()
            },
        };
        let result = select_primary(&[a, b, c]).unwrap();
        assert_eq!(result.primary, Some("a"));
        let non_primary: Vec<_> =
            result.outcomes.iter().filter(|(id, _)| *id != "a").collect();
        assert_eq!(non_primary.len(), 2);
        assert!(non_primary.iter().all(|(_, o)| *o == CandidateOutcome::Historical));
    }

    #[test]
    fn owner_with_zero_blocks_referenced_is_rejected_not_nan_or_panic() {
        let empty = CandidateMetrics::default();
        let score = tree_gate_score(&empty);
        assert!(score.rejected);
        assert!(score.tree_score.is_finite() || score.tree_score == f64::MIN);
        let ns = namespace_score(&empty);
        assert!(ns.final_score.is_finite());
    }

    #[test]
    fn a_single_pathological_candidate_never_produces_unbounded_negative_score() {
        // Ratio-based penalties are inherently capped at 1.0 per component,
        // so one candidate with a huge missing-branch count can't swing the
        // comparison purely on penalty magnitude.
        let pathological = CandidateMetrics {
            blocks_referenced: 1_000_000,
            blocks_readable: 10,
            missing_branches: 500_000,
            inode_count: 1,
            ..Default::default()
        };
        let score = tree_gate_score(&pathological);
        assert!(score.defect_ratio <= 1.0);
        assert!(score.tree_score.is_finite());
    }

    #[test]
    fn candidate_selection_never_merges_branches_across_candidates() {
        // select_primary only ever returns whole-candidate ids; there is no
        // code path here that could combine metrics from two candidates
        // into a synthesized third result.
        let a = Candidate {
            id: "a",
            metrics: CandidateMetrics {
                blocks_referenced: 10,
                blocks_readable: 10,
                inode_count: 10,
                resolved_path_count: 10,
                ..Default::default()
            },
        };
        let b = Candidate {
            id: "b",
            metrics: CandidateMetrics {
                blocks_referenced: 10,
                blocks_readable: 5,
                missing_branches: 5,
                inode_count: 5,
                resolved_path_count: 2,
                ..Default::default()
            },
        };
        let result = select_primary(&[a, b]).unwrap();
        assert!(result.primary == Some("a") || result.primary == Some("b"));
    }
}
