//! Read-only ranking of members inside a RootFamily. Candidate scoring stays
//! in root_selection; this layer only composes its public score with family
//! evidence and never mutates the family or applies a primary.

use crate::root_family::RootFamily;
use crate::root_selection::{namespace_score, CandidateMetrics};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FamilyMemberMetrics {
    pub owner: u64,
    pub candidate_score: f64,
    pub metrics: CandidateMetrics,
    #[serde(default)] pub family_shared_paths: u64,
    #[serde(default)] pub family_unique_valid_paths: u64,
    #[serde(default)] pub key_namespace_coverage: f64,
    #[serde(default)] pub verified_lineage_evidence: bool,
    #[serde(default)] pub missing_evidence: Vec<String>,
    #[serde(default)] pub generation_chronology: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FamilyRankingInput {
    pub root_family: RootFamily,
    pub members: Vec<FamilyMemberMetrics>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RankedFamilyMember {
    pub owner: u64,
    pub score: f64,
    pub score_breakdown: serde_json::Value,
    pub confidence: f64,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FamilyRankingOutput {
    pub family_id: String,
    pub ranking: Vec<RankedFamilyMember>,
    pub recommended_primary: Option<u64>,
    pub auto_apply: bool,
}

pub fn rank_family(input: &FamilyRankingInput) -> FamilyRankingOutput {
    let mut ranking: Vec<_> = input.members.iter().map(rank_member).collect();
    ranking.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal));
    let recommended_primary = if ranking.len() >= 2 {
        let gap = ranking[0].score - ranking[1].score;
        if gap > 1.0 && ranking[0].confidence >= 0.75 && ranking[0].warnings.is_empty() { Some(ranking[0].owner) } else { None }
    } else { None };
    FamilyRankingOutput { family_id: input.root_family.id.clone(), ranking, recommended_primary, auto_apply: false }
}

fn rank_member(m: &FamilyMemberMetrics) -> RankedFamilyMember {
    let ns = namespace_score(&m.metrics);
    let total = (m.metrics.resolved_path_count + m.metrics.orphan_count).max(1) as f64;
    let valid_ratio = m.metrics.resolved_path_count as f64 / total;
    let shared_coverage = m.family_shared_paths as f64 / (m.family_shared_paths + m.family_unique_valid_paths).max(1) as f64;
    let lineage_bonus = if m.verified_lineage_evidence { 0.25 } else { 0.0 };
    let score = m.candidate_score + ns.final_score * 0.1 + valid_ratio + shared_coverage * 0.5 + lineage_bonus;
    let mut warnings = m.missing_evidence.clone();
    if ns.hard_failed { warnings.push("namespace hard-failed by existing scorer".into()); }
    if m.metrics.resolved_path_count == 0 { warnings.push("no resolved paths".into()); }
    let confidence = ((if m.verified_lineage_evidence { 0.6 } else { 0.2 }) + valid_ratio * 0.3 + m.key_namespace_coverage.min(1.0) * 0.1 - (m.missing_evidence.len() as f64 * 0.05)).clamp(0.0, 1.0);
    RankedFamilyMember { owner: m.owner, score, score_breakdown: serde_json::json!({"candidate_score":m.candidate_score,"namespace_score":ns.final_score,"resolved_path_ratio":ns.resolved_path_ratio,"orphan_ratio":ns.orphan_ratio,"conflict_ratio":ns.conflict_ratio,"family_shared_path_coverage":shared_coverage,"verified_lineage_bonus":lineage_bonus,"generation_used_for_quality":false}), confidence, warnings }
}

pub fn write_ranking(input: &Path, output: &Path, audit: &Path) -> Result<()> {
    let parsed: FamilyRankingInput = serde_json::from_str(&std::fs::read_to_string(input)?)
        .with_context(|| format!("invalid family ranking input {}", input.display()))?;
    let result = rank_family(&parsed);
    std::fs::write(output, serde_json::to_vec_pretty(&result)?)?;
    std::fs::write(audit, format!("family={}\\nrecommended_primary={:?}\\nauto_apply=false\\n", result.family_id, result.recommended_primary))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn family() -> RootFamily { serde_json::from_str(r#"{"id":"system-root","role":"system","root":265,"members":[],"primary":null,"confidence":"supporting_only","evidence":[],"mount":"/root-snapshot","merge_policy":"primary_only"}"#).unwrap() }
    fn m(owner:u64, paths:u64, orphan:u64, verified:bool)->FamilyMemberMetrics { FamilyMemberMetrics { owner, candidate_score:0.0, metrics:CandidateMetrics { blocks_referenced:100, blocks_readable:100, resolved_path_count:paths, orphan_count:orphan, inode_count:paths+orphan, ..Default::default() }, family_shared_paths:10, family_unique_valid_paths:5, key_namespace_coverage:0.8, verified_lineage_evidence:verified, missing_evidence:if verified {vec![]} else {vec!["UUID".into()]}, ..Default::default() } }
    #[test] fn reuses_namespace_scorer_and_does_not_mutate_family() { let i=FamilyRankingInput{root_family:family(),members:vec![m(5,100,100,false),m(81909,100,1,true)]}; let before=i.root_family.clone(); let o=rank_family(&i); assert_eq!(i.root_family,before); assert!(!o.auto_apply); }
    #[test] fn more_paths_with_orphans_does_not_automatically_win() { let o=rank_family(&FamilyRankingInput{root_family:family(),members:vec![m(5,1000,10000,false),m(81909,100,1,true)]}); assert_eq!(o.recommended_primary,Some(81909)); }
    #[test] fn generation_is_not_quality_input_and_close_scores_are_unresolved() { let mut a=m(5,100,1,true); a.generation_chronology=Some("higher".into()); let mut b=m(81909,100,1,true); b.generation_chronology=Some("lower".into()); let o=rank_family(&FamilyRankingInput{root_family:family(),members:vec![a,b]}); assert_eq!(o.recommended_primary,None); }
}
