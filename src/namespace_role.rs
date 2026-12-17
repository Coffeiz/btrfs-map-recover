//! Evidence-driven namespace role resolution.
//!
//! This layer deliberately does not choose a root by generation or owner
//! number.  It only promotes a member to `historical` when an explicit
//! lineage/chain relation and a preserved source path support that role.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NamespaceRoleEvidence {
    pub owner: u64,
    pub role: String,
    pub parent_owner: Option<u64>,
    pub source_paths: Vec<String>,
    pub evidence: Vec<String>,
    pub confidence: String,
    /// Chronology only; never used as the role decision key.
    pub generation: Option<u64>,
}

/// Resolve roles from explicit evidence.  `current_owners` must come from an
/// explicit selection/policy input; this function never picks one by itself.
pub fn resolve_roles(
    members: &[u64],
    current_owners: &BTreeSet<u64>,
    lineage: &Value,
    chain: &Value,
    source_paths: &[(u64, String)],
) -> Vec<NamespaceRoleEvidence> {
    let mut out = Vec::new();
    for owner in members.iter().copied().collect::<BTreeSet<_>>() {
        let paths: Vec<String> = source_paths.iter().filter(|(o, _)| *o == owner).map(|(_, p)| p.clone()).collect();
        let relation = find_parent_relation(owner, lineage, chain);
        let mut evidence = Vec::new();
        if relation.is_some() { evidence.push("ROOT_REF/ROOT_BACKREF".into()); }
        if relation.is_some() && !paths.is_empty() { evidence.push("source_path".into()); }
        let (role, confidence) = if current_owners.contains(&owner) {
            ("current", "explicit")
        } else if relation.is_some() && !paths.is_empty() {
            ("historical", "high")
        } else if relation.is_some() {
            ("corroborating", "supporting")
        } else {
            ("unresolved", "unknown")
        };
        out.push(NamespaceRoleEvidence {
            owner, role: role.into(), parent_owner: relation,
            source_paths: paths, evidence, confidence: confidence.into(), generation: None,
        });
    }
    out
}

fn find_parent_relation(owner: u64, lineage: &Value, chain: &Value) -> Option<u64> {
    for doc in [lineage, chain] {
        if let Some(items) = doc.get("relations").and_then(Value::as_array) {
            for item in items {
                let child = item.get("child_owner").or_else(|| item.get("owner_b"));
                let parent = item.get("parent_owner").or_else(|| item.get("owner_a"));
                if child.and_then(Value::as_u64) == Some(owner) { return parent.and_then(Value::as_u64); }
            }
        }
        if let Some(families) = doc.get("families").and_then(Value::as_array) {
            for family in families {
                if let Some(items) = family.get("transitions").and_then(Value::as_array) {
                    for item in items {
                        if item.get("child_owner").and_then(Value::as_u64) == Some(owner) {
                            return item.get("parent_owner").and_then(Value::as_u64);
                        }
                    }
                }
            }
        }
        if let Some(items) = doc.get("reattached_relations").and_then(Value::as_array) {
            for item in items {
                if item.get("owner_b").and_then(Value::as_u64) == Some(owner) {
                    return item.get("owner_a").and_then(Value::as_u64);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn generation_does_not_choose_role() {
        let mut current = BTreeSet::new(); current.insert(256);
        let lineage = json!({"relations":[{"parent_owner":266,"child_owner":81883}]});
        let roles = resolve_roles(&[256, 81883], &current, &lineage, &json!({}), &[(81883, "/媒体".into())]);
        assert_eq!(roles[1].role, "historical");
        assert_eq!(roles[0].role, "current");
    }

    #[test]
    fn missing_evidence_is_unresolved() {
        let roles = resolve_roles(&[5], &BTreeSet::new(), &json!({}), &json!({}), &[]);
        assert_eq!(roles[0].role, "unresolved");
    }

    #[test]
    fn reads_chain_reattached_relations() {
        let roles = resolve_roles(
            &[266, 81883], &BTreeSet::new(), &json!({}),
            &json!({"reattached_relations":[{"owner_a":266,"owner_b":81883}]}),
            &[(81883, "/媒体".into())],
        );
        assert_eq!(roles[1].parent_owner, Some(266));
        assert_eq!(roles[1].role, "historical");
    }
}
