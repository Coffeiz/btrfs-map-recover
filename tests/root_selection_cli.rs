// SPDX-License-Identifier: GPL-3.0-or-later

use serde_json::json;
use std::process::Command;
use tempfile::tempdir;

fn binary_path() -> std::path::PathBuf {
    let mut path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.push("target");
    path.push(if cfg!(debug_assertions) { "debug" } else { "release" });
    path.push("btrfs-map-recover");
    path
}

/// End-to-end coverage for the `root-selection score` CLI wiring itself
/// (input JSON -> library scoring -> output JSON), not the scoring formula,
/// which is already covered by root_selection.rs's own unit tests. This is
/// the part orchestration scripts actually depend on: that owner grouping,
/// JSON (de)serialization, and the primary/historical split survive a real
/// process invocation.
#[test]
fn scores_owner_groups_through_the_real_binary_and_never_merges_across_owners() {
    let dir = tempdir().unwrap();
    let input_path = dir.path().join("input.json");
    let output_path = dir.path().join("output.json");

    let input = json!([
        {
            "owner": 81900,
            "candidates": [
                {
                    "id": "root-3399367622656-gen-2847202",
                    "metrics": {
                        "blocks_referenced": 16460, "blocks_readable": 6126, "missing_branches": 10334,
                        "generation_mismatches": 0, "owner_mismatches": 10334, "structural_failures": 0,
                        "cycle_references": 0, "inode_count": 148355, "resolved_path_count": 26617,
                        "orphan_count": 122302, "conflict_count": 3449, "invalid_count": 0, "content_complete_files": 62
                    }
                },
                {
                    "id": "root-1765678317568-gen-3360376",
                    "metrics": {
                        "blocks_referenced": 14455, "blocks_readable": 5156, "missing_branches": 9299,
                        "generation_mismatches": 2, "owner_mismatches": 9185, "structural_failures": 0,
                        "cycle_references": 0, "inode_count": 126174, "resolved_path_count": 1,
                        "orphan_count": 126173, "conflict_count": 3328, "invalid_count": 0, "content_complete_files": 66
                    }
                }
            ]
        },
        {
            "owner": 256,
            "candidates": [
                {
                    "id": "root-152518656-gen-3360372",
                    "metrics": {
                        "blocks_referenced": 7701, "blocks_readable": 7676, "missing_branches": 25,
                        "generation_mismatches": 0, "owner_mismatches": 0, "structural_failures": 0,
                        "cycle_references": 0, "inode_count": 103350, "resolved_path_count": 3200,
                        "orphan_count": 100243, "conflict_count": 1389, "invalid_count": 0, "content_complete_files": 103335
                    }
                }
            ]
        }
    ]);
    std::fs::write(&input_path, serde_json::to_string(&input).unwrap()).unwrap();

    let status = Command::new(binary_path())
        .args([
            "root-selection", "score",
            "--input", input_path.to_str().unwrap(),
            "--output", output_path.to_str().unwrap(),
        ])
        .status()
        .expect("failed to run btrfs-map-recover binary -- run `cargo build` first");
    assert!(status.success());

    let output: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&output_path).unwrap()).unwrap();
    let owners = output.as_array().unwrap();
    assert_eq!(owners.len(), 2);

    let owner_81900 = owners.iter().find(|o| o["owner"] == 81900).unwrap();
    assert_eq!(owner_81900["selection"]["primary"], "root-3399367622656-gen-2847202");
    let outcomes_81900 = owner_81900["selection"]["outcomes"].as_array().unwrap();
    assert_eq!(outcomes_81900.len(), 2);
    let historical_81900 = outcomes_81900
        .iter()
        .find(|pair| pair[0] == "root-1765678317568-gen-3360376")
        .unwrap();
    assert_eq!(historical_81900[1], "historical");

    let owner_256 = owners.iter().find(|o| o["owner"] == 256).unwrap();
    assert_eq!(owner_256["selection"]["primary"], "root-152518656-gen-3360372");
    // owner=256's single-candidate selection must not leak into owner=81900's group.
    assert_eq!(owner_256["candidate_count"], 1);
}
