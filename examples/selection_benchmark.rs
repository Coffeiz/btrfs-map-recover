use btrfs_map_recover::selection_orchestration::{build_plan, SelectionCandidate, SelectionPolicy};
use std::env;
use std::fs;
use std::time::Instant;

fn main() {
    let input = env::args().nth(1).expect("inventory path");
    let owners: Vec<u64> = env::args().skip(2).map(|x| x.parse().unwrap()).collect();
    let raw: Vec<serde_json::Value> = serde_json::from_str(&fs::read_to_string(input).unwrap()).unwrap();
    let candidates: Vec<SelectionCandidate> = raw.into_iter().filter_map(|x| {
        let owner = x["owner"].as_u64()?;
        if !owners.contains(&owner) { return None; }
        Some(SelectionCandidate { owner, bytenr: x["bytenr"].as_u64()?, generation: x["generation"].as_u64()?, level: x["level"].as_u64()? as u8, root_tree_referenced: x["root_tree_referenced"].as_bool().unwrap_or(false) })
    }).collect();
    let mut fast_policy = SelectionPolicy::default();
    let start = Instant::now();
    let fast = build_plan(&candidates, &fast_policy);
    let fast_us = start.elapsed().as_micros();
    fast_policy.mode = btrfs_map_recover::selection_orchestration::SelectionMode::Full;
    let start = Instant::now();
    let full = build_plan(&candidates, &fast_policy);
    let full_us = start.elapsed().as_micros();
    println!("{}", serde_json::to_string(&serde_json::json!({"elapsed_us": fast_us, "plan": fast, "full_elapsed_us": full_us, "full": full})).unwrap());
}
