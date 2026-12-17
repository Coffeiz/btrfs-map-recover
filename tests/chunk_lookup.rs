use btrfs_map_recover::file_export::chunk_map::ChunkMap;
#[test]
fn sorted_lookup_handles_boundaries_gaps_and_multiple_chunks() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("chunks.json");
    let chunks: Vec<_> = [12,4,0].into_iter().map(|start|serde_json::json!({
        "logical_start":start,"length":4,"profile":"single","stripes":[{"devid":1,"physical_start":start+100}]
    })).collect();
    std::fs::write(&file, serde_json::json!({"chunks":chunks}).to_string()).unwrap();
    let map = ChunkMap::load(&file).unwrap();
    let ranges = map.map_range(3, 5).unwrap();
    assert_eq!(ranges.len(), 2);
    assert_eq!(ranges[0].candidates[0].physical_start, 103);
    assert_eq!(ranges[1].length, 4);
    assert!(map.map_range(7, 6).is_err());
    assert!(map.map_range(16, 1).is_err());
    assert!(map.map_range(12, 4).is_ok());
}
