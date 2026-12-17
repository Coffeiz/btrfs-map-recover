// SPDX-License-Identifier: GPL-3.0-or-later

//! Evidence-only namespace reconstruction.
//!
//! This module consumes existing fs-map SQLite databases and authoritative
//! ROOT_REF/ROOT_BACKREF-derived mount relations. It never reads block devices,
//! never mutates recovery inputs, never merges Btrfs tree blocks, and never
//! rewrites the primary catalog. The v1 output is a set of auditable namespace
//! hypotheses, not a fabricated transaction-consistent filesystem.
//!
//! The strongest v1 inference is a missing-prefix hypothesis:
//!
//! `/样本/2025/a.png` + `/資料/样本/2025/a.png`
//!
//! when both paths refer to the same ordered physical-extent fingerprint.
//! Multiple independent fingerprints under the same local anchor raise
//! confidence. Competing prefixes are always marked ambiguous and are never
//! promoted to high confidence.

use anyhow::{bail, Context, Result};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const NAMESPACE_RECONSTRUCT_SCHEMA_VERSION: u32 = 1;

fn default_schema_version() -> u32 {
    NAMESPACE_RECONSTRUCT_SCHEMA_VERSION
}

fn default_root_owner() -> u64 {
    5
}

fn default_min_high_confidence_fingerprints() -> usize {
    3
}

fn default_evidence_sample_limit() -> usize {
    20
}

fn default_max_records_per_fingerprint() -> usize {
    64
}

fn default_min_suffix_components() -> usize {
    2
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NamespaceSourceSpec {
    /// Stable id used in reports.
    pub id: String,
    /// Existing fs-map SQLite database. Opened read-only.
    pub fs_map: PathBuf,
    /// Expected owner recorded by the fs-map root row.
    pub owner: u64,
    /// Informational role such as `primary`, `historical`, or `root_snapshot`.
    #[serde(default)]
    pub role: Option<String>,
    /// Optional logical family such as `user-1000` or `root-namespace`.
    /// Same-family evidence is reported separately but never required.
    #[serde(default)]
    pub namespace_group: Option<String>,
    #[serde(default)]
    pub selection_confidence: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NamespaceReconstructSpec {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// JSONL produced from authoritative ROOT_REF/ROOT_BACKREF relations.
    pub mount_relations: PathBuf,
    #[serde(default = "default_root_owner")]
    pub root_owner: u64,
    pub sources: Vec<NamespaceSourceSpec>,
    #[serde(default = "default_min_high_confidence_fingerprints")]
    pub min_high_confidence_fingerprints: usize,
    #[serde(default = "default_evidence_sample_limit")]
    pub evidence_sample_limit: usize,
    #[serde(default = "default_max_records_per_fingerprint")]
    pub max_records_per_fingerprint: usize,
    /// Minimum number of path components in the shorter path. The default 2
    /// rejects basename-only matches such as `/a.txt` -> `/somewhere/a.txt`.
    #[serde(default = "default_min_suffix_components")]
    pub min_suffix_components: usize,
    /// Partial files are excluded by default because a shared partial extent
    /// set is weaker evidence than a complete/historical file.
    #[serde(default)]
    pub include_partial: bool,
}

#[derive(Debug, Clone)]
pub struct NamespaceReconstructOptions {
    pub spec: PathBuf,
    pub output_dir: PathBuf,
    pub force: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsMapRootEvidence {
    pub owner: u64,
    pub root_bytenr: u64,
    pub root_generation: Option<u64>,
    pub tree_completed: bool,
    pub tree_missing_branches: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NamespaceSourceSummary {
    pub id: String,
    pub fs_map: String,
    pub fs_map_sha256: String,
    pub owner: u64,
    pub role: Option<String>,
    pub namespace_group: Option<String>,
    pub selection_confidence: Option<String>,
    pub root: FsMapRootEvidence,
    pub resolved_regular_paths: u64,
    pub fingerprinted_paths: u64,
    pub invalid_paths_skipped: u64,
    pub partial_paths_skipped: u64,
    pub mount_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MountPathRecord {
    pub owner: u64,
    pub path: String,
    pub parent_owner: Option<u64>,
    pub mount_name: Option<String>,
    pub relation_source: String,
    pub dirid: Option<u64>,
    pub depth: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MountCycle {
    pub owner_chain: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MountTreeReport {
    pub schema_version: u32,
    pub root_owner: u64,
    pub relations_loaded: u64,
    pub paths: Vec<MountPathRecord>,
    pub cycles: Vec<MountCycle>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HypothesisConfidence {
    High,
    Medium,
    Ambiguous,
}

impl HypothesisConfidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Ambiguous => "ambiguous",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NamespaceEvidenceSample {
    pub local_path: String,
    pub candidate_path: String,
    pub candidate_source_id: String,
    pub candidate_owner: u64,
    pub fingerprint: String,
    pub size: u64,
    pub local_status: String,
    pub candidate_status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrefixHypothesis {
    pub target_source_id: String,
    pub target_owner: u64,
    pub local_anchor: String,
    pub proposed_prefix: String,
    pub proposed_anchor_path: String,
    pub confidence: HypothesisConfidence,
    pub confidence_score: f64,
    pub confidence_reasons: Vec<String>,
    pub competing_prefixes: Vec<String>,
    pub distinct_fingerprints: u64,
    pub distinct_local_paths: u64,
    pub evidence_matches: u64,
    pub matched_bytes: u64,
    pub complete_pair_matches: u64,
    pub same_namespace_group_matches: u64,
    pub candidate_source_ids: Vec<String>,
    pub candidate_owners: Vec<u64>,
    pub evidence_samples: Vec<NamespaceEvidenceSample>,
    /// v1 never applies hypotheses to an input catalog automatically.
    pub application_mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NamespaceEvidenceRecord {
    pub target_source_id: String,
    pub target_owner: u64,
    pub local_anchor: String,
    pub local_path: String,
    pub proposed_prefix: String,
    pub proposed_path: String,
    pub candidate_source_id: String,
    pub candidate_owner: u64,
    pub candidate_path: String,
    pub fingerprint: String,
    pub size: u64,
    pub local_status: String,
    pub candidate_status: String,
    pub same_namespace_group: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NamespaceReconstructSummary {
    pub schema_version: u32,
    pub generated_at_unix: i64,
    pub spec_path: String,
    pub mount_relations_path: String,
    pub root_owner: u64,
    pub sources_total: u64,
    pub sources_with_authoritative_mount_path: u64,
    pub mount_relations_loaded: u64,
    pub mount_paths_total: u64,
    pub mount_cycles: u64,
    pub resolved_regular_paths: u64,
    pub fingerprinted_paths: u64,
    pub shared_fingerprint_groups: u64,
    pub overcrowded_fingerprint_groups_skipped: u64,
    pub evidence_matches: u64,
    pub prefix_hypotheses: u64,
    pub high_confidence_hypotheses: u64,
    pub medium_confidence_hypotheses: u64,
    pub ambiguous_hypotheses: u64,
    pub sources: Vec<NamespaceSourceSummary>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawMountRelation {
    #[serde(default)]
    verified: bool,
    parent_owner: u64,
    child_owner: u64,
    name: String,
    #[serde(default, alias = "source", alias = "evidence")]
    relation_source: Option<String>,
    #[serde(default)]
    dirid: Option<u64>,
}

#[derive(Debug, Clone)]
struct MountEdge {
    prefix: String,
    parent_owner: u64,
    child_owner: u64,
    name: String,
    relation_source: String,
    dirid: Option<u64>,
}

#[derive(Debug, Clone)]
struct FileEvidence {
    source_id: String,
    owner: u64,
    namespace_group: Option<String>,
    path: String,
    inode: u64,
    size: u64,
    status: String,
    fingerprint: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct HypothesisKey {
    target_source_id: String,
    target_owner: u64,
    local_anchor: String,
    proposed_prefix: String,
}

#[derive(Debug, Default)]
struct HypothesisAccumulator {
    fingerprints: BTreeSet<String>,
    local_paths: BTreeSet<String>,
    evidence_keys: BTreeSet<String>,
    candidate_source_ids: BTreeSet<String>,
    candidate_owners: BTreeSet<u64>,
    matched_bytes_by_fingerprint: BTreeMap<String, u64>,
    complete_pair_matches: u64,
    same_namespace_group_matches: u64,
    samples: Vec<NamespaceEvidenceSample>,
}

pub fn reconstruct_namespace(
    options: &NamespaceReconstructOptions,
) -> Result<NamespaceReconstructSummary> {
    let spec_path = options
        .spec
        .canonicalize()
        .with_context(|| format!("namespace spec {} does not exist", options.spec.display()))?;
    let mut spec: NamespaceReconstructSpec = serde_json::from_reader(BufReader::new(
        File::open(&spec_path)
            .with_context(|| format!("failed to open namespace spec {}", spec_path.display()))?,
    ))
    .with_context(|| format!("failed to parse namespace spec {}", spec_path.display()))?;

    validate_and_resolve_spec(&mut spec, &spec_path)?;
    validate_output_safety(&options.output_dir, &spec_path, &spec)?;
    prepare_output_dir(&options.output_dir, options.force)?;

    let mount_tree = load_mount_tree(&spec.mount_relations, spec.root_owner, &spec.sources)?;
    let mount_paths_by_owner = index_mount_paths(&mount_tree);

    let mut source_summaries = Vec::new();
    let mut fingerprint_groups: HashMap<[u8; 32], Vec<FileEvidence>> = HashMap::new();

    for source in &spec.sources {
        let (summary, files) = load_source(source, spec.include_partial, &mount_paths_by_owner)?;
        for file in files {
            fingerprint_groups
                .entry(file.fingerprint)
                .or_default()
                .push(file);
        }
        source_summaries.push(summary);
    }

    let shared_fingerprint_groups = fingerprint_groups
        .values()
        .filter(|records| {
            records
                .iter()
                .map(|record| record.source_id.as_str())
                .collect::<HashSet<_>>()
                .len()
                >= 2
        })
        .count() as u64;

    let (evidence_records, overcrowded_fingerprint_groups_skipped) =
        build_evidence_records(&spec, &fingerprint_groups)?;

    let hypotheses = build_hypotheses(&spec, &source_summaries, &evidence_records)?;

    write_jsonl(
        &options.output_dir.join("mount-paths.jsonl"),
        &mount_tree.paths,
    )?;
    write_json(
        &options.output_dir.join("mount-tree.json"),
        &mount_tree,
    )?;
    write_jsonl(
        &options.output_dir.join("namespace-evidence.jsonl"),
        &evidence_records,
    )?;
    write_jsonl(
        &options.output_dir.join("prefix-hypotheses.jsonl"),
        &hypotheses,
    )?;
    write_json(
        &options.output_dir.join("sources.json"),
        &source_summaries,
    )?;

    let summary = NamespaceReconstructSummary {
        schema_version: NAMESPACE_RECONSTRUCT_SCHEMA_VERSION,
        generated_at_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64,
        spec_path: spec_path.display().to_string(),
        mount_relations_path: spec.mount_relations.display().to_string(),
        root_owner: spec.root_owner,
        sources_total: source_summaries.len() as u64,
        sources_with_authoritative_mount_path: source_summaries
            .iter()
            .filter(|source| !source.mount_paths.is_empty())
            .count() as u64,
        mount_relations_loaded: mount_tree.relations_loaded,
        mount_paths_total: mount_tree.paths.len() as u64,
        mount_cycles: mount_tree.cycles.len() as u64,
        resolved_regular_paths: source_summaries
            .iter()
            .map(|source| source.resolved_regular_paths)
            .sum(),
        fingerprinted_paths: source_summaries
            .iter()
            .map(|source| source.fingerprinted_paths)
            .sum(),
        shared_fingerprint_groups,
        overcrowded_fingerprint_groups_skipped,
        evidence_matches: evidence_records.len() as u64,
        prefix_hypotheses: hypotheses.len() as u64,
        high_confidence_hypotheses: hypotheses
            .iter()
            .filter(|hypothesis| hypothesis.confidence == HypothesisConfidence::High)
            .count() as u64,
        medium_confidence_hypotheses: hypotheses
            .iter()
            .filter(|hypothesis| hypothesis.confidence == HypothesisConfidence::Medium)
            .count() as u64,
        ambiguous_hypotheses: hypotheses
            .iter()
            .filter(|hypothesis| hypothesis.confidence == HypothesisConfidence::Ambiguous)
            .count() as u64,
        sources: source_summaries,
    };

    write_json(&options.output_dir.join("summary.json"), &summary)?;
    fs::write(
        options.output_dir.join("summary.md"),
        render_summary_markdown(&summary, &hypotheses),
    )?;

    Ok(summary)
}

fn validate_and_resolve_spec(
    spec: &mut NamespaceReconstructSpec,
    spec_path: &Path,
) -> Result<()> {
    if spec.schema_version != NAMESPACE_RECONSTRUCT_SCHEMA_VERSION {
        bail!(
            "unsupported namespace spec schema_version {} (expected {})",
            spec.schema_version,
            NAMESPACE_RECONSTRUCT_SCHEMA_VERSION
        );
    }
    if spec.sources.is_empty() {
        bail!("namespace spec must contain at least one source");
    }
    if spec.min_high_confidence_fingerprints == 0 {
        bail!("min_high_confidence_fingerprints must be greater than zero");
    }
    if spec.evidence_sample_limit == 0 {
        bail!("evidence_sample_limit must be greater than zero");
    }
    if spec.max_records_per_fingerprint < 2 {
        bail!("max_records_per_fingerprint must be at least 2");
    }
    if spec.min_suffix_components == 0 {
        bail!("min_suffix_components must be greater than zero");
    }

    let base = spec_path.parent().unwrap_or_else(|| Path::new("."));
    if spec.mount_relations.is_relative() {
        spec.mount_relations = base.join(&spec.mount_relations);
    }
    spec.mount_relations = spec
        .mount_relations
        .canonicalize()
        .with_context(|| {
            format!(
                "mount relations {} do not exist",
                spec.mount_relations.display()
            )
        })?;

    let mut ids = HashSet::new();
    for source in &mut spec.sources {
        if source.id.trim().is_empty() {
            bail!("source id must not be empty");
        }
        if !ids.insert(source.id.clone()) {
            bail!("duplicate source id {:?}", source.id);
        }
        if source.fs_map.is_relative() {
            source.fs_map = base.join(&source.fs_map);
        }
        source.fs_map = source
            .fs_map
            .canonicalize()
            .with_context(|| format!("fs-map for source {:?} does not exist", source.id))?;
        if source.fs_map == spec.mount_relations {
            bail!(
                "source {:?} fs-map points to the mount relations file",
                source.id
            );
        }
        if let Some(group) = &source.namespace_group {
            if group.trim().is_empty() {
                bail!("source {:?} has an empty namespace_group", source.id);
            }
        }
    }
    Ok(())
}

fn validate_output_safety(
    output: &Path,
    spec_path: &Path,
    spec: &NamespaceReconstructSpec,
) -> Result<()> {
    if output.as_os_str().is_empty() {
        bail!("output path must not be empty");
    }
    if output == Path::new("/") {
        bail!("refusing to use / as an output directory");
    }

    let output_abs = absolute_output_path(output)?;
    let mut inputs = vec![spec_path.to_path_buf(), spec.mount_relations.clone()];
    inputs.extend(spec.sources.iter().map(|source| source.fs_map.clone()));

    for input in inputs {
        if input == output_abs || input.starts_with(&output_abs) {
            bail!(
                "unsafe output {} would contain or replace recovery input {}",
                output_abs.display(),
                input.display()
            );
        }
    }
    Ok(())
}

fn absolute_output_path(output: &Path) -> Result<PathBuf> {
    if output.exists() {
        return output
            .canonicalize()
            .with_context(|| format!("failed to resolve output {}", output.display()));
    }
    let parent = output.parent().unwrap_or_else(|| Path::new("."));
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let parent_abs = parent
        .canonicalize()
        .with_context(|| format!("output parent {} does not exist", parent.display()))?;
    let name = output
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("output path has no final component"))?;
    Ok(parent_abs.join(name))
}

fn prepare_output_dir(path: &Path, force: bool) -> Result<()> {
    if path.exists() {
        if !path.is_dir() {
            bail!("output {} exists and is not a directory", path.display());
        }
        let has_content = fs::read_dir(path)
            .map(|mut entries| entries.next().is_some())
            .unwrap_or(false);
        if has_content && !force {
            bail!(
                "output directory {} already has content (use --force to rebuild)",
                path.display()
            );
        }
        if has_content && force {
            fs::remove_dir_all(path)
                .with_context(|| format!("failed to clear output directory {}", path.display()))?;
        }
    }
    fs::create_dir_all(path)
        .with_context(|| format!("failed to create output directory {}", path.display()))?;
    Ok(())
}

fn load_mount_tree(path: &Path, root_owner: u64, sources: &[NamespaceSourceSpec]) -> Result<MountTreeReport> {
    let file = File::open(path)
        .with_context(|| format!("failed to open mount relations {}", path.display()))?;
    let reader = BufReader::new(file);
    let mut indexes = BTreeMap::new();
    let mut edges = Vec::new();
    let mut seen = HashSet::new();

    for (index, line) in reader.lines().enumerate() {
        let line = line.with_context(|| {
            format!(
                "failed reading mount relations {} line {}",
                path.display(),
                index + 1
            )
        })?;
        if line.trim().is_empty() {
            continue;
        }
        let raw: RawMountRelation = serde_json::from_str(&line).with_context(|| {
            format!(
                "invalid mount relation JSON at {} line {}",
                path.display(),
                index + 1
            )
        })?;
        let name = normalize_single_component(&raw.name).with_context(|| {
            format!(
                "invalid mount name {:?} at {} line {}",
                raw.name,
                path.display(),
                index + 1
            )
        })?;
        let mut prefix = String::new();
        if let Some(dirid) = raw.dirid {
            if dirid != 256 {
                use crate::chain_stitch::{build_family_index, resolve_chain, ChainOutcome, FsMapSource};
                if !raw.verified {
                    bail!("beyond dirid=256 a verified ROOT_REF/ROOT_BACKREF is required");
                }
                if let std::collections::btree_map::Entry::Vacant(slot) = indexes.entry(raw.parent_owner) {
                    let mut maps = sources.iter().filter(|s| s.owner == raw.parent_owner);
                    let source = maps.next().context("missing parent fs-map")?;
                    if maps.next().is_some() { bail!("ambiguous parent fs-map"); }
                    let db = Connection::open_with_flags(&source.fs_map, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
                    load_root_evidence(&db, source)?;
                    let index = build_family_index(&[FsMapSource {
                        owner: source.owner, path: source.fs_map.clone(),
                    }])?;
                    slot.insert((index, db));
                }
                let ((edges, resolved), db) = &indexes[&raw.parent_owner];
                let directory: bool = db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM inodes WHERE inode=?1 AND (mode & 61440)=16384)",
                    [dirid], |r| r.get(0))?;
                if !directory { bail!("mount dirid {dirid} is not a known directory"); }
                let ChainOutcome::Resolved { full_path, hops, .. } = resolve_chain(dirid, edges, resolved) else {
                    bail!("unresolved or conflicting mount dirid {dirid}");
                };
                for hop in hops { normalize_single_component(&hop.name)?; }
                prefix = normalize_absolute_path(&full_path).context("invalid mount parent path")?;
            }
        }
        let relation_source = raw
            .relation_source
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| "root_ref_or_backref".to_owned());
        let key = (
            raw.parent_owner,
            raw.child_owner,
            name.clone(),
            relation_source.clone(),
            raw.dirid,
        );
        if seen.insert(key) {
            edges.push(MountEdge {
                prefix,
                parent_owner: raw.parent_owner,
                child_owner: raw.child_owner,
                name,
                relation_source,
                dirid: raw.dirid,
            });
        }
    }

    edges.sort_by(|left, right| {
        (
            left.parent_owner,
            left.name.as_str(),
            left.child_owner,
            left.relation_source.as_str(),
        )
            .cmp(&(
                right.parent_owner,
                right.name.as_str(),
                right.child_owner,
                right.relation_source.as_str(),
            ))
    });

    let mut adjacency: BTreeMap<u64, Vec<MountEdge>> = BTreeMap::new();
    for edge in &edges {
        adjacency
            .entry(edge.parent_owner)
            .or_default()
            .push(edge.clone());
    }

    let mut paths = vec![MountPathRecord {
        owner: root_owner,
        path: "/".to_owned(),
        parent_owner: None,
        mount_name: None,
        relation_source: "root".to_owned(),
        dirid: None,
        depth: 0,
    }];
    let mut cycles = Vec::new();
    let mut chain = vec![root_owner];
    walk_mount_paths(
        root_owner,
        "/",
        0,
        &adjacency,
        &mut chain,
        &mut paths,
        &mut cycles,
    )?;

    paths.sort_by(|left, right| {
        (left.path.as_str(), left.owner).cmp(&(right.path.as_str(), right.owner))
    });
    paths.dedup_by(|left, right| left.owner == right.owner && left.path == right.path);

    Ok(MountTreeReport {
        schema_version: NAMESPACE_RECONSTRUCT_SCHEMA_VERSION,
        root_owner,
        relations_loaded: edges.len() as u64,
        paths,
        cycles,
    })
}

fn walk_mount_paths(
    owner: u64,
    current_path: &str,
    depth: usize,
    adjacency: &BTreeMap<u64, Vec<MountEdge>>,
    chain: &mut Vec<u64>,
    paths: &mut Vec<MountPathRecord>,
    cycles: &mut Vec<MountCycle>,
) -> Result<()> {
    if depth >= 64 {
        bail!("mount relation depth exceeds v1 safety limit of 64");
    }
    let Some(edges) = adjacency.get(&owner) else {
        return Ok(());
    };

    for edge in edges {
        if let Some(position) = chain.iter().position(|value| *value == edge.child_owner) {
            let mut owner_chain = chain[position..].to_vec();
            owner_chain.push(edge.child_owner);
            cycles.push(MountCycle { owner_chain });
            continue;
        }
        let mut base = current_path.to_owned();
        for part in edge.prefix.split('/').filter(|s| !s.is_empty()) {
            base = join_absolute_path(&base, part)?;
        }
        let path = join_absolute_path(&base, &edge.name)?;
        paths.push(MountPathRecord {
            owner: edge.child_owner,
            path: path.clone(),
            parent_owner: Some(edge.parent_owner),
            mount_name: Some(edge.name.clone()),
            relation_source: edge.relation_source.clone(),
            dirid: edge.dirid,
            depth: depth + 1,
        });
        chain.push(edge.child_owner);
        walk_mount_paths(
            edge.child_owner,
            &path,
            depth + 1,
            adjacency,
            chain,
            paths,
            cycles,
        )?;
        chain.pop();
    }
    Ok(())
}

fn index_mount_paths(report: &MountTreeReport) -> BTreeMap<u64, Vec<String>> {
    let mut result: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    for record in &report.paths {
        result
            .entry(record.owner)
            .or_default()
            .push(record.path.clone());
    }
    for paths in result.values_mut() {
        paths.sort();
        paths.dedup();
    }
    result
}

fn load_source(
    source: &NamespaceSourceSpec,
    include_partial: bool,
    mount_paths_by_owner: &BTreeMap<u64, Vec<String>>,
) -> Result<(NamespaceSourceSummary, Vec<FileEvidence>)> {
    let conn = Connection::open_with_flags(
        &source.fs_map,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )
    .with_context(|| format!("failed to open fs-map {}", source.fs_map.display()))?;

    let root = load_root_evidence(&conn, source)?;
    let extent_fingerprints = crate::recovery_correlate::compute_fingerprints(&source.fs_map, source.owner)?;

    let mut resolved_regular_paths = 0_u64;
    let mut fingerprinted_paths = 0_u64;
    let mut invalid_paths_skipped = 0_u64;
    let mut partial_paths_skipped = 0_u64;
    let mut files = Vec::new();

    let mut statement = conn.prepare(
        "SELECT p.root_id, p.path, p.inode, i.size, i.status, i.mode
         FROM paths p
         JOIN inodes i ON i.root_id = p.root_id AND i.inode = p.inode
         WHERE p.path_status = 'resolved' AND p.synthetic = 0
         ORDER BY p.path, p.inode",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, i64>(2)?,
            row.get::<_, i64>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, i64>(5)?,
        ))
    })?;

    for row in rows {
        let (_root_id, raw_path, inode, size, status, mode) = row?;
        if inode < 0 || size < 0 {
            continue;
        }
        if !is_regular_mode(mode as u64) {
            continue;
        }
        resolved_regular_paths += 1;

        if status == "partial" && !include_partial {
            partial_paths_skipped += 1;
            continue;
        }
        if !matches!(
            status.as_str(),
            "complete" | "historical" | "partial" | "conflict"
        ) {
            continue;
        }

        let Some(path) = normalize_absolute_path(&raw_path) else {
            invalid_paths_skipped += 1;
            continue;
        };
        let Some(fp) = extent_fingerprints.get(&(inode as u64)) else { continue; };
        let Some(physical) = &fp.physical else { continue; };
        let mut hash = Sha256::new();
        hash.update(physical.as_bytes());
        if let Some(inline) = &fp.inline { hash.update(inline.as_bytes()); }
        let fingerprint: [u8; 32] = hash.finalize().into();

        fingerprinted_paths += 1;
        files.push(FileEvidence {
            source_id: source.id.clone(),
            owner: source.owner,
            namespace_group: source.namespace_group.clone(),
            path,
            inode: inode as u64,
            size: size as u64,
            status,
            fingerprint,
        });
    }

    files.sort_by(|left, right| {
        (
            left.path.as_str(),
            left.inode,
            left.source_id.as_str(),
        )
            .cmp(&(
                right.path.as_str(),
                right.inode,
                right.source_id.as_str(),
            ))
    });

    let summary = NamespaceSourceSummary {
        id: source.id.clone(),
        fs_map: source.fs_map.display().to_string(),
        fs_map_sha256: sha256_file(&source.fs_map)?,
        owner: source.owner,
        role: source.role.clone(),
        namespace_group: source.namespace_group.clone(),
        selection_confidence: source.selection_confidence.clone(),
        root,
        resolved_regular_paths,
        fingerprinted_paths,
        invalid_paths_skipped,
        partial_paths_skipped,
        mount_paths: mount_paths_by_owner
            .get(&source.owner)
            .cloned()
            .unwrap_or_default(),
    };

    Ok((summary, files))
}

fn load_root_evidence(
    conn: &Connection,
    source: &NamespaceSourceSpec,
) -> Result<FsMapRootEvidence> {
    let mut statement = conn.prepare(
        "SELECT owner, root_bytenr, root_generation, tree_completed, tree_missing_branches
         FROM roots
         ORDER BY id
         LIMIT 2",
    )?;
    let rows = statement
        .query_map([], |row| {
            Ok(FsMapRootEvidence {
                owner: row.get::<_, i64>(0)? as u64,
                root_bytenr: row.get::<_, i64>(1)? as u64,
                root_generation: row.get::<_, Option<i64>>(2)?.map(|value| value as u64),
                tree_completed: row.get::<_, i64>(3)? != 0,
                tree_missing_branches: row.get::<_, i64>(4)? as u64,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    if rows.is_empty() {
        bail!("fs-map for source {:?} has no roots row", source.id);
    }
    if rows.len() > 1 {
        bail!(
            "fs-map for source {:?} contains multiple roots; v1 requires one root per database",
            source.id
        );
    }
    let root = rows.into_iter().next().unwrap();
    if root.owner != source.owner {
        bail!(
            "source {:?} expected owner {} but fs-map records owner {}",
            source.id,
            source.owner,
            root.owner
        );
    }
    Ok(root)
}

fn build_evidence_records(
    spec: &NamespaceReconstructSpec,
    groups: &HashMap<[u8; 32], Vec<FileEvidence>>,
) -> Result<(Vec<NamespaceEvidenceRecord>, u64)> {
    let mut records = Vec::new();
    let mut overcrowded = 0_u64;
    let mut dedupe = HashSet::new();

    let mut sorted_groups = groups.iter().collect::<Vec<_>>();
    sorted_groups.sort_by_key(|(fingerprint, _)| hex_bytes(fingerprint));

    for (fingerprint, files) in sorted_groups {
        let distinct_sources = files
            .iter()
            .map(|file| file.source_id.as_str())
            .collect::<HashSet<_>>();
        if distinct_sources.len() < 2 {
            continue;
        }
        if files.len() > spec.max_records_per_fingerprint {
            overcrowded += 1;
            continue;
        }

        for left_index in 0..files.len() {
            for right_index in (left_index + 1)..files.len() {
                let left = &files[left_index];
                let right = &files[right_index];
                if left.source_id == right.source_id {
                    continue;
                }
                if left.path == right.path || left.size != right.size {
                    continue;
                }

                if let Some(prefix) = missing_prefix(&right.path, &left.path, spec.min_suffix_components)
                {
                    push_evidence(
                        &mut records,
                        &mut dedupe,
                        left,
                        right,
                        prefix,
                        fingerprint,
                    )?;
                }
                if let Some(prefix) = missing_prefix(&left.path, &right.path, spec.min_suffix_components)
                {
                    push_evidence(
                        &mut records,
                        &mut dedupe,
                        right,
                        left,
                        prefix,
                        fingerprint,
                    )?;
                }
            }
        }
    }

    records.sort_by(|left, right| {
        (
            left.target_source_id.as_str(),
            left.local_anchor.as_str(),
            left.proposed_prefix.as_str(),
            left.local_path.as_str(),
            left.candidate_source_id.as_str(),
            left.candidate_path.as_str(),
        )
            .cmp(&(
                right.target_source_id.as_str(),
                right.local_anchor.as_str(),
                right.proposed_prefix.as_str(),
                right.local_path.as_str(),
                right.candidate_source_id.as_str(),
                right.candidate_path.as_str(),
            ))
    });
    Ok((records, overcrowded))
}

fn push_evidence(
    records: &mut Vec<NamespaceEvidenceRecord>,
    dedupe: &mut HashSet<String>,
    local: &FileEvidence,
    candidate: &FileEvidence,
    proposed_prefix: String,
    fingerprint: &[u8; 32],
) -> Result<()> {
    let local_anchor = first_path_component(&local.path);
    let proposed_path = join_prefix_and_absolute_path(&proposed_prefix, &local.path)?;
    let fingerprint = hex_bytes(fingerprint);
    let key = format!(
        "{}\0{}\0{}\0{}\0{}\0{}",
        local.source_id,
        local.path,
        proposed_prefix,
        candidate.source_id,
        candidate.path,
        fingerprint
    );
    if !dedupe.insert(key) {
        return Ok(());
    }
    records.push(NamespaceEvidenceRecord {
        target_source_id: local.source_id.clone(),
        target_owner: local.owner,
        local_anchor,
        local_path: local.path.clone(),
        proposed_prefix,
        proposed_path,
        candidate_source_id: candidate.source_id.clone(),
        candidate_owner: candidate.owner,
        candidate_path: candidate.path.clone(),
        fingerprint,
        size: local.size.min(candidate.size),
        local_status: local.status.clone(),
        candidate_status: candidate.status.clone(),
        same_namespace_group: local.namespace_group.is_some()
            && local.namespace_group == candidate.namespace_group,
    });
    Ok(())
}

fn build_hypotheses(
    spec: &NamespaceReconstructSpec,
    source_summaries: &[NamespaceSourceSummary],
    evidence_records: &[NamespaceEvidenceRecord],
) -> Result<Vec<PrefixHypothesis>> {
    let mut accumulators: BTreeMap<HypothesisKey, HypothesisAccumulator> = BTreeMap::new();

    for evidence in evidence_records {
        let key = HypothesisKey {
            target_source_id: evidence.target_source_id.clone(),
            target_owner: evidence.target_owner,
            local_anchor: evidence.local_anchor.clone(),
            proposed_prefix: evidence.proposed_prefix.clone(),
        };
        let accumulator = accumulators.entry(key).or_default();
        accumulator
            .fingerprints
            .insert(evidence.fingerprint.clone());
        accumulator.local_paths.insert(evidence.local_path.clone());
        accumulator.candidate_source_ids.insert(evidence.candidate_source_id.clone());
        accumulator.candidate_owners.insert(evidence.candidate_owner);
        accumulator
            .matched_bytes_by_fingerprint
            .entry(evidence.fingerprint.clone())
            .or_insert(evidence.size);
        if is_complete_status(&evidence.local_status)
            && is_complete_status(&evidence.candidate_status)
        {
            accumulator.complete_pair_matches += 1;
        }
        if evidence.same_namespace_group {
            accumulator.same_namespace_group_matches += 1;
        }
        let evidence_key = format!(
            "{}\0{}\0{}\0{}",
            evidence.local_path,
            evidence.candidate_source_id,
            evidence.candidate_path,
            evidence.fingerprint
        );
        accumulator.evidence_keys.insert(evidence_key);
        if accumulator.samples.len() < spec.evidence_sample_limit {
            accumulator.samples.push(NamespaceEvidenceSample {
                local_path: evidence.local_path.clone(),
                candidate_path: evidence.candidate_path.clone(),
                candidate_source_id: evidence.candidate_source_id.clone(),
                candidate_owner: evidence.candidate_owner,
                fingerprint: evidence.fingerprint.clone(),
                size: evidence.size,
                local_status: evidence.local_status.clone(),
                candidate_status: evidence.candidate_status.clone(),
            });
        }
    }

    let mut competing_by_anchor: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    for key in accumulators.keys() {
        competing_by_anchor
            .entry((key.target_source_id.clone(), key.local_anchor.clone()))
            .or_default()
            .insert(key.proposed_prefix.clone());
    }

    let source_ids = source_summaries
        .iter()
        .map(|source| source.id.as_str())
        .collect::<HashSet<_>>();
    let mut hypotheses = Vec::new();

    for (key, accumulator) in accumulators {
        if !source_ids.contains(key.target_source_id.as_str()) {
            continue;
        }
        let all_prefixes = competing_by_anchor
            .get(&(key.target_source_id.clone(), key.local_anchor.clone()))
            .cloned()
            .unwrap_or_default();
        let competing_prefixes = all_prefixes
            .into_iter()
            .filter(|prefix| prefix != &key.proposed_prefix)
            .collect::<Vec<_>>();

        let distinct_fingerprints = accumulator.fingerprints.len() as u64;
        let distinct_local_paths = accumulator.local_paths.len() as u64;
        let evidence_matches = accumulator.evidence_keys.len() as u64;
        let matched_bytes = accumulator
            .matched_bytes_by_fingerprint
            .values()
            .copied()
            .sum::<u64>();
        let (confidence, confidence_score, confidence_reasons) = classify_confidence(
            spec,
            distinct_fingerprints,
            distinct_local_paths,
            accumulator.complete_pair_matches,
            &competing_prefixes,
        );

        let proposed_anchor_path =
            join_prefix_and_absolute_path(&key.proposed_prefix, &key.local_anchor)?;

        hypotheses.push(PrefixHypothesis {
            target_source_id: key.target_source_id,
            target_owner: key.target_owner,
            local_anchor: key.local_anchor,
            proposed_prefix: key.proposed_prefix,
            proposed_anchor_path,
            confidence,
            confidence_score,
            confidence_reasons,
            competing_prefixes,
            distinct_fingerprints,
            distinct_local_paths,
            evidence_matches,
            matched_bytes,
            complete_pair_matches: accumulator.complete_pair_matches,
            same_namespace_group_matches: accumulator.same_namespace_group_matches,
            candidate_source_ids: accumulator.candidate_source_ids.into_iter().collect(),
            candidate_owners: accumulator.candidate_owners.into_iter().collect(),
            evidence_samples: accumulator.samples,
            application_mode: "proposal_only_never_auto_apply".to_owned(),
        });
    }

    hypotheses.sort_by(|left, right| {
        (
            confidence_rank(left.confidence),
            std::cmp::Reverse(left.distinct_fingerprints),
            left.target_source_id.as_str(),
            left.local_anchor.as_str(),
            left.proposed_prefix.as_str(),
        )
            .cmp(&(
                confidence_rank(right.confidence),
                std::cmp::Reverse(right.distinct_fingerprints),
                right.target_source_id.as_str(),
                right.local_anchor.as_str(),
                right.proposed_prefix.as_str(),
            ))
    });
    Ok(hypotheses)
}

fn classify_confidence(
    spec: &NamespaceReconstructSpec,
    distinct_fingerprints: u64,
    distinct_local_paths: u64,
    complete_pair_matches: u64,
    competing_prefixes: &[String],
) -> (HypothesisConfidence, f64, Vec<String>) {
    let mut reasons = Vec::new();
    reasons.push(format!(
        "{} distinct exact physical-extent fingerprints",
        distinct_fingerprints
    ));
    reasons.push(format!("{} distinct local paths", distinct_local_paths));
    reasons.push(format!("{} complete-to-complete matches", complete_pair_matches));

    if !competing_prefixes.is_empty() {
        reasons.push(format!(
            "{} competing prefix candidate(s); v1 never chooses between them",
            competing_prefixes.len()
        ));
        return (HypothesisConfidence::Ambiguous, 0.25, reasons);
    }

    if distinct_fingerprints >= spec.min_high_confidence_fingerprints as u64
        && distinct_local_paths >= spec.min_high_confidence_fingerprints as u64
        && complete_pair_matches >= spec.min_high_confidence_fingerprints as u64
    {
        reasons.push("meets the configured high-confidence threshold".to_owned());
        return (HypothesisConfidence::High, 0.95, reasons);
    }

    reasons.push(
        "single or limited corroboration; retain as a reviewable proposal only".to_owned(),
    );
    (HypothesisConfidence::Medium, 0.70, reasons)
}

fn confidence_rank(value: HypothesisConfidence) -> u8 {
    match value {
        HypothesisConfidence::High => 0,
        HypothesisConfidence::Medium => 1,
        HypothesisConfidence::Ambiguous => 2,
    }
}

fn missing_prefix(
    longer: &str,
    shorter: &str,
    min_suffix_components: usize,
) -> Option<String> {
    if longer == shorter || path_component_count(shorter) < min_suffix_components {
        return None;
    }
    if !longer.ends_with(shorter) {
        return None;
    }
    let prefix = &longer[..longer.len() - shorter.len()];
    if prefix.is_empty() || !prefix.starts_with('/') {
        return None;
    }
    normalize_absolute_path(prefix)
}

fn path_component_count(path: &str) -> usize {
    path.trim_matches('/')
        .split('/')
        .filter(|component| !component.is_empty())
        .count()
}

fn first_path_component(path: &str) -> String {
    let mut components = path
        .trim_matches('/')
        .split('/')
        .filter(|component| !component.is_empty());
    match components.next() {
        Some(component) => format!("/{component}"),
        None => "/".to_owned(),
    }
}

fn normalize_absolute_path(path: &str) -> Option<String> {
    if !path.starts_with('/') || path.contains('\0') {
        return None;
    }
    let mut components = Vec::new();
    for component in Path::new(path).components() {
        match component {
            Component::RootDir => {}
            Component::Normal(value) => {
                let value = value.to_str()?;
                if value.is_empty() || value == "." || value == ".." {
                    return None;
                }
                components.push(value);
            }
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    if components.is_empty() {
        Some("/".to_owned())
    } else {
        Some(format!("/{}", components.join("/")))
    }
}

fn normalize_single_component(value: &str) -> Result<String> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.contains('/')
        || value.contains('\0')
    {
        bail!("unsafe path component {:?}", value);
    }
    Ok(value.to_owned())
}

fn join_absolute_path(base: &str, component: &str) -> Result<String> {
    let component = normalize_single_component(component)?;
    let base = normalize_absolute_path(base)
        .ok_or_else(|| anyhow::anyhow!("unsafe absolute path {:?}", base))?;
    if base == "/" {
        Ok(format!("/{component}"))
    } else {
        Ok(format!("{base}/{component}"))
    }
}

fn join_prefix_and_absolute_path(prefix: &str, path: &str) -> Result<String> {
    let prefix = normalize_absolute_path(prefix)
        .ok_or_else(|| anyhow::anyhow!("unsafe prefix {:?}", prefix))?;
    let path = normalize_absolute_path(path)
        .ok_or_else(|| anyhow::anyhow!("unsafe path {:?}", path))?;
    if prefix == "/" {
        return Ok(path);
    }
    if path == "/" {
        return Ok(prefix);
    }
    Ok(format!(
        "{}/{}",
        prefix.trim_end_matches('/'),
        path.trim_start_matches('/')
    ))
}

fn is_regular_mode(mode: u64) -> bool {
    mode & 0o170000 == 0o100000
}

fn is_complete_status(status: &str) -> bool {
    matches!(status, "complete" | "historical")
}

fn hex_bytes(value: &[u8; 32]) -> String {
    let mut output = String::with_capacity(64);
    for byte in value {
        use std::fmt::Write as _;
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 1 << 20];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let mut writer = BufWriter::new(File::create(path)?);
    serde_json::to_writer_pretty(&mut writer, value)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}

fn write_jsonl<T: Serialize>(path: &Path, records: &[T]) -> Result<()> {
    let mut writer = BufWriter::new(File::create(path)?);
    for record in records {
        serde_json::to_writer(&mut writer, record)?;
        writer.write_all(b"\n")?;
    }
    writer.flush()?;
    Ok(())
}

fn render_summary_markdown(
    summary: &NamespaceReconstructSummary,
    hypotheses: &[PrefixHypothesis],
) -> String {
    let mut output = String::new();
    output.push_str("# Namespace Reconstruct v1\n\n");
    output.push_str(
        "> Evidence-only namespace hypotheses. This output does not merge Btrfs tree blocks, does not rewrite primary-v2, and does not auto-apply inferred prefixes.\n\n",
    );
    output.push_str(&format!("- sources: {}\n", summary.sources_total));
    output.push_str(&format!(
        "- authoritative mount paths: {}\n",
        summary.mount_paths_total
    ));
    output.push_str(&format!(
        "- fingerprinted paths: {}\n",
        summary.fingerprinted_paths
    ));
    output.push_str(&format!(
        "- shared fingerprint groups: {}\n",
        summary.shared_fingerprint_groups
    ));
    output.push_str(&format!(
        "- evidence matches: {}\n",
        summary.evidence_matches
    ));
    output.push_str(&format!(
        "- prefix hypotheses: {} (high: {}, medium: {}, ambiguous: {})\n",
        summary.prefix_hypotheses,
        summary.high_confidence_hypotheses,
        summary.medium_confidence_hypotheses,
        summary.ambiguous_hypotheses
    ));
    output.push_str(&format!(
        "- overcrowded fingerprint groups skipped: {}\n\n",
        summary.overcrowded_fingerprint_groups_skipped
    ));

    output.push_str("## High-confidence prefix hypotheses\n\n");
    let high = hypotheses
        .iter()
        .filter(|hypothesis| hypothesis.confidence == HypothesisConfidence::High)
        .collect::<Vec<_>>();
    if high.is_empty() {
        output.push_str("None.\n\n");
    } else {
        output.push_str("| target | owner | local anchor | proposed anchor | fingerprints | paths | matched bytes |\n");
        output.push_str("|---|---:|---|---|---:|---:|---:|\n");
        for hypothesis in high {
            output.push_str(&format!(
                "| {} | {} | `{}` | `{}` | {} | {} | {} |\n",
                hypothesis.target_source_id,
                hypothesis.target_owner,
                hypothesis.local_anchor,
                hypothesis.proposed_anchor_path,
                hypothesis.distinct_fingerprints,
                hypothesis.distinct_local_paths,
                hypothesis.matched_bytes
            ));
        }
        output.push('\n');
    }

    output.push_str("## Source coverage\n\n");
    output.push_str("| source | owner | resolved regular paths | fingerprinted | mount paths |\n");
    output.push_str("|---|---:|---:|---:|---|\n");
    for source in &summary.sources {
        let mounts = if source.mount_paths.is_empty() {
            "(unresolved)".to_owned()
        } else {
            source.mount_paths.join(", ")
        };
        output.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            source.id,
            source.owner,
            source.resolved_regular_paths,
            source.fingerprinted_paths,
            mounts
        ));
    }
    output
}
