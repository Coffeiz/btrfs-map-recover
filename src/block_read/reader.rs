// SPDX-License-Identifier: GPL-3.0-or-later

use crate::block_read::checksum::{verify_tree_block, ChecksumChoice, ChecksumReport};
use crate::block_read::header::TreeHeader;
use crate::block_read::source::SourceSpec;
use crate::db::Database;
use crate::model::{BlockRow, RecordType};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{create_dir_all, File, OpenOptions};
use std::io;
use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct ReadRequest {
    pub database: Option<PathBuf>,
    pub bytenr: Option<u64>,
    pub source: Option<String>,
    pub lv_offset: Option<u64>,
    pub expected_bytenr: Option<u64>,
    pub expected_owner: Option<u64>,
    pub expected_generation: Option<u64>,
    pub expected_level: Option<u8>,
    pub nodesize: usize,
    pub checksum: ChecksumChoice,
    pub sources: HashMap<String, SourceSpec>,
    pub output: Option<PathBuf>,
    pub force: bool,
    pub all_candidates: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockReadReport {
    pub mode: ReadMode,
    pub requested_bytenr: Option<u64>,
    pub nodesize: usize,
    pub candidates_found: usize,
    pub attempts: Vec<CandidateAttempt>,
    pub selected_attempt: Option<usize>,
    pub output: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReadMode {
    Indexed,
    Direct,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateAttempt {
    pub source: String,
    pub device: String,
    pub lv_offset: u64,
    pub base_offset: u64,
    pub file_offset: Option<u64>,
    pub database_id: Option<i64>,
    pub record_type: Option<RecordType>,
    pub expected: ExpectedHeader,
    pub read_ok: bool,
    pub checksum: Option<ChecksumReport>,
    pub header: Option<TreeHeader>,
    pub checks: Vec<FieldCheck>,
    pub nritems_plausible: Option<bool>,
    pub content_sha256: Option<String>,
    pub valid: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExpectedHeader {
    pub bytenr: Option<u64>,
    pub owner: Option<u64>,
    /// A single additional owner value that is also accepted for the
    /// `owner` field -- for reading a Btrfs snapshot's CoW-shared,
    /// unmodified blocks, whose on-disk header still carries the owner
    /// stamp of the origin subvolume that last wrote them. `bytenr`,
    /// `generation`, and `level` are never relaxed by this: a block is
    /// only ever accepted this way if every other strict constraint
    /// (checksum, bytenr, generation, level, structural parse) still holds
    /// exactly. Never used unless the caller explicitly opts in.
    pub alt_owner: Option<u64>,
    pub generation: Option<u64>,
    pub level: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FieldCheck {
    pub field: String,
    pub expected: String,
    pub actual: String,
    pub valid: bool,
}

#[derive(Debug, Clone)]
struct Candidate {
    source: String,
    lv_offset: u64,
    database_id: Option<i64>,
    record_type: Option<RecordType>,
    expected: ExpectedHeader,
}

#[derive(Debug, Clone)]
pub struct BlockReadResult {
    pub report: BlockReadReport,
    pub selected_block: Option<Vec<u8>>,
}

pub fn execute(request: ReadRequest) -> Result<BlockReadReport> {
    Ok(execute_with_block(request)?.report)
}

pub fn execute_with_block(request: ReadRequest) -> Result<BlockReadResult> {
    validate_request(&request)?;
    let (mode, candidates) = build_candidates(&request)?;
    execute_candidate_set(
        mode,
        request.bytenr.or(request.expected_bytenr),
        candidates,
        request.nodesize,
        request.checksum,
        &request.sources,
        request.output.as_deref(),
        request.force,
        request.all_candidates,
    )
}

/// Read a caller-supplied set of indexed rows while applying one strict
/// parent/root expectation to every physical candidate.
///
/// `tree-walk` uses this entry point to keep a single read-only SQLite
/// connection open during a large traversal and to ensure a parent pointer's
/// generation/level constraints are not replaced by a different historical
/// row for the same logical bytenr.
pub fn execute_indexed_rows_with_block(
    rows: Vec<BlockRow>,
    requested_bytenr: u64,
    expected: ExpectedHeader,
    nodesize: usize,
    checksum: ChecksumChoice,
    sources: &HashMap<String, SourceSpec>,
    all_candidates: bool,
) -> Result<BlockReadResult> {
    validate_nodesize(nodesize)?;
    let candidates = candidates_from_rows(rows, None, &expected);
    execute_candidate_set(
        ReadMode::Indexed,
        Some(requested_bytenr),
        candidates,
        nodesize,
        checksum,
        sources,
        None,
        false,
        all_candidates,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_candidate_set(
    mode: ReadMode,
    requested_bytenr: Option<u64>,
    candidates: Vec<Candidate>,
    nodesize: usize,
    checksum: ChecksumChoice,
    sources: &HashMap<String, SourceSpec>,
    output_path: Option<&Path>,
    force: bool,
    all_candidates: bool,
) -> Result<BlockReadResult> {
    if candidates.is_empty() {
        bail!("no physical candidates were found for the requested block");
    }

    let candidate_count = candidates.len();
    let mut attempts = Vec::new();
    let mut selected_attempt = None;
    let mut selected_bytes = None;

    for candidate in candidates {
        let (attempt, bytes) = try_candidate(&candidate, sources, nodesize, checksum);
        let is_valid = attempt.valid;
        attempts.push(attempt);
        if is_valid && selected_attempt.is_none() {
            selected_attempt = Some(attempts.len() - 1);
            selected_bytes = bytes;
            if !all_candidates {
                break;
            }
        }
    }

    let output = match (output_path, selected_bytes.as_ref()) {
        (Some(path), Some(bytes)) => {
            ensure_output_is_not_source(path, sources)?;
            write_output(path, bytes, force)?;
            Some(path.display().to_string())
        }
        (Some(_), None) => bail!("no fully valid candidate was found; output file was not written"),
        (None, _) => None,
    };

    Ok(BlockReadResult {
        report: BlockReadReport {
            mode,
            requested_bytenr,
            nodesize,
            candidates_found: candidate_count,
            attempts,
            selected_attempt,
            output,
        },
        selected_block: selected_bytes,
    })
}

fn validate_request(request: &ReadRequest) -> Result<()> {
    validate_nodesize(request.nodesize)?;
    if let Some(level) = request.expected_level {
        if level >= 8 {
            bail!("--expected-level must be between 0 and 7");
        }
    }

    let indexed = request.database.is_some() || request.bytenr.is_some();
    let direct = request.lv_offset.is_some();
    if indexed == direct {
        bail!(
            "choose exactly one mode: --db + --bytenr, or direct --source + --lv-offset"
        );
    }
    if indexed && (request.database.is_none() || request.bytenr.is_none()) {
        bail!("indexed mode requires both --db and --bytenr");
    }
    if direct && request.source.is_none() {
        bail!("direct mode requires --source together with --lv-offset");
    }
    Ok(())
}

fn validate_nodesize(nodesize: usize) -> Result<()> {
    if nodesize < 4096 || !nodesize.is_power_of_two() {
        bail!("--nodesize must be a power of two and at least 4096 bytes");
    }
    if nodesize > 65536 {
        bail!("--nodesize above 65536 is not supported");
    }
    Ok(())
}

fn build_candidates(request: &ReadRequest) -> Result<(ReadMode, Vec<Candidate>)> {
    if let (Some(database_path), Some(bytenr)) = (&request.database, request.bytenr) {
        let database = Database::open_read_only(database_path)?;
        let rows = database.find_bytenr(bytenr)?;
        let expected = ExpectedHeader {
            bytenr: request.expected_bytenr,
            owner: request.expected_owner,
            alt_owner: None,
            generation: request.expected_generation,
            level: request.expected_level,
        };
        let candidates = candidates_from_rows(rows, request.source.as_deref(), &expected);
        return Ok((ReadMode::Indexed, candidates));
    }

    let source = request.source.clone().expect("validated direct source");
    let lv_offset = request.lv_offset.expect("validated direct offset");
    Ok((
        ReadMode::Direct,
        vec![Candidate {
            source,
            lv_offset,
            database_id: None,
            record_type: None,
            expected: ExpectedHeader {
                bytenr: request.expected_bytenr,
                owner: request.expected_owner,
                alt_owner: None,
                generation: request.expected_generation,
                level: request.expected_level,
            },
        }],
    ))
}

fn candidates_from_rows(
    mut rows: Vec<BlockRow>,
    source_filter: Option<&str>,
    expected_override: &ExpectedHeader,
) -> Vec<Candidate> {
    if let Some(source) = source_filter {
        rows.retain(|row| row.source.as_str() == source);
    }
    rows.sort_by(|left, right| {
        record_priority(left.record_type)
            .cmp(&record_priority(right.record_type))
            .then_with(|| left.source.cmp(&right.source))
            .then_with(|| left.physical_offset.cmp(&right.physical_offset))
            .then_with(|| right.generation.cmp(&left.generation))
    });
    rows.into_iter()
        .map(|row| {
            let mut candidate = Candidate::from(row);
            if expected_override.bytenr.is_some() {
                candidate.expected.bytenr = expected_override.bytenr;
            }
            if expected_override.owner.is_some() {
                candidate.expected.owner = expected_override.owner;
            }
            if expected_override.alt_owner.is_some() {
                candidate.expected.alt_owner = expected_override.alt_owner;
            }
            if expected_override.generation.is_some() {
                candidate.expected.generation = expected_override.generation;
            }
            if expected_override.level.is_some() {
                candidate.expected.level = expected_override.level;
            }
            candidate
        })
        .collect()
}

fn record_priority(record_type: RecordType) -> u8 {
    match record_type {
        // Forensic records are checksum-verified at scan time, so they are
        // at least as trustworthy as Pri candidates.
        RecordType::Forensic => 0,
        RecordType::Pri => 0,
        RecordType::Reg => 1,
    }
}

impl From<BlockRow> for Candidate {
    fn from(row: BlockRow) -> Self {
        Self {
            source: row.source,
            lv_offset: row.physical_offset,
            database_id: Some(row.id),
            record_type: Some(row.record_type),
            expected: ExpectedHeader {
                bytenr: Some(row.bytenr),
                owner: Some(row.owner),
                alt_owner: None,
                generation: Some(row.generation),
                level: Some(row.level),
            },
        }
    }
}

fn try_candidate(
    candidate: &Candidate,
    sources: &HashMap<String, SourceSpec>,
    nodesize: usize,
    checksum_choice: ChecksumChoice,
) -> (CandidateAttempt, Option<Vec<u8>>) {
    let source = match sources.get(&candidate.source) {
        Some(source) => source,
        None => {
            return (
                failed_attempt(
                    candidate,
                    "-",
                    0,
                    None,
                    format!(
                        "no --device mapping was provided for source `{}`",
                        candidate.source
                    ),
                ),
                None,
            )
        }
    };

    let file_offset = match source.base_offset.checked_add(candidate.lv_offset) {
        Some(offset) => offset,
        None => {
            return (
                failed_attempt(
                    candidate,
                    &source.path.display().to_string(),
                    source.base_offset,
                    None,
                    "base offset + LV offset overflowed u64".to_owned(),
                ),
                None,
            )
        }
    };

    let file = match OpenOptions::new().read(true).open(&source.path) {
        Ok(file) => file,
        Err(error) => {
            return (
                failed_attempt(
                    candidate,
                    &source.path.display().to_string(),
                    source.base_offset,
                    Some(file_offset),
                    format!("failed to open source read-only: {error}"),
                ),
                None,
            )
        }
    };

    let mut bytes = vec![0_u8; nodesize];
    if let Err(error) = read_exact_at(&file, &mut bytes, file_offset) {
        return (
            failed_attempt(
                candidate,
                &source.path.display().to_string(),
                source.base_offset,
                Some(file_offset),
                format!("failed to read {nodesize} bytes: {error}"),
            ),
            None,
        );
    }

    let checksum = match verify_tree_block(&bytes, checksum_choice) {
        Ok(report) => report,
        Err(error) => {
            return (
                failed_attempt(
                    candidate,
                    &source.path.display().to_string(),
                    source.base_offset,
                    Some(file_offset),
                    format!("checksum verification failed: {error:#}"),
                ),
                None,
            )
        }
    };

    let header = match TreeHeader::parse(&bytes) {
        Ok(header) => header,
        Err(error) => {
            let mut attempt = failed_attempt(
                candidate,
                &source.path.display().to_string(),
                source.base_offset,
                Some(file_offset),
                format!("header parsing failed: {error:#}"),
            );
            attempt.read_ok = true;
            attempt.checksum = Some(checksum);
            return (attempt, None);
        }
    };

    let checks = validate_header(&candidate.expected, &header);
    let fields_valid = checks.iter().all(|check| check.valid);
    let nritems_plausible = usize::try_from(header.nritems)
        .map(|count| count <= header.maximum_nritems(nodesize))
        .unwrap_or(false);
    let valid = checksum.valid && fields_valid && nritems_plausible;
    let content_digest = Sha256::digest(&bytes);
    let content_sha256 = hex_digest(content_digest.as_ref());

    let attempt = CandidateAttempt {
        source: candidate.source.clone(),
        device: source.path.display().to_string(),
        lv_offset: candidate.lv_offset,
        base_offset: source.base_offset,
        file_offset: Some(file_offset),
        database_id: candidate.database_id,
        record_type: candidate.record_type,
        expected: candidate.expected.clone(),
        read_ok: true,
        checksum: Some(checksum),
        header: Some(header),
        checks,
        nritems_plausible: Some(nritems_plausible),
        content_sha256: Some(content_sha256),
        valid,
        error: if valid {
            None
        } else {
            Some("candidate failed checksum, header, or structural validation".to_owned())
        },
    };

    (attempt, valid.then_some(bytes))
}

fn validate_header(expected: &ExpectedHeader, actual: &TreeHeader) -> Vec<FieldCheck> {
    let mut checks = Vec::new();
    push_check(&mut checks, "bytenr", expected.bytenr, actual.bytenr);
    push_owner_check(&mut checks, expected.owner, expected.alt_owner, actual.owner);
    push_check(
        &mut checks,
        "generation",
        expected.generation,
        actual.generation,
    );
    push_check(&mut checks, "level", expected.level, actual.level);
    checks
}

/// Owner is the one field that may match either the strictly-requested
/// owner or (only when the caller has opted in via `alt_owner`) the known
/// snapshot-shared source owner. Every other header field is still an exact
/// match -- see `ExpectedHeader::alt_owner`.
fn push_owner_check(checks: &mut Vec<FieldCheck>, expected: Option<u64>, alt_owner: Option<u64>, actual: u64) {
    let Some(expected) = expected else { return };
    let valid = actual == expected || alt_owner == Some(actual);
    let expected_label = match alt_owner {
        Some(alt) => format!("{expected} or {alt} (snapshot-shared)"),
        None => expected.to_string(),
    };
    checks.push(FieldCheck {
        field: "owner".to_owned(),
        expected: expected_label,
        actual: actual.to_string(),
        valid,
    });
}

fn push_check<T>(checks: &mut Vec<FieldCheck>, field: &str, expected: Option<T>, actual: T)
where
    T: Copy + ToString + PartialEq,
{
    if let Some(expected) = expected {
        checks.push(FieldCheck {
            field: field.to_owned(),
            expected: expected.to_string(),
            actual: actual.to_string(),
            valid: expected == actual,
        });
    }
}

fn failed_attempt(
    candidate: &Candidate,
    device: &str,
    base_offset: u64,
    file_offset: Option<u64>,
    error: String,
) -> CandidateAttempt {
    CandidateAttempt {
        source: candidate.source.clone(),
        device: device.to_owned(),
        lv_offset: candidate.lv_offset,
        base_offset,
        file_offset,
        database_id: candidate.database_id,
        record_type: candidate.record_type,
        expected: candidate.expected.clone(),
        read_ok: false,
        checksum: None,
        header: None,
        checks: Vec::new(),
        nritems_plausible: None,
        content_sha256: None,
        valid: false,
        error: Some(error),
    }
}

fn read_exact_at(file: &File, buffer: &mut [u8], offset: u64) -> io::Result<()> {
    let mut filled = 0_usize;
    while filled < buffer.len() {
        let read = file.read_at(
            &mut buffer[filled..],
            offset
                .checked_add(u64::try_from(filled).map_err(io::Error::other)?)
                .ok_or_else(|| io::Error::other("read offset overflow"))?,
        )?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("reached EOF after {filled} of {} bytes", buffer.len()),
            ));
        }
        filled += read;
    }
    Ok(())
}

fn ensure_output_is_not_source(
    output: &Path,
    sources: &HashMap<String, SourceSpec>,
) -> Result<()> {
    let output_absolute = absolute_path(output)?;
    for source in sources.values() {
        let source_absolute = absolute_path(&source.path)?;
        if output_absolute == source_absolute {
            bail!(
                "refusing to write output over source `{}`",
                source.path.display()
            );
        }

        if output.exists() && source.path.exists() {
            let output_canonical = output.canonicalize().with_context(|| {
                format!("failed to canonicalize output {}", output.display())
            })?;
            let source_canonical = source.path.canonicalize().with_context(|| {
                format!("failed to canonicalize source {}", source.path.display())
            })?;
            let output_metadata = output.metadata().with_context(|| {
                format!("failed to inspect output {}", output.display())
            })?;
            let source_metadata = source.path.metadata().with_context(|| {
                format!("failed to inspect source {}", source.path.display())
            })?;
            if output_canonical == source_canonical
                || (output_metadata.dev() == source_metadata.dev()
                    && output_metadata.ino() == source_metadata.ino())
            {
                bail!(
                    "refusing to write output over source `{}`",
                    source.path.display()
                );
            }
        }
    }
    Ok(())
}

fn absolute_path(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    Ok(std::env::current_dir()
        .context("failed to determine current directory")?
        .join(path))
}

fn write_output(path: &Path, bytes: &[u8], force: bool) -> Result<()> {
    if path.exists() {
        let file_type = path
            .metadata()
            .with_context(|| format!("failed to inspect output {}", path.display()))?
            .file_type();
        if file_type.is_block_device()
            || file_type.is_char_device()
            || file_type.is_fifo()
            || file_type.is_socket()
        {
            bail!(
                "refusing to use special file `{}` as block export output",
                path.display()
            );
        }
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            create_dir_all(parent).with_context(|| {
                format!("failed to create output directory {}", parent.display())
            })?;
        }
    }

    let mut options = OpenOptions::new();
    options.write(true);
    if force {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }

    let mut file = options.open(path).with_context(|| {
        if force {
            format!("failed to create or replace output block {}", path.display())
        } else {
            format!(
                "failed to create output block {}; use --force to replace an existing file",
                path.display()
            )
        }
    })?;
    std::io::Write::write_all(&mut file, bytes)
        .with_context(|| format!("failed to write output block {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("failed to sync output block {}", path.display()))
}

fn hex_digest(bytes: &[u8]) -> String {
    crate::block_read::checksum::hex(bytes)
}
