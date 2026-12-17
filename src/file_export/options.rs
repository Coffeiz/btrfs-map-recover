// SPDX-License-Identifier: GPL-3.0-or-later

use super::selection::MapRoot;
use super::sql_u64;
use crate::file_export::source::DataSourceSpec;
use crate::file_export::types::ContentHashPolicy;
use anyhow::{bail, Context, Result};
use rusqlite::Connection;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct FileExportOptions {
    pub map_database: PathBuf,
    pub chunk_map: PathBuf,
    pub output_root: PathBuf,
    pub report_output: PathBuf,
    pub path: Option<String>,
    pub inode: Option<u64>,
    pub selection: Option<PathBuf>,
    pub alias_policy: String,
    pub recursive: bool,
    pub include_synthetic: bool,
    pub allow_partial: bool,
    pub verify_copies: bool,
    pub no_hash: bool,
    pub dry_run: bool,
    pub strict: bool,
    pub force: bool,
    pub progress: bool,
    pub max_files: Option<usize>,
    pub max_extent_bytes: u64,
    pub sources: HashMap<u64, Vec<DataSourceSpec>>,
    pub nodesize: usize,
    /// Overrides a failed/unavailable base-offset guard (see
    /// `offset_probe`) instead of refusing to run. Always leaves the
    /// affected source's `offset_verified: false` in the report -- never a
    /// silent pass.
    pub force_base_offset: bool,
    /// Optional path to write a low-invasion phase-timing breakdown
    /// (pread/checksum/decompress/candidate_attempts/buffer_copy/
    /// allocation/fallback) as JSON. Purely observational -- never
    /// touches `FileExportReport`/`ExportStats`.
    pub phase_timing_report: Option<PathBuf>,
    /// Governs whether `DataCandidateAttempt.content_sha256` gets
    /// computed for a successful candidate read. Defaults to `Copies`
    /// (as of Phase 3A's default-policy change) -- see `ContentHashPolicy`
    /// doc comment for the benchmark evidence behind that default.
    pub content_hash_policy: ContentHashPolicy,
}

pub(crate) fn validate_options(options: &FileExportOptions) -> Result<()> {
    let selector_count = [
        options.path.is_some(),
        options.inode.is_some(),
        options.selection.is_some(),
    ]
    .into_iter()
    .filter(|set| *set)
    .count();
    if selector_count != 1 {
        bail!("choose exactly one selector: --path, --inode, or --selection");
    }
    if !matches!(options.alias_policy.as_str(), "first" | "duplicate" | "hardlink") {
        bail!(
            "--alias-policy `{}` must be first, duplicate or hardlink",
            options.alias_policy
        );
    }
    if options.max_extent_bytes == 0 {
        bail!("--max-extent-bytes must be greater than zero");
    }
    if options.content_hash_policy == ContentHashPolicy::None && options.verify_copies {
        bail!(
            "--content-hash-policy=none cannot be combined with --verify-copies: without a \
             content fingerprint, a real multi-copy mismatch could never be detected, which \
             would make --verify-copies silently useless -- use --content-hash-policy=copies \
             (or the default full) instead"
        );
    }
    if !options.map_database.exists() {
        bail!(
            "filesystem map does not exist: {}",
            options.map_database.display()
        );
    }
    if !options.chunk_map.exists() {
        bail!("chunk map does not exist: {}", options.chunk_map.display());
    }
    let output_absolute = absolute_path(&options.output_root)?;
    let map_absolute = absolute_path(&options.map_database)?;
    let chunk_absolute = absolute_path(&options.chunk_map)?;
    if output_absolute == map_absolute || output_absolute == chunk_absolute {
        bail!("output root must not be the map database or chunk-map file");
    }
    let report_absolute = absolute_path(&options.report_output)?;
    if report_absolute == map_absolute || report_absolute == chunk_absolute {
        bail!("report output must not overwrite an input file");
    }
    for sources in options.sources.values() {
        for source in sources {
            let source_absolute = absolute_path(&source.path)?;
            if output_absolute == source_absolute || report_absolute == source_absolute {
                bail!(
                    "refusing to use source device/image {} as output",
                    source.path.display()
                );
            }
        }
    }
    Ok(())
}

pub(crate) fn load_root(database: &Connection) -> Result<MapRoot> {
    let mut statement = database.prepare(
        "SELECT id, owner, root_generation FROM roots ORDER BY id LIMIT 2",
    )?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Option<i64>>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if rows.len() != 1 {
        bail!(
            "file-export requires a map database containing exactly one root, found {}",
            rows.len()
        );
    }
    let (id, owner, generation) = rows[0];
    Ok(MapRoot {
        id,
        owner: sql_u64(owner, "root owner")?,
        generation: generation
            .map(|value| sql_u64(value, "root generation"))
            .transpose()?,
    })
}

pub(crate) fn absolute_path(path: &Path) -> Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    if absolute.exists() {
        return absolute
            .canonicalize()
            .with_context(|| format!("failed to resolve {}", absolute.display()));
    }

    let mut ancestor = absolute.as_path();
    let mut missing = Vec::new();
    while !ancestor.exists() {
        let name = ancestor
            .file_name()
            .with_context(|| format!("cannot resolve destination {}", absolute.display()))?;
        missing.push(name.to_os_string());
        ancestor = ancestor
            .parent()
            .with_context(|| format!("cannot resolve destination {}", absolute.display()))?;
    }
    let mut resolved = ancestor
        .canonicalize()
        .with_context(|| format!("failed to resolve ancestor {}", ancestor.display()))?;
    for component in missing.iter().rev() {
        resolved.push(component);
    }
    Ok(resolved)
}
