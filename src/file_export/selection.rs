// SPDX-License-Identifier: GPL-3.0-or-later

use super::filesystem::normalize_map_path;
use super::options::FileExportOptions;
use super::{sql_u32, sql_u64, to_i64, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG};
use crate::file_export::types::*;
use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader};

#[derive(Debug, Clone)]
pub(crate) struct MapRoot {
    pub(crate) id: i64,
    pub(crate) owner: u64,
    pub(crate) generation: Option<u64>,
}

#[derive(Debug, Clone)]
pub(crate) struct SelectedPath {
    pub(crate) path: String,
    pub(crate) inode: u64,
    #[allow(dead_code)]
    pub(crate) synthetic: bool,
    pub(crate) size: u64,
    pub(crate) mode: u32,
    pub(crate) inode_status: String,
    /// Set only in catalog (`--selection`) mode. Carried through into the
    /// final `ExportedFile.catalog` untouched.
    pub(crate) catalog: Option<CatalogFields>,
}

pub(crate) fn select_paths(
    database: &Connection,
    root: &MapRoot,
    options: &FileExportOptions,
) -> Result<Vec<SelectedPath>> {
    if let Some(inode) = options.inode {
        let row = database
            .query_row(
                "SELECT p.path, p.synthetic, i.size, i.mode, i.status
                 FROM inodes i
                 LEFT JOIN paths p ON p.root_id=i.root_id AND p.inode=i.inode
                 WHERE i.root_id=?1 AND i.inode=?2
                 ORDER BY COALESCE(p.synthetic, 1), p.path
                 LIMIT 1",
                params![root.id, to_i64(inode, "inode")?],
                |row| {
                    Ok((
                        row.get::<_, Option<String>>(0)?,
                        row.get::<_, Option<i64>>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, String>(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((path, synthetic, size, mode, status)) = row else {
            bail!("inode {inode} was not found in the filesystem map");
        };
        let path = path.unwrap_or_else(|| format!("/.inodes/{inode}"));
        let synthetic = synthetic.unwrap_or(1) != 0;
        if synthetic && !options.include_synthetic {
            bail!(
                "inode {inode} only has a synthetic/orphan path; add --include-synthetic to export it"
            );
        }
        return Ok(vec![SelectedPath {
            path,
            inode,
            synthetic,
            size: sql_u64(size, "inode size")?,
            mode: sql_u32(mode, "inode mode")?,
            inode_status: status,
            catalog: None,
        }]);
    }

    let requested = normalize_map_path(options.path.as_deref().expect("validated selector"))?;
    let exact = query_path(database, root.id, &requested)?;
    if exact.is_empty() {
        bail!("path `{requested}` was not found in the filesystem map");
    }
    let exact_is_directory = exact.iter().any(|path| path.mode & S_IFMT == S_IFDIR);
    if exact_is_directory && !options.recursive {
        bail!("path `{requested}` is a directory; add --recursive");
    }
    let mut paths = if exact_is_directory {
        query_subtree(database, root.id, &requested)?
    } else {
        exact
    };
    if !options.include_synthetic {
        paths.retain(|path| !path.synthetic);
    }
    paths.sort_by(|left, right| left.path.cmp(&right.path).then(left.inode.cmp(&right.inode)));
    paths.dedup_by(|left, right| left.path == right.path && left.inode == right.inode);
    Ok(paths)
}

fn file_type_label(mode: u32) -> String {
    match mode & S_IFMT {
        S_IFREG => "regular".to_string(),
        S_IFDIR => "directory".to_string(),
        S_IFLNK => "symlink".to_string(),
        _ => "other".to_string(),
    }
}

fn mismatch_file(entry: &CatalogSelectionEntry, catalog: &CatalogFields, code: &str, message: String) -> ExportedFile {
    let status = match code {
        "source_missing" => ExportStatus::SourceMissing,
        "source_mismatch" => ExportStatus::SourceMismatch,
        "path_conflict" => ExportStatus::PathConflict,
        "alias_policy_first_skipped" => ExportStatus::Skipped,
        _ => ExportStatus::Failed,
    };
    ExportedFile {
        path: entry.path.clone(),
        inode: entry.inode,
        inode_status: "unknown".to_string(),
        mode: 0,
        size: entry.size.unwrap_or(0),
        output: None,
        status,
        extent_count: 0,
        readable_extents: 0,
        readable_bytes: 0,
        coverage: 0.0,
        output_sha256: None,
        btrfs_data_checksum: DataChecksumStatus::NotAvailable,
        content_hash_status: ContentHashStatus::Unavailable,
        extents: Vec::new(),
        issues: vec![ExportIssue::new(code, message)],
        catalog: Some(catalog.clone()),
    }
}

/// Catalog-mode object selection. Unlike `select_paths`, this never joins
/// through the `paths` table -- the (owner, inode) pair named by each
/// selection line is looked up directly against `inodes`, and the
/// selection's own `path` field only ever becomes the *destination*
/// (`SelectedPath.path` / eventual `ExportedFile.path`/`output`). A
/// selection entry whose owner doesn't match the single fs-map this
/// invocation opened, or whose inode/size/file_type assertion doesn't
/// match what's actually in that fs-map, is never silently read -- it is
/// turned into a `source_missing`/`source_mismatch` report entry instead
/// and excluded from `selected`.
pub(crate) fn select_from_catalog(
    database: &Connection,
    root: &MapRoot,
    selection_path: &std::path::Path,
    options: &FileExportOptions,
) -> Result<(Vec<SelectedPath>, Vec<ExportedFile>)> {
    let file = File::open(selection_path).with_context(|| {
        format!(
            "failed to open selection file {}",
            selection_path.display()
        )
    })?;
    let reader = BufReader::new(file);
    let mut selected = Vec::new();
    let mut precomputed = Vec::new();
    // (owner, inode) -> normalized export path first assigned to it --
    // used both to enforce the alias policy and, separately, to detect two
    // *different* source objects claiming the same export path.
    let mut seen_objects: BTreeMap<(u64, u64), String> = BTreeMap::new();
    let mut seen_export_paths: BTreeMap<String, (u64, u64)> = BTreeMap::new();

    for (line_no, raw_line) in reader.lines().enumerate() {
        let raw_line =
            raw_line.with_context(|| format!("reading selection line {}", line_no + 1))?;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let entry: CatalogSelectionEntry = serde_json::from_str(trimmed).with_context(|| {
            format!(
                "parsing selection line {}: `{}`",
                line_no + 1,
                trimmed
            )
        })?;

        let entry_id = entry
            .entry_id
            .clone()
            .unwrap_or_else(|| format!("selection-line-{}", line_no + 1));
        let catalog = CatalogFields {
            entry_id,
            owner: entry.owner,
            requested_owner: entry.requested_owner,
            header_owner: entry.header_owner,
            source_snapshot_owner: entry.source_snapshot_owner,
            namespace_source: entry
                .namespace_source
                .clone()
                .unwrap_or_else(|| "unknown".to_string()),
            validation_mode: entry
                .validation_mode
                .clone()
                .unwrap_or_else(|| "exact".to_string()),
            source_fs_map: entry
                .source_fs_map
                .clone()
                .unwrap_or_else(|| options.map_database.display().to_string()),
            provenance: entry.provenance.as_ref().and_then(|value| {
                if value.is_null() || (value.is_object() && value.as_object().unwrap().is_empty())
                {
                    None
                } else {
                    Some(value.to_string())
                }
            }),
            extent_fingerprint_expected: entry.extent_fingerprint.clone(),
        };

        if entry.owner != root.owner {
            precomputed.push(mismatch_file(
                &entry,
                &catalog,
                "source_mismatch",
                format!(
                    "selection entry owner {} does not match the opened map's owner {}",
                    entry.owner, root.owner
                ),
            ));
            continue;
        }

        let row = database
            .query_row(
                "SELECT size, mode, status FROM inodes WHERE root_id=?1 AND inode=?2",
                params![root.id, to_i64(entry.inode, "inode")?],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()?;
        let Some((size_raw, mode_raw, status)) = row else {
            precomputed.push(mismatch_file(
                &entry,
                &catalog,
                "source_missing",
                format!(
                    "inode {} not found in the opened map (owner {})",
                    entry.inode, root.owner
                ),
            ));
            continue;
        };
        let size = sql_u64(size_raw, "inode size")?;
        let mode = sql_u32(mode_raw, "inode mode")?;

        if let Some(expected_size) = entry.size {
            if expected_size != size {
                precomputed.push(mismatch_file(
                    &entry,
                    &catalog,
                    "source_mismatch",
                    format!(
                        "selection asserted size {expected_size} but source inode {} has size {size}",
                        entry.inode
                    ),
                ));
                continue;
            }
        }
        if let Some(expected_type) = &entry.file_type {
            let actual_type = file_type_label(mode);
            if expected_type != &actual_type {
                precomputed.push(mismatch_file(
                    &entry,
                    &catalog,
                    "source_mismatch",
                    format!(
                        "selection asserted file_type `{expected_type}` but source inode {} is `{actual_type}`",
                        entry.inode
                    ),
                ));
                continue;
            }
        }

        let object_key = (entry.owner, entry.inode);
        if options.alias_policy == "first" && seen_objects.contains_key(&object_key) {
            precomputed.push(mismatch_file(
                &entry,
                &catalog,
                "alias_policy_first_skipped",
                format!(
                    "source object owner={}/inode={} already exported via an earlier selection line; --alias-policy=first keeps only the first",
                    entry.owner, entry.inode
                ),
            ));
            continue;
        }

        let export_path = match normalize_map_path(&entry.path) {
            Ok(path) => path,
            Err(error) => {
                precomputed.push(mismatch_file(
                    &entry,
                    &catalog,
                    "invalid_export_path",
                    format!("{error:#}"),
                ));
                continue;
            }
        };
        if let Some(existing_key) = seen_export_paths.get(&export_path) {
            if *existing_key != object_key {
                precomputed.push(mismatch_file(
                    &entry,
                    &catalog,
                    "path_conflict",
                    format!(
                        "export path `{export_path}` is already claimed by a different source object"
                    ),
                ));
                continue;
            }
        }
        seen_export_paths.insert(export_path.clone(), object_key);
        seen_objects.insert(object_key, export_path.clone());

        let synthetic = catalog.namespace_source == "synthetic";
        selected.push(SelectedPath {
            path: export_path,
            inode: entry.inode,
            synthetic,
            size,
            mode,
            inode_status: status,
            catalog: Some(catalog),
        });
    }

    Ok((selected, precomputed))
}

pub(crate) fn ensure_unique_selected_paths(paths: &[SelectedPath]) -> Result<()> {
    let mut by_path = BTreeMap::<&str, u64>::new();
    for entry in paths {
        match by_path.insert(&entry.path, entry.inode) {
            Some(existing) if existing != entry.inode => {
                bail!(
                    "map path `{}` resolves to conflicting inodes {} and {}; refusing to overwrite one version with another",
                    entry.path,
                    existing,
                    entry.inode
                );
            }
            _ => {}
        }
    }
    Ok(())
}

fn query_path(database: &Connection, root_id: i64, path: &str) -> Result<Vec<SelectedPath>> {
    query_paths_with_sql(
        database,
        "SELECT p.path, p.inode, p.synthetic, i.size, i.mode, i.status
         FROM paths p JOIN inodes i ON i.root_id=p.root_id AND i.inode=p.inode
         WHERE p.root_id=?1 AND p.path=?2",
        params![root_id, path],
    )
}

fn query_subtree(database: &Connection, root_id: i64, path: &str) -> Result<Vec<SelectedPath>> {
    if path == "/" {
        return query_paths_with_sql(
            database,
            "SELECT p.path, p.inode, p.synthetic, i.size, i.mode, i.status
             FROM paths p JOIN inodes i ON i.root_id=p.root_id AND i.inode=p.inode
             WHERE p.root_id=?1 AND NOT (p.path='/..' AND p.inode=(SELECT inode FROM paths WHERE root_id=?1 AND path='/'))",
            params![root_id],
        );
    }
    let prefix = format!("{path}/");
    let prefix_chars = i64::try_from(prefix.chars().count())?;
    query_paths_with_sql(
        database,
        "SELECT p.path, p.inode, p.synthetic, i.size, i.mode, i.status
         FROM paths p JOIN inodes i ON i.root_id=p.root_id AND i.inode=p.inode
         WHERE p.root_id=?1 AND (p.path=?2 OR substr(p.path,1,?3)=?4)",
        params![root_id, path, prefix_chars, prefix],
    )
}

fn query_paths_with_sql<P: rusqlite::Params>(
    database: &Connection,
    sql: &str,
    parameters: P,
) -> Result<Vec<SelectedPath>> {
    let mut statement = database.prepare(sql)?;
    let rows = statement
        .query_map(parameters, |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, String>(5)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    rows.into_iter()
        .map(|(path, inode, synthetic, size, mode, status)| {
            Ok(SelectedPath {
                path,
                inode: sql_u64(inode, "path inode")?,
                synthetic: synthetic != 0,
                size: sql_u64(size, "inode size")?,
                mode: sql_u32(mode, "inode mode")?,
                inode_status: status,
                catalog: None,
            })
        })
        .collect()
}
