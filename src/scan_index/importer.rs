// SPDX-License-Identifier: GPL-3.0-or-later

use crate::db::Database;
use crate::model::{
    FileImportSummary, ImportIssue, ImportSummary, ScanRecord,
};
use crate::scan_index::parser::parse_scan_line;
use anyhow::{bail, Context, Result};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

const MAX_RECORDED_ISSUES: usize = 100;

#[derive(Debug, Clone)]
pub struct ImportOptions {
    pub strict: bool,
    pub batch_size: usize,
    pub quiet_errors: bool,
}

pub fn import_logs(
    database_path: &Path,
    log_paths: &[PathBuf],
    options: &ImportOptions,
) -> Result<ImportSummary> {
    if options.batch_size == 0 {
        bail!("batch size must be greater than zero");
    }

    let mut database = Database::open_for_import(database_path)?;
    let mut summary = ImportSummary::default();

    for log_path in log_paths {
        let file_summary = import_one_file(
            &mut database,
            log_path,
            options,
            &mut summary.issues,
        )?;
        summary.lines_read += file_summary.lines_read;
        summary.inserted += file_summary.inserted;
        summary.duplicates += file_summary.duplicates;
        summary.failed += file_summary.failed;
        summary.blank += file_summary.blank;
        summary.files.push(file_summary);
    }

    Ok(summary)
}

fn import_one_file(
    database: &mut Database,
    log_path: &Path,
    options: &ImportOptions,
    issues: &mut Vec<ImportIssue>,
) -> Result<FileImportSummary> {
    let file = File::open(log_path)
        .with_context(|| format!("failed to open scan log {}", log_path.display()))?;
    let mut reader = BufReader::new(file);
    let mut file_summary = FileImportSummary {
        path: log_path.display().to_string(),
        ..FileImportSummary::default()
    };
    let mut batch = Vec::<ScanRecord>::with_capacity(options.batch_size);
    let mut line_buffer = String::new();
    let mut line_number = 0_u64;

    loop {
        line_buffer.clear();
        let bytes_read = reader
            .read_line(&mut line_buffer)
            .with_context(|| format!("failed reading {}", log_path.display()))?;
        if bytes_read == 0 {
            break;
        }

        line_number += 1;
        file_summary.lines_read += 1;
        let line = line_buffer.trim_end_matches(&['\r', '\n'][..]);
        if line.trim().is_empty() {
            file_summary.blank += 1;
            continue;
        }

        match parse_scan_line(line, log_path, line_number) {
            Ok(record) => {
                batch.push(record);
                if batch.len() >= options.batch_size {
                    flush_batch(database, &mut batch, &mut file_summary, issues, options)?;
                }
            }
            Err(error) => {
                file_summary.failed += 1;
                let issue = ImportIssue {
                    file: log_path.display().to_string(),
                    line: line_number,
                    reason: error.to_string(),
                    preview: preview(line),
                };

                if !options.quiet_errors {
                    eprintln!(
                        "{}:{}: {} [{}]",
                        issue.file, issue.line, issue.reason, issue.preview
                    );
                }
                if issues.len() < MAX_RECORDED_ISSUES {
                    issues.push(issue.clone());
                }
                if options.strict {
                    bail!(
                        "strict import stopped at {}:{}: {}",
                        issue.file,
                        issue.line,
                        issue.reason
                    );
                }
            }
        }
    }

    flush_batch(database, &mut batch, &mut file_summary, issues, options)?;
    Ok(file_summary)
}

fn flush_batch(
    database: &mut Database,
    batch: &mut Vec<ScanRecord>,
    summary: &mut FileImportSummary,
    issues: &mut Vec<ImportIssue>,
    options: &ImportOptions,
) -> Result<()> {
    if batch.is_empty() {
        return Ok(());
    }
    let result = database.insert_batch(batch)?;
    summary.inserted += result.inserted;
    summary.duplicates += result.duplicates;
    summary.failed += result.rejected;
    for rejection in &result.rejections {
        let issue = ImportIssue {
            file: rejection.source_file.clone(),
            line: rejection.source_line,
            reason: rejection.reason.clone(),
            preview: "(value out of SQLite INTEGER range -- see reason)".to_owned(),
        };
        if !options.quiet_errors {
            eprintln!("{}:{}: {}", issue.file, issue.line, issue.reason);
        }
        if issues.len() < MAX_RECORDED_ISSUES {
            issues.push(issue.clone());
        }
        if options.strict {
            bail!("strict import stopped at {}:{}: {}", issue.file, issue.line, issue.reason);
        }
    }
    batch.clear();
    Ok(())
}

fn preview(line: &str) -> String {
    const LIMIT: usize = 160;
    let mut chars = line.chars();
    let value: String = chars.by_ref().take(LIMIT).collect();
    if chars.next().is_some() {
        format!("{value}…")
    } else {
        value
    }
}
