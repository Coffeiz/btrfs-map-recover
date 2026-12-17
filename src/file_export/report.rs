// SPDX-License-Identifier: GPL-3.0-or-later

use super::filesystem::reject_special_output;
use crate::file_export::types::FileExportReport;
use anyhow::{bail, Context, Result};
use std::fs::{create_dir_all, remove_file, rename, OpenOptions};
use std::io::Write;
use std::path::Path;

pub(crate) fn write_report(path: &Path, report: &FileExportReport, force: bool) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            create_dir_all(parent)
                .with_context(|| format!("failed to create report directory {}", parent.display()))?;
        }
    }
    if path.exists() {
        reject_special_output(path)?;
        if !force {
            bail!("report already exists: {}", path.display());
        }
    }
    let temporary = path.with_extension(format!(
        "{}.tmp",
        path.extension()
            .and_then(|extension| extension.to_str())
            .unwrap_or("json")
    ));
    if temporary.exists() {
        remove_file(&temporary)
            .with_context(|| format!("failed to remove stale report {}", temporary.display()))?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .with_context(|| format!("failed to create report {}", temporary.display()))?;
    serde_json::to_writer_pretty(&mut file, report)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    drop(file);
    rename(&temporary, path).with_context(|| {
        format!(
            "failed to move report {} to {}",
            temporary.display(),
            path.display()
        )
    })?;
    Ok(())
}
