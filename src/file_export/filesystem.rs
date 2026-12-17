// SPDX-License-Identifier: GPL-3.0-or-later

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::fs::{create_dir, create_dir_all, read_dir, remove_file, rename, File, OpenOptions};
use std::io::{BufReader, Read};
use std::os::unix::fs::{FileExt, FileTypeExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

/// A staged output file. Deliberately holds no open `File` handle across its
/// lifetime -- callers reopen `path` on demand for each write and again to
/// finish (sync/chmod) -- so preparing thousands of files up front (before
/// any of them are actually read) never holds one fd per file simultaneously.
pub(crate) struct TemporaryOutput {
    pub(crate) path: PathBuf,
}

/// Remove temporary outputs left by an interrupted export.
///
/// Temporary names contain the creating process id.  We only remove a file
/// when that pid is no longer present in `/proc`; this keeps a concurrent
/// export's live staging files intact.  This is intentionally run at the
/// beginning of a new real export rather than trying to make signal handlers
/// own filesystem cleanup.
pub(crate) fn cleanup_stale_temporary_outputs(root: &Path) -> Result<u64> {
    if !root.exists() {
        return Ok(0);
    }
    let mut removed = 0_u64;
    cleanup_stale_in_dir(root, &mut removed)?;
    Ok(removed)
}

fn cleanup_stale_in_dir(dir: &Path, removed: &mut u64) -> Result<()> {
    for entry in read_dir(dir)
        .with_context(|| format!("failed to scan output directory {}", dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        let metadata = entry.path().symlink_metadata()?;
        if metadata.is_dir() {
            cleanup_stale_in_dir(&path, removed)?;
            continue;
        }
        if !metadata.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|value| value.to_str()) else {
            continue;
        };
        let Some(pid) = temporary_owner_pid(name) else {
            continue;
        };
        if !Path::new("/proc").join(pid.to_string()).exists() {
            remove_file(&path).with_context(|| {
                format!("failed to remove stale temporary output {}", path.display())
            })?;
            *removed += 1;
        }
    }
    Ok(())
}

fn temporary_owner_pid(name: &str) -> Option<u32> {
    let marker = ".btrfs-map-recover.";
    let suffix = ".tmp";
    let rest = name.strip_prefix('.')?.strip_suffix(suffix)?;
    let marker_pos = rest.find(marker)?;
    let after = &rest[marker_pos + marker.len()..];
    let pid = after.split('.').next()?;
    pid.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::temporary_owner_pid;

    #[test]
    fn parses_export_pid_from_temporary_name() {
        assert_eq!(
            temporary_owner_pid(".file.btrfs-map-recover.29962.0.tmp"),
            Some(29_962)
        );
    }

    #[test]
    fn ignores_unrelated_temporary_names() {
        assert_eq!(temporary_owner_pid("file.tmp"), None);
        assert_eq!(
            temporary_owner_pid(".file.btrfs-map-recover.bad.0.tmp"),
            None
        );
    }
}

impl Drop for TemporaryOutput {
    fn drop(&mut self) {
        let _ = remove_file(&self.path);
    }
}

pub(crate) fn ensure_output_directory(root: &Path, relative: &Path) -> Result<()> {
    if !root.exists() {
        create_dir_all(root)
            .with_context(|| format!("failed to create output root {}", root.display()))?;
    }
    let root_metadata = root
        .symlink_metadata()
        .with_context(|| format!("failed to inspect output root {}", root.display()))?;
    if root_metadata.file_type().is_symlink() || !root_metadata.is_dir() {
        bail!(
            "output root must be a real directory, not a symlink or file: {}",
            root.display()
        );
    }

    let mut current = root.to_path_buf();
    for component in relative.components() {
        let Component::Normal(name) = component else {
            bail!(
                "unsafe output directory component in {}",
                relative.display()
            );
        };
        current.push(name);
        match current.symlink_metadata() {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    bail!(
                        "refusing to traverse non-directory or symlink output component {}",
                        current.display()
                    );
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                create_dir(&current).with_context(|| {
                    format!("failed to create output directory {}", current.display())
                })?;
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("failed to inspect output directory {}", current.display())
                });
            }
        }
    }
    Ok(())
}

pub(crate) fn create_temporary_output(
    final_output: &Path,
    size: u64,
    force: bool,
) -> Result<TemporaryOutput> {
    if final_output.exists() && !force {
        bail!(
            "output file already exists: {} (use --force to replace)",
            final_output.display()
        );
    }
    if final_output.exists() {
        reject_special_output(final_output)?;
    }
    let name = final_output
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("recovered-file");
    for sequence in 0_u32..10_000 {
        let temporary = final_output.with_file_name(format!(
            ".{name}.btrfs-map-recover.{}.{}.tmp",
            std::process::id(),
            sequence
        ));
        match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&temporary)
        {
            Ok(file) => {
                file.set_len(size).with_context(|| {
                    format!("failed to size temporary output {}", temporary.display())
                })?;
                // Deliberately close the handle rather than keeping it open:
                // preparing every selected file happens up front, before any
                // reads run, so holding one fd per file here would scale
                // with the whole batch size (thousands of files) instead of
                // with how many are actually being written to at once.
                // Writes and finalization reopen the path on demand instead.
                drop(file);
                return Ok(TemporaryOutput { path: temporary });
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("failed to create temporary output {}", temporary.display())
                })
            }
        }
    }
    bail!("could not allocate a unique temporary output name")
}

pub(crate) fn prepare_final_output(path: &Path, force: bool) -> Result<()> {
    if path.exists() {
        reject_special_output(path)?;
        if !force {
            bail!("output file already exists: {}", path.display());
        }
        if path.is_dir() {
            bail!("refusing to replace directory {}", path.display());
        }
    }
    Ok(())
}

pub(crate) fn reject_special_output(path: &Path) -> Result<()> {
    let metadata = path
        .symlink_metadata()
        .with_context(|| format!("failed to inspect output {}", path.display()))?;
    let file_type = metadata.file_type();
    if file_type.is_block_device()
        || file_type.is_char_device()
        || file_type.is_fifo()
        || file_type.is_socket()
    {
        bail!("refusing to overwrite special file {}", path.display());
    }
    Ok(())
}

pub(crate) fn partial_output_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("recovered-file");
    path.with_file_name(format!("{name}.partial"))
}

pub(crate) fn safe_relative_path(path: &str) -> Result<PathBuf> {
    let normalized = normalize_map_path(path)?;
    if normalized == "/" {
        return Ok(PathBuf::new());
    }
    let candidate = Path::new(normalized.trim_start_matches('/'));
    let mut output = PathBuf::new();
    for component in candidate.components() {
        match component {
            Component::Normal(value) => output.push(value),
            _ => bail!("unsafe map path component in `{path}`"),
        }
    }
    Ok(output)
}

pub(crate) fn normalize_map_path(path: &str) -> Result<String> {
    if path.is_empty() {
        bail!("map path must not be empty");
    }
    if path.as_bytes().contains(&0) {
        bail!("map path contains a NUL byte");
    }
    let mut output = String::from("/");
    let mut first = true;
    for component in path.split('/') {
        if component.is_empty() {
            continue;
        }
        if component == "." || component == ".." {
            bail!("unsafe map path component `{component}`");
        }
        if !first {
            output.push('/');
        }
        output.push_str(component);
        first = false;
    }
    Ok(output)
}

pub(crate) fn write_all_at(file: &File, buffer: &[u8], offset: u64) -> std::io::Result<()> {
    let mut completed = 0_usize;
    while completed < buffer.len() {
        let written = file.write_at(&buffer[completed..], offset + completed as u64)?;
        if written == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "output accepted zero bytes before the extent was complete",
            ));
        }
        completed += written;
    }
    Ok(())
}

pub(crate) fn hash_file(path: &Path) -> Result<String> {
    let file = File::open(path)
        .with_context(|| format!("failed to open output for hashing {}", path.display()))?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 1024 * 1024];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// Reopens `path`, syncs it, and sets its final permission bits -- the
/// finishing touch applied to a temporary output immediately before it is
/// renamed into place.
pub(crate) fn finish_temporary_output(path: &Path, mode: u32) -> Result<()> {
    let finishing_handle = File::options()
        .write(true)
        .open(path)
        .with_context(|| format!("failed to reopen temporary output {}", path.display()))?;
    finishing_handle
        .sync_all()
        .with_context(|| format!("failed to sync temporary output {}", path.display()))?;
    finishing_handle
        .set_permissions(std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("failed to set permissions on {}", path.display()))?;
    Ok(())
}

pub(crate) fn rename_into_place(from: &Path, to: &Path) -> Result<()> {
    rename(from, to)
        .with_context(|| format!("failed to move {} to {}", from.display(), to.display()))
}
