use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExecutionContext {
    pub uid: u32,
    pub gid: u32,
    pub username: String,
    pub groups: Vec<String>,
    pub is_root: bool,
    pub capabilities: Option<String>,
    pub umask: Option<String>,
    pub cwd: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SourcePermission {
    pub source: String,
    pub path: String,
    pub readable: bool,
    pub error_type: Option<String>,
    pub operation: String,
    pub required_access: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnvironmentRecord {
    pub execution_context: ExecutionContext,
    pub permissions: Permissions,
    pub devices: Vec<String>,
    pub source_chain: Vec<String>,
    pub environment_hash: String,
    pub execution_context_hash: String,
    pub source_chain_hash: String,
    #[serde(default)]
    pub device_state: Vec<DeviceState>,
    #[serde(default)]
    pub device_state_hash: String,
    /// Optional export orchestration inputs.  Kept separate from the
    /// execution/source identity so old snapshots remain readable.
    #[serde(default)]
    pub export: Option<ExportSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ExportSnapshot {
    pub chunk_map: Option<String>,
    pub owner_fs_maps: Vec<String>,
    pub base_offsets: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceState {
    pub path: String,
    pub realpath: String,
    pub kind: String,
    pub major_minor: String,
    pub size_bytes: u64,
    pub readable: bool,
    pub readonly: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Permissions {
    pub readable_sources: Vec<SourcePermission>,
    pub failed_sources: Vec<SourcePermission>,
    pub permission_errors: Vec<SourcePermission>,
}

pub fn current(devices: &[(String, PathBuf)]) -> EnvironmentRecord {
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let username = std::env::var("USER").unwrap_or_default();
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let context = ExecutionContext {
        uid, gid, username,
        groups: status.lines().find(|l| l.starts_with("Groups:")).map(|s| s.trim_start_matches("Groups:").split_whitespace().map(str::to_owned).collect()).unwrap_or_default(),
        is_root: uid == 0,
        capabilities: status.lines().find(|l| l.starts_with("CapEff:")).map(str::to_owned),
        umask: status.lines().find(|l| l.starts_with("Umask:")).map(str::to_owned),
        cwd: std::env::current_dir().unwrap_or_default().display().to_string(),
    };
    let device_state = devices.iter().map(|(_, path)| inspect_device(path)).collect::<Vec<_>>();
    let mut record = EnvironmentRecord { execution_context: context, permissions: Permissions::default(), devices: devices.iter().map(|(n,p)| format!("{}={}", n, p.display())).collect(), source_chain: devices.iter().map(|(_,p)| p.display().to_string()).collect(), environment_hash: String::new(), execution_context_hash: String::new(), source_chain_hash: String::new(), device_state, device_state_hash: String::new(), export: None };
    record.execution_context_hash = hash_json(&record.execution_context);
    record.device_state_hash = hash_json(&record.device_state);
    record.source_chain_hash = hash_json(&(&record.source_chain, &record.device_state));
    record.environment_hash = hash_json(&(&record.execution_context, &record.permissions, &record.devices, &record.source_chain, &record.device_state));
    record
}

pub fn add_export_config(record: &mut EnvironmentRecord, config: ExportSnapshot) {
    record.export = Some(config);
    record.environment_hash = hash_json(&(&record.execution_context, &record.permissions, &record.devices, &record.source_chain, &record.device_state, &record.export));
}

fn inspect_device(path: &Path) -> DeviceState {
    let path_string = path.display().to_string();
    let realpath = fs::canonicalize(path).map(|p| p.display().to_string()).unwrap_or_default();
    let metadata = fs::metadata(path).ok();
    let kind = metadata.as_ref().map(|m| if m.file_type().is_block_device() { "block" } else if m.file_type().is_file() { "file" } else { "other" }).unwrap_or("missing").to_owned();
    let major_minor = metadata.as_ref().map(|m| format!("{}:{}", libc::major(m.rdev() as _), libc::minor(m.rdev() as _))).unwrap_or_default();
    let size_bytes = metadata.as_ref().map(|m| m.size()).unwrap_or(0);
    let readable = OpenOptions::new().read(true).open(path).is_ok();
    let readonly = if major_minor.contains(':') && kind == "block" { realpath.device_readonly() } else { None };
    DeviceState { path: path_string, realpath, kind, major_minor, size_bytes, readable, readonly }
}

trait DeviceReadonly {
    fn device_readonly(&self) -> Option<bool>;
}

impl DeviceReadonly for String {
    fn device_readonly(&self) -> Option<bool> {
        let metadata = fs::metadata(self).ok()?;
        let major = libc::major(metadata.rdev() as _);
        let minor = libc::minor(metadata.rdev() as _);
        fs::read_to_string(format!("/sys/dev/block/{}:{}/ro", major, minor)).ok().map(|v| v.trim() == "1")
    }
}

pub fn preflight(record: &mut EnvironmentRecord, devices: &[(String, PathBuf)]) -> Result<()> {
    for (name, path) in devices {
        let base = SourcePermission { source: name.clone(), path: path.display().to_string(), readable: false, error_type: None, operation: "open_readonly".into(), required_access: "read".into() };
        let result = OpenOptions::new().read(true).open(path);
        match result {
            Ok(file) => {
                let metadata = file.metadata().with_context(|| format!("stat source {}", path.display()))?;
                if !metadata.file_type().is_block_device() && !metadata.file_type().is_file() { bail!("SOURCE_CONTEXT_MISMATCH: source {} is neither a block device nor a regular file", path.display()); }
                let mut ok = base.clone(); ok.readable = true; record.permissions.readable_sources.push(ok);
            }
            Err(error) => {
                let mut failed = base.clone();
                failed.error_type = Some(if error.kind() == std::io::ErrorKind::PermissionDenied { "permission_denied" } else if error.kind() == std::io::ErrorKind::NotFound { "device_missing" } else { "source_not_ready" }.into());
                if error.kind() == std::io::ErrorKind::PermissionDenied { record.permissions.permission_errors.push(failed.clone()); }
                record.permissions.failed_sources.push(failed.clone());
                record.environment_hash = hash_json(&(&record.execution_context, &record.permissions, &record.devices, &record.source_chain, &record.device_state));
                bail!("PERMISSION_CONTEXT_MISMATCH: source={} operation=open_readonly uid={} required_access=read error_type={}", path.display(), record.execution_context.uid, failed.error_type.unwrap_or_default());
            }
        }
    }
    record.environment_hash = hash_json(&(&record.execution_context, &record.permissions, &record.devices, &record.source_chain, &record.device_state));
    Ok(())
}

pub fn write(path: &Path, record: &EnvironmentRecord) -> Result<()> {
    fs::write(path, serde_json::to_vec_pretty(record)?)?;
    Ok(())
}

pub fn capture_source_snapshot(sources: &[(String, PathBuf)], output: &Path, run_preflight: bool) -> Result<EnvironmentRecord> {
    fs::create_dir_all(output)?;
    let mut record = current(sources);
    if run_preflight { preflight(&mut record, sources)?; }
    write(&output.join("environment.json"), &record)?;
    fs::write(output.join("source-snapshot.json"), serde_json::to_vec_pretty(&record)?)?;
    let manifest = serde_json::json!({
        "version": 1,
        "artifact_type": "source-snapshot",
        "path": output.join("source-snapshot.json"),
        "sha256": hash_json(&record),
        "environment_hash": record.environment_hash,
        "execution_context_hash": record.execution_context_hash,
        "source_chain_hash": record.source_chain_hash,
        "preflight": run_preflight
    });
    fs::write(output.join("source-snapshot-manifest.json"), serde_json::to_vec_pretty(&manifest)?)?;
    Ok(record)
}

pub fn capture_source_snapshot_with_export(
    sources: &[(String, PathBuf)],
    output: &Path,
    run_preflight: bool,
    config: ExportSnapshot,
) -> Result<EnvironmentRecord> {
    let mut record = capture_source_snapshot(sources, output, run_preflight)?;
    add_export_config(&mut record, config);
    write(output.join("environment.json").as_path(), &record)?;
    write(output.join("source-snapshot.json").as_path(), &record)?;
    let manifest = serde_json::json!({
        "version": 1,
        "artifact_type": "source-snapshot",
        "path": output.join("source-snapshot.json"),
        "sha256": hash_json(&record),
        "environment_hash": record.environment_hash,
        "execution_context_hash": record.execution_context_hash,
        "source_chain_hash": record.source_chain_hash,
        "preflight": run_preflight,
        "has_export_config": true
    });
    fs::write(output.join("source-snapshot-manifest.json"), serde_json::to_vec_pretty(&manifest)?)?;
    Ok(record)
}

pub fn hash_json<T: Serialize>(value: &T) -> String {
    let bytes = serde_json::to_vec(value).expect("serializable environment value");
    hex::encode(Sha256::digest(bytes))
}

pub fn validate_match(expected: &EnvironmentRecord, actual: &EnvironmentRecord) -> Result<()> {
    if expected.environment_hash != actual.environment_hash { bail!("Environment mismatch: artifact created under different execution context"); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn readable_source_preflight() { let dir=tempfile::tempdir().unwrap(); let p=dir.path().join("x"); fs::write(&p,b"x").unwrap(); let mut e=current(&[("x".into(),p.clone())]); preflight(&mut e,&[("x".into(),p)]).unwrap(); assert_eq!(e.permissions.readable_sources.len(),1); }
    #[test] fn missing_source_is_classified() { let p=PathBuf::from("/definitely/missing/source"); let mut e=current(&[("x".into(),p.clone())]); let err=preflight(&mut e,&[("x".into(),p)]).unwrap_err().to_string(); assert!(err.contains("device_missing")); }
    #[test] fn environment_mismatch_is_rejected() { let mut a=current(&[]); let b=current(&[("x".into(),PathBuf::from("/tmp/x"))]); a.environment_hash="a".into(); assert!(validate_match(&a,&b).is_err()); }
}
