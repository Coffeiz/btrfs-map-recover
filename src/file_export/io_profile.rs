// SPDX-License-Identifier: GPL-3.0-or-later

//! Best-effort I/O profile detection for the export scheduler.
//!
//! Everything here is read-only (sysfs lookups) and produces nothing more
//! than a scheduling *hint* -- it never touches fs-map, chunk-map, or any
//! data-validation logic, and a wrong guess only costs some throughput, never
//! correctness. Detection walks the stacked block-device chain
//! (loop -> dm -> md -> physical) via `/sys/class/block/<name>/slaves/`,
//! which the kernel populates for every layered block device, and reads
//! `/sys/block/<name>/queue/rotational` on each physical leaf.
//!
//! The sysfs root is an explicit parameter everywhere so tests can point at a
//! synthetic directory tree instead of the real `/sys`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeviceKind {
    /// `rotational == 0` on every resolved physical leaf.
    Ssd,
    /// `rotational == 1` on at least one resolved physical leaf.
    Hdd,
    /// Could not resolve the device chain or read `rotational`.
    Unknown,
}

#[derive(Debug, Clone)]
pub struct DeviceProfile {
    pub requested_path: PathBuf,
    /// Physical leaf block device names this path ultimately resolves to
    /// (e.g. `["sdb"]`, or `["sda", "sdb"]` for a device stacked over an
    /// array with multiple members). Empty if resolution failed.
    pub physical_leaves: Vec<String>,
    pub kind: DeviceKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoStrategy {
    Sequential,
    Parallel,
}

impl IoStrategy {
    /// Worker-count hint for this strategy. Sequential is always 1 -- a
    /// single physical head gains nothing from concurrent readers and can
    /// lose throughput to seek contention. Parallel starts conservative;
    /// nothing in this module changes it at runtime.
    pub fn worker_count(self) -> usize {
        match self {
            IoStrategy::Sequential => 1,
            IoStrategy::Parallel => 4,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            IoStrategy::Sequential => "sequential",
            IoStrategy::Parallel => "parallel",
        }
    }
}

/// Extract the last path component as a device name, e.g. `/dev/loop0` -> `loop0`.
fn device_name(path: &Path) -> Option<String> {
    path.file_name()
        .and_then(|name| name.to_str())
        .map(str::to_owned)
}

/// One step of the stacked-device walk: read `/sys/class/block/<name>/slaves/`
/// and return the names of its direct children (immediate underlying
/// devices), or an empty vec if `name` has no slaves (i.e. it is already a
/// physical leaf, or sysfs has no record of it).
fn direct_slaves(sysfs_root: &Path, name: &str) -> Vec<String> {
    let slaves_dir = sysfs_root
        .join("class")
        .join("block")
        .join(name)
        .join("slaves");
    let Ok(entries) = fs::read_dir(&slaves_dir) else {
        return Vec::new();
    };
    entries
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect()
}

/// Recursively resolve `name` down to the set of physical leaf device names
/// it ultimately depends on (devices with no further slaves). Guards against
/// cycles defensively, though real block-device stacks are acyclic.
fn resolve_physical_leaves(sysfs_root: &Path, name: &str, seen: &mut BTreeSet<String>) -> Vec<String> {
    if !seen.insert(name.to_owned()) {
        return Vec::new();
    }
    let slaves = direct_slaves(sysfs_root, name);
    if slaves.is_empty() {
        return vec![name.to_owned()];
    }
    let mut leaves = Vec::new();
    for slave in slaves {
        leaves.extend(resolve_physical_leaves(sysfs_root, &slave, seen));
    }
    leaves
}

/// Strip a trailing partition number from a whole-disk-relative device name
/// so `/sys/block/<name>/queue` can be found (e.g. `sda1` -> `sda`,
/// `nvme0n1p3` -> `nvme0n1`). Best-effort; devices already denoting a whole
/// disk are returned unchanged.
fn whole_disk_name(name: &str) -> String {
    if let Some(stripped) = name.strip_prefix("nvme") {
        if let Some(p_index) = stripped.rfind('p') {
            if stripped[p_index + 1..].chars().all(|c| c.is_ascii_digit())
                && !stripped[p_index + 1..].is_empty()
            {
                return format!("nvme{}", &stripped[..p_index]);
            }
        }
        return name.to_owned();
    }
    let trimmed = name.trim_end_matches(|c: char| c.is_ascii_digit());
    if trimmed.is_empty() {
        name.to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn read_rotational(sysfs_root: &Path, physical_leaf: &str) -> Option<bool> {
    let whole = whole_disk_name(physical_leaf);
    let path = sysfs_root
        .join("block")
        .join(&whole)
        .join("queue")
        .join("rotational");
    let contents = fs::read_to_string(path).ok()?;
    match contents.trim() {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

/// Detect the device profile for `path` (typically one of the `--device`
/// source paths) by walking the stacked block-device chain rooted at
/// `sysfs_root` (pass `Path::new("/sys")` for the real system).
pub fn detect_device_profile(sysfs_root: &Path, path: &Path) -> DeviceProfile {
    let Some(name) = device_name(path) else {
        return DeviceProfile {
            requested_path: path.to_path_buf(),
            physical_leaves: Vec::new(),
            kind: DeviceKind::Unknown,
        };
    };

    let mut seen = BTreeSet::new();
    let mut leaves = resolve_physical_leaves(sysfs_root, &name, &mut seen);
    leaves.sort();
    leaves.dedup();

    if leaves.is_empty() {
        return DeviceProfile {
            requested_path: path.to_path_buf(),
            physical_leaves: Vec::new(),
            kind: DeviceKind::Unknown,
        };
    }

    let rotational_flags: Vec<Option<bool>> = leaves
        .iter()
        .map(|leaf| read_rotational(sysfs_root, leaf))
        .collect();

    let kind = if rotational_flags.iter().any(|flag| flag.is_none()) {
        DeviceKind::Unknown
    } else if rotational_flags.iter().any(|flag| *flag == Some(true)) {
        // Any spinning member dominates: a stripe/mirror is only as
        // seek-friendly as its slowest, most seek-sensitive member.
        DeviceKind::Hdd
    } else {
        DeviceKind::Ssd
    };

    DeviceProfile {
        requested_path: path.to_path_buf(),
        physical_leaves: leaves,
        kind,
    }
}

/// User-facing override for `--io-mode`. `Auto` defers to
/// `choose_strategy`'s detection-based decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoModeOverride {
    Auto,
    Sequential,
    Parallel,
}

/// Decide the export strategy from detected profiles plus an optional
/// explicit `--io-mode` override. Any `Hdd` or `Unknown` profile in the set
/// forces `Sequential` -- concurrent random reads against a single physical
/// head/spindle can *reduce* throughput, and an unresolved device is treated
/// the same as a spinning disk out of caution rather than assumed fast.
pub fn choose_strategy(profiles: &[DeviceProfile], override_mode: IoModeOverride) -> IoStrategy {
    match override_mode {
        IoModeOverride::Sequential => return IoStrategy::Sequential,
        IoModeOverride::Parallel => return IoStrategy::Parallel,
        IoModeOverride::Auto => {}
    }
    let all_ssd = !profiles.is_empty()
        && profiles
            .iter()
            .all(|profile| profile.kind == DeviceKind::Ssd);
    if all_ssd {
        IoStrategy::Parallel
    } else {
        IoStrategy::Sequential
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use tempfile::tempdir;

    fn write_rotational(sysfs_root: &Path, disk: &str, rotational: bool) {
        let dir = sysfs_root.join("block").join(disk).join("queue");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("rotational"), if rotational { "1" } else { "0" }).unwrap();
    }

    fn link_slave(sysfs_root: &Path, parent: &str, slave: &str) {
        let dir = sysfs_root.join("class").join("block").join(parent).join("slaves");
        fs::create_dir_all(&dir).unwrap();
        // A regular empty file stands in for the symlink; direct_slaves only
        // reads directory entry names, not link targets.
        fs::write(dir.join(slave), b"").unwrap();
    }

    #[test]
    fn resolves_loop_over_single_hdd() {
        let root = tempdir().unwrap();
        link_slave(root.path(), "loop0", "sdb");
        write_rotational(root.path(), "sdb", true);

        let profile = detect_device_profile(root.path(), &PathBuf::from("/dev/loop0"));
        assert_eq!(profile.physical_leaves, vec!["sdb".to_owned()]);
        assert_eq!(profile.kind, DeviceKind::Hdd);
    }

    #[test]
    fn resolves_loop_over_single_ssd() {
        let root = tempdir().unwrap();
        link_slave(root.path(), "loop2", "nvme0n1p1");
        write_rotational(root.path(), "nvme0n1", false);

        let profile = detect_device_profile(root.path(), &PathBuf::from("/dev/loop2"));
        assert_eq!(profile.kind, DeviceKind::Ssd);
    }

    #[test]
    fn resolves_multi_level_stack_dm_over_md_over_two_disks() {
        let root = tempdir().unwrap();
        link_slave(root.path(), "dm-2", "md0");
        link_slave(root.path(), "md0", "sda1");
        link_slave(root.path(), "md0", "sdb1");
        write_rotational(root.path(), "sda", true);
        write_rotational(root.path(), "sdb", true);

        let profile = detect_device_profile(root.path(), &PathBuf::from("/dev/dm-2"));
        assert_eq!(profile.physical_leaves, vec!["sda1".to_owned(), "sdb1".to_owned()]);
        assert_eq!(profile.kind, DeviceKind::Hdd);
    }

    #[test]
    fn one_spinning_member_makes_the_whole_array_hdd() {
        let root = tempdir().unwrap();
        link_slave(root.path(), "md0", "nvme0n1p1");
        link_slave(root.path(), "md0", "sdb1");
        write_rotational(root.path(), "nvme0n1", false);
        write_rotational(root.path(), "sdb", true);

        let profile = detect_device_profile(root.path(), &PathBuf::from("/dev/md0"));
        assert_eq!(profile.kind, DeviceKind::Hdd);
    }

    #[test]
    fn unresolvable_device_is_unknown_not_assumed_fast() {
        let root = tempdir().unwrap();
        let profile = detect_device_profile(root.path(), &PathBuf::from("/dev/does-not-exist"));
        assert_eq!(profile.kind, DeviceKind::Unknown);
    }

    #[test]
    fn strategy_defaults_to_sequential_when_any_profile_is_hdd_or_unknown() {
        let hdd = DeviceProfile {
            requested_path: PathBuf::from("/dev/sdb"),
            physical_leaves: vec!["sdb".to_owned()],
            kind: DeviceKind::Hdd,
        };
        let ssd = DeviceProfile {
            requested_path: PathBuf::from("/dev/nvme0n1"),
            physical_leaves: vec!["nvme0n1".to_owned()],
            kind: DeviceKind::Ssd,
        };
        assert_eq!(
            choose_strategy(&[hdd.clone()], IoModeOverride::Auto),
            IoStrategy::Sequential
        );
        assert_eq!(
            choose_strategy(&[ssd.clone(), hdd], IoModeOverride::Auto),
            IoStrategy::Sequential
        );
        assert_eq!(
            choose_strategy(&[ssd], IoModeOverride::Auto),
            IoStrategy::Parallel
        );
    }

    #[test]
    fn explicit_override_always_wins() {
        let ssd = DeviceProfile {
            requested_path: PathBuf::from("/dev/nvme0n1"),
            physical_leaves: vec!["nvme0n1".to_owned()],
            kind: DeviceKind::Ssd,
        };
        assert_eq!(
            choose_strategy(&[ssd.clone()], IoModeOverride::Sequential),
            IoStrategy::Sequential
        );
        assert_eq!(
            choose_strategy(&[], IoModeOverride::Parallel),
            IoStrategy::Parallel
        );
    }
}
