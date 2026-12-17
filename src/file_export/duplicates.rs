// SPDX-License-Identifier: GPL-3.0-or-later
use super::filesystem::hash_file;
use anyhow::{ensure, Context, Result};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

#[derive(Serialize)]
pub struct Group {
    size: u64,
    sha256: String,
    paths: Vec<PathBuf>,
    distinct_inodes: usize,
}
#[derive(Default, Serialize)]
pub struct Report {
    regular_paths: usize,
    skipped_special: usize,
    hashed_files: usize,
    redundant_logical_bytes: u128,
    groups: Vec<Group>,
}

pub fn audit(root: &Path) -> Result<Report> {
    ensure!(
        root.symlink_metadata()?.is_dir(),
        "expected a directory, not a symlink"
    );
    let mut result = Report::default();
    let mut sizes = BTreeMap::<u64, Vec<PathBuf>>::new();
    let mut pending = vec![root.to_owned()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir).with_context(|| dir.display().to_string())? {
            let path = entry?.path();
            let meta = path.symlink_metadata()?;
            if meta.is_dir() {
                pending.push(path);
            } else if meta.is_file() {
                sizes.entry(meta.len()).or_default().push(path);
                result.regular_paths += 1;
            } else {
                result.skipped_special += 1;
            }
        }
    }
    for (size, paths) in sizes {
        if paths.len() < 2 {
            continue;
        }
        let mut hashes = BTreeMap::new();
        let mut groups = BTreeMap::<String, Group>::new();
        for path in paths {
            let m = path.symlink_metadata()?;
            ensure!(
                m.is_file() && m.len() == size,
                "changed during audit: {}",
                path.display()
            );
            let key = (m.dev(), m.ino());
            let fresh = !hashes.contains_key(&key);
            if fresh {
                let digest = hash_file(&path)?;
                let after = path.symlink_metadata()?;
                ensure!(
                    (
                        after.dev(),
                        after.ino(),
                        after.len(),
                        after.ctime(),
                        after.ctime_nsec()
                    ) == (m.dev(), m.ino(), size, m.ctime(), m.ctime_nsec()),
                    "changed during audit: {}",
                    path.display()
                );
                hashes.insert(key, digest);
                result.hashed_files += 1;
            }
            let group = groups
                .entry(hashes[&key].clone())
                .or_insert_with_key(|sha| Group {
                    size,
                    sha256: sha.clone(),
                    paths: vec![],
                    distinct_inodes: 0,
                });
            group.distinct_inodes += usize::from(fresh);
            group.paths.push(path.strip_prefix(root)?.to_owned());
        }
        for mut group in groups.into_values().filter(|g| g.paths.len() > 1) {
            group.paths.sort();
            result.redundant_logical_bytes +=
                u128::from(size) * (group.distinct_inodes - 1) as u128;
            result.groups.push(group);
        }
    }
    Ok(result)
}

#[test]
fn preserves_aliases_and_excludes_false_matches() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    for (name, data) in [("a", "abc"), ("b", "abc"), ("c", "def"), ("single", "xyzx")] {
        fs::write(dir.join(name), data).unwrap();
    }
    fs::hard_link(dir.join("a"), dir.join("link")).unwrap();
    std::os::unix::fs::symlink(dir, dir.join("cycle")).unwrap();
    let report = audit(dir).unwrap();
    assert_eq!(report.hashed_files, 3);
    assert_eq!(report.groups.len(), 1);
    assert_eq!(report.groups[0].paths.len(), 3);
    assert_eq!(report.redundant_logical_bytes, 3);
    assert_eq!(report.skipped_special, 1);
}
