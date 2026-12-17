//! Optional, shared cache for blocks which have already passed the normal
//! block-reader checks.  This is deliberately outside tree.json and SQLite.
use crate::block_read::checksum::{hex, verify_tree_block, ChecksumChoice};
use crate::block_read::header::TreeHeader;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{create_dir_all, rename, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CacheStats {
    pub command: String,
    pub cache_hit: u64,
    pub cache_miss: u64,
    pub cache_write: u64,
    pub cache_existing: u64,
    pub cache_invalid: u64,
    pub cache_read_calls: u64,
    pub cache_read_bytes: u64,
    pub fallback_to_device: u64,
    pub device_read_calls: u64,
    pub device_read_bytes: u64,
    pub cache_write_failed: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupKind { Hit, Miss, Invalid }

pub fn load_counted(dir: &Path, source: &str, expected: &TreeHeader, nodesize: usize, checksum: ChecksumChoice, stats: &mut CacheStats) -> Result<Option<Vec<u8>>> {
    stats.cache_read_calls += 1;
    let (data, meta) = paths(dir, source, expected, nodesize);
    if !meta.exists() && !data.exists() { stats.cache_miss += 1; return Ok(None); }
    match load(dir, source, expected, nodesize, checksum) {
        Ok(Some(bytes)) => { stats.cache_hit += 1; stats.cache_read_bytes += bytes.len() as u64; Ok(Some(bytes)) }
        Ok(None) => { stats.cache_invalid += 1; Ok(None) }
        Err(_) => { stats.cache_invalid += 1; Ok(None) }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Meta { source: String, bytenr: u64, generation: u64, level: u8, checksum: String, nodesize: usize }

fn stem(source: &str, h: &TreeHeader, nodesize: usize) -> String {
    let key = format!("{}:{}:{}:{}:{}:{}", source, h.bytenr, h.generation, h.level, h.checksum, nodesize);
    let mut d = Sha256::new(); d.update(key.as_bytes()); hex(&d.finalize())
}

fn paths(dir: &Path, source: &str, h: &TreeHeader, nodesize: usize) -> (PathBuf, PathBuf) {
    let s = stem(source, h, nodesize);
    (dir.join(format!("{s}.bin")), dir.join(format!("{s}.json")))
}

pub fn store(dir: &Path, source: &str, h: &TreeHeader, nodesize: usize, bytes: &[u8]) -> Result<bool> {
    create_dir_all(dir)?;
    let (data, meta) = paths(dir, source, h, nodesize);
    if data.exists() && meta.exists() { return Ok(false); }
    let m = serde_json::to_vec(&Meta { source: source.into(), bytenr: h.bytenr, generation: h.generation, level: h.level, checksum: h.checksum.clone(), nodesize })?;
    let nonce = format!("{}.{}.tmp", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos());
    let td = data.with_extension(format!("bin.{nonce}")); let tm = meta.with_extension(format!("json.{nonce}"));
    { let mut f = OpenOptions::new().write(true).create_new(true).open(&td)?; f.write_all(bytes)?; f.sync_all()?; }
    { let mut f = OpenOptions::new().write(true).create_new(true).open(&tm)?; f.write_all(&m)?; f.sync_all()?; }
    if data.exists() || meta.exists() { let _ = std::fs::remove_file(&td); let _ = std::fs::remove_file(&tm); return Ok(false); }
    rename(&td, &data)?; rename(&tm, &meta)?; Ok(true)
}

pub fn store_counted(dir: &Path, source: &str, h: &TreeHeader, nodesize: usize, bytes: &[u8], stats: &mut CacheStats) -> Result<bool> {
    let (data, meta) = paths(dir, source, h, nodesize);
    if data.exists() && meta.exists() && load(dir, source, h, nodesize, ChecksumChoice::Auto)?.is_some() { stats.cache_existing += 1; return Ok(false); }
    let created = match store(dir, source, h, nodesize, bytes) { Ok(v) => v, Err(e) => { stats.cache_write_failed += 1; return Err(e); } };
    if created { stats.cache_write += 1; } else { stats.cache_existing += 1; }
    Ok(created)
}

pub fn load(dir: &Path, source: &str, expected: &TreeHeader, nodesize: usize, checksum: ChecksumChoice) -> Result<Option<Vec<u8>>> {
    let (data, meta) = paths(dir, source, expected, nodesize);
    let mut mf = match File::open(&meta) { Ok(f) => f, Err(_) => return Ok(None) };
    let mut mb = Vec::new(); mf.read_to_end(&mut mb)?;
    let m: Meta = serde_json::from_slice(&mb).context("invalid cache metadata")?;
    if m.source != source || m.bytenr != expected.bytenr || m.generation != expected.generation || m.level != expected.level || m.checksum != expected.checksum || m.nodesize != nodesize { return Ok(None); }
    let mut f = File::open(&data)?; let mut b = Vec::new(); f.read_to_end(&mut b)?;
    if b.len() != nodesize { return Ok(None); }
    let h = TreeHeader::parse(&b).context("invalid cached header")?;
    if h.bytenr != expected.bytenr || h.owner != expected.owner || h.generation != expected.generation || h.level != expected.level || h.checksum != expected.checksum { return Ok(None); }
    let v = verify_tree_block(&b, checksum).context("cached checksum verification failed")?;
    if !v.valid { return Ok(None); }
    Ok(Some(b))
}
