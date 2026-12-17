//! Read-only raw Btrfs metadata scanner compatible with dual_scan.py.

use crate::block_read::checksum::crc32c_btrfs;
use anyhow::{Context, Result};
use std::fs::OpenOptions;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const BLOCK: usize = 16 * 1024;
const CHUNK: usize = 128 * 1024 * 1024;
const HEADER_SIZE: usize = 101;
const MAX_LEVEL: u8 = 8;
const LEAF_ITEM_SIZE: usize = 25;
const INTERNAL_ITEM_SIZE: usize = 33;
#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub fsid: [u8; 16],
    pub device: PathBuf,
    pub base_offset: u64,
    pub lv_start: u64,
    pub lv_end: u64,
    pub tag: String,
    pub output: PathBuf,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanSummary {
    pub bytes_scanned: u64,
    pub header_candidates: u64,
    pub saved: u64,
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

#[inline]
fn crc32c_scan(payload: &[u8]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("sse4.2") {
            // SAFETY: the runtime feature check above guarantees SSE4.2.
            return unsafe { crc32c_sse42(payload) };
        }
    }
    crc32c_btrfs(payload)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
unsafe fn crc32c_sse42(mut payload: &[u8]) -> u32 {
    use std::arch::x86_64::{_mm_crc32_u64, _mm_crc32_u8};
    let mut crc = u32::MAX as u64;
    while payload.len() >= 8 {
        let word = u64::from_le_bytes(payload[..8].try_into().unwrap());
        crc = _mm_crc32_u64(crc, word);
        payload = &payload[8..];
    }
    let mut crc = crc as u32;
    for &byte in payload {
        crc = _mm_crc32_u8(crc, byte);
    }
    !crc
}

fn sane(level: u8, nritems: u32) -> bool {
    let size = if level == 0 {
        LEAF_ITEM_SIZE
    } else {
        INTERNAL_ITEM_SIZE
    };
    level < MAX_LEVEL
        && HEADER_SIZE + usize::try_from(nritems).unwrap_or(usize::MAX) * size <= BLOCK
}

fn scan_block(block: &[u8], fsid: &[u8; 16]) -> Option<(u64, u64, u64, u8, u32, u64)> {
    if block.len() < BLOCK || block[0x20..0x30] != fsid[..] || u64_at(block, 0x38) & 1 == 0 {
        return None;
    }
    let bytenr = u64_at(block, 0x30);
    let generation = u64_at(block, 0x50);
    let owner = u64_at(block, 0x58);
    let nritems = u32_at(block, 0x60);
    let level = block[0x64];
    if generation == 0 || !sane(level, nritems) {
        return None;
    }
    if u32_at(block, 0) != crc32c_scan(&block[32..]) {
        return None;
    }
    let first_key = if nritems == 0 {
        0
    } else {
        u64::from(block[HEADER_SIZE + 8])
    };
    Some((bytenr, owner, generation, level, nritems, first_key))
}

pub fn run(options: &ScanOptions) -> Result<ScanSummary> {
    anyhow::ensure!(
        options.lv_end > options.lv_start,
        "lv_end must exceed lv_start"
    );
    let mut input = OpenOptions::new()
        .read(true)
        .open(&options.device)
        .with_context(|| format!("open scanner source {}", options.device.display()))?;
    let total = input.seek(SeekFrom::End(0))?;
    let physical_start = options
        .base_offset
        .checked_add(options.lv_start)
        .context("physical start overflow")?;
    let physical_end = options
        .base_offset
        .checked_add(options.lv_end)
        .context("physical end overflow")?
        .min(total);
    anyhow::ensure!(
        physical_end.saturating_sub(physical_start) >= BLOCK as u64,
        "scan range contains no complete 16 KiB block"
    );
    anyhow::ensure!(
        !options.tag.is_empty()
            && options
                .tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b)),
        "invalid source tag"
    );
    let log_path = options.output.join(format!("scan_{}.log", options.tag));
    std::fs::create_dir_all(&options.output)?;
    // Match dual_scan.py's buffered TextIO output.  Writing one syscall per
    // discovered block dominates large scans otherwise.
    let log_file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&log_path)?;
    let mut log = BufWriter::with_capacity(CHUNK, log_file);
    let mut summary = ScanSummary::default();
    let mut pos = physical_start;
    let mut buf = vec![0u8; CHUNK];
    while pos < physical_end {
        let size = usize::try_from((physical_end - pos).min(CHUNK as u64)).unwrap();
        input.seek(SeekFrom::Start(pos))?;
        input.read_exact(&mut buf[..size])?;
        for offset in (0..size.saturating_sub(BLOCK - 1)).step_by(BLOCK) {
            if let Some((bytenr, owner, generation, level, nritems, first_key)) =
                scan_block(&buf[offset..offset + BLOCK], &options.fsid)
            {
                summary.header_candidates += 1;
                let lv = pos + offset as u64 - options.base_offset;

                writeln!(
                    log,
                    "PRI|{}|lv={}|bytenr={}|owner={}|gen={}|level={}|n={}|key={}",
                    options.tag, lv, bytenr, owner, generation, level, nritems, first_key
                )?;
                summary.saved += 1;
            }
        }
        pos += size as u64;
        summary.bytes_scanned += size as u64;
    }
    log.flush()?;
    Ok(summary)
}

pub fn scan_log_path(output: &Path, tag: &str) -> PathBuf {
    output.join(format!("scan_{}.log", tag))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const FSID: [u8; 16] = [42; 16];
    fn block() -> Vec<u8> {
        let mut b = vec![0u8; BLOCK];
        b[0x20..0x30].copy_from_slice(&FSID);
        b[0x30..0x38].copy_from_slice(&1234u64.to_le_bytes());
        b[0x38..0x40].copy_from_slice(&1u64.to_le_bytes());
        b[0x50..0x58].copy_from_slice(&9u64.to_le_bytes());
        b[0x58..0x60].copy_from_slice(&256u64.to_le_bytes());
        b[0x60..0x64].copy_from_slice(&1u32.to_le_bytes());
        b[0x64] = 0;
        let c = crc32c_scan(&b[32..]);
        b[..4].copy_from_slice(&c.to_le_bytes());
        b
    }

    #[test]
    fn scanner_emits_import_compatible_record() {
        let dir = tempdir().unwrap();
        let input = dir.path().join("image");
        let mut data = vec![0u8; BLOCK * 2];
        data[BLOCK..].copy_from_slice(&block());
        std::fs::write(&input, data).unwrap();
        let opts = ScanOptions {
            fsid: FSID,
            device: input,
            base_offset: 0,
            lv_start: 0,
            lv_end: (BLOCK * 2) as u64,
            tag: "fixture".into(),
            output: dir.path().into(),
        };
        let s = run(&opts).unwrap();
        assert_eq!(s.saved, 1);
        assert!(run(&opts).is_err());
        assert_eq!(
            run(&ScanOptions {
                fsid: [7; 16],
                tag: "other".into(),
                ..opts
            })
            .unwrap()
            .saved,
            0
        );
        let line = std::fs::read_to_string(scan_log_path(dir.path(), "fixture")).unwrap();
        let record =
            crate::scan_index::parser::parse_scan_line(&line, Path::new("fixture"), 1).unwrap();
        assert_eq!(record.owner, 256);
        assert_eq!(record.bytenr, 1234);
        assert_eq!(record.generation, 9);
    }
}
