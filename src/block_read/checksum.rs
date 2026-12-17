// SPDX-License-Identifier: GPL-3.0-or-later

use anyhow::{bail, Result};
use blake2::digest::{Update, VariableOutput};
use blake2::Blake2bVar;
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::{Display, Formatter};
use xxhash_rust::xxh64::xxh64;

pub const BTRFS_CSUM_FIELD_SIZE: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum ChecksumChoice {
    Auto,
    Crc32c,
    Xxhash,
    Sha256,
    Blake2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChecksumAlgorithm {
    Crc32c,
    Xxhash,
    Sha256,
    Blake2,
}

impl ChecksumAlgorithm {
    pub const ALL: [Self; 4] = [Self::Crc32c, Self::Xxhash, Self::Sha256, Self::Blake2];

    pub fn digest_len(self) -> usize {
        match self {
            Self::Crc32c => 4,
            Self::Xxhash => 8,
            Self::Sha256 | Self::Blake2 => 32,
        }
    }
}

impl Display for ChecksumAlgorithm {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Crc32c => formatter.write_str("crc32c"),
            Self::Xxhash => formatter.write_str("xxhash"),
            Self::Sha256 => formatter.write_str("sha256"),
            Self::Blake2 => formatter.write_str("blake2"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChecksumReport {
    pub valid: bool,
    pub algorithm: Option<ChecksumAlgorithm>,
    pub stored: String,
    pub computed: Option<String>,
    pub attempted: Vec<ChecksumAttempt>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChecksumAttempt {
    pub algorithm: ChecksumAlgorithm,
    pub valid: bool,
    pub computed: String,
}

pub fn verify_tree_block(block: &[u8], choice: ChecksumChoice) -> Result<ChecksumReport> {
    if block.len() <= BTRFS_CSUM_FIELD_SIZE {
        bail!(
            "tree block is only {} bytes, too short for the 32-byte checksum field",
            block.len()
        );
    }

    let stored = &block[..BTRFS_CSUM_FIELD_SIZE];
    let payload = &block[BTRFS_CSUM_FIELD_SIZE..];
    let algorithms: Vec<ChecksumAlgorithm> = match choice {
        ChecksumChoice::Auto => ChecksumAlgorithm::ALL.to_vec(),
        ChecksumChoice::Crc32c => vec![ChecksumAlgorithm::Crc32c],
        ChecksumChoice::Xxhash => vec![ChecksumAlgorithm::Xxhash],
        ChecksumChoice::Sha256 => vec![ChecksumAlgorithm::Sha256],
        ChecksumChoice::Blake2 => vec![ChecksumAlgorithm::Blake2],
    };

    let mut attempts = Vec::with_capacity(algorithms.len());
    let mut matched = None;
    let mut matched_digest = None;

    for algorithm in algorithms {
        let digest = calculate(algorithm, payload)?;
        let valid = stored[..algorithm.digest_len()] == digest[..];
        attempts.push(ChecksumAttempt {
            algorithm,
            valid,
            computed: hex(&digest),
        });
        if valid && matched.is_none() {
            matched = Some(algorithm);
            matched_digest = Some(hex(&digest));
        }
    }

    Ok(ChecksumReport {
        valid: matched.is_some(),
        algorithm: matched,
        stored: hex(stored),
        computed: matched_digest,
        attempted: attempts,
    })
}

pub fn calculate(algorithm: ChecksumAlgorithm, payload: &[u8]) -> Result<Vec<u8>> {
    match algorithm {
        ChecksumAlgorithm::Crc32c => Ok(crc32c_btrfs(payload).to_le_bytes().to_vec()),
        ChecksumAlgorithm::Xxhash => Ok(xxh64(payload, 0).to_le_bytes().to_vec()),
        ChecksumAlgorithm::Sha256 => Ok(Sha256::digest(payload).to_vec()),
        ChecksumAlgorithm::Blake2 => {
            let mut hasher = Blake2bVar::new(32)
                .map_err(|error| anyhow::anyhow!("failed to initialize BLAKE2b-256: {error}"))?;
            hasher.update(payload);
            let mut result = vec![0_u8; 32];
            hasher
                .finalize_variable(&mut result)
                .map_err(|error| anyhow::anyhow!("failed to finalize BLAKE2b-256: {error}"))?;
            Ok(result)
        }
    }
}

const CRC32C_POLYNOMIAL: u32 = 0x82F6_3B78;
const CRC32C_TABLE: [u32; 256] = build_crc32c_table();

const fn build_crc32c_table() -> [u32; 256] {
    let mut table = [0_u32; 256];
    let mut index = 0_usize;
    while index < table.len() {
        let mut value = index as u32;
        let mut bit = 0_u8;
        while bit < 8 {
            let mask = 0_u32.wrapping_sub(value & 1);
            value = (value >> 1) ^ (CRC32C_POLYNOMIAL & mask);
            bit += 1;
        }
        table[index] = value;
        index += 1;
    }
    table
}

/// Btrfs CRC32C uses the reflected Castagnoli polynomial, starts with all bits
/// set, and stores the final bitwise-inverted result as a little-endian u32.
pub fn crc32c_btrfs(payload: &[u8]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    if std::is_x86_feature_detected!("sse4.2") {
        // SAFETY: the runtime feature check guarantees SSE4.2 support.
        return unsafe { crc32c_sse42(payload) };
    }
    crc32c_table(payload)
}

#[inline]
fn crc32c_table(payload: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in payload {
        let index = usize::from(((crc as u8) ^ *byte) as u8);
        crc = (crc >> 8) ^ CRC32C_TABLE[index];
    }
    !crc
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
    for &byte in payload { crc = _mm_crc32_u8(crc, byte); }
    !crc
}

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(DIGITS[usize::from(byte >> 4)]));
        output.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_matches_standard_check_value() {
        // Standard CRC32C (Castagnoli) check value for ASCII "123456789".
        assert_eq!(crc32c_btrfs(b"123456789"), 0xe306_9283);
    }

    #[test]
    fn crc32c_hardware_path_matches_table_path() {
        let payload = (0..=255).cycle().take(16384).collect::<Vec<_>>();
        assert_eq!(crc32c_btrfs(&payload), crc32c_table(&payload));
    }
}
