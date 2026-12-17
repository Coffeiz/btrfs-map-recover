// SPDX-License-Identifier: GPL-3.0-or-later

use crate::block_read::checksum::hex;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

pub const BTRFS_TREE_HEADER_SIZE: usize = 0x65;
pub const BTRFS_MAX_LEVELS: u8 = 8;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TreeHeader {
    pub checksum: String,
    pub fsid: String,
    pub bytenr: u64,
    pub flags: u64,
    pub chunk_tree_uuid: String,
    pub generation: u64,
    pub owner: u64,
    pub nritems: u32,
    pub level: u8,
}

impl TreeHeader {
    /// Parse the fixed-size on-disk header without applying semantic checks.
    ///
    /// This is used by `block-dump` so malformed-but-readable headers can be
    /// returned in a diagnostic report instead of becoming an early panic or
    /// opaque parse failure.
    pub fn parse_raw(block: &[u8]) -> Result<Self> {
        if block.len() < BTRFS_TREE_HEADER_SIZE {
            bail!(
                "tree block is only {} bytes, shorter than the {}-byte Btrfs header",
                block.len(),
                BTRFS_TREE_HEADER_SIZE
            );
        }

        Ok(Self {
            checksum: hex(&block[0x00..0x20]),
            fsid: hex(&block[0x20..0x30]),
            bytenr: read_u64(block, 0x30),
            flags: read_u64(block, 0x38),
            chunk_tree_uuid: hex(&block[0x40..0x50]),
            generation: read_u64(block, 0x50),
            owner: read_u64(block, 0x58),
            nritems: read_u32(block, 0x60),
            level: block[0x64],
        })
    }

    /// Parse and semantically validate a header for normal block selection.
    pub fn parse(block: &[u8]) -> Result<Self> {
        let header = Self::parse_raw(block)?;
        if header.level >= BTRFS_MAX_LEVELS {
            bail!(
                "tree header level {} is invalid; Btrfs levels must be below {}",
                header.level,
                BTRFS_MAX_LEVELS
            );
        }
        Ok(header)
    }

    pub fn maximum_nritems(&self, nodesize: usize) -> usize {
        if nodesize <= BTRFS_TREE_HEADER_SIZE {
            return 0;
        }
        let entry_size = if self.level == 0 { 25 } else { 33 };
        (nodesize - BTRFS_TREE_HEADER_SIZE) / entry_size
    }
}

fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    let mut array = [0_u8; 8];
    array.copy_from_slice(&bytes[offset..offset + 8]);
    u64::from_le_bytes(array)
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    let mut array = [0_u8; 4];
    array.copy_from_slice(&bytes[offset..offset + 4]);
    u32::from_le_bytes(array)
}
