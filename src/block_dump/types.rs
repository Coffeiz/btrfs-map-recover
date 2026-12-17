// SPDX-License-Identifier: GPL-3.0-or-later

use crate::block_read::checksum::ChecksumReport;
use crate::block_read::header::TreeHeader;
use crate::block_read::reader::BlockReadReport;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

pub const BLOCK_DUMP_SCHEMA_VERSION: u32 = 1;
pub const BTRFS_DISK_KEY_SIZE: usize = 17;
pub const BTRFS_KEY_PTR_SIZE: usize = 33;
pub const BTRFS_ITEM_HEADER_SIZE: usize = 25;

pub const BTRFS_INODE_ITEM_KEY: u8 = 1;
pub const BTRFS_INODE_REF_KEY: u8 = 12;
pub const BTRFS_XATTR_ITEM_KEY: u8 = 24;
pub const BTRFS_DIR_ITEM_KEY: u8 = 84;
pub const BTRFS_DIR_INDEX_KEY: u8 = 96;
pub const BTRFS_EXTENT_DATA_KEY: u8 = 108;
pub const BTRFS_ROOT_ITEM_KEY: u8 = 132;
pub const BTRFS_ROOT_BACKREF_KEY: u8 = 144;
pub const BTRFS_ROOT_REF_KEY: u8 = 156;
pub const BTRFS_EXTENT_ITEM_KEY: u8 = 168;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockDumpReport {
    pub schema_version: u32,
    pub source: DumpSource,
    pub verification: VerificationReport,
    pub header: TreeHeader,
    pub block_kind: BlockKind,
    pub pointers: Vec<NodePointer>,
    pub items: Vec<LeafItem>,
    pub issues: Vec<StructuralIssue>,
    pub structural_valid: bool,
    pub trusted: bool,
    pub filter: DumpFilter,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DumpSource {
    pub mode: DumpSourceMode,
    pub input: Option<String>,
    pub requested_bytenr: Option<u64>,
    pub block_read: Option<BlockReadReport>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DumpSourceMode {
    File,
    BlockRead,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationReport {
    pub checksum: ChecksumReport,
    pub block_size_expected: usize,
    pub block_size_actual: usize,
    pub header_parsed: bool,
    pub source_candidate_valid: Option<bool>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BlockKind {
    Internal,
    Leaf,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DumpFilter {
    pub item_type: Option<String>,
    pub item_index: Option<usize>,
    pub raw_items: bool,
    pub hex_limit: usize,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct DiskKey {
    pub objectid: u64,
    pub item_type: u8,
    pub offset: u64,
}

impl Ord for DiskKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.objectid
            .cmp(&other.objectid)
            .then_with(|| self.item_type.cmp(&other.item_type))
            .then_with(|| self.offset.cmp(&other.offset))
    }
}

impl PartialOrd for DiskKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodePointer {
    pub index: usize,
    pub key: DiskKey,
    pub item_type_name: String,
    pub child_bytenr: u64,
    pub child_generation: u64,
    pub aligned: bool,
    pub generation_plausible: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeafItem {
    pub index: usize,
    pub key: DiskKey,
    pub item_type_name: String,
    pub data_offset: u32,
    pub data_size: u32,
    pub payload_start: Option<usize>,
    pub payload_end: Option<usize>,
    pub payload: ItemPayload,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_payload: Option<RawPayload>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum ItemPayload {
    InodeItem(InodeItem),
    InodeRef(Vec<InodeRefEntry>),
    DirItem(Vec<DirEntry>),
    DirIndex(Vec<DirEntry>),
    ExtentData(FileExtentItem),
    RootItem(RootItem),
    RootRef(RootRefItem),
    Unknown(RawPayload),
    Malformed(MalformedPayload),
    NotParsed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawPayload {
    pub size: usize,
    pub hex: String,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MalformedPayload {
    pub item_type_name: String,
    pub error: String,
    pub raw: RawPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BtrfsTimespec {
    pub seconds: i64,
    pub nanoseconds: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InodeItem {
    pub generation: u64,
    pub transid: u64,
    pub size: u64,
    pub nbytes: u64,
    pub block_group: u64,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub rdev: u64,
    pub flags: u64,
    pub sequence: u64,
    pub atime: BtrfsTimespec,
    pub ctime: BtrfsTimespec,
    pub mtime: BtrfsTimespec,
    pub otime: BtrfsTimespec,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InodeRefEntry {
    pub index: u64,
    pub name: String,
    pub name_hex: String,
}

/// Payload of a ROOT_REF (key type 156) or ROOT_BACKREF (key type 144) item.
/// The item's DiskKey already carries the two root ids (objectid = one side,
/// offset = the other side, with direction depending on REF vs BACKREF); this
/// struct is only the payload: which directory in the parent mounts the
/// child, and under what name.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootRefItem {
    pub dirid: u64,
    pub sequence: u64,
    pub name: String,
    pub name_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirEntry {
    pub location: DiskKey,
    pub transid: u64,
    pub data_len: u16,
    pub name_len: u16,
    pub entry_type: u8,
    pub entry_type_name: String,
    pub name: String,
    pub name_hex: String,
    pub data: Option<RawPayload>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileExtentItem {
    pub generation: u64,
    pub ram_bytes: u64,
    pub compression: u8,
    pub compression_name: String,
    pub encryption: u8,
    pub other_encoding: u16,
    pub extent_type: u8,
    pub extent_type_name: String,
    pub inline_data: Option<RawPayload>,
    pub disk_bytenr: Option<u64>,
    pub disk_num_bytes: Option<u64>,
    pub extent_offset: Option<u64>,
    pub num_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootItem {
    pub inode: InodeItem,
    pub generation: u64,
    pub root_dirid: u64,
    pub bytenr: u64,
    pub byte_limit: u64,
    pub bytes_used: u64,
    pub last_snapshot: u64,
    pub flags: u64,
    pub refs: u32,
    pub drop_progress: DiskKey,
    pub drop_level: u8,
    pub level: u8,
    pub generation_v2: Option<u64>,
    pub uuid: Option<String>,
    pub parent_uuid: Option<String>,
    pub received_uuid: Option<String>,
    pub ctransid: Option<u64>,
    pub otransid: Option<u64>,
    pub stransid: Option<u64>,
    pub rtransid: Option<u64>,
    pub ctime: Option<BtrfsTimespec>,
    pub otime: Option<BtrfsTimespec>,
    pub stime: Option<BtrfsTimespec>,
    pub rtime: Option<BtrfsTimespec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StructuralIssue {
    pub severity: IssueSeverity,
    pub code: String,
    pub message: String,
    pub item_index: Option<usize>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum IssueSeverity {
    Error,
    Warning,
}

impl StructuralIssue {
    pub fn error(
        code: impl Into<String>,
        message: impl Into<String>,
        item_index: Option<usize>,
    ) -> Self {
        Self {
            severity: IssueSeverity::Error,
            code: code.into(),
            message: message.into(),
            item_index,
        }
    }

    pub fn warning(
        code: impl Into<String>,
        message: impl Into<String>,
        item_index: Option<usize>,
    ) -> Self {
        Self {
            severity: IssueSeverity::Warning,
            code: code.into(),
            message: message.into(),
            item_index,
        }
    }
}

pub fn item_type_name(item_type: u8) -> &'static str {
    match item_type {
        BTRFS_INODE_ITEM_KEY => "INODE_ITEM",
        BTRFS_INODE_REF_KEY => "INODE_REF",
        BTRFS_XATTR_ITEM_KEY => "XATTR_ITEM",
        BTRFS_DIR_ITEM_KEY => "DIR_ITEM",
        BTRFS_DIR_INDEX_KEY => "DIR_INDEX",
        BTRFS_EXTENT_DATA_KEY => "EXTENT_DATA",
        BTRFS_ROOT_ITEM_KEY => "ROOT_ITEM",
        BTRFS_ROOT_BACKREF_KEY => "ROOT_BACKREF",
        BTRFS_ROOT_REF_KEY => "ROOT_REF",
        BTRFS_EXTENT_ITEM_KEY => "EXTENT_ITEM",
        13 => "INODE_EXTREF",
        48 => "ORPHAN_ITEM",
        60 => "DIR_LOG_ITEM",
        72 => "DIR_LOG_INDEX",
        128 => "EXTENT_CSUM",
        169 => "METADATA_ITEM",
        176 => "TREE_BLOCK_REF",
        178 => "EXTENT_DATA_REF",
        180 => "EXTENT_REF_V0",
        182 => "SHARED_BLOCK_REF",
        184 => "SHARED_DATA_REF",
        192 => "BLOCK_GROUP_ITEM",
        204 => "DEV_EXTENT",
        216 => "DEV_ITEM",
        228 => "CHUNK_ITEM",
        253 => "STRING_ITEM",
        _ => "UNKNOWN",
    }
}

pub fn parse_item_type_filter(value: &str) -> Option<u8> {
    let normalized = value.trim().replace('-', "_").to_ascii_uppercase();
    let named = match normalized.as_str() {
        "INODE_ITEM" => Some(BTRFS_INODE_ITEM_KEY),
        "INODE_REF" => Some(BTRFS_INODE_REF_KEY),
        "XATTR_ITEM" => Some(BTRFS_XATTR_ITEM_KEY),
        "DIR_ITEM" => Some(BTRFS_DIR_ITEM_KEY),
        "DIR_INDEX" => Some(BTRFS_DIR_INDEX_KEY),
        "EXTENT_DATA" => Some(BTRFS_EXTENT_DATA_KEY),
        "ROOT_ITEM" => Some(BTRFS_ROOT_ITEM_KEY),
        "ROOT_BACKREF" => Some(BTRFS_ROOT_BACKREF_KEY),
        "ROOT_REF" => Some(BTRFS_ROOT_REF_KEY),
        "EXTENT_ITEM" => Some(BTRFS_EXTENT_ITEM_KEY),
        _ => None,
    };
    named.or_else(|| normalized.parse::<u8>().ok())
}

pub fn file_type_name(value: u8) -> &'static str {
    match value {
        0 => "UNKNOWN",
        1 => "REG_FILE",
        2 => "DIR",
        3 => "CHRDEV",
        4 => "BLKDEV",
        5 => "FIFO",
        6 => "SOCK",
        7 => "SYMLINK",
        8 => "XATTR",
        _ => "INVALID",
    }
}
