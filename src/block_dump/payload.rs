// SPDX-License-Identifier: GPL-3.0-or-later

use crate::block_dump::types::*;
use crate::block_read::checksum::hex;
use anyhow::{bail, Context, Result};

pub const BTRFS_INODE_ITEM_SIZE: usize = 160;
pub const BTRFS_ROOT_ITEM_V1_SIZE: usize = 239;
pub const BTRFS_ROOT_ITEM_V2_SIZE: usize = 439;
pub const BTRFS_DIR_ITEM_SIZE: usize = 30;
pub const BTRFS_FILE_EXTENT_INLINE_HEADER_SIZE: usize = 21;
pub const BTRFS_FILE_EXTENT_REGULAR_SIZE: usize = 53;

pub fn parse_payload(item_type: u8, bytes: &[u8], hex_limit: usize) -> Result<ItemPayload> {
    match item_type {
        BTRFS_INODE_ITEM_KEY => Ok(ItemPayload::InodeItem(parse_inode_item(bytes)?)),
        BTRFS_INODE_REF_KEY => Ok(ItemPayload::InodeRef(parse_inode_refs(bytes)?)),
        BTRFS_DIR_ITEM_KEY => Ok(ItemPayload::DirItem(parse_dir_entries(bytes, hex_limit)?)),
        BTRFS_DIR_INDEX_KEY => Ok(ItemPayload::DirIndex(parse_dir_entries(bytes, hex_limit)?)),
        BTRFS_EXTENT_DATA_KEY => Ok(ItemPayload::ExtentData(parse_file_extent(bytes, hex_limit)?)),
        BTRFS_ROOT_ITEM_KEY => Ok(ItemPayload::RootItem(parse_root_item(bytes)?)),
        BTRFS_ROOT_REF_KEY | BTRFS_ROOT_BACKREF_KEY => {
            Ok(ItemPayload::RootRef(parse_root_ref(bytes)?))
        }
        _ => Ok(ItemPayload::Unknown(raw_payload(bytes, hex_limit))),
    }
}

pub fn raw_payload(bytes: &[u8], hex_limit: usize) -> RawPayload {
    let shown = bytes.len().min(hex_limit);
    RawPayload {
        size: bytes.len(),
        hex: hex(&bytes[..shown]),
        truncated: shown < bytes.len(),
    }
}

pub fn parse_inode_item(bytes: &[u8]) -> Result<InodeItem> {
    require_len(bytes, BTRFS_INODE_ITEM_SIZE, "INODE_ITEM")?;
    Ok(InodeItem {
        generation: read_u64(bytes, 0)?,
        transid: read_u64(bytes, 8)?,
        size: read_u64(bytes, 16)?,
        nbytes: read_u64(bytes, 24)?,
        block_group: read_u64(bytes, 32)?,
        nlink: read_u32(bytes, 40)?,
        uid: read_u32(bytes, 44)?,
        gid: read_u32(bytes, 48)?,
        mode: read_u32(bytes, 52)?,
        rdev: read_u64(bytes, 56)?,
        flags: read_u64(bytes, 64)?,
        sequence: read_u64(bytes, 72)?,
        atime: parse_timespec(bytes, 112)?,
        ctime: parse_timespec(bytes, 124)?,
        mtime: parse_timespec(bytes, 136)?,
        otime: parse_timespec(bytes, 148)?,
    })
}

pub fn parse_inode_refs(bytes: &[u8]) -> Result<Vec<InodeRefEntry>> {
    let mut entries = Vec::new();
    let mut cursor = 0_usize;
    while cursor < bytes.len() {
        require_range(bytes, cursor, 10, "INODE_REF header")?;
        let index = read_u64(bytes, cursor)?;
        let name_len = usize::from(read_u16(bytes, cursor + 8)?);
        let name_start = cursor + 10;
        let name = slice(bytes, name_start, name_len, "INODE_REF name")?;
        entries.push(InodeRefEntry {
            index,
            name: String::from_utf8_lossy(name).into_owned(),
            name_hex: hex(name),
        });
        cursor = name_start
            .checked_add(name_len)
            .context("INODE_REF cursor overflow")?;
    }
    Ok(entries)
}

/// btrfs_root_ref: __le64 dirid; __le64 sequence; __le16 name_len; then
/// `name_len` bytes of name. ROOT_REF and ROOT_BACKREF share this layout;
/// which root each field's DiskKey side refers to differs by key type, not
/// by payload shape.
pub const BTRFS_ROOT_REF_SIZE: usize = 18;

pub fn parse_root_ref(bytes: &[u8]) -> Result<RootRefItem> {
    require_range(bytes, 0, BTRFS_ROOT_REF_SIZE, "ROOT_REF/ROOT_BACKREF header")?;
    let dirid = read_u64(bytes, 0)?;
    let sequence = read_u64(bytes, 8)?;
    let name_len = usize::from(read_u16(bytes, 16)?);
    let name = slice(bytes, BTRFS_ROOT_REF_SIZE, name_len, "ROOT_REF/ROOT_BACKREF name")?;
    Ok(RootRefItem {
        dirid,
        sequence,
        name: String::from_utf8_lossy(name).into_owned(),
        name_hex: hex(name),
    })
}

pub fn parse_dir_entries(bytes: &[u8], hex_limit: usize) -> Result<Vec<DirEntry>> {
    let mut entries = Vec::new();
    let mut cursor = 0_usize;
    while cursor < bytes.len() {
        require_range(bytes, cursor, BTRFS_DIR_ITEM_SIZE, "DIR_ITEM header")?;
        let location = parse_disk_key(bytes, cursor)?;
        let transid = read_u64(bytes, cursor + 17)?;
        let data_len = read_u16(bytes, cursor + 25)?;
        let name_len = read_u16(bytes, cursor + 27)?;
        let entry_type = read_u8(bytes, cursor + 29)?;
        let name_start = cursor + BTRFS_DIR_ITEM_SIZE;
        let name = slice(bytes, name_start, usize::from(name_len), "DIR_ITEM name")?;
        let data_start = name_start
            .checked_add(usize::from(name_len))
            .context("DIR_ITEM data offset overflow")?;
        let data = slice(bytes, data_start, usize::from(data_len), "DIR_ITEM data")?;
        entries.push(DirEntry {
            location,
            transid,
            data_len,
            name_len,
            entry_type,
            entry_type_name: file_type_name(entry_type).to_owned(),
            name: String::from_utf8_lossy(name).into_owned(),
            name_hex: hex(name),
            data: (!data.is_empty()).then(|| raw_payload(data, hex_limit)),
        });
        cursor = data_start
            .checked_add(usize::from(data_len))
            .context("DIR_ITEM cursor overflow")?;
    }
    Ok(entries)
}

pub fn parse_file_extent(bytes: &[u8], hex_limit: usize) -> Result<FileExtentItem> {
    require_len(
        bytes,
        BTRFS_FILE_EXTENT_INLINE_HEADER_SIZE,
        "EXTENT_DATA",
    )?;
    let compression = read_u8(bytes, 16)?;
    let extent_type = read_u8(bytes, 20)?;
    let mut item = FileExtentItem {
        generation: read_u64(bytes, 0)?,
        ram_bytes: read_u64(bytes, 8)?,
        compression,
        compression_name: compression_name(compression).to_owned(),
        encryption: read_u8(bytes, 17)?,
        other_encoding: read_u16(bytes, 18)?,
        extent_type,
        extent_type_name: extent_type_name(extent_type).to_owned(),
        inline_data: None,
        disk_bytenr: None,
        disk_num_bytes: None,
        extent_offset: None,
        num_bytes: None,
    };

    match extent_type {
        0 => {
            item.inline_data = Some(raw_payload(
                &bytes[BTRFS_FILE_EXTENT_INLINE_HEADER_SIZE..],
                hex_limit,
            ));
        }
        1 | 2 => {
            require_len(bytes, BTRFS_FILE_EXTENT_REGULAR_SIZE, "regular EXTENT_DATA")?;
            item.disk_bytenr = Some(read_u64(bytes, 21)?);
            item.disk_num_bytes = Some(read_u64(bytes, 29)?);
            item.extent_offset = Some(read_u64(bytes, 37)?);
            item.num_bytes = Some(read_u64(bytes, 45)?);
        }
        other => bail!("unknown EXTENT_DATA type {other}"),
    }
    Ok(item)
}

pub fn parse_root_item(bytes: &[u8]) -> Result<RootItem> {
    require_len(bytes, BTRFS_ROOT_ITEM_V1_SIZE, "ROOT_ITEM")?;
    if bytes.len() > BTRFS_ROOT_ITEM_V1_SIZE && bytes.len() < BTRFS_ROOT_ITEM_V2_SIZE {
        bail!(
            "ROOT_ITEM has unsupported intermediate size {}; expected {} or at least {} bytes",
            bytes.len(),
            BTRFS_ROOT_ITEM_V1_SIZE,
            BTRFS_ROOT_ITEM_V2_SIZE
        );
    }
    let mut root = RootItem {
        inode: parse_inode_item(&bytes[..BTRFS_INODE_ITEM_SIZE])?,
        generation: read_u64(bytes, 160)?,
        root_dirid: read_u64(bytes, 168)?,
        bytenr: read_u64(bytes, 176)?,
        byte_limit: read_u64(bytes, 184)?,
        bytes_used: read_u64(bytes, 192)?,
        last_snapshot: read_u64(bytes, 200)?,
        flags: read_u64(bytes, 208)?,
        refs: read_u32(bytes, 216)?,
        drop_progress: parse_disk_key(bytes, 220)?,
        drop_level: read_u8(bytes, 237)?,
        level: read_u8(bytes, 238)?,
        generation_v2: None,
        uuid: None,
        parent_uuid: None,
        received_uuid: None,
        ctransid: None,
        otransid: None,
        stransid: None,
        rtransid: None,
        ctime: None,
        otime: None,
        stime: None,
        rtime: None,
    };

    if bytes.len() >= BTRFS_ROOT_ITEM_V2_SIZE {
        root.generation_v2 = Some(read_u64(bytes, 239)?);
        root.uuid = Some(hex(slice(bytes, 247, 16, "ROOT_ITEM uuid")?));
        root.parent_uuid = Some(hex(slice(bytes, 263, 16, "ROOT_ITEM parent_uuid")?));
        root.received_uuid = Some(hex(slice(bytes, 279, 16, "ROOT_ITEM received_uuid")?));
        root.ctransid = Some(read_u64(bytes, 295)?);
        root.otransid = Some(read_u64(bytes, 303)?);
        root.stransid = Some(read_u64(bytes, 311)?);
        root.rtransid = Some(read_u64(bytes, 319)?);
        root.ctime = Some(parse_timespec(bytes, 327)?);
        root.otime = Some(parse_timespec(bytes, 339)?);
        root.stime = Some(parse_timespec(bytes, 351)?);
        root.rtime = Some(parse_timespec(bytes, 363)?);
    }
    Ok(root)
}

pub fn parse_disk_key(bytes: &[u8], offset: usize) -> Result<DiskKey> {
    require_range(bytes, offset, BTRFS_DISK_KEY_SIZE, "disk key")?;
    Ok(DiskKey {
        objectid: read_u64(bytes, offset)?,
        item_type: read_u8(bytes, offset + 8)?,
        offset: read_u64(bytes, offset + 9)?,
    })
}

fn parse_timespec(bytes: &[u8], offset: usize) -> Result<BtrfsTimespec> {
    Ok(BtrfsTimespec {
        seconds: read_i64(bytes, offset)?,
        nanoseconds: read_u32(bytes, offset + 8)?,
    })
}

fn compression_name(value: u8) -> &'static str {
    match value {
        0 => "none",
        1 => "zlib",
        2 => "lzo",
        3 => "zstd",
        _ => "unknown",
    }
}

fn extent_type_name(value: u8) -> &'static str {
    match value {
        0 => "inline",
        1 => "regular",
        2 => "prealloc",
        _ => "unknown",
    }
}

fn require_len(bytes: &[u8], required: usize, name: &str) -> Result<()> {
    if bytes.len() < required {
        bail!("{name} needs at least {required} bytes, got {}", bytes.len());
    }
    Ok(())
}

fn require_range(bytes: &[u8], offset: usize, length: usize, name: &str) -> Result<()> {
    let end = offset
        .checked_add(length)
        .with_context(|| format!("{name} range overflow"))?;
    if end > bytes.len() {
        bail!(
            "{name} range {offset}..{end} exceeds payload length {}",
            bytes.len()
        );
    }
    Ok(())
}

fn slice<'a>(bytes: &'a [u8], offset: usize, length: usize, name: &str) -> Result<&'a [u8]> {
    require_range(bytes, offset, length, name)?;
    Ok(&bytes[offset..offset + length])
}

fn read_u8(bytes: &[u8], offset: usize) -> Result<u8> {
    require_range(bytes, offset, 1, "u8")?;
    Ok(bytes[offset])
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16> {
    let value = slice(bytes, offset, 2, "u16")?;
    let array: [u8; 2] = value
        .try_into()
        .map_err(|_| anyhow::anyhow!("internal u16 slice length mismatch"))?;
    Ok(u16::from_le_bytes(array))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    let value = slice(bytes, offset, 4, "u32")?;
    let array: [u8; 4] = value
        .try_into()
        .map_err(|_| anyhow::anyhow!("internal u32 slice length mismatch"))?;
    Ok(u32::from_le_bytes(array))
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    let value = slice(bytes, offset, 8, "u64")?;
    let array: [u8; 8] = value
        .try_into()
        .map_err(|_| anyhow::anyhow!("internal u64 slice length mismatch"))?;
    Ok(u64::from_le_bytes(array))
}

fn read_i64(bytes: &[u8], offset: usize) -> Result<i64> {
    let value = slice(bytes, offset, 8, "i64")?;
    let array: [u8; 8] = value
        .try_into()
        .map_err(|_| anyhow::anyhow!("internal i64 slice length mismatch"))?;
    Ok(i64::from_le_bytes(array))
}
