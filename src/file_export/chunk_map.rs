// SPDX-License-Identifier: GPL-3.0-or-later

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Read;
use std::path::Path;

pub const CHUNK_MAP_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkMap {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub source: Option<String>,
    pub chunks: Vec<ChunkMapping>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkMapping {
    pub logical_start: u64,
    pub length: u64,
    #[serde(default = "default_stripe_len")]
    pub stripe_len: u64,
    #[serde(default)]
    pub sub_stripes: u16,
    pub profile: ChunkProfile,
    pub stripes: Vec<ChunkStripe>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkStripe {
    pub devid: u64,
    #[serde(alias = "offset")]
    pub physical_start: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChunkProfile {
    Single,
    Dup,
    Raid0,
    Raid1,
    Raid10,
    Raid5,
    Raid6,
    Unknown,
}

#[derive(Debug, Clone)]
pub struct MappedSegment {
    pub logical_start: u64,
    pub length: u64,
    pub candidates: Vec<PhysicalCandidate>,
}

#[derive(Debug, Clone)]
pub struct PhysicalCandidate {
    pub devid: u64,
    pub physical_start: u64,
}

fn default_schema_version() -> u32 {
    CHUNK_MAP_SCHEMA_VERSION
}

fn default_stripe_len() -> u64 {
    65_536
}

impl ChunkMap {
    pub fn load(path: &Path) -> Result<Self> {
        let mut file = File::open(path)
            .with_context(|| format!("failed to open chunk map {}", path.display()))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .with_context(|| format!("failed to read chunk map {}", path.display()))?;
        let first = bytes.iter().copied().find(|byte| !byte.is_ascii_whitespace());
        let mut map = if first == Some(b'{') {
            serde_json::from_slice::<ChunkMap>(&bytes)
                .with_context(|| format!("invalid chunk-map JSON {}", path.display()))?
        } else {
            let text = String::from_utf8(bytes)
                .with_context(|| format!("chunk-tree dump {} is not UTF-8", path.display()))?;
            parse_btrfs_progs_dump(&text, path)?
        };
        map.validate()?;
        map.chunks.sort_by_key(|chunk| chunk.logical_start);
        Ok(map)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema_version != CHUNK_MAP_SCHEMA_VERSION {
            bail!(
                "unsupported chunk-map schema {}; expected {}",
                self.schema_version,
                CHUNK_MAP_SCHEMA_VERSION
            );
        }
        if self.chunks.is_empty() {
            bail!("chunk map contains no chunks");
        }
        let mut sorted = self.chunks.iter().collect::<Vec<_>>();
        sorted.sort_by_key(|chunk| chunk.logical_start);
        let mut previous_end = None;
        for chunk in sorted {
            if chunk.length == 0 {
                bail!("chunk at logical {} has zero length", chunk.logical_start);
            }
            let end = chunk
                .logical_start
                .checked_add(chunk.length)
                .context("chunk logical range overflow")?;
            if let Some(previous) = previous_end {
                if chunk.logical_start < previous {
                    bail!(
                        "chunk logical ranges overlap at {} (previous end {})",
                        chunk.logical_start,
                        previous
                    );
                }
            }
            previous_end = Some(end);
            if chunk.stripe_len == 0 || !chunk.stripe_len.is_power_of_two() {
                bail!(
                    "chunk at logical {} has invalid stripe_len {}",
                    chunk.logical_start,
                    chunk.stripe_len
                );
            }
            match chunk.profile {
                ChunkProfile::Single if chunk.stripes.len() != 1 => bail!(
                    "single chunk at logical {} must have exactly one stripe",
                    chunk.logical_start
                ),
                ChunkProfile::Dup | ChunkProfile::Raid1 if chunk.stripes.len() < 2 => bail!(
                    "mirrored chunk at logical {} needs at least two stripes",
                    chunk.logical_start
                ),
                ChunkProfile::Raid0 if chunk.stripes.len() < 2 => bail!(
                    "RAID0 chunk at logical {} needs at least two stripes",
                    chunk.logical_start
                ),
                _ => {}
            }
            if chunk.stripes.is_empty() {
                bail!("chunk at logical {} has no stripes", chunk.logical_start);
            }
        }
        Ok(())
    }

    pub fn map_range(&self, logical_start: u64, length: u64) -> Result<Vec<MappedSegment>> {
        if length == 0 {
            return Ok(Vec::new());
        }
        let end = logical_start
            .checked_add(length)
            .context("logical data range overflow")?;
        let mut cursor = logical_start;
        let mut output = Vec::new();
        while cursor < end {
            // load() sorts non-overlapping ranges. Keep a linear fallback for
            // callers constructing an unsorted map directly.
            let upper = self.chunks.partition_point(|chunk| chunk.logical_start <= cursor);
            let covers = |chunk: &&ChunkMapping| cursor >= chunk.logical_start
                && cursor < chunk.logical_start.saturating_add(chunk.length);
            let chunk = self.chunks[..upper].last().filter(covers)
                .or_else(|| self.chunks.iter().find(covers))
                .with_context(|| format!("no chunk mapping covers logical byte {cursor}"))?;
            let chunk_end = chunk
                .logical_start
                .checked_add(chunk.length)
                .context("chunk logical range overflow")?;
            let remaining = end - cursor;
            match chunk.profile {
                ChunkProfile::Single | ChunkProfile::Dup | ChunkProfile::Raid1 => {
                    let segment_length = remaining.min(chunk_end - cursor);
                    let relative = cursor - chunk.logical_start;
                    let candidates = chunk
                        .stripes
                        .iter()
                        .map(|stripe| {
                            let physical_start = stripe
                                .physical_start
                                .checked_add(relative)
                                .context("physical stripe offset overflow")?;
                            Ok(PhysicalCandidate {
                                devid: stripe.devid,
                                physical_start,
                            })
                        })
                        .collect::<Result<Vec<_>>>()?;
                    output.push(MappedSegment {
                        logical_start: cursor,
                        length: segment_length,
                        candidates,
                    });
                    cursor += segment_length;
                }
                ChunkProfile::Raid0 => {
                    let relative = cursor - chunk.logical_start;
                    let stripe_count = u64::try_from(chunk.stripes.len())?;
                    let stripe_number = relative / chunk.stripe_len;
                    let stripe_index = usize::try_from(stripe_number % stripe_count)?;
                    let stripe_set = stripe_number / stripe_count;
                    let offset_in_unit = relative % chunk.stripe_len;
                    let segment_length = remaining
                        .min(chunk_end - cursor)
                        .min(chunk.stripe_len - offset_in_unit);
                    let stripe = &chunk.stripes[stripe_index];
                    let physical_relative = stripe_set
                        .checked_mul(chunk.stripe_len)
                        .and_then(|value| value.checked_add(offset_in_unit))
                        .context("RAID0 physical offset overflow")?;
                    output.push(MappedSegment {
                        logical_start: cursor,
                        length: segment_length,
                        candidates: vec![PhysicalCandidate {
                            devid: stripe.devid,
                            physical_start: stripe
                                .physical_start
                                .checked_add(physical_relative)
                                .context("RAID0 stripe offset overflow")?,
                        }],
                    });
                    cursor += segment_length;
                }
                ChunkProfile::Raid10
                | ChunkProfile::Raid5
                | ChunkProfile::Raid6
                | ChunkProfile::Unknown => bail!(
                    "chunk profile {:?} at logical {} is not supported by file-export v1",
                    chunk.profile,
                    chunk.logical_start
                ),
            }
        }
        Ok(output)
    }
}

#[derive(Default)]
struct TextChunkBuilder {
    logical_start: u64,
    length: Option<u64>,
    stripe_len: Option<u64>,
    profile: Option<ChunkProfile>,
    sub_stripes: Option<u16>,
    num_stripes: Option<usize>,
    stripes: Vec<ChunkStripe>,
}

fn parse_btrfs_progs_dump(text: &str, path: &Path) -> Result<ChunkMap> {
    let mut chunks = Vec::new();
    let mut current: Option<TextChunkBuilder> = None;
    for (line_index, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.starts_with("item ") && line.contains(" key (") {
            if let Some(builder) = current.take() {
                chunks.push(finish_text_chunk(builder, path, line_index)?);
            }
            let Some(position) = line.find("CHUNK_ITEM") else {
                continue;
            };
            let rest = &line[position + "CHUNK_ITEM".len()..];
            let token = rest
                .trim_start()
                .split(|character: char| character.is_ascii_whitespace() || character == ')')
                .find(|token| !token.is_empty())
                .with_context(|| {
                    format!(
                        "{}:{}: CHUNK_ITEM line has no logical offset",
                        path.display(),
                        line_index + 1
                    )
                })?;
            current = Some(TextChunkBuilder {
                logical_start: token.parse().with_context(|| {
                    format!(
                        "{}:{}: invalid CHUNK_ITEM logical offset `{token}`",
                        path.display(),
                        line_index + 1
                    )
                })?,
                ..TextChunkBuilder::default()
            });
            continue;
        }
        let Some(builder) = current.as_mut() else {
            continue;
        };
        if line.starts_with("length ") {
            builder.length = token_u64(line, "length");
            builder.stripe_len = token_u64(line, "stripe_len");
            if let Some(type_position) = line.find("type ") {
                builder.profile = Some(profile_from_text(&line[type_position + 5..]));
            }
        } else if line.starts_with("num_stripes ") {
            builder.num_stripes = token_u64(line, "num_stripes")
                .and_then(|value| usize::try_from(value).ok());
            builder.sub_stripes = token_u64(line, "sub_stripes")
                .and_then(|value| u16::try_from(value).ok());
        } else if line.starts_with("stripe ") && line.contains("devid ") {
            let devid = token_u64(line, "devid").with_context(|| {
                format!("{}:{}: stripe has no devid", path.display(), line_index + 1)
            })?;
            let physical_start = token_u64(line, "offset").with_context(|| {
                format!("{}:{}: stripe has no offset", path.display(), line_index + 1)
            })?;
            builder.stripes.push(ChunkStripe {
                devid,
                physical_start,
            });
        }
    }
    if let Some(builder) = current.take() {
        chunks.push(finish_text_chunk(builder, path, text.lines().count())?);
    }
    if chunks.is_empty() {
        bail!(
            "{} did not contain any btrfs-progs CHUNK_ITEM records",
            path.display()
        );
    }
    Ok(ChunkMap {
        schema_version: CHUNK_MAP_SCHEMA_VERSION,
        source: Some(path.display().to_string()),
        chunks,
    })
}

fn finish_text_chunk(builder: TextChunkBuilder, path: &Path, line: usize) -> Result<ChunkMapping> {
    if let Some(expected) = builder.num_stripes {
        if expected != builder.stripes.len() {
            bail!(
                "{}:{}: chunk at {} declares {} stripes but {} were parsed",
                path.display(),
                line,
                builder.logical_start,
                expected,
                builder.stripes.len()
            );
        }
    }
    Ok(ChunkMapping {
        logical_start: builder.logical_start,
        length: builder.length.with_context(|| {
            format!(
                "{}:{}: chunk at {} is missing length",
                path.display(),
                line,
                builder.logical_start
            )
        })?,
        stripe_len: builder.stripe_len.unwrap_or_else(default_stripe_len),
        sub_stripes: builder.sub_stripes.unwrap_or(0),
        profile: builder.profile.unwrap_or(ChunkProfile::Unknown),
        stripes: builder.stripes,
    })
}

fn token_u64(line: &str, key: &str) -> Option<u64> {
    let tokens = line.split_ascii_whitespace().collect::<Vec<_>>();
    tokens
        .windows(2)
        .find(|pair| pair[0] == key)
        .and_then(|pair| pair[1].trim_end_matches(',').parse().ok())
}

fn profile_from_text(value: &str) -> ChunkProfile {
    let upper = value.to_ascii_uppercase();
    if upper.contains("RAID10") {
        ChunkProfile::Raid10
    } else if upper.contains("RAID6") {
        ChunkProfile::Raid6
    } else if upper.contains("RAID5") {
        ChunkProfile::Raid5
    } else if upper.contains("RAID1") {
        ChunkProfile::Raid1
    } else if upper.contains("RAID0") {
        ChunkProfile::Raid0
    } else if upper.contains("DUP") {
        ChunkProfile::Dup
    } else if upper.contains("SINGLE") || upper.contains("DATA") || upper.contains("METADATA") {
        ChunkProfile::Single
    } else {
        ChunkProfile::Unknown
    }
}
