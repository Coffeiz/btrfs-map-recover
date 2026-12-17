// SPDX-License-Identifier: GPL-3.0-or-later

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SourceSpec {
    pub name: String,
    pub path: PathBuf,
    pub base_offset: u64,
}

pub fn parse_sources(
    device_values: &[String],
    base_offset_values: &[String],
    direct_source: Option<&str>,
) -> Result<HashMap<String, SourceSpec>> {
    if device_values.is_empty() {
        bail!(
            "at least one --device is required, for example --device sdb=/dev/mapper/vol1"
        );
    }

    let mut base_offsets = HashMap::<String, u64>::new();
    for value in base_offset_values {
        let (source, raw_offset) = split_named_value(value, direct_source, "base-offset")?;
        let offset = raw_offset.parse::<u64>().with_context(|| {
            format!("invalid base offset `{raw_offset}` for source `{source}`")
        })?;
        if base_offsets.insert(source.clone(), offset).is_some() {
            bail!("duplicate --base-offset for source `{source}`");
        }
    }

    let mut sources = HashMap::new();
    for value in device_values {
        let (source, path) = split_named_value(value, direct_source, "device")?;
        if path.is_empty() {
            bail!("device path for source `{source}` is empty");
        }
        let spec = SourceSpec {
            name: source.clone(),
            path: PathBuf::from(path),
            base_offset: base_offsets.remove(&source).unwrap_or(0),
        };
        if sources.insert(source.clone(), spec).is_some() {
            bail!("duplicate --device for source `{source}`");
        }
    }

    if let Some((source, _)) = base_offsets.into_iter().next() {
        bail!("--base-offset was provided for unknown source `{source}`");
    }

    Ok(sources)
}

fn split_named_value<'a>(
    value: &'a str,
    direct_source: Option<&str>,
    kind: &str,
) -> Result<(String, &'a str)> {
    if let Some((source, payload)) = value.split_once('=') {
        let source = source.trim();
        if source.is_empty() {
            bail!("{kind} source name is empty in `{value}`");
        }
        return Ok((source.to_owned(), payload));
    }

    let source = direct_source.ok_or_else(|| {
        anyhow::anyhow!(
            "unnamed --{kind} value `{value}` requires direct mode with --source; otherwise use SOURCE=VALUE"
        )
    })?;
    Ok((source.to_owned(), value))
}
