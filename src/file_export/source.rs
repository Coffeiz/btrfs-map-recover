// SPDX-License-Identifier: GPL-3.0-or-later

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataSourceSpec {
    pub devid: u64,
    pub label: String,
    pub path: PathBuf,
    pub base_offset: u64,
}

pub fn parse_data_sources(
    devices: &[String],
    base_offsets: &[String],
) -> Result<HashMap<u64, Vec<DataSourceSpec>>> {
    let mut parsed = Vec::<(String, DataSourceSpec)>::new();
    for value in devices {
        let (identity, path) = value
            .split_once('=')
            .with_context(|| format!("invalid --device `{value}`; expected DEVID[@LABEL]=PATH"))?;
        let (devid, label) = parse_identity(identity)?;
        if path.is_empty() {
            bail!("device path is empty in `{value}`");
        }
        if parsed.iter().any(|(key, _)| key == identity) {
            bail!("duplicate data source identity `{identity}`");
        }
        parsed.push((
            identity.to_owned(),
            DataSourceSpec {
                devid,
                label,
                path: PathBuf::from(path),
                base_offset: 0,
            },
        ));
    }
    if parsed.is_empty() {
        bail!("at least one --device DEVID[@LABEL]=PATH mapping is required");
    }

    for value in base_offsets {
        let (identity, bytes) = value.split_once('=').with_context(|| {
            format!("invalid --base-offset `{value}`; expected DEVID[@LABEL]=BYTES")
        })?;
        let offset: u64 = bytes
            .parse()
            .with_context(|| format!("invalid base offset `{bytes}`"))?;
        if identity.contains('@') {
            let (_, source) = parsed
                .iter_mut()
                .find(|(key, _)| key == identity)
                .with_context(|| format!("base offset refers to unknown source `{identity}`"))?;
            source.base_offset = offset;
        } else {
            let devid: u64 = identity
                .parse()
                .with_context(|| format!("invalid devid `{identity}` in --base-offset"))?;
            let mut matched = false;
            for (_, source) in &mut parsed {
                if source.devid == devid {
                    source.base_offset = offset;
                    matched = true;
                }
            }
            if !matched {
                bail!("base offset refers to unknown devid {devid}");
            }
        }
    }

    let mut output: HashMap<u64, Vec<DataSourceSpec>> = HashMap::new();
    for (_, source) in parsed {
        output.entry(source.devid).or_default().push(source);
    }
    Ok(output)
}

fn parse_identity(value: &str) -> Result<(u64, String)> {
    let (devid_text, label) = match value.split_once('@') {
        Some((devid, label)) => (devid, label.to_owned()),
        None => (value, format!("devid-{value}")),
    };
    let devid = devid_text
        .parse::<u64>()
        .with_context(|| format!("invalid Btrfs devid `{devid_text}`"))?;
    if devid == 0 {
        bail!("Btrfs devid must be greater than zero");
    }
    if label.is_empty() {
        bail!("source label must not be empty in `{value}`");
    }
    Ok((devid, label))
}
