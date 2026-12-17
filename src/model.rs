// SPDX-License-Identifier: GPL-3.0-or-later

use serde::{Deserialize, Serialize};
use std::fmt::{Display, Formatter};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RecordType {
    Pri,
    Reg,
    /// Exhaustive, checksum-verified metadata block found by the scanner's
    /// `--mode recovery` pass. Unlike `Pri`/`Reg`, every recorded block has
    /// already passed CRC32C validation at scan time.
    Forensic,
}

impl Display for RecordType {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pri => formatter.write_str("PRI"),
            Self::Reg => formatter.write_str("REG"),
            Self::Forensic => formatter.write_str("FORENSIC"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanRecord {
    pub record_type: RecordType,
    pub source: String,
    pub physical_offset: u64,
    pub bytenr: u64,
    pub owner: u64,
    pub generation: u64,
    pub level: u8,
    pub nritems: u32,
    pub first_key: Option<u64>,
    pub source_file: PathBuf,
    pub source_line: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockRow {
    pub id: i64,
    pub source: String,
    pub physical_offset: u64,
    pub bytenr: u64,
    pub owner: u64,
    pub generation: u64,
    pub level: u8,
    pub nritems: u32,
    pub first_key: Option<u64>,
    pub record_type: RecordType,
    pub source_file: String,
    pub source_line: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CountEntry {
    pub key: String,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeltaCount {
    pub delta: i64,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StatsReport {
    pub owner_filter: Option<u64>,
    pub total_records: u64,
    pub unique_bytenr: u64,
    pub min_bytenr: Option<u64>,
    pub max_bytenr: Option<u64>,
    pub by_source: Vec<CountEntry>,
    pub by_record_type: Vec<CountEntry>,
    pub by_owner: Vec<CountEntry>,
    pub by_level: Vec<CountEntry>,
    pub bytenr_with_multiple_physical_candidates: u64,
    pub maximum_physical_candidates_per_bytenr: u64,
    pub delta_min: Option<i64>,
    pub delta_max: Option<i64>,
    pub top_deltas: Vec<DeltaCount>,
}

impl StatsReport {
    pub fn print_human(&self) {
        if let Some(owner) = self.owner_filter {
            println!("owner filter: {owner}");
        }
        println!("total records: {}", self.total_records);
        println!("unique bytenr: {}", self.unique_bytenr);
        println!(
            "bytenr range: {} .. {}",
            self.min_bytenr
                .map(|value| value.to_string())
                .unwrap_or_else(|| "-".to_owned()),
            self.max_bytenr
                .map(|value| value.to_string())
                .unwrap_or_else(|| "-".to_owned())
        );
        println!(
            "bytenr with multiple physical candidates: {}",
            self.bytenr_with_multiple_physical_candidates
        );
        println!(
            "maximum physical candidates per bytenr: {}",
            self.maximum_physical_candidates_per_bytenr
        );
        println!(
            "physical_offset - bytenr range: {} .. {}",
            self.delta_min
                .map(|value| value.to_string())
                .unwrap_or_else(|| "-".to_owned()),
            self.delta_max
                .map(|value| value.to_string())
                .unwrap_or_else(|| "-".to_owned())
        );
        print_count_section("by source", &self.by_source);
        print_count_section("by record type", &self.by_record_type);
        print_count_section("by owner", &self.by_owner);
        print_count_section("by level", &self.by_level);
        println!("top physical_offset - bytenr deltas:");
        for item in &self.top_deltas {
            println!("  {}: {}", item.delta, item.count);
        }
    }
}

fn print_count_section(title: &str, entries: &[CountEntry]) {
    println!("{title}:");
    for entry in entries {
        println!("  {}: {}", entry.key, entry.count);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ImportSummary {
    pub lines_read: u64,
    pub inserted: u64,
    pub duplicates: u64,
    pub failed: u64,
    pub blank: u64,
    pub files: Vec<FileImportSummary>,
    pub issues: Vec<ImportIssue>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct FileImportSummary {
    pub path: String,
    pub lines_read: u64,
    pub inserted: u64,
    pub duplicates: u64,
    pub failed: u64,
    pub blank: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImportIssue {
    pub file: String,
    pub line: u64,
    pub reason: String,
    pub preview: String,
}
