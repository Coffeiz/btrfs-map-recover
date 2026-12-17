// SPDX-License-Identifier: GPL-3.0-or-later

use crate::error::ParseError;
use crate::model::{RecordType, ScanRecord};
use std::collections::HashMap;
use std::path::Path;

pub fn parse_scan_line(
    line: &str,
    source_file: &Path,
    source_line: u64,
) -> Result<ScanRecord, ParseError> {
    let trimmed = line.trim();
    let parts: Vec<&str> = trimmed.split('|').map(str::trim).collect();
    if parts.len() < 3 {
        return Err(ParseError::MalformedLine);
    }

    let record_type = match parts[0] {
        "PRI" => RecordType::Pri,
        "REG" => RecordType::Reg,
        "FORENSIC" => RecordType::Forensic,
        other => return Err(ParseError::UnknownRecordType(other.to_owned())),
    };

    let source = parts[1].trim();
    if source.is_empty() {
        return Err(ParseError::EmptySource);
    }

    let mut fields = HashMap::<String, String>::new();
    for raw_field in &parts[2..] {
        let (key, value) = raw_field
            .split_once('=')
            .ok_or_else(|| ParseError::InvalidField((*raw_field).to_owned()))?;
        let key = key.trim();
        let value = value.trim();
        if key.is_empty() {
            return Err(ParseError::InvalidField((*raw_field).to_owned()));
        }
        if fields.insert(key.to_owned(), value.to_owned()).is_some() {
            return Err(ParseError::DuplicateField(key.to_owned()));
        }
    }

    let physical_offset = required_u64(&fields, "lv")?;
    let bytenr = required_u64(&fields, "bytenr")?;
    let owner = required_u64(&fields, "owner")?;
    let generation = required_u64(&fields, "gen")?;
    let level_raw = required_u64(&fields, "level")?;
    if level_raw >= 8 {
        return Err(ParseError::InvalidLevel(level_raw));
    }
    let nritems_raw = required_u64(&fields, "n")?;
    let first_key = required_u64(&fields, "key")?;

    let level = u8::try_from(level_raw).map_err(|_| ParseError::InvalidNumber {
        field: "level",
        value: level_raw.to_string(),
    })?;
    let nritems = u32::try_from(nritems_raw).map_err(|_| ParseError::InvalidNumber {
        field: "n",
        value: nritems_raw.to_string(),
    })?;

    Ok(ScanRecord {
        record_type,
        source: source.to_owned(),
        physical_offset,
        bytenr,
        owner,
        generation,
        level,
        nritems,
        first_key: Some(first_key),
        source_file: source_file.to_path_buf(),
        source_line,
    })
}

fn required_u64(
    fields: &HashMap<String, String>,
    field: &'static str,
) -> Result<u64, ParseError> {
    let value = fields
        .get(field)
        .ok_or(ParseError::MissingField(field))?;
    value
        .parse::<u64>()
        .map_err(|_| ParseError::InvalidNumber {
            field,
            value: value.clone(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ParseError;
    use crate::model::RecordType;
    use std::path::Path;

    #[test]
    fn parses_pri_record() {
        let record = parse_scan_line(
            "PRI|sdb|lv=31555584|bytenr=31555584|owner=81891|gen=3359953|level=1|n=185|key=0",
            Path::new("scan.log"),
            10,
        )
        .unwrap();
        assert_eq!(record.record_type, RecordType::Pri);
        assert_eq!(record.source, "sdb");
        assert_eq!(record.owner, 81891);
        assert_eq!(record.level, 1);
    }

    #[test]
    fn parses_reg_record_and_reordered_fields() {
        let record = parse_scan_line(
            "REG|sda|key=191|n=1|level=0|gen=56864|owner=7|bytenr=31719424|lv=40108032|extra=ignored",
            Path::new("scan.log"),
            2,
        )
        .unwrap();
        assert_eq!(record.record_type, RecordType::Reg);
        assert_eq!(record.first_key, Some(191));
        assert_eq!(record.physical_offset, 40108032);
    }

    #[test]
    fn rejects_missing_field() {
        let error = parse_scan_line(
            "PRI|sda|lv=1|owner=2|gen=3|level=0|n=1|key=0",
            Path::new("scan.log"),
            1,
        )
        .unwrap_err();
        assert_eq!(error, ParseError::MissingField("bytenr"));
    }

    #[test]
    fn rejects_duplicate_field() {
        let error = parse_scan_line(
            "PRI|sda|lv=1|lv=2|bytenr=1|owner=2|gen=3|level=0|n=1|key=0",
            Path::new("scan.log"),
            1,
        )
        .unwrap_err();
        assert_eq!(error, ParseError::DuplicateField("lv".to_owned()));
    }

    #[test]
    fn rejects_non_numeric_field() {
        let error = parse_scan_line(
            "PRI|sda|lv=nope|bytenr=1|owner=2|gen=3|level=0|n=1|key=0",
            Path::new("scan.log"),
            1,
        )
        .unwrap_err();
        assert!(matches!(
            error,
            ParseError::InvalidNumber { field: "lv", .. }
        ));
    }

    #[test]
    fn rejects_invalid_level() {
        let error = parse_scan_line(
            "PRI|sda|lv=1|bytenr=1|owner=2|gen=3|level=8|n=1|key=0",
            Path::new("scan.log"),
            1,
        )
        .unwrap_err();
        assert_eq!(error, ParseError::InvalidLevel(8));
    }
}
