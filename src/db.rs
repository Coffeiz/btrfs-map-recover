// SPDX-License-Identifier: GPL-3.0-or-later

use crate::model::{
    BlockRow, CountEntry, DeltaCount, RecordType, ScanRecord, StatsReport,
};
use anyhow::{anyhow, Context, Result};
use rusqlite::types::Value;
use rusqlite::{params, params_from_iter, Connection, OpenFlags, Row};
use std::path::Path;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS blocks (
    id INTEGER PRIMARY KEY,
    source TEXT NOT NULL,
    physical_offset INTEGER NOT NULL,
    bytenr INTEGER NOT NULL,
    owner INTEGER NOT NULL,
    generation INTEGER NOT NULL,
    level INTEGER NOT NULL,
    nritems INTEGER NOT NULL,
    first_key INTEGER,
    record_type TEXT NOT NULL,
    source_file TEXT NOT NULL,
    source_line INTEGER NOT NULL,

    UNIQUE (
        source,
        physical_offset,
        bytenr,
        owner,
        generation,
        level,
        record_type
    )
);

CREATE INDEX IF NOT EXISTS idx_blocks_bytenr
ON blocks(bytenr);

CREATE INDEX IF NOT EXISTS idx_blocks_owner_level_generation
ON blocks(owner, level, generation);

CREATE INDEX IF NOT EXISTS idx_blocks_source_physical
ON blocks(source, physical_offset);

CREATE INDEX IF NOT EXISTS idx_blocks_generation
ON blocks(generation);

CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

INSERT INTO schema_meta(key, value)
VALUES ('schema_version', '1')
ON CONFLICT(key) DO NOTHING;
"#;

const INSERT_BLOCK: &str = r#"
INSERT OR IGNORE INTO blocks (
    source,
    physical_offset,
    bytenr,
    owner,
    generation,
    level,
    nritems,
    first_key,
    record_type,
    source_file,
    source_line
) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
"#;

pub struct Database {
    connection: Connection,
}

#[derive(Debug, Clone, Default)]
pub struct InsertBatchResult {
    pub inserted: u64,
    pub duplicates: u64,
    pub rejected: u64,
    pub rejections: Vec<RejectedRecord>,
}

#[derive(Debug, Clone)]
pub struct RejectedRecord {
    pub source_file: String,
    pub source_line: u64,
    pub reason: String,
}

impl Database {
    pub fn open_for_import(path: &Path) -> Result<Self> {
        let connection = Connection::open(path)
            .with_context(|| format!("failed to open SQLite database {}", path.display()))?;
        connection.execute_batch(
            "PRAGMA journal_mode = WAL;\nPRAGMA synchronous = NORMAL;\nPRAGMA temp_store = MEMORY;\nPRAGMA foreign_keys = ON;",
        )?;
        connection.execute_batch(SCHEMA)?;
        Ok(Self { connection })
    }

    pub fn open_read_only(path: &Path) -> Result<Self> {
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| format!("failed to open SQLite database {}", path.display()))?;
        Ok(Self { connection })
    }

    /// Inserts a batch of scanner records. A record whose owner/bytenr/etc.
    /// value doesn't fit in SQLite's signed 64-bit INTEGER (e.g. a scanner
    /// bit-flip producing `owner=u64::MAX-6`) is malformed evidence, not a
    /// reason to abort the whole import: it is skipped and reported back as
    /// rejected, exactly like a line the parser itself couldn't understand.
    pub fn insert_batch(&mut self, records: &[ScanRecord]) -> Result<InsertBatchResult> {
        if records.is_empty() {
            return Ok(InsertBatchResult::default());
        }

        let transaction = self.connection.transaction()?;
        let mut statement = transaction.prepare_cached(INSERT_BLOCK)?;
        let mut result = InsertBatchResult::default();

        for record in records {
            let converted = (|| -> Result<(i64, i64, i64, i64, Option<i64>, i64)> {
                Ok((
                    u64_to_i64(record.physical_offset, "physical_offset")?,
                    u64_to_i64(record.bytenr, "bytenr")?,
                    u64_to_i64(record.owner, "owner")?,
                    u64_to_i64(record.generation, "generation")?,
                    record.first_key.map(|value| u64_to_i64(value, "first_key")).transpose()?,
                    u64_to_i64(record.source_line, "source_line")?,
                ))
            })();

            let (physical_offset, bytenr, owner, generation, first_key, source_line) = match converted {
                Ok(values) => values,
                Err(error) => {
                    result.rejected += 1;
                    result.rejections.push(RejectedRecord {
                        source_file: record.source_file.display().to_string(),
                        source_line: record.source_line,
                        reason: error.to_string(),
                    });
                    continue;
                }
            };

            let record_type = record.record_type.to_string();
            let source_file = record.source_file.to_string_lossy();
            let changed = statement.execute(params![
                record.source.as_str(),
                physical_offset,
                bytenr,
                owner,
                generation,
                i64::from(record.level),
                i64::from(record.nritems),
                first_key,
                record_type.as_str(),
                &*source_file,
                source_line,
            ])?;

            if changed == 1 {
                result.inserted += 1;
            } else {
                result.duplicates += 1;
            }
        }

        drop(statement);
        transaction.commit()?;
        Ok(result)
    }

    pub fn stats(&self, owner: Option<u64>) -> Result<StatsReport> {
        let owner_parameter = owner
            .map(|value| u64_to_i64(value, "owner"))
            .transpose()?;

        let total_records = self.scalar_u64(
            "SELECT COUNT(*) FROM blocks WHERE (?1 IS NULL OR owner = ?1)",
            owner_parameter,
        )?;
        let unique_bytenr = self.scalar_u64(
            "SELECT COUNT(DISTINCT bytenr) FROM blocks WHERE (?1 IS NULL OR owner = ?1)",
            owner_parameter,
        )?;

        let (min_bytenr, max_bytenr) = self.connection.query_row(
            "SELECT MIN(bytenr), MAX(bytenr) FROM blocks WHERE (?1 IS NULL OR owner = ?1)",
            params![owner_parameter],
            |row| {
                let min_value: Option<i64> = row.get(0)?;
                let max_value: Option<i64> = row.get(1)?;
                Ok((min_value, max_value))
            },
        )?;

        let bytenr_with_multiple_physical_candidates = self.scalar_u64(
            r#"
SELECT COUNT(*) FROM (
    SELECT bytenr
    FROM blocks
    WHERE (?1 IS NULL OR owner = ?1)
    GROUP BY bytenr
    HAVING COUNT(DISTINCT source || ':' || printf('%lld', physical_offset)) > 1
)
"#,
            owner_parameter,
        )?;

        let maximum_physical_candidates_per_bytenr = self.scalar_u64(
            r#"
SELECT COALESCE(MAX(copy_count), 0) FROM (
    SELECT COUNT(DISTINCT source || ':' || printf('%lld', physical_offset)) AS copy_count
    FROM blocks
    WHERE (?1 IS NULL OR owner = ?1)
    GROUP BY bytenr
)
"#,
            owner_parameter,
        )?;

        let (delta_min, delta_max) = self.connection.query_row(
            r#"
SELECT MIN(physical_offset - bytenr), MAX(physical_offset - bytenr)
FROM blocks
WHERE (?1 IS NULL OR owner = ?1)
"#,
            params![owner_parameter],
            |row| Ok((row.get::<_, Option<i64>>(0)?, row.get::<_, Option<i64>>(1)?)),
        )?;

        Ok(StatsReport {
            owner_filter: owner,
            total_records,
            unique_bytenr,
            min_bytenr: optional_i64_to_u64(min_bytenr, "min_bytenr")?,
            max_bytenr: optional_i64_to_u64(max_bytenr, "max_bytenr")?,
            by_source: self.grouped_counts("source", owner_parameter)?,
            by_record_type: self.grouped_counts("record_type", owner_parameter)?,
            by_owner: self.grouped_counts("owner", owner_parameter)?,
            by_level: self.grouped_counts("level", owner_parameter)?,
            bytenr_with_multiple_physical_candidates,
            maximum_physical_candidates_per_bytenr,
            delta_min,
            delta_max,
            top_deltas: self.top_deltas(owner_parameter)?,
        })
    }

    pub fn find_bytenr(&self, bytenr: u64) -> Result<Vec<BlockRow>> {
        let mut statement = self.connection.prepare(
            r#"
SELECT id, source, physical_offset, bytenr, owner, generation, level,
       nritems, first_key, record_type, source_file, source_line
FROM blocks
WHERE bytenr = ?1
ORDER BY source ASC, physical_offset ASC, generation DESC
"#,
        )?;
        let rows = statement.query_map(
            params![u64_to_i64(bytenr, "bytenr")?],
            row_to_block,
        )?;
        collect_rows(rows)
    }

    pub fn roots(
        &self,
        owner: u64,
        level: Option<u8>,
        min_generation: Option<u64>,
        limit: usize,
    ) -> Result<Vec<BlockRow>> {
        let mut sql = String::from(
            r#"
SELECT id, source, physical_offset, bytenr, owner, generation, level,
       nritems, first_key, record_type, source_file, source_line
FROM blocks
WHERE owner = ?
"#,
        );
        let mut parameters = vec![Value::Integer(u64_to_i64(owner, "owner")?)];

        if let Some(level) = level {
            sql.push_str(" AND level = ?");
            parameters.push(Value::Integer(i64::from(level)));
        } else {
            sql.push_str(" AND level > 0");
        }

        if let Some(generation) = min_generation {
            sql.push_str(" AND generation >= ?");
            parameters.push(Value::Integer(u64_to_i64(generation, "min_generation")?));
        }

        sql.push_str(" ORDER BY level DESC, generation DESC, bytenr ASC");
        sql.push_str(" LIMIT ?");
        parameters.push(Value::Integer(i64::try_from(limit).context("limit exceeds i64")?));

        let mut statement = self.connection.prepare(&sql)?;
        let rows = statement.query_map(params_from_iter(parameters.iter()), row_to_block)?;
        collect_rows(rows)
    }

    /// Return every indexed tree block, including level-0 leaves.  Inventory
    /// construction needs the complete owner universe; fast selection decides
    /// later whether internal nodes or leaf fallback candidates are preferred.
    pub fn all_indexed_blocks(&self) -> Result<Vec<BlockRow>> {
        let mut statement = self.connection.prepare(
            "SELECT id, source, physical_offset, bytenr, owner, generation, level, nritems, first_key, record_type, source_file, source_line FROM blocks ORDER BY owner ASC, generation ASC, level ASC, bytenr ASC, physical_offset ASC",
        )?;
        let rows = statement.query_map([], row_to_block)?;
        collect_rows(rows)
    }

    fn scalar_u64(&self, sql: &str, owner: Option<i64>) -> Result<u64> {
        let value: i64 = self
            .connection
            .query_row(sql, params![owner], |row| row.get(0))?;
        i64_to_u64(value, "count")
    }

    fn grouped_counts(&self, column: &str, owner: Option<i64>) -> Result<Vec<CountEntry>> {
        let allowed = ["source", "record_type", "owner", "level"];
        if !allowed.contains(&column) {
            return Err(anyhow!("unsupported grouped-count column: {column}"));
        }

        let sql = format!(
            "SELECT CAST({column} AS TEXT), COUNT(*) \
             FROM blocks \
             WHERE (?1 IS NULL OR owner = ?1) \
             GROUP BY {column} \
             ORDER BY COUNT(*) DESC, {column} ASC"
        );
        let mut statement = self.connection.prepare(&sql)?;
        let rows = statement.query_map(params![owner], |row| {
            let count: i64 = row.get(1)?;
            Ok((row.get::<_, String>(0)?, count))
        })?;

        let mut result = Vec::new();
        for row in rows {
            let (mut key, count) = row?;
            if column == "owner" && key == "-9" {
                key = DATA_RELOC_OWNER.to_string();
            }
            result.push(CountEntry {
                key,
                count: i64_to_u64(count, "group count")?,
            });
        }
        Ok(result)
    }

    fn top_deltas(&self, owner: Option<i64>) -> Result<Vec<DeltaCount>> {
        let mut statement = self.connection.prepare(
            r#"
SELECT physical_offset - bytenr AS delta, COUNT(*) AS item_count
FROM blocks
WHERE (?1 IS NULL OR owner = ?1)
GROUP BY delta
ORDER BY item_count DESC, delta ASC
LIMIT 10
"#,
        )?;
        let rows = statement.query_map(params![owner], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
        })?;
        let mut result = Vec::new();
        for row in rows {
            let (delta, count) = row?;
            result.push(DeltaCount {
                delta,
                count: i64_to_u64(count, "delta count")?,
            });
        }
        Ok(result)
    }
}

fn row_to_block(row: &Row<'_>) -> rusqlite::Result<BlockRow> {
    let record_type_text: String = row.get(9)?;
    let record_type = match record_type_text.as_str() {
        "PRI" => RecordType::Pri,
        "REG" => RecordType::Reg,
        "FORENSIC" => RecordType::Forensic,
        other => {
            return Err(rusqlite::Error::FromSqlConversionFailure(
                9,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("unknown record type in database: {other}"),
                )),
            ))
        }
    };

    Ok(BlockRow {
        id: row.get(0)?,
        source: row.get(1)?,
        physical_offset: sql_nonnegative_u64(row, 2)?,
        bytenr: sql_nonnegative_u64(row, 3)?,
        owner: match row.get::<_, i64>(4)? {
            -9 => DATA_RELOC_OWNER,
            _ => sql_nonnegative_u64(row, 4)?,
        },
        generation: sql_nonnegative_u64(row, 5)?,
        level: sql_nonnegative_u8(row, 6)?,
        nritems: sql_nonnegative_u32(row, 7)?,
        first_key: sql_optional_nonnegative_u64(row, 8)?,
        record_type,
        source_file: row.get(10)?,
        source_line: sql_nonnegative_u64(row, 11)?,
    })
}

fn collect_rows<T, F>(rows: rusqlite::MappedRows<'_, F>) -> Result<Vec<T>>
where
    F: FnMut(&Row<'_>) -> rusqlite::Result<T>,
{
    let mut result = Vec::new();
    for row in rows {
        result.push(row?);
    }
    Ok(result)
}

// Linux BTRFS_DATA_RELOC_TREE_OBJECTID = -9ULL. Only this reserved
// object id gets signed storage; arbitrary overflow is still rejected.
const DATA_RELOC_OWNER: u64 = (-9i64) as u64;

fn u64_to_i64(value: u64, field: &str) -> Result<i64> {
    if field == "owner" && value == DATA_RELOC_OWNER {
        return Ok(-9);
    }
    i64::try_from(value).with_context(|| format!("{field}={value} exceeds SQLite INTEGER range"))
}

fn i64_to_u64(value: i64, field: &str) -> Result<u64> {
    u64::try_from(value).with_context(|| format!("{field} contains negative SQLite value {value}"))
}

fn optional_i64_to_u64(value: Option<i64>, field: &str) -> Result<Option<u64>> {
    value.map(|item| i64_to_u64(item, field)).transpose()
}

fn sql_nonnegative_u64(row: &Row<'_>, index: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(index)?;
    u64::try_from(value).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Integer,
            Box::new(error),
        )
    })
}

fn sql_optional_nonnegative_u64(row: &Row<'_>, index: usize) -> rusqlite::Result<Option<u64>> {
    let value: Option<i64> = row.get(index)?;
    value
        .map(|item| {
            u64::try_from(item).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    index,
                    rusqlite::types::Type::Integer,
                    Box::new(error),
                )
            })
        })
        .transpose()
}

fn sql_nonnegative_u8(row: &Row<'_>, index: usize) -> rusqlite::Result<u8> {
    let value: i64 = row.get(index)?;
    u8::try_from(value).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Integer,
            Box::new(error),
        )
    })
}

fn sql_nonnegative_u32(row: &Row<'_>, index: usize) -> rusqlite::Result<u32> {
    let value: i64 = row.get(index)?;
    u32::try_from(value).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Integer,
            Box::new(error),
        )
    })
}
