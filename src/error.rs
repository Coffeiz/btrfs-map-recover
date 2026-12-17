// SPDX-License-Identifier: GPL-3.0-or-later

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ParseError {
    #[error("expected TYPE|SOURCE|key=value..., got fewer than three fields")]
    MalformedLine,

    #[error("unknown record type `{0}`")]
    UnknownRecordType(String),

    #[error("source is empty")]
    EmptySource,

    #[error("invalid field `{0}`; expected key=value")]
    InvalidField(String),

    #[error("duplicate field `{0}`")]
    DuplicateField(String),

    #[error("missing required field `{0}`")]
    MissingField(&'static str),

    #[error("invalid numeric value for `{field}`: `{value}`")]
    InvalidNumber { field: &'static str, value: String },

    #[error("node level {0} is invalid; Btrfs tree levels must be between 0 and 7")]
    InvalidLevel(u64),
}
