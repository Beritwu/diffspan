//! Structured format comparison adapters (`diff-formats`).
//!
//! Provides pure-Rust, read-only structural parsing and comparison for JSON
//! (with RFC 6901 pointer paths and duplicate-key policy), XML (with
//! namespace URI resolution and element/attribute source spans), XLSX
//! workbooks, HTML tables, keyed JSON Pointer diffs, and JSONL streams.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod archive;
pub mod document;
pub mod html_table;
pub mod image;
pub mod json;
pub mod json_pointer;
pub mod jsonl;
pub mod media;
pub mod ocr;
pub mod parquet_scan;
pub mod records;
pub mod sheet_rules;
/// Real SQLite3 snapshot reader and WAL-aware comparator backed by `rusqlite`.
pub mod sqlite_rusqlite;
pub mod sqlite_snapshot;
pub mod syntax;
pub mod xlsx;
pub mod xlsx_write;
pub mod xml;
