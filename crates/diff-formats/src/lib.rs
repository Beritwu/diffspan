//! Core DiffSpan structured-format adapters.
//!
//! Pure-Rust parsers and comparators for JSON, JSONL, XML, CSV-family tables,
//! XLSX/XLSM workbooks, HTML tables, DOCX/PPTX/PDF/legacy DOC extraction,
//! archives, images, media containers, SQLite, Parquet, source syntax, and
//! optional local OCR. Visible-text equivalence and original-byte identity
//! are reported on independent axes. Parse failures keep byte evidence
//! instead of claiming equality.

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
