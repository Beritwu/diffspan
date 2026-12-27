//! Pure-Rust bounded Apache Parquet columnar reader and partition comparator.
//!
//! Reads and writes genuine Apache Parquet files (`PAR1` leading/trailing
//! magic, Thrift `TCompactProtocol` `FileMetaData` footer and `PageHeader`
//! framing, DataPage v1/v2, `DictionaryPage`, hybrid RLE/bit-packed levels and
//! dictionary indices, `UNCOMPRESSED`, `GZIP`, `SNAPPY`, `ZSTD`, `LZ4`, and
//! `LZ4_RAW` codecs, and IEEE CRC-32 page verification). Partition metadata is stored in standard Parquet
//! `key_value_metadata` so encoded bytes remain readable by any compliant
//! Parquet reader while comparison stays invariant to codec choice, row-group
//! order, and row-group splitting.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write};

/// File framing magic required at both ends of a Parquet container.
const PAR1: &[u8; 4] = b"PAR1";
/// Standard `key_value_metadata` key storing per-row-group partition labels.
const PARTITION_KV_KEY: &str = "diffspan.partition_paths";

// Parquet physical types (`parquet::Type`).
const PHYS_BOOLEAN: i32 = 0;
const PHYS_INT32: i32 = 1;
const PHYS_INT64: i32 = 2;
const PHYS_INT96: i32 = 3;
const PHYS_FLOAT: i32 = 4;
const PHYS_DOUBLE: i32 = 5;
const PHYS_BYTE_ARRAY: i32 = 6;
const PHYS_FIXED_LEN_BYTE_ARRAY: i32 = 7;

// Parquet converted types (`parquet::ConvertedType`).
const CONV_UTF8: i32 = 0;
const CONV_ENUM: i32 = 4;
const CONV_DECIMAL: i32 = 5;
const CONV_DATE: i32 = 6;
const CONV_TIMESTAMP_MILLIS: i32 = 9;
const CONV_TIMESTAMP_MICROS: i32 = 10;
const CONV_UINT_8: i32 = 11;
const CONV_UINT_16: i32 = 12;
const CONV_UINT_32: i32 = 13;
const CONV_UINT_64: i32 = 14;
const CONV_JSON: i32 = 19;

// Parquet repetition types (`parquet::FieldRepetitionType`).
const REP_REQUIRED: i32 = 0;
const REP_OPTIONAL: i32 = 1;
const REP_REPEATED: i32 = 2;

// Parquet encodings (`parquet::Encoding`).
const ENC_PLAIN: i32 = 0;
const ENC_PLAIN_DICTIONARY: i32 = 2;
const ENC_RLE: i32 = 3;
const ENC_BIT_PACKED: i32 = 4;
const ENC_DELTA_BINARY_PACKED: i32 = 5;
const ENC_DELTA_LENGTH_BYTE_ARRAY: i32 = 6;
const ENC_DELTA_BYTE_ARRAY: i32 = 7;
const ENC_RLE_DICTIONARY: i32 = 8;

// Parquet compression codecs (`parquet::CompressionCodec`).
const CODEC_UNCOMPRESSED: i32 = 0;
const CODEC_SNAPPY: i32 = 1;
const CODEC_GZIP: i32 = 2;
const CODEC_LZO: i32 = 3;
const CODEC_BROTLI: i32 = 4;
const CODEC_LZ4: i32 = 5;
const CODEC_ZSTD: i32 = 6;
const CODEC_LZ4_RAW: i32 = 7;

// Parquet page types (`parquet::PageType`).
const PAGE_DATA: i32 = 0;
const PAGE_INDEX: i32 = 1;
const PAGE_DICTIONARY: i32 = 2;
const PAGE_DATA_V2: i32 = 3;

/// Standard IEEE CRC-32 (polynomial `0xEDB8_8320`) backed by `crc32fast`.
fn crc32_ieee(bytes: &[u8]) -> u32 {
    crc32fast::hash(bytes)
}

fn gzip_bytes(raw: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(raw)?;
    enc.finish()
}

fn gunzip_bounded(raw: &[u8], expected_len: usize, max_allowed: usize) -> Result<Vec<u8>, ()> {
    if expected_len > max_allowed {
        return Err(());
    }
    let mut out = Vec::with_capacity(expected_len.min(64 * 1024));
    let mut limited =
        flate2::read::GzDecoder::new(raw).take((max_allowed as u64).saturating_add(1));
    limited.read_to_end(&mut out).map_err(|_| ())?;
    if out.len() > max_allowed || out.len() != expected_len {
        return Err(());
    }
    Ok(out)
}

/// Decompress a single page (or DataPageV2 value) payload with bounded output.
///
/// Every codec verifies the decoded length equals `expected_len` and never
/// retains more than `max_allowed` bytes. `CODEC_LZO`, `CODEC_BROTLI` and
/// unknown codec ids are rejected before reaching this helper.
fn decompress_page_payload(
    codec: i32,
    comp_slice: &[u8],
    expected_len: usize,
    max_allowed: usize,
) -> Result<Vec<u8>, ()> {
    if expected_len > max_allowed {
        return Err(());
    }
    match codec {
        CODEC_UNCOMPRESSED => {
            if comp_slice.len() != expected_len {
                return Err(());
            }
            Ok(comp_slice.to_vec())
        }
        CODEC_GZIP => gunzip_bounded(comp_slice, expected_len, max_allowed),
        CODEC_SNAPPY => {
            let declared = snap::raw::decompress_len(comp_slice).map_err(|_| ())?;
            if declared != expected_len {
                return Err(());
            }
            let mut decoder = snap::raw::Decoder::new();
            let out = decoder.decompress_vec(comp_slice).map_err(|_| ())?;
            if out.len() != expected_len {
                return Err(());
            }
            Ok(out)
        }
        CODEC_ZSTD => {
            let decoder = ruzstd::decoding::StreamingDecoder::new(std::io::Cursor::new(comp_slice))
                .map_err(|_| ())?;
            let mut out = Vec::with_capacity(expected_len.min(64 * 1024));
            let mut limited = decoder.take((max_allowed as u64).saturating_add(1));
            limited.read_to_end(&mut out).map_err(|_| ())?;
            if out.len() > max_allowed || out.len() != expected_len {
                return Err(());
            }
            Ok(out)
        }
        CODEC_LZ4_RAW => decompress_lz4_raw(comp_slice, expected_len, max_allowed),
        CODEC_LZ4 => decompress_lz4_legacy(comp_slice, expected_len, max_allowed),
        _ => Err(()),
    }
}

fn decompress_lz4_raw(
    comp_slice: &[u8],
    expected_len: usize,
    max_allowed: usize,
) -> Result<Vec<u8>, ()> {
    if expected_len > max_allowed {
        return Err(());
    }
    let out = lz4_flex::block::decompress(comp_slice, expected_len).map_err(|_| ())?;
    if out.len() != expected_len {
        return Err(());
    }
    Ok(out)
}

/// Decode Parquet's legacy `LZ4` codec: Hadoop-style framing of raw LZ4 blocks,
/// falling back to a bare raw LZ4 block for producers that omit the framing.
fn decompress_lz4_legacy(
    comp_slice: &[u8],
    expected_len: usize,
    max_allowed: usize,
) -> Result<Vec<u8>, ()> {
    if expected_len > max_allowed {
        return Err(());
    }
    if let Some(framed) = decompress_lz4_hadoop_framed(comp_slice, expected_len, max_allowed) {
        return Ok(framed);
    }
    decompress_lz4_raw(comp_slice, expected_len, max_allowed)
}

/// Try to decode Hadoop-framed LZ4 blocks
/// (`[BE u32 uncompressed_len][BE u32 compressed_len][raw LZ4 block]...`).
///
/// Returns `None` when the input does not consume exactly as valid framing or
/// does not yield exactly `expected_len` bytes; all allocations are bounded by
/// `expected_len` and `max_allowed`.
fn decompress_lz4_hadoop_framed(
    comp_slice: &[u8],
    expected_len: usize,
    max_allowed: usize,
) -> Option<Vec<u8>> {
    if comp_slice.len() < 8 {
        return None;
    }
    let mut out = Vec::with_capacity(expected_len.min(64 * 1024));
    let mut pos = 0usize;
    while pos < comp_slice.len() {
        let header_end = pos.checked_add(8)?;
        if header_end > comp_slice.len() {
            return None;
        }
        let block_uncomp = u32::from_be_bytes(comp_slice[pos..pos + 4].try_into().ok()?) as usize;
        let block_comp =
            u32::from_be_bytes(comp_slice[pos + 4..header_end].try_into().ok()?) as usize;
        if block_uncomp == 0 || block_comp == 0 {
            return None;
        }
        let block_end = header_end.checked_add(block_comp)?;
        if block_end > comp_slice.len() {
            return None;
        }
        let remaining = expected_len.checked_sub(out.len())?;
        if block_uncomp > remaining {
            return None;
        }
        if out.len().checked_add(block_uncomp)? > max_allowed {
            return None;
        }
        let decoded =
            lz4_flex::block::decompress(&comp_slice[header_end..block_end], block_uncomp).ok()?;
        if decoded.len() != block_uncomp {
            return None;
        }
        out.extend_from_slice(&decoded);
        pos = block_end;
    }
    if out.len() == expected_len {
        Some(out)
    } else {
        None
    }
}

/// Compression applied to encoded column chunks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompressionKind {
    /// Payload stored verbatim.
    Uncompressed,
    /// Payload compressed with gzip.
    Gzip,
}

/// Logical type of a column.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ColKind {
    /// Signed 64-bit integer.
    Int64,
    /// Fixed-scale decimal; `scale` is the number of fractional digits.
    Decimal {
        /// Number of fractional digits.
        scale: u8,
    },
    /// UTF-8 text, never null.
    Utf8,
    /// UTC timestamp in microseconds since the epoch.
    TimestampUtcMicros,
    /// Nested nullable text where `Null` and `""` are distinct values.
    NestedNullableUtf8,
}

/// One decoded cell value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CellDatum {
    /// SQL-style null.
    Null,
    /// Signed 64-bit integer.
    Int64(i64),
    /// Decimal stored as an integer mantissa with its scale.
    DecimalScaled {
        /// Unscaled signed 128-bit mantissa.
        mantissa: i128,
        /// Fractional decimal digit scale.
        scale: u8,
    },
    /// UTF-8 text.
    Text(String),
    /// UTC timestamp in microseconds since the epoch.
    TimestampMicros(i64),
}

/// A named column with its logical kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnDef {
    /// Column name, unique within a schema.
    pub name: String,
    /// Logical kind of the column.
    pub kind: ColKind,
}

/// One row group: rows of cells plus optional partition location and codec.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RowGroupInput {
    /// Partition path the group was written from, if any.
    pub partition_path: Option<String>,
    /// Compression used for the group's column chunks.
    pub codec: CompressionKind,
    /// Rows; each row holds one cell per schema column, in schema order.
    pub rows: Vec<Vec<CellDatum>>,
}

/// Errors produced by encoding or bounded comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ParquetError {
    /// `PAR1` magic missing or footer framing inconsistent, or a key column
    /// name is absent from the schema.
    InvalidMagic,
    /// A column chunk uses a compression codec that is not supported by this
    /// reader (for example `LZO` or `BROTLI`, or an unknown codec identifier).
    UnsupportedCompression {
        /// Zero-based index of the offending row group.
        row_group: usize,
        /// Name of the offending column.
        column: String,
        /// Numeric Parquet compression codec identifier.
        codec: i32,
        /// Human-readable codec name.
        name: String,
    },
    /// A column chunk failed its checksum, was truncated, or held a value
    /// that violates its column kind.
    CorruptPage {
        /// Zero-based index of the offending row group.
        row_group: usize,
        /// Name of the offending column.
        column: String,
        /// Human-readable failure detail.
        detail: String,
    },
    /// Decoded byte budget exhausted.
    BudgetExceeded {
        /// Bytes consumed including the triggering chunk.
        used: usize,
        /// Configured budget limit.
        limit: usize,
    },
    /// Decimal value violates the column scale or the bounded mantissa
    /// range.
    DecimalOutOfRange {
        /// Name of the offending column.
        column: String,
        /// Human-readable failure detail.
        detail: String,
    },
}

/// Outcome of comparing two Parquet byte streams.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParquetCompareReport {
    /// True when no row differences were found.
    pub equivalent: bool,
    /// Total row groups decoded from both inputs.
    pub row_groups_compared: usize,
    /// Sorted key strings occurring more than once across all groups of
    /// either side; format `partition#key-cell reprs joined by \x1f`.
    pub duplicate_keys: Vec<String>,
    /// Per-key row differences as `(key, left_row, right_row)`; `""` on one
    /// side means that row version is absent there.
    pub row_diffs: Vec<(String, String, String)>,
    /// Normalized schema differences between the two inputs (column count,
    /// path, physical/logical type, repetition, precision and scale).
    pub schema_diffs: Vec<String>,
}

// ---------------------------------------------------------------------------
// Pure-Rust Thrift TCompactProtocol encoder & decoder
// ---------------------------------------------------------------------------

mod compact {
    pub const TYPE_STOP: u8 = 0;
    pub const TYPE_BOOL_TRUE: u8 = 1;
    pub const TYPE_BOOL_FALSE: u8 = 2;
    pub const TYPE_BYTE: u8 = 3;
    pub const TYPE_I16: u8 = 4;
    pub const TYPE_I32: u8 = 5;
    pub const TYPE_I64: u8 = 6;
    pub const TYPE_DOUBLE: u8 = 7;
    pub const TYPE_BINARY: u8 = 8;
    pub const TYPE_LIST: u8 = 9;
    pub const TYPE_SET: u8 = 10;
    pub const TYPE_MAP: u8 = 11;
    pub const TYPE_STRUCT: u8 = 12;
    pub const TYPE_UUID: u8 = 13;

    pub fn encode_zigzag32(n: i32) -> u32 {
        ((n << 1) ^ (n >> 31)) as u32
    }

    pub fn decode_zigzag32(v: u32) -> i32 {
        ((v >> 1) as i32) ^ -((v & 1) as i32)
    }

    pub fn encode_zigzag64(n: i64) -> u64 {
        ((n << 1) ^ (n >> 63)) as u64
    }

    pub fn decode_zigzag64(v: u64) -> i64 {
        ((v >> 1) as i64) ^ -((v & 1) as i64)
    }

    pub struct Writer {
        pub buf: Vec<u8>,
        last_field: Vec<i16>,
    }

    impl Writer {
        pub fn new() -> Self {
            Self {
                buf: Vec::new(),
                last_field: vec![0],
            }
        }

        pub fn write_uvarint(&mut self, mut v: u64) {
            loop {
                let byte = (v & 0x7F) as u8;
                v >>= 7;
                if v == 0 {
                    self.buf.push(byte);
                    break;
                }
                self.buf.push(byte | 0x80);
            }
        }

        pub fn write_field_header(&mut self, field_id: i16, type_id: u8) {
            let last = *self.last_field.last().unwrap_or(&0);
            let delta = field_id.checked_sub(last);
            if let Some(d) = delta.filter(|&d| (1..=15).contains(&d)) {
                self.buf.push(((d as u8) << 4) | (type_id & 0x0F));
            } else {
                self.buf.push(type_id & 0x0F);
                self.write_uvarint(u64::from(encode_zigzag32(i32::from(field_id))));
            }
            if let Some(top) = self.last_field.last_mut() {
                *top = field_id;
            }
        }

        pub fn write_struct_begin(&mut self) {
            self.last_field.push(0);
        }

        pub fn write_struct_end(&mut self) {
            self.buf.push(TYPE_STOP);
            self.last_field.pop();
        }

        pub fn write_bool_field(&mut self, field_id: i16, v: bool) {
            let tid = if v { TYPE_BOOL_TRUE } else { TYPE_BOOL_FALSE };
            self.write_field_header(field_id, tid);
        }

        pub fn write_i32_field(&mut self, field_id: i16, v: i32) {
            self.write_field_header(field_id, TYPE_I32);
            self.write_uvarint(u64::from(encode_zigzag32(v)));
        }

        pub fn write_i64_field(&mut self, field_id: i16, v: i64) {
            self.write_field_header(field_id, TYPE_I64);
            self.write_uvarint(encode_zigzag64(v));
        }

        pub fn write_binary_field(&mut self, field_id: i16, bytes: &[u8]) {
            self.write_field_header(field_id, TYPE_BINARY);
            self.write_uvarint(bytes.len() as u64);
            self.buf.extend_from_slice(bytes);
        }

        pub fn write_str_field(&mut self, field_id: i16, s: &str) {
            self.write_binary_field(field_id, s.as_bytes());
        }

        pub fn write_list_header(&mut self, elem_type: u8, len: usize) {
            if len < 15 {
                self.buf.push(((len as u8) << 4) | (elem_type & 0x0F));
            } else {
                self.buf.push(0xF0 | (elem_type & 0x0F));
                self.write_uvarint(len as u64);
            }
        }
    }

    pub struct Reader<'a> {
        buf: &'a [u8],
        pos: usize,
    }

    impl<'a> Reader<'a> {
        pub fn new(buf: &'a [u8]) -> Self {
            Self { buf, pos: 0 }
        }

        pub fn pos(&self) -> usize {
            self.pos
        }

        fn read_u8(&mut self) -> Result<u8, ()> {
            let b = *self.buf.get(self.pos).ok_or(())?;
            self.pos += 1;
            Ok(b)
        }

        fn take(&mut self, n: usize) -> Result<&'a [u8], ()> {
            let end = self.pos.checked_add(n).ok_or(())?;
            let slice = self.buf.get(self.pos..end).ok_or(())?;
            self.pos = end;
            Ok(slice)
        }

        pub fn read_uvarint64(&mut self) -> Result<u64, ()> {
            let mut result = 0u64;
            let mut shift = 0u32;
            loop {
                let b = self.read_u8()?;
                if shift >= 64 || (shift == 63 && b > 1) {
                    return Err(());
                }
                result |= u64::from(b & 0x7F) << shift;
                if b & 0x80 == 0 {
                    return Ok(result);
                }
                shift += 7;
            }
        }

        pub fn read_uvarint32(&mut self) -> Result<u32, ()> {
            let v = self.read_uvarint64()?;
            u32::try_from(v).map_err(|_| ())
        }

        pub fn read_i16(&mut self) -> Result<i16, ()> {
            let v = self.read_i32()?;
            i16::try_from(v).map_err(|_| ())
        }

        pub fn read_i32(&mut self) -> Result<i32, ()> {
            let v = self.read_uvarint32()?;
            Ok(decode_zigzag32(v))
        }

        pub fn read_i64(&mut self) -> Result<i64, ()> {
            let v = self.read_uvarint64()?;
            Ok(decode_zigzag64(v))
        }

        pub fn read_i8(&mut self) -> Result<i8, ()> {
            Ok(self.read_u8()? as i8)
        }

        pub fn read_binary(&mut self) -> Result<&'a [u8], ()> {
            let len = self.read_uvarint32()? as usize;
            self.take(len)
        }

        pub fn read_string(&mut self) -> Result<String, ()> {
            let raw = self.read_binary()?;
            std::str::from_utf8(raw).map(str::to_string).map_err(|_| ())
        }

        pub fn read_field_header(&mut self, last_field: &mut i16) -> Result<Option<(i16, u8)>, ()> {
            let b = self.read_u8()?;
            let tid = b & 0x0F;
            if tid == TYPE_STOP {
                return Ok(None);
            }
            let delta = (b >> 4) & 0x0F;
            let field_id = if delta != 0 {
                last_field.checked_add(i16::from(delta)).ok_or(())?
            } else {
                self.read_i16()?
            };
            *last_field = field_id;
            Ok(Some((field_id, tid)))
        }

        pub fn read_list_header(&mut self) -> Result<(u8, usize), ()> {
            let b = self.read_u8()?;
            let elem_type = b & 0x0F;
            let size_nibble = (b >> 4) & 0x0F;
            let len = if size_nibble == 15 {
                self.read_uvarint32()? as usize
            } else {
                usize::from(size_nibble)
            };
            Ok((elem_type, len))
        }

        pub fn skip_field(&mut self, tid: u8, depth: usize) -> Result<(), ()> {
            if depth > 64 {
                return Err(());
            }
            match tid {
                TYPE_BOOL_TRUE | TYPE_BOOL_FALSE => Ok(()),
                TYPE_BYTE => {
                    self.read_u8()?;
                    Ok(())
                }
                TYPE_I16 | TYPE_I32 | TYPE_I64 => {
                    self.read_uvarint64()?;
                    Ok(())
                }
                TYPE_DOUBLE => {
                    self.take(8)?;
                    Ok(())
                }
                TYPE_BINARY => {
                    let len = self.read_uvarint32()? as usize;
                    self.take(len)?;
                    Ok(())
                }
                TYPE_UUID => {
                    self.take(16)?;
                    Ok(())
                }
                TYPE_STRUCT => {
                    let mut last = 0i16;
                    while let Some((_, ft)) = self.read_field_header(&mut last)? {
                        self.skip_field(ft, depth + 1)?;
                    }
                    Ok(())
                }
                TYPE_LIST | TYPE_SET => {
                    let (elem_type, len) = self.read_list_header()?;
                    for _ in 0..len {
                        self.skip_collection_elem(elem_type, depth + 1)?;
                    }
                    Ok(())
                }
                TYPE_MAP => {
                    let len = self.read_uvarint32()? as usize;
                    if len == 0 {
                        return Ok(());
                    }
                    let kv = self.read_u8()?;
                    let kt = (kv >> 4) & 0x0F;
                    let vt = kv & 0x0F;
                    for _ in 0..len {
                        self.skip_collection_elem(kt, depth + 1)?;
                        self.skip_collection_elem(vt, depth + 1)?;
                    }
                    Ok(())
                }
                _ => Err(()),
            }
        }

        fn skip_collection_elem(&mut self, elem_type: u8, depth: usize) -> Result<(), ()> {
            if elem_type == TYPE_BOOL_TRUE || elem_type == TYPE_BOOL_FALSE {
                self.read_u8()?;
                Ok(())
            } else {
                self.skip_field(elem_type, depth)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Parquet Thrift metadata structures
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum LogicalTypeInfo {
    String,
    Decimal { scale: i32, precision: Option<i32> },
    Date,
    Timestamp { unit: TimestampUnit },
    Integer { bit_width: i8, is_signed: bool },
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TimestampUnit {
    Millis,
    Micros,
    Nanos,
}

#[derive(Debug, Clone)]
struct SchemaElement {
    phys_type: Option<i32>,
    type_length: Option<i32>,
    repetition_type: Option<i32>,
    name: String,
    num_children: Option<i32>,
    converted_type: Option<i32>,
    scale: Option<i32>,
    precision: Option<i32>,
    logical_type: Option<LogicalTypeInfo>,
}

#[derive(Debug, Clone)]
struct KeyValue {
    key: String,
    value: Option<String>,
}

#[derive(Debug, Clone)]
struct ColumnMetaData {
    phys_type: i32,
    encodings: Vec<i32>,
    path_in_schema: Vec<String>,
    codec: i32,
    num_values: i64,
    total_compressed_size: i64,
    data_page_offset: i64,
    dictionary_page_offset: Option<i64>,
}

#[derive(Debug, Clone)]
struct ColumnChunkMeta {
    meta_data: Option<ColumnMetaData>,
}

#[derive(Debug, Clone)]
struct RowGroupMeta {
    columns: Vec<ColumnChunkMeta>,
    num_rows: i64,
}

#[derive(Debug, Clone)]
struct FileMetaData {
    version: i32,
    schema: Vec<SchemaElement>,
    num_rows: i64,
    row_groups: Vec<RowGroupMeta>,
    key_value_metadata: Vec<KeyValue>,
}

#[derive(Debug, Clone)]
struct DataPageHeaderV1 {
    num_values: i32,
    encoding: i32,
    definition_level_encoding: i32,
    repetition_level_encoding: i32,
}

#[derive(Debug, Clone)]
struct DictionaryPageHeader {
    num_values: i32,
    encoding: i32,
}

#[derive(Debug, Clone)]
struct DataPageHeaderV2 {
    num_values: i32,
    encoding: i32,
    definition_levels_byte_length: i32,
    repetition_levels_byte_length: i32,
    is_compressed: Option<bool>,
}

#[derive(Debug, Clone)]
struct PageHeader {
    page_type: i32,
    uncompressed_page_size: i32,
    compressed_page_size: i32,
    crc: Option<i32>,
    data_page_header: Option<DataPageHeaderV1>,
    dictionary_page_header: Option<DictionaryPageHeader>,
    data_page_header_v2: Option<DataPageHeaderV2>,
}

fn read_time_unit(r: &mut compact::Reader<'_>) -> Result<TimestampUnit, ()> {
    let mut last = 0i16;
    let mut unit = TimestampUnit::Micros;
    while let Some((fid, tid)) = r.read_field_header(&mut last)? {
        match (fid, tid) {
            (1, compact::TYPE_STRUCT) => {
                r.skip_field(tid, 0)?;
                unit = TimestampUnit::Millis;
            }
            (2, compact::TYPE_STRUCT) => {
                r.skip_field(tid, 0)?;
                unit = TimestampUnit::Micros;
            }
            (3, compact::TYPE_STRUCT) => {
                r.skip_field(tid, 0)?;
                unit = TimestampUnit::Nanos;
            }
            _ => r.skip_field(tid, 0)?,
        }
    }
    Ok(unit)
}

fn read_logical_type(r: &mut compact::Reader<'_>) -> Result<LogicalTypeInfo, ()> {
    let mut last = 0i16;
    let mut out = LogicalTypeInfo::Other;
    while let Some((fid, tid)) = r.read_field_header(&mut last)? {
        match (fid, tid) {
            (1, compact::TYPE_STRUCT) => {
                r.skip_field(tid, 0)?;
                out = LogicalTypeInfo::String;
            }
            (5, compact::TYPE_STRUCT) => {
                let mut dl = 0i16;
                let mut scale = 0i32;
                let mut precision = None;
                while let Some((df, dt)) = r.read_field_header(&mut dl)? {
                    match (df, dt) {
                        (1, compact::TYPE_I32) => scale = r.read_i32()?,
                        (2, compact::TYPE_I32) => precision = Some(r.read_i32()?),
                        _ => r.skip_field(dt, 0)?,
                    }
                }
                out = LogicalTypeInfo::Decimal { scale, precision };
            }
            (6, compact::TYPE_STRUCT) => {
                r.skip_field(tid, 0)?;
                out = LogicalTypeInfo::Date;
            }
            (8, compact::TYPE_STRUCT) => {
                let mut tl = 0i16;
                let mut unit = TimestampUnit::Micros;
                while let Some((tf, tt)) = r.read_field_header(&mut tl)? {
                    match (tf, tt) {
                        (2, compact::TYPE_STRUCT) => unit = read_time_unit(r)?,
                        _ => r.skip_field(tt, 0)?,
                    }
                }
                out = LogicalTypeInfo::Timestamp { unit };
            }
            (9, compact::TYPE_STRUCT) => {
                let mut il = 0i16;
                let mut bit_width = 32i8;
                let mut is_signed = true;
                while let Some((inf, int)) = r.read_field_header(&mut il)? {
                    match (inf, int) {
                        (1, compact::TYPE_BYTE) => bit_width = r.read_i8()?,
                        (2, compact::TYPE_BOOL_TRUE) => is_signed = true,
                        (2, compact::TYPE_BOOL_FALSE) => is_signed = false,
                        _ => r.skip_field(int, 0)?,
                    }
                }
                out = LogicalTypeInfo::Integer {
                    bit_width,
                    is_signed,
                };
            }
            _ => r.skip_field(tid, 0)?,
        }
    }
    Ok(out)
}

fn read_schema_element(r: &mut compact::Reader<'_>) -> Result<SchemaElement, ()> {
    let mut last = 0i16;
    let mut phys_type = None;
    let mut type_length = None;
    let mut repetition_type = None;
    let mut name: Option<String> = None;
    let mut num_children = None;
    let mut converted_type = None;
    let mut scale = None;
    let mut precision = None;
    let mut logical_type = None;

    while let Some((fid, tid)) = r.read_field_header(&mut last)? {
        match (fid, tid) {
            (1, compact::TYPE_I32) => phys_type = Some(r.read_i32()?),
            (2, compact::TYPE_I32) => type_length = Some(r.read_i32()?),
            (3, compact::TYPE_I32) => repetition_type = Some(r.read_i32()?),
            (4, compact::TYPE_BINARY) => name = Some(r.read_string()?),
            (5, compact::TYPE_I32) => num_children = Some(r.read_i32()?),
            (6, compact::TYPE_I32) => converted_type = Some(r.read_i32()?),
            (7, compact::TYPE_I32) => scale = Some(r.read_i32()?),
            (8, compact::TYPE_I32) => precision = Some(r.read_i32()?),
            (10, compact::TYPE_STRUCT) => logical_type = Some(read_logical_type(r)?),
            _ => r.skip_field(tid, 0)?,
        }
    }
    Ok(SchemaElement {
        phys_type,
        type_length,
        repetition_type,
        name: name.ok_or(())?,
        num_children,
        converted_type,
        scale,
        precision,
        logical_type,
    })
}

fn read_key_value(r: &mut compact::Reader<'_>) -> Result<KeyValue, ()> {
    let mut last = 0i16;
    let mut key: Option<String> = None;
    let mut value = None;
    while let Some((fid, tid)) = r.read_field_header(&mut last)? {
        match (fid, tid) {
            (1, compact::TYPE_BINARY) => key = Some(r.read_string()?),
            (2, compact::TYPE_BINARY) => value = Some(r.read_string()?),
            _ => r.skip_field(tid, 0)?,
        }
    }
    Ok(KeyValue {
        key: key.ok_or(())?,
        value,
    })
}

fn read_column_metadata(r: &mut compact::Reader<'_>) -> Result<ColumnMetaData, ()> {
    let mut last = 0i16;
    let mut phys_type = None;
    let mut encodings = Vec::new();
    let mut path_in_schema = Vec::new();
    let mut codec = None;
    let mut num_values = None;
    let mut total_compressed_size = None;
    let mut data_page_offset = None;
    let mut dictionary_page_offset = None;

    while let Some((fid, tid)) = r.read_field_header(&mut last)? {
        match (fid, tid) {
            (1, compact::TYPE_I32) => phys_type = Some(r.read_i32()?),
            (2, compact::TYPE_LIST) => {
                let (et, len) = r.read_list_header()?;
                if et != compact::TYPE_I32 {
                    return Err(());
                }
                encodings.reserve(len.min(64));
                for _ in 0..len {
                    encodings.push(r.read_i32()?);
                }
            }
            (3, compact::TYPE_LIST) => {
                let (et, len) = r.read_list_header()?;
                if et != compact::TYPE_BINARY {
                    return Err(());
                }
                path_in_schema.reserve(len.min(64));
                for _ in 0..len {
                    path_in_schema.push(r.read_string()?);
                }
            }
            (4, compact::TYPE_I32) => codec = Some(r.read_i32()?),
            (5, compact::TYPE_I64) => num_values = Some(r.read_i64()?),
            (7, compact::TYPE_I64) => total_compressed_size = Some(r.read_i64()?),
            (9, compact::TYPE_I64) => data_page_offset = Some(r.read_i64()?),
            (11, compact::TYPE_I64) => dictionary_page_offset = Some(r.read_i64()?),
            _ => r.skip_field(tid, 0)?,
        }
    }

    Ok(ColumnMetaData {
        phys_type: phys_type.ok_or(())?,
        encodings,
        path_in_schema,
        codec: codec.ok_or(())?,
        num_values: num_values.ok_or(())?,
        total_compressed_size: total_compressed_size.ok_or(())?,
        data_page_offset: data_page_offset.ok_or(())?,
        dictionary_page_offset,
    })
}

fn read_column_chunk(r: &mut compact::Reader<'_>) -> Result<ColumnChunkMeta, ()> {
    let mut last = 0i16;
    let mut meta_data = None;
    while let Some((fid, tid)) = r.read_field_header(&mut last)? {
        match (fid, tid) {
            (3, compact::TYPE_STRUCT) => meta_data = Some(read_column_metadata(r)?),
            _ => r.skip_field(tid, 0)?,
        }
    }
    Ok(ColumnChunkMeta { meta_data })
}

fn read_row_group(r: &mut compact::Reader<'_>) -> Result<RowGroupMeta, ()> {
    let mut last = 0i16;
    let mut columns = Vec::new();
    let mut num_rows = None;
    while let Some((fid, tid)) = r.read_field_header(&mut last)? {
        match (fid, tid) {
            (1, compact::TYPE_LIST) => {
                let (et, len) = r.read_list_header()?;
                if et != compact::TYPE_STRUCT {
                    return Err(());
                }
                columns.reserve(len.min(1024));
                for _ in 0..len {
                    columns.push(read_column_chunk(r)?);
                }
            }
            (3, compact::TYPE_I64) => num_rows = Some(r.read_i64()?),
            _ => r.skip_field(tid, 0)?,
        }
    }
    Ok(RowGroupMeta {
        columns,
        num_rows: num_rows.ok_or(())?,
    })
}

fn read_file_metadata(buf: &[u8]) -> Result<FileMetaData, ()> {
    let mut r = compact::Reader::new(buf);
    let mut last = 0i16;
    let mut version = None;
    let mut schema = Vec::new();
    let mut num_rows = None;
    let mut row_groups = Vec::new();
    let mut key_value_metadata = Vec::new();

    while let Some((fid, tid)) = r.read_field_header(&mut last)? {
        match (fid, tid) {
            (1, compact::TYPE_I32) => version = Some(r.read_i32()?),
            (2, compact::TYPE_LIST) => {
                let (et, len) = r.read_list_header()?;
                if et != compact::TYPE_STRUCT {
                    return Err(());
                }
                schema.reserve(len.min(1024));
                for _ in 0..len {
                    schema.push(read_schema_element(&mut r)?);
                }
            }
            (3, compact::TYPE_I64) => num_rows = Some(r.read_i64()?),
            (4, compact::TYPE_LIST) => {
                let (et, len) = r.read_list_header()?;
                if et != compact::TYPE_STRUCT {
                    return Err(());
                }
                row_groups.reserve(len.min(1024));
                for _ in 0..len {
                    row_groups.push(read_row_group(&mut r)?);
                }
            }
            (5, compact::TYPE_LIST) => {
                let (et, len) = r.read_list_header()?;
                if et != compact::TYPE_STRUCT {
                    return Err(());
                }
                key_value_metadata.reserve(len.min(256));
                for _ in 0..len {
                    key_value_metadata.push(read_key_value(&mut r)?);
                }
            }
            _ => r.skip_field(tid, 0)?,
        }
    }

    if r.pos() != buf.len() {
        return Err(());
    }

    Ok(FileMetaData {
        version: version.ok_or(())?,
        schema,
        num_rows: num_rows.ok_or(())?,
        row_groups,
        key_value_metadata,
    })
}

fn read_data_page_header(r: &mut compact::Reader<'_>) -> Result<DataPageHeaderV1, ()> {
    let mut last = 0i16;
    let mut num_values = None;
    let mut encoding = None;
    let mut definition_level_encoding = None;
    let mut repetition_level_encoding = None;
    while let Some((fid, tid)) = r.read_field_header(&mut last)? {
        match (fid, tid) {
            (1, compact::TYPE_I32) => num_values = Some(r.read_i32()?),
            (2, compact::TYPE_I32) => encoding = Some(r.read_i32()?),
            (3, compact::TYPE_I32) => definition_level_encoding = Some(r.read_i32()?),
            (4, compact::TYPE_I32) => repetition_level_encoding = Some(r.read_i32()?),
            _ => r.skip_field(tid, 0)?,
        }
    }
    Ok(DataPageHeaderV1 {
        num_values: num_values.ok_or(())?,
        encoding: encoding.ok_or(())?,
        definition_level_encoding: definition_level_encoding.ok_or(())?,
        repetition_level_encoding: repetition_level_encoding.ok_or(())?,
    })
}

fn read_dictionary_page_header(r: &mut compact::Reader<'_>) -> Result<DictionaryPageHeader, ()> {
    let mut last = 0i16;
    let mut num_values = None;
    let mut encoding = None;
    while let Some((fid, tid)) = r.read_field_header(&mut last)? {
        match (fid, tid) {
            (1, compact::TYPE_I32) => num_values = Some(r.read_i32()?),
            (2, compact::TYPE_I32) => encoding = Some(r.read_i32()?),
            _ => r.skip_field(tid, 0)?,
        }
    }
    Ok(DictionaryPageHeader {
        num_values: num_values.ok_or(())?,
        encoding: encoding.ok_or(())?,
    })
}

fn read_data_page_header_v2(r: &mut compact::Reader<'_>) -> Result<DataPageHeaderV2, ()> {
    let mut last = 0i16;
    let mut num_values = None;
    let mut encoding = None;
    let mut def_len = None;
    let mut rep_len = None;
    let mut is_compressed = None;
    while let Some((fid, tid)) = r.read_field_header(&mut last)? {
        match (fid, tid) {
            (1, compact::TYPE_I32) => num_values = Some(r.read_i32()?),
            (4, compact::TYPE_I32) => encoding = Some(r.read_i32()?),
            (5, compact::TYPE_I32) => def_len = Some(r.read_i32()?),
            (6, compact::TYPE_I32) => rep_len = Some(r.read_i32()?),
            (7, compact::TYPE_BOOL_TRUE) => is_compressed = Some(true),
            (7, compact::TYPE_BOOL_FALSE) => is_compressed = Some(false),
            _ => r.skip_field(tid, 0)?,
        }
    }
    Ok(DataPageHeaderV2 {
        num_values: num_values.ok_or(())?,
        encoding: encoding.ok_or(())?,
        definition_levels_byte_length: def_len.ok_or(())?,
        repetition_levels_byte_length: rep_len.ok_or(())?,
        is_compressed,
    })
}

fn read_page_header(buf: &[u8]) -> Result<(PageHeader, usize), ()> {
    let mut r = compact::Reader::new(buf);
    let mut last = 0i16;
    let mut page_type = None;
    let mut uncompressed_page_size = None;
    let mut compressed_page_size = None;
    let mut crc = None;
    let mut data_page_header = None;
    let mut dictionary_page_header = None;
    let mut data_page_header_v2 = None;

    while let Some((fid, tid)) = r.read_field_header(&mut last)? {
        match (fid, tid) {
            (1, compact::TYPE_I32) => page_type = Some(r.read_i32()?),
            (2, compact::TYPE_I32) => uncompressed_page_size = Some(r.read_i32()?),
            (3, compact::TYPE_I32) => compressed_page_size = Some(r.read_i32()?),
            (4, compact::TYPE_I32) => crc = Some(r.read_i32()?),
            (5, compact::TYPE_STRUCT) => data_page_header = Some(read_data_page_header(&mut r)?),
            (7, compact::TYPE_STRUCT) => {
                dictionary_page_header = Some(read_dictionary_page_header(&mut r)?)
            }
            (8, compact::TYPE_STRUCT) => {
                data_page_header_v2 = Some(read_data_page_header_v2(&mut r)?)
            }
            _ => r.skip_field(tid, 0)?,
        }
    }

    Ok((
        PageHeader {
            page_type: page_type.ok_or(())?,
            uncompressed_page_size: uncompressed_page_size.ok_or(())?,
            compressed_page_size: compressed_page_size.ok_or(())?,
            crc,
            data_page_header,
            dictionary_page_header,
            data_page_header_v2,
        },
        r.pos(),
    ))
}

// ---------------------------------------------------------------------------
// Schema tree & hybrid RLE/bit-packed primitives
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct LeafColumn {
    name: String,
    path: Vec<String>,
    phys_type: i32,
    type_length: Option<i32>,
    repetition: i32,
    converted_type: Option<i32>,
    scale: Option<i32>,
    precision: Option<i32>,
    logical_type: Option<LogicalTypeInfo>,
    max_def_level: u16,
    max_rep_level: u16,
    outer_rep_min_def: u16,
}

fn flatten_schema(elements: &[SchemaElement]) -> Result<Vec<LeafColumn>, ParquetError> {
    let root = elements.first().ok_or(ParquetError::InvalidMagic)?;
    let num_children = root.num_children.ok_or(ParquetError::InvalidMagic)?;
    if num_children < 0 {
        return Err(ParquetError::InvalidMagic);
    }
    let mut idx = 1usize;
    let mut leaves = Vec::new();
    for _ in 0..num_children {
        visit_schema_node(elements, &mut idx, 0, 0, None, &[], &mut leaves)?;
    }
    if idx != elements.len() {
        return Err(ParquetError::InvalidMagic);
    }
    Ok(leaves)
}

fn visit_schema_node(
    elements: &[SchemaElement],
    idx: &mut usize,
    cur_def: u16,
    cur_rep: u16,
    outer_rep_min_def: Option<u16>,
    prefix: &[String],
    leaves: &mut Vec<LeafColumn>,
) -> Result<(), ParquetError> {
    let el = elements.get(*idx).ok_or(ParquetError::InvalidMagic)?;
    *idx += 1;
    let rep = el.repetition_type.unwrap_or(REP_REQUIRED);
    let next_def = cur_def + u16::from(rep == REP_OPTIONAL || rep == REP_REPEATED);
    let next_rep = cur_rep + u16::from(rep == REP_REPEATED);
    let outer_rep_min_def = outer_rep_min_def.or_else(|| (rep == REP_REPEATED).then_some(next_def));
    let mut path = prefix.to_vec();
    path.push(el.name.clone());

    if let Some(nc) = el.num_children {
        if nc < 0 {
            return Err(ParquetError::InvalidMagic);
        }
        for _ in 0..nc {
            visit_schema_node(
                elements,
                idx,
                next_def,
                next_rep,
                outer_rep_min_def,
                &path,
                leaves,
            )?;
        }
        return Ok(());
    }

    let phys_type = el.phys_type.ok_or(ParquetError::InvalidMagic)?;
    leaves.push(LeafColumn {
        name: path.join("."),
        path,
        phys_type,
        type_length: el.type_length,
        repetition: rep,
        converted_type: el.converted_type,
        scale: el.scale,
        precision: el.precision,
        logical_type: el.logical_type.clone(),
        max_def_level: next_def,
        max_rep_level: next_rep,
        outer_rep_min_def: outer_rep_min_def.unwrap_or(0),
    });
    Ok(())
}

fn bit_width_for_max(max_val: u16) -> u8 {
    if max_val == 0 {
        0
    } else {
        (16 - max_val.leading_zeros()) as u8
    }
}

fn encode_uvarint_vec(out: &mut Vec<u8>, mut v: u32) {
    loop {
        let b = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
}

/// Encode integer values (`0..=max_val`) using Parquet RLE runs.
fn encode_rle_levels(values: &[u16], bit_width: u8) -> Vec<u8> {
    let mut body = Vec::new();
    if bit_width > 0 && !values.is_empty() {
        let byte_width = (bit_width as usize).div_ceil(8);
        let mut i = 0usize;
        while i < values.len() {
            let v = values[i];
            let mut run = 1usize;
            while i + run < values.len() && values[i + run] == v {
                run += 1;
            }
            encode_uvarint_vec(&mut body, (run as u32) << 1);
            let le = v.to_le_bytes();
            body.extend_from_slice(&le[..byte_width]);
            i += run;
        }
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

/// Decode `count` unsigned integer values from a Parquet hybrid RLE / bit-packed stream.
fn decode_hybrid_rle(
    bytes: &[u8],
    pos: &mut usize,
    bit_width: u8,
    count: usize,
) -> Result<Vec<u32>, ()> {
    if bit_width > 32 {
        return Err(());
    }
    if bit_width == 0 || count == 0 {
        return Ok(vec![0u32; count]);
    }
    let mut out = Vec::with_capacity(count.min(4096));
    let bw = usize::from(bit_width);
    let byte_width = bw.div_ceil(8);
    let mask = if bw == 32 { u32::MAX } else { (1u32 << bw) - 1 };

    while out.len() < count {
        let mut header = 0u32;
        let mut shift = 0u32;
        loop {
            let b = *bytes.get(*pos).ok_or(())?;
            *pos += 1;
            if shift >= 32 {
                return Err(());
            }
            header |= u32::from(b & 0x7F) << shift;
            if b & 0x80 == 0 {
                break;
            }
            shift += 7;
        }

        if header & 1 == 0 {
            let run_len = (header >> 1) as usize;
            let end = pos.checked_add(byte_width).ok_or(())?;
            let raw = bytes.get(*pos..end).ok_or(())?;
            *pos = end;
            let mut val = 0u32;
            for (k, &b) in raw.iter().enumerate() {
                val |= u32::from(b) << (k * 8);
            }
            val &= mask;
            let take_n = run_len.min(count - out.len());
            out.extend(std::iter::repeat_n(val, take_n));
        } else {
            let num_groups = (header >> 1) as usize;
            let run_bytes_len = num_groups.checked_mul(bw).ok_or(())?;
            let end = pos.checked_add(run_bytes_len).ok_or(())?;
            let packed = bytes.get(*pos..end).ok_or(())?;
            *pos = end;
            let total_vals = num_groups.checked_mul(8).ok_or(())?;
            let take_n = total_vals.min(count - out.len());
            let mut bit_idx = 0usize;
            for _ in 0..take_n {
                let mut val = 0u32;
                for bit in 0..bw {
                    let abs_bit = bit_idx + bit;
                    let b = packed[abs_bit / 8];
                    if (b >> (abs_bit % 8)) & 1 != 0 {
                        val |= 1u32 << bit;
                    }
                }
                out.push(val);
                bit_idx += bw;
            }
        }
    }
    Ok(out)
}

fn decode_bit_packed_legacy(
    bytes: &[u8],
    pos: &mut usize,
    bit_width: u8,
    count: usize,
) -> Result<Vec<u32>, ()> {
    if bit_width == 0 || count == 0 {
        return Ok(vec![0u32; count]);
    }
    let bw = usize::from(bit_width);
    let total_bytes = count.checked_mul(bw).ok_or(())?.div_ceil(8);
    let end = pos.checked_add(total_bytes).ok_or(())?;
    let packed = bytes.get(*pos..end).ok_or(())?;
    *pos = end;
    let mut out = Vec::with_capacity(count.min(4096));
    let mut bit_idx = 0usize;
    for _ in 0..count {
        let mut val = 0u32;
        for bit in 0..bw {
            let abs_bit = bit_idx + bit;
            if (packed[abs_bit / 8] >> (abs_bit % 8)) & 1 != 0 {
                val |= 1u32 << bit;
            }
        }
        out.push(val);
        bit_idx += bw;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Decoded internal datum representation & physical/logical decoders
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum DecodedDatum {
    Null,
    Bool(bool),
    Int64(i64),
    Uint64(u64),
    Float32Bits(u32),
    Float64Bits(u64),
    DecimalScaled { mantissa: i128, scale: u8 },
    DateDays(i32),
    Text(String),
    Bytes(Vec<u8>),
    TimestampMicros(i64),
    Repeated(Vec<DecodedDatum>),
}

fn escape_wire(s: &str) -> String {
    if !s.bytes().any(|b| matches!(b, b'%' | 0x1f | b'#')) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\u{1f}' => out.push_str("%1F"),
            '#' => out.push_str("%23"),
            other => out.push(other),
        }
    }
    out
}

impl DecodedDatum {
    fn repr(&self) -> String {
        match self {
            DecodedDatum::Null => "n".to_string(),
            DecodedDatum::Bool(b) => format!("b{b}"),
            DecodedDatum::Int64(v) => format!("i{v}"),
            DecodedDatum::Uint64(v) => format!("U{v}"),
            DecodedDatum::Float32Bits(bits) => {
                let f = f32::from_bits(*bits);
                if f.is_nan() {
                    "fNaN".to_string()
                } else {
                    format!("f{}", if f == 0.0 { 0.0 } else { f })
                }
            }
            DecodedDatum::Float64Bits(bits) => {
                let f = f64::from_bits(*bits);
                if f.is_nan() {
                    "FNaN".to_string()
                } else {
                    format!("F{}", if f == 0.0 { 0.0 } else { f })
                }
            }
            DecodedDatum::DecimalScaled { mantissa, scale } => format!("d{mantissa}@{scale}"),
            DecodedDatum::DateDays(d) => format!("D{d}"),
            DecodedDatum::Text(s) => format!("u{}", escape_wire(s)),
            DecodedDatum::Bytes(b) => {
                let mut hex = String::with_capacity(1 + b.len() * 2);
                hex.push('x');
                for byte in b {
                    use std::fmt::Write as _;
                    let _ = write!(&mut hex, "{byte:02x}");
                }
                hex
            }
            DecodedDatum::TimestampMicros(v) => format!("z{v}"),
            DecodedDatum::Repeated(items) => {
                let inner: Vec<String> = items.iter().map(DecodedDatum::repr).collect();
                format!("[{}]", inner.join(","))
            }
        }
    }

    fn to_display_cell(&self) -> Option<String> {
        match self {
            DecodedDatum::Null => None,
            DecodedDatum::Bool(b) => Some(b.to_string()),
            DecodedDatum::Int64(v) => Some(v.to_string()),
            DecodedDatum::Uint64(v) => Some(v.to_string()),
            DecodedDatum::Float32Bits(bits) => {
                let f = f32::from_bits(*bits);
                if f.is_nan() {
                    Some("NaN".to_string())
                } else {
                    Some((if f == 0.0 { 0.0 } else { f }).to_string())
                }
            }
            DecodedDatum::Float64Bits(bits) => {
                let f = f64::from_bits(*bits);
                if f.is_nan() {
                    Some("NaN".to_string())
                } else {
                    Some((if f == 0.0 { 0.0 } else { f }).to_string())
                }
            }
            DecodedDatum::DecimalScaled { mantissa, scale } => {
                Some(format_scaled_decimal(*mantissa, *scale))
            }
            DecodedDatum::DateDays(d) => Some(d.to_string()),
            DecodedDatum::Text(s) => Some(s.clone()),
            DecodedDatum::Bytes(b) => Some(encode_lower_hex(b)),
            DecodedDatum::TimestampMicros(v) => Some(v.to_string()),
            DecodedDatum::Repeated(items) => {
                let rendered: Vec<String> = items
                    .iter()
                    .filter_map(DecodedDatum::to_display_cell)
                    .collect();
                Some(format!("[{}]", rendered.join(", ")))
            }
        }
    }
}

fn format_scaled_decimal(mantissa: i128, scale: u8) -> String {
    if scale == 0 {
        return mantissa.to_string();
    }
    let scale = usize::from(scale);
    let digits = mantissa.unsigned_abs().to_string();
    let width = scale + 1;
    let padded = if digits.len() < width {
        let zeros = "0".repeat(width - digits.len());
        format!("{zeros}{digits}")
    } else {
        digits
    };
    let split = padded.len() - scale;
    let mut out = String::with_capacity(padded.len() + 2);
    if mantissa < 0 {
        out.push('-');
    }
    out.push_str(&padded[..split]);
    out.push('.');
    out.push_str(&padded[split..]);
    out
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn decimal_scale_of(col: &LeafColumn) -> Option<u8> {
    if let Some(LogicalTypeInfo::Decimal { scale, .. }) = col.logical_type {
        return u8::try_from(scale).ok();
    }
    if col.converted_type == Some(CONV_DECIMAL) {
        return u8::try_from(col.scale.unwrap_or(0)).ok();
    }
    None
}

fn is_date_col(col: &LeafColumn) -> bool {
    matches!(col.logical_type, Some(LogicalTypeInfo::Date)) || col.converted_type == Some(CONV_DATE)
}

fn is_utf8_col(col: &LeafColumn) -> bool {
    matches!(col.logical_type, Some(LogicalTypeInfo::String))
        || matches!(col.converted_type, Some(CONV_UTF8 | CONV_ENUM | CONV_JSON))
}

fn is_unsigned_64_col(col: &LeafColumn) -> bool {
    matches!(
        col.logical_type,
        Some(LogicalTypeInfo::Integer {
            bit_width: 64,
            is_signed: false
        })
    ) || col.converted_type == Some(CONV_UINT_64)
}

fn is_unsigned_int32_col(col: &LeafColumn) -> bool {
    matches!(
        col.logical_type,
        Some(LogicalTypeInfo::Integer {
            bit_width: 8 | 16 | 32,
            is_signed: false
        })
    ) || matches!(
        col.converted_type,
        Some(CONV_UINT_8 | CONV_UINT_16 | CONV_UINT_32)
    )
}

fn timestamp_unit_of(col: &LeafColumn) -> Option<TimestampUnit> {
    if let Some(LogicalTypeInfo::Timestamp { unit }) = col.logical_type {
        return Some(unit);
    }
    match col.converted_type {
        Some(CONV_TIMESTAMP_MICROS) => Some(TimestampUnit::Micros),
        Some(CONV_TIMESTAMP_MILLIS) => Some(TimestampUnit::Millis),
        _ => None,
    }
}

fn be_twos_complement_i128(bytes: &[u8]) -> Result<i128, ()> {
    if bytes.is_empty() {
        return Ok(0);
    }
    let neg = bytes[0] & 0x80 != 0;
    let fill = if neg { 0xFF } else { 0x00 };
    if bytes.len() > 16 {
        let excess = bytes.len() - 16;
        if bytes[..excess].iter().any(|&b| b != fill) {
            return Err(());
        }
        let next_sign_bit = bytes[excess] & 0x80 != 0;
        if next_sign_bit != neg {
            return Err(());
        }
        let buf: [u8; 16] = bytes[excess..].try_into().unwrap();
        return Ok(i128::from_be_bytes(buf));
    }
    let mut buf = [fill; 16];
    buf[16 - bytes.len()..].copy_from_slice(bytes);
    Ok(i128::from_be_bytes(buf))
}

fn datum_from_int(col: &LeafColumn, v: i64) -> Result<DecodedDatum, ()> {
    match col.phys_type {
        PHYS_INT32 => {
            let v32 = i32::try_from(v).map_err(|_| ())?;
            if let Some(scale) = decimal_scale_of(col) {
                Ok(DecodedDatum::DecimalScaled {
                    mantissa: i128::from(v32),
                    scale,
                })
            } else if is_date_col(col) {
                Ok(DecodedDatum::DateDays(v32))
            } else if is_unsigned_int32_col(col) {
                Ok(DecodedDatum::Int64(i64::from(v32 as u32)))
            } else {
                Ok(DecodedDatum::Int64(i64::from(v32)))
            }
        }
        PHYS_INT64 => {
            if let Some(scale) = decimal_scale_of(col) {
                Ok(DecodedDatum::DecimalScaled {
                    mantissa: i128::from(v),
                    scale,
                })
            } else if let Some(unit) = timestamp_unit_of(col) {
                let micros = match unit {
                    TimestampUnit::Micros => v,
                    TimestampUnit::Millis => v.checked_mul(1000).ok_or(())?,
                    TimestampUnit::Nanos => v / 1000,
                };
                Ok(DecodedDatum::TimestampMicros(micros))
            } else if is_unsigned_64_col(col) {
                Ok(DecodedDatum::Uint64(v as u64))
            } else {
                Ok(DecodedDatum::Int64(v))
            }
        }
        _ => Err(()),
    }
}

fn datum_from_bytes(col: &LeafColumn, slice: &[u8]) -> Result<DecodedDatum, ()> {
    if let Some(scale) = decimal_scale_of(col) {
        Ok(DecodedDatum::DecimalScaled {
            mantissa: be_twos_complement_i128(slice)?,
            scale,
        })
    } else if is_utf8_col(col) {
        let s = std::str::from_utf8(slice).map_err(|_| ())?.to_string();
        Ok(DecodedDatum::Text(s))
    } else {
        match std::str::from_utf8(slice) {
            Ok(s) => Ok(DecodedDatum::Text(s.to_string())),
            Err(_) => Ok(DecodedDatum::Bytes(slice.to_vec())),
        }
    }
}

fn decode_plain_values(
    col: &LeafColumn,
    buf: &[u8],
    count: usize,
) -> Result<(Vec<DecodedDatum>, usize), ()> {
    let mut pos = 0usize;
    let mut out = Vec::with_capacity(count.min(4096));

    if col.phys_type == PHYS_BOOLEAN {
        let total_bytes = count.div_ceil(8);
        if total_bytes > buf.len() {
            return Err(());
        }
        for i in 0..count {
            let b = (buf[i / 8] >> (i % 8)) & 1 != 0;
            out.push(DecodedDatum::Bool(b));
        }
        return Ok((out, total_bytes));
    }

    for _ in 0..count {
        let datum = match col.phys_type {
            PHYS_INT32 => {
                let end = pos.checked_add(4).ok_or(())?;
                let raw: [u8; 4] = buf.get(pos..end).ok_or(())?.try_into().unwrap();
                pos = end;
                datum_from_int(col, i64::from(i32::from_le_bytes(raw)))?
            }
            PHYS_INT64 => {
                let end = pos.checked_add(8).ok_or(())?;
                let raw: [u8; 8] = buf.get(pos..end).ok_or(())?.try_into().unwrap();
                pos = end;
                datum_from_int(col, i64::from_le_bytes(raw))?
            }
            PHYS_INT96 => {
                let end = pos.checked_add(12).ok_or(())?;
                let raw = buf.get(pos..end).ok_or(())?;
                pos = end;
                let nanos_in_day = u64::from_le_bytes(raw[0..8].try_into().unwrap());
                let julian_day = u32::from_le_bytes(raw[8..12].try_into().unwrap());
                let days = i64::from(julian_day) - 2_440_588;
                let micros = days
                    .checked_mul(86_400_000_000)
                    .and_then(|d| d.checked_add((nanos_in_day / 1000) as i64))
                    .ok_or(())?;
                DecodedDatum::TimestampMicros(micros)
            }
            PHYS_FLOAT => {
                let end = pos.checked_add(4).ok_or(())?;
                let raw: [u8; 4] = buf.get(pos..end).ok_or(())?.try_into().unwrap();
                pos = end;
                let f = f32::from_le_bytes(raw);
                let norm = if f == 0.0 {
                    0.0f32.to_bits()
                } else if f.is_nan() {
                    f32::NAN.to_bits()
                } else {
                    f.to_bits()
                };
                DecodedDatum::Float32Bits(norm)
            }
            PHYS_DOUBLE => {
                let end = pos.checked_add(8).ok_or(())?;
                let raw: [u8; 8] = buf.get(pos..end).ok_or(())?.try_into().unwrap();
                pos = end;
                let f = f64::from_le_bytes(raw);
                let norm = if f == 0.0 {
                    0.0f64.to_bits()
                } else if f.is_nan() {
                    f64::NAN.to_bits()
                } else {
                    f.to_bits()
                };
                DecodedDatum::Float64Bits(norm)
            }
            PHYS_BYTE_ARRAY => {
                let len_end = pos.checked_add(4).ok_or(())?;
                let len_raw: [u8; 4] = buf.get(pos..len_end).ok_or(())?.try_into().unwrap();
                let blen = u32::from_le_bytes(len_raw) as usize;
                let data_end = len_end.checked_add(blen).ok_or(())?;
                let slice = buf.get(len_end..data_end).ok_or(())?;
                pos = data_end;
                datum_from_bytes(col, slice)?
            }
            PHYS_FIXED_LEN_BYTE_ARRAY => {
                let tlen = col
                    .type_length
                    .and_then(|l| usize::try_from(l).ok())
                    .ok_or(())?;
                let end = pos.checked_add(tlen).ok_or(())?;
                let slice = buf.get(pos..end).ok_or(())?;
                pos = end;
                if let Some(scale) = decimal_scale_of(col) {
                    DecodedDatum::DecimalScaled {
                        mantissa: be_twos_complement_i128(slice)?,
                        scale,
                    }
                } else {
                    DecodedDatum::Bytes(slice.to_vec())
                }
            }
            _ => return Err(()),
        };
        out.push(datum);
    }
    Ok((out, pos))
}

fn read_delta_uvarint(buf: &[u8], pos: &mut usize) -> Result<u64, ()> {
    let mut result = 0u64;
    let mut shift = 0u32;
    loop {
        let b = *buf.get(*pos).ok_or(())?;
        *pos += 1;
        if shift >= 64 || (shift == 63 && b > 1) {
            return Err(());
        }
        result |= u64::from(b & 0x7F) << shift;
        if b & 0x80 == 0 {
            return Ok(result);
        }
        shift += 7;
    }
}

fn read_delta_zigzag_i64(buf: &[u8], pos: &mut usize) -> Result<i64, ()> {
    Ok(compact::decode_zigzag64(read_delta_uvarint(buf, pos)?))
}

fn decode_delta_binary_packed_with_pos(
    buf: &[u8],
    expected_count: usize,
) -> Result<(Vec<i64>, usize), ()> {
    let mut pos = 0usize;
    let block_size = read_delta_uvarint(buf, &mut pos)?;
    let miniblocks_per_block = read_delta_uvarint(buf, &mut pos)?;
    let total_values = read_delta_uvarint(buf, &mut pos)?;
    if block_size == 0 || miniblocks_per_block == 0 || block_size % miniblocks_per_block != 0 {
        return Err(());
    }
    let values_per_miniblock = block_size / miniblocks_per_block;
    if values_per_miniblock % 8 != 0 {
        return Err(());
    }
    if total_values != expected_count as u64 {
        return Err(());
    }
    let miniblocks_per_block = usize::try_from(miniblocks_per_block).map_err(|_| ())?;
    let values_per_miniblock = usize::try_from(values_per_miniblock).map_err(|_| ())?;
    let first_value = read_delta_zigzag_i64(buf, &mut pos)?;
    if expected_count == 0 {
        return Ok((Vec::new(), pos));
    }

    let mut out = Vec::with_capacity(expected_count.min(4096));
    out.push(first_value);
    let mut prev = first_value;

    while out.len() < expected_count {
        let min_delta = read_delta_zigzag_i64(buf, &mut pos)?;
        let widths_end = pos.checked_add(miniblocks_per_block).ok_or(())?;
        let widths = buf.get(pos..widths_end).ok_or(())?;
        pos = widths_end;
        for &bw_byte in widths {
            if out.len() >= expected_count {
                break;
            }
            let bw = usize::from(bw_byte);
            if bw > 64 {
                return Err(());
            }
            let miniblock_bits = values_per_miniblock.checked_mul(bw).ok_or(())?;
            let miniblock_bytes = miniblock_bits / 8;
            let end = pos.checked_add(miniblock_bytes).ok_or(())?;
            let packed = buf.get(pos..end).ok_or(())?;
            let take = values_per_miniblock.min(expected_count - out.len());
            let mut bit_idx = 0usize;
            for _ in 0..take {
                let mut delta_bits = 0u64;
                for bit in 0..bw {
                    let abs_bit = bit_idx + bit;
                    let byte = *packed.get(abs_bit / 8).ok_or(())?;
                    if (byte >> (abs_bit % 8)) & 1 != 0 {
                        delta_bits |= 1u64 << bit;
                    }
                }
                bit_idx += bw;
                prev = prev.wrapping_add(min_delta).wrapping_add(delta_bits as i64);
                out.push(prev);
            }
            pos = end;
        }
    }
    Ok((out, pos))
}

fn decode_delta_binary_packed_raw(buf: &[u8], expected_count: usize) -> Result<Vec<i64>, ()> {
    let (values, _) = decode_delta_binary_packed_with_pos(buf, expected_count)?;
    Ok(values)
}

fn decode_delta_length_byte_array_raw(
    buf: &[u8],
    expected_count: usize,
) -> Result<(Vec<&[u8]>, usize), ()> {
    let (lengths, mut pos) = decode_delta_binary_packed_with_pos(buf, expected_count)?;
    let mut slices = Vec::with_capacity(expected_count.min(4096));
    for len in lengths {
        let len = usize::try_from(len).map_err(|_| ())?;
        let end = pos.checked_add(len).ok_or(())?;
        let slice = buf.get(pos..end).ok_or(())?;
        pos = end;
        slices.push(slice);
    }
    Ok((slices, pos))
}

fn decode_delta_length_byte_array(
    col: &LeafColumn,
    buf: &[u8],
    expected_count: usize,
) -> Result<Vec<DecodedDatum>, ()> {
    if col.phys_type != PHYS_BYTE_ARRAY {
        return Err(());
    }
    let (slices, _) = decode_delta_length_byte_array_raw(buf, expected_count)?;
    let mut out = Vec::with_capacity(slices.len());
    for slice in slices {
        out.push(datum_from_bytes(col, slice)?);
    }
    Ok(out)
}

fn decode_delta_byte_array(
    col: &LeafColumn,
    buf: &[u8],
    expected_count: usize,
) -> Result<Vec<DecodedDatum>, ()> {
    if col.phys_type != PHYS_BYTE_ARRAY {
        return Err(());
    }
    let (prefix_lengths, suffix_pos) = decode_delta_binary_packed_with_pos(buf, expected_count)?;
    let suffixes_buf = buf.get(suffix_pos..).ok_or(())?;
    let (suffixes, _) = decode_delta_length_byte_array_raw(suffixes_buf, expected_count)?;
    let mut out = Vec::with_capacity(expected_count.min(4096));
    let mut prev: Vec<u8> = Vec::new();
    for (prefix_len, suffix) in prefix_lengths.iter().zip(suffixes.iter()) {
        let prefix_len = usize::try_from(*prefix_len).map_err(|_| ())?;
        if prefix_len > prev.len() {
            return Err(());
        }
        let total_len = prefix_len.checked_add(suffix.len()).ok_or(())?;
        let mut full = Vec::with_capacity(total_len);
        full.extend_from_slice(&prev[..prefix_len]);
        full.extend_from_slice(suffix);
        out.push(datum_from_bytes(col, &full)?);
        prev = full;
    }
    if out.len() != expected_count {
        return Err(());
    }
    Ok(out)
}

fn decode_page_values(
    col: &LeafColumn,
    encoding: i32,
    buf: &[u8],
    non_null_count: usize,
    dictionary: Option<&[DecodedDatum]>,
) -> Result<Vec<DecodedDatum>, ()> {
    if non_null_count == 0 {
        return Ok(Vec::new());
    }
    match encoding {
        ENC_PLAIN => {
            let (vals, _) = decode_plain_values(col, buf, non_null_count)?;
            Ok(vals)
        }
        ENC_PLAIN_DICTIONARY | ENC_RLE_DICTIONARY => {
            let dict = dictionary.ok_or(())?;
            let bit_width = *buf.first().ok_or(())?;
            let mut pos = 1usize;
            let indices = decode_hybrid_rle(buf, &mut pos, bit_width, non_null_count)?;
            let mut out = Vec::with_capacity(non_null_count.min(4096));
            for idx in indices {
                let item = dict.get(idx as usize).ok_or(())?;
                out.push(item.clone());
            }
            Ok(out)
        }
        ENC_RLE if col.phys_type == PHYS_BOOLEAN => {
            let len_raw: [u8; 4] = buf.get(0..4).ok_or(())?.try_into().unwrap();
            let rle_len = u32::from_le_bytes(len_raw) as usize;
            let end = 4usize.checked_add(rle_len).ok_or(())?;
            let slice = buf.get(4..end).ok_or(())?;
            let mut pos = 0usize;
            let bits = decode_hybrid_rle(slice, &mut pos, 1, non_null_count)?;
            Ok(bits
                .into_iter()
                .map(|b| DecodedDatum::Bool(b != 0))
                .collect())
        }
        ENC_DELTA_BINARY_PACKED => {
            if !matches!(col.phys_type, PHYS_INT32 | PHYS_INT64) {
                return Err(());
            }
            let values = decode_delta_binary_packed_raw(buf, non_null_count)?;
            let mut out = Vec::with_capacity(values.len());
            for v in values {
                out.push(datum_from_int(col, v)?);
            }
            Ok(out)
        }
        ENC_DELTA_LENGTH_BYTE_ARRAY => decode_delta_length_byte_array(col, buf, non_null_count),
        ENC_DELTA_BYTE_ARRAY => decode_delta_byte_array(col, buf, non_null_count),
        _ => Err(()),
    }
}

fn decode_levels_v1(
    encoding: i32,
    max_level: u16,
    num_values: usize,
    buf: &[u8],
    pos: &mut usize,
) -> Result<Vec<u16>, ()> {
    if max_level == 0 {
        return Ok(vec![0u16; num_values]);
    }
    let bw = bit_width_for_max(max_level);
    match encoding {
        ENC_RLE => {
            let len_end = pos.checked_add(4).ok_or(())?;
            let len_raw: [u8; 4] = buf.get(*pos..len_end).ok_or(())?.try_into().unwrap();
            let byte_len = u32::from_le_bytes(len_raw) as usize;
            let data_end = len_end.checked_add(byte_len).ok_or(())?;
            let slice = buf.get(len_end..data_end).ok_or(())?;
            *pos = data_end;
            let mut rpos = 0usize;
            let vals = decode_hybrid_rle(slice, &mut rpos, bw, num_values)?;
            Ok(vals.into_iter().map(|v| v as u16).collect())
        }
        ENC_BIT_PACKED => {
            let vals = decode_bit_packed_legacy(buf, pos, bw, num_values)?;
            Ok(vals.into_iter().map(|v| v as u16).collect())
        }
        _ => Err(()),
    }
}

fn codec_name(codec: i32) -> &'static str {
    match codec {
        CODEC_UNCOMPRESSED => "UNCOMPRESSED",
        CODEC_SNAPPY => "SNAPPY",
        CODEC_GZIP => "GZIP",
        CODEC_LZO => "LZO",
        CODEC_BROTLI => "BROTLI",
        CODEC_LZ4 => "LZ4",
        CODEC_ZSTD => "ZSTD",
        CODEC_LZ4_RAW => "LZ4_RAW",
        _ => "UNKNOWN",
    }
}

fn page_err(gi: usize, col: &str, detail: &str) -> ParquetError {
    ParquetError::CorruptPage {
        row_group: gi,
        column: col.to_string(),
        detail: detail.to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
fn decode_column_chunk(
    bytes: &[u8],
    footer_start: usize,
    gi: usize,
    col: &LeafColumn,
    meta: &ColumnMetaData,
    expected_rows: usize,
    used: &mut usize,
    limit: usize,
) -> Result<Vec<DecodedDatum>, ParquetError> {
    if meta.phys_type != col.phys_type {
        return Err(page_err(
            gi,
            &col.name,
            "ColumnMetaData physical type mismatch",
        ));
    }
    if meta.encodings.is_empty() {
        return Err(page_err(gi, &col.name, "ColumnMetaData encodings empty"));
    }
    if !matches!(
        meta.codec,
        CODEC_UNCOMPRESSED | CODEC_SNAPPY | CODEC_GZIP | CODEC_LZ4 | CODEC_ZSTD | CODEC_LZ4_RAW
    ) {
        return Err(ParquetError::UnsupportedCompression {
            row_group: gi,
            column: col.name.clone(),
            codec: meta.codec,
            name: codec_name(meta.codec).to_string(),
        });
    }
    if meta.num_values < 0 || meta.total_compressed_size < 0 || meta.data_page_offset < 4 {
        return Err(page_err(gi, &col.name, "invalid column chunk metadata"));
    }

    // Per the Parquet spec, `total_compressed_size` spans the whole column
    // chunk starting at `dictionary_page_offset` when present, otherwise at
    // `data_page_offset`. A `dictionary_page_offset` outside
    // `[4, data_page_offset)` is malformed and must not be silently ignored.
    let chunk_start = match meta.dictionary_page_offset {
        Some(d) if d >= 4 && d < meta.data_page_offset => usize::try_from(d)
            .map_err(|_| page_err(gi, &col.name, "invalid dictionary page offset"))?,
        Some(_) => return Err(page_err(gi, &col.name, "invalid dictionary page offset")),
        None => usize::try_from(meta.data_page_offset)
            .map_err(|_| page_err(gi, &col.name, "column chunk size overflow"))?,
    };
    let total_comp = usize::try_from(meta.total_compressed_size)
        .map_err(|_| page_err(gi, &col.name, "column chunk size overflow"))?;
    let chunk_end = chunk_start
        .checked_add(total_comp)
        .filter(|&end| end <= footer_start)
        .ok_or_else(|| page_err(gi, &col.name, "column chunk extends past footer"))?;

    let expected_values = usize::try_from(meta.num_values)
        .map_err(|_| page_err(gi, &col.name, "negative num_values"))?;

    let mut cursor = chunk_start;
    let mut dictionary: Option<Vec<DecodedDatum>> = None;
    let mut flat_values: Vec<DecodedDatum> = Vec::with_capacity(expected_values.min(4096));
    let mut rep_levels_all: Vec<u16> = if col.max_rep_level > 0 {
        Vec::with_capacity(expected_values.min(4096))
    } else {
        Vec::new()
    };
    let mut flat_defs: Vec<u16> = if col.max_rep_level > 0 {
        Vec::with_capacity(expected_values.min(4096))
    } else {
        Vec::new()
    };
    let mut decoded_count = 0usize;

    while decoded_count < expected_values {
        if cursor >= chunk_end {
            return Err(page_err(gi, &col.name, "truncated column chunk"));
        }
        let (header, hdr_len) = read_page_header(&bytes[cursor..chunk_end])
            .map_err(|_| page_err(gi, &col.name, "malformed PageHeader"))?;
        cursor += hdr_len;

        if header.compressed_page_size < 0 || header.uncompressed_page_size < 0 {
            return Err(page_err(gi, &col.name, "negative page size"));
        }
        let comp_len = header.compressed_page_size as usize;
        let uncomp_len = header.uncompressed_page_size as usize;
        let page_end = cursor
            .checked_add(comp_len)
            .filter(|&e| e <= chunk_end)
            .ok_or_else(|| page_err(gi, &col.name, "truncated page payload"))?;
        let comp_slice = &bytes[cursor..page_end];
        cursor = page_end;

        let charge = comp_len.max(uncomp_len);
        *used = used.saturating_add(charge);
        if *used > limit {
            return Err(ParquetError::BudgetExceeded { used: *used, limit });
        }

        if let Some(expected_crc) = header.crc {
            if (crc32_ieee(comp_slice) as i32) != expected_crc {
                return Err(page_err(gi, &col.name, "CRC-32 checksum mismatch"));
            }
        }

        match header.page_type {
            PAGE_DICTIONARY => {
                let dh = header
                    .dictionary_page_header
                    .ok_or_else(|| page_err(gi, &col.name, "missing DictionaryPageHeader"))?;
                if dh.num_values < 0 {
                    return Err(page_err(gi, &col.name, "negative dictionary num_values"));
                }
                if dh.encoding != ENC_PLAIN && dh.encoding != ENC_PLAIN_DICTIONARY {
                    return Err(page_err(gi, &col.name, "unsupported dictionary encoding"));
                }
                let raw = decompress_page_payload(meta.codec, comp_slice, uncomp_len, limit)
                    .map_err(|_| page_err(gi, &col.name, "dictionary page decompression failed"))?;
                let (vals, _) = decode_plain_values(col, &raw, dh.num_values as usize)
                    .map_err(|_| page_err(gi, &col.name, "corrupt dictionary payload"))?;
                dictionary = Some(vals);
            }
            PAGE_DATA => {
                let dph = header
                    .data_page_header
                    .ok_or_else(|| page_err(gi, &col.name, "missing DataPageHeader"))?;
                if dph.num_values < 0 {
                    return Err(page_err(gi, &col.name, "negative DataPage num_values"));
                }
                let nvals = dph.num_values as usize;
                let raw = decompress_page_payload(meta.codec, comp_slice, uncomp_len, limit)
                    .map_err(|_| page_err(gi, &col.name, "data page decompression failed"))?;
                let mut p = 0usize;
                let rep_levels = decode_levels_v1(
                    dph.repetition_level_encoding,
                    col.max_rep_level,
                    nvals,
                    &raw,
                    &mut p,
                )
                .map_err(|_| page_err(gi, &col.name, "corrupt repetition levels"))?;
                let def_levels = decode_levels_v1(
                    dph.definition_level_encoding,
                    col.max_def_level,
                    nvals,
                    &raw,
                    &mut p,
                )
                .map_err(|_| page_err(gi, &col.name, "corrupt definition levels"))?;

                let non_null_count = def_levels
                    .iter()
                    .filter(|&&d| d == col.max_def_level)
                    .count();
                let vals = decode_page_values(
                    col,
                    dph.encoding,
                    &raw[p..],
                    non_null_count,
                    dictionary.as_deref(),
                )
                .map_err(|_| page_err(gi, &col.name, "corrupt DataPage values"))?;

                let mut vi = 0usize;
                for &d in &def_levels {
                    if d == col.max_def_level {
                        flat_values.push(vals[vi].clone());
                        vi += 1;
                    } else {
                        flat_values.push(DecodedDatum::Null);
                    }
                }
                if col.max_rep_level > 0 {
                    flat_defs.extend_from_slice(&def_levels);
                    rep_levels_all.extend(rep_levels);
                }
                decoded_count = decoded_count.saturating_add(nvals);
            }
            PAGE_DATA_V2 => {
                let dph2 = header
                    .data_page_header_v2
                    .ok_or_else(|| page_err(gi, &col.name, "missing DataPageHeaderV2"))?;
                if dph2.num_values < 0
                    || dph2.repetition_levels_byte_length < 0
                    || dph2.definition_levels_byte_length < 0
                {
                    return Err(page_err(gi, &col.name, "negative DataPageV2 header field"));
                }
                let nvals = dph2.num_values as usize;
                let rep_len = dph2.repetition_levels_byte_length as usize;
                let def_len = dph2.definition_levels_byte_length as usize;
                let levels_end = rep_len
                    .checked_add(def_len)
                    .filter(|&e| e <= comp_slice.len() && e <= uncomp_len)
                    .ok_or_else(|| page_err(gi, &col.name, "DataPageV2 levels exceed page"))?;

                let rep_slice = &comp_slice[..rep_len];
                let def_slice = &comp_slice[rep_len..levels_end];
                let values_comp = &comp_slice[levels_end..];
                let values_uncomp_len = uncomp_len - levels_end;

                let rep_levels = if col.max_rep_level > 0 {
                    let mut rp = 0usize;
                    decode_hybrid_rle(
                        rep_slice,
                        &mut rp,
                        bit_width_for_max(col.max_rep_level),
                        nvals,
                    )
                    .map_err(|_| page_err(gi, &col.name, "corrupt DataPageV2 rep levels"))?
                    .into_iter()
                    .map(|v| v as u16)
                    .collect()
                } else {
                    Vec::new()
                };
                let def_levels = if col.max_def_level > 0 {
                    let mut dp = 0usize;
                    decode_hybrid_rle(
                        def_slice,
                        &mut dp,
                        bit_width_for_max(col.max_def_level),
                        nvals,
                    )
                    .map_err(|_| page_err(gi, &col.name, "corrupt DataPageV2 def levels"))?
                    .into_iter()
                    .map(|v| v as u16)
                    .collect()
                } else {
                    vec![0u16; nvals]
                };

                let is_compressed = dph2.is_compressed.unwrap_or(true);
                let raw_values = if is_compressed {
                    decompress_page_payload(meta.codec, values_comp, values_uncomp_len, limit)
                        .map_err(|_| page_err(gi, &col.name, "DataPageV2 decompression failed"))?
                } else {
                    if values_comp.len() != values_uncomp_len {
                        return Err(page_err(gi, &col.name, "DataPageV2 size mismatch"));
                    }
                    values_comp.to_vec()
                };

                let non_null_count = def_levels
                    .iter()
                    .filter(|&&d| d == col.max_def_level)
                    .count();
                let vals = decode_page_values(
                    col,
                    dph2.encoding,
                    &raw_values,
                    non_null_count,
                    dictionary.as_deref(),
                )
                .map_err(|_| page_err(gi, &col.name, "corrupt DataPageV2 values"))?;

                let mut vi = 0usize;
                for &d in &def_levels {
                    if d == col.max_def_level {
                        flat_values.push(vals[vi].clone());
                        vi += 1;
                    } else {
                        flat_values.push(DecodedDatum::Null);
                    }
                }
                if col.max_rep_level > 0 {
                    flat_defs.extend_from_slice(&def_levels);
                    rep_levels_all.extend(rep_levels);
                }
                decoded_count = decoded_count.saturating_add(nvals);
            }
            PAGE_INDEX => {}
            _ => return Err(page_err(gi, &col.name, "unknown PageType")),
        }
    }

    if decoded_count != expected_values {
        return Err(page_err(gi, &col.name, "decoded value count mismatch"));
    }

    if col.max_rep_level == 0 {
        if flat_values.len() != expected_rows {
            return Err(page_err(
                gi,
                &col.name,
                "row count disagrees across columns",
            ));
        }
        return Ok(flat_values);
    }

    // Group repeated items into one DecodedDatum::Repeated (or Null for a null
    // outer list) per top-level row (rep_level == 0), using definition levels
    // to distinguish null list, empty list, and [NULL].
    if rep_levels_all.len() != flat_values.len() || flat_defs.len() != flat_values.len() {
        return Err(page_err(gi, &col.name, "repeated level length mismatch"));
    }
    enum GroupedRow {
        Null,
        List(Vec<DecodedDatum>),
    }
    let mut grouped = Vec::with_capacity(expected_rows);
    let mut cur: Option<GroupedRow> = None;
    for ((val, &rep), &def) in flat_values
        .into_iter()
        .zip(rep_levels_all.iter())
        .zip(flat_defs.iter())
    {
        if rep == 0 {
            if let Some(done) = cur.take() {
                grouped.push(match done {
                    GroupedRow::Null => DecodedDatum::Null,
                    GroupedRow::List(items) => DecodedDatum::Repeated(items),
                });
            }
            if col.outer_rep_min_def > 1 && def < col.outer_rep_min_def - 1 {
                cur = Some(GroupedRow::Null);
            } else if def == col.outer_rep_min_def.saturating_sub(1) {
                cur = Some(GroupedRow::List(Vec::new()));
            } else {
                let item = if def < col.max_def_level {
                    DecodedDatum::Null
                } else {
                    val
                };
                cur = Some(GroupedRow::List(vec![item]));
            }
        } else {
            match cur.as_mut() {
                Some(GroupedRow::List(buf)) => buf.push(val),
                _ => {
                    return Err(page_err(
                        gi,
                        &col.name,
                        "repeated value without active list",
                    ));
                }
            }
        }
    }
    if let Some(done) = cur {
        grouped.push(match done {
            GroupedRow::Null => DecodedDatum::Null,
            GroupedRow::List(items) => DecodedDatum::Repeated(items),
        });
    }
    if grouped.len() != expected_rows {
        return Err(page_err(gi, &col.name, "repeated row count mismatch"));
    }
    Ok(grouped)
}

// ---------------------------------------------------------------------------
// Public encoder (writes genuine Thrift-framed Apache Parquet bytes)
// ---------------------------------------------------------------------------

fn kind_matches(kind: &ColKind, cell: &CellDatum) -> bool {
    matches!(
        (kind, cell),
        (ColKind::Int64, CellDatum::Int64(_))
            | (ColKind::Decimal { .. }, CellDatum::DecimalScaled { .. })
            | (ColKind::Utf8, CellDatum::Text(_))
            | (ColKind::TimestampUtcMicros, CellDatum::TimestampMicros(_))
            | (
                ColKind::NestedNullableUtf8,
                CellDatum::Null | CellDatum::Text(_)
            )
    )
}

fn check_cell(gi: usize, col: &ColumnDef, cell: &CellDatum) -> Result<(), ParquetError> {
    if let (ColKind::Decimal { scale }, CellDatum::DecimalScaled { mantissa, scale: s }) =
        (&col.kind, cell)
    {
        if s != scale {
            return Err(ParquetError::DecimalOutOfRange {
                column: col.name.clone(),
                detail: format!("expected scale {scale}, got {s}"),
            });
        }
        if *mantissa > i128::from(i64::MAX) || *mantissa < i128::from(i64::MIN) {
            return Err(ParquetError::DecimalOutOfRange {
                column: col.name.clone(),
                detail: "mantissa exceeds bounded i64 range".to_string(),
            });
        }
    }
    if !kind_matches(&col.kind, cell) {
        return Err(page_err(gi, &col.name, "value does not match column kind"));
    }
    Ok(())
}

fn encode_plain_column_payload(
    gi: usize,
    col_def: &ColumnDef,
    ci: usize,
    rows: &[Vec<CellDatum>],
) -> Result<Vec<u8>, ParquetError> {
    let mut def_levels = Vec::with_capacity(rows.len());
    let mut values_buf = Vec::new();

    for row in rows {
        let cell = row.get(ci).cloned().unwrap_or(CellDatum::Null);
        check_cell(gi, col_def, &cell)?;
        match (&col_def.kind, cell) {
            (ColKind::Int64, CellDatum::Int64(v)) => {
                values_buf.extend_from_slice(&v.to_le_bytes());
            }
            (ColKind::Decimal { .. }, CellDatum::DecimalScaled { mantissa, .. }) => {
                values_buf.extend_from_slice(&mantissa.to_be_bytes());
            }
            (ColKind::Utf8, CellDatum::Text(s)) => {
                values_buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
                values_buf.extend_from_slice(s.as_bytes());
            }
            (ColKind::TimestampUtcMicros, CellDatum::TimestampMicros(v)) => {
                values_buf.extend_from_slice(&v.to_le_bytes());
            }
            (ColKind::NestedNullableUtf8, CellDatum::Null) => {
                def_levels.push(0u16);
            }
            (ColKind::NestedNullableUtf8, CellDatum::Text(s)) => {
                def_levels.push(1u16);
                values_buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
                values_buf.extend_from_slice(s.as_bytes());
            }
            _ => unreachable!("validated by check_cell"),
        }
    }

    if matches!(col_def.kind, ColKind::NestedNullableUtf8) {
        let mut out = encode_rle_levels(&def_levels, 1);
        out.extend_from_slice(&values_buf);
        Ok(out)
    } else {
        Ok(values_buf)
    }
}

fn write_data_page_header_bytes(
    uncompressed_len: usize,
    compressed_len: usize,
    crc: u32,
    num_values: usize,
) -> Vec<u8> {
    let mut w = compact::Writer::new();
    w.write_struct_begin();
    w.write_i32_field(1, PAGE_DATA);
    w.write_i32_field(2, uncompressed_len as i32);
    w.write_i32_field(3, compressed_len as i32);
    w.write_i32_field(4, crc as i32);
    w.write_field_header(5, compact::TYPE_STRUCT);
    w.write_struct_begin();
    w.write_i32_field(1, num_values as i32);
    w.write_i32_field(2, ENC_PLAIN);
    w.write_i32_field(3, ENC_RLE);
    w.write_i32_field(4, ENC_RLE);
    w.write_struct_end();
    w.write_struct_end();
    w.buf
}

fn write_schema_element(w: &mut compact::Writer, col: &ColumnDef) {
    w.write_struct_begin();
    match col.kind {
        ColKind::Int64 => {
            w.write_i32_field(1, PHYS_INT64);
            w.write_i32_field(3, REP_REQUIRED);
            w.write_str_field(4, &col.name);
        }
        ColKind::Decimal { scale } => {
            w.write_i32_field(1, PHYS_FIXED_LEN_BYTE_ARRAY);
            w.write_i32_field(2, 16);
            w.write_i32_field(3, REP_REQUIRED);
            w.write_str_field(4, &col.name);
            w.write_i32_field(6, CONV_DECIMAL);
            w.write_i32_field(7, i32::from(scale));
            w.write_i32_field(8, 38);
            w.write_field_header(10, compact::TYPE_STRUCT);
            w.write_struct_begin();
            w.write_field_header(5, compact::TYPE_STRUCT);
            w.write_struct_begin();
            w.write_i32_field(1, i32::from(scale));
            w.write_i32_field(2, 38);
            w.write_struct_end();
            w.write_struct_end();
        }
        ColKind::Utf8 => {
            w.write_i32_field(1, PHYS_BYTE_ARRAY);
            w.write_i32_field(3, REP_REQUIRED);
            w.write_str_field(4, &col.name);
            w.write_i32_field(6, CONV_UTF8);
            w.write_field_header(10, compact::TYPE_STRUCT);
            w.write_struct_begin();
            w.write_field_header(1, compact::TYPE_STRUCT);
            w.write_struct_begin();
            w.write_struct_end();
            w.write_struct_end();
        }
        ColKind::TimestampUtcMicros => {
            w.write_i32_field(1, PHYS_INT64);
            w.write_i32_field(3, REP_REQUIRED);
            w.write_str_field(4, &col.name);
            w.write_i32_field(6, CONV_TIMESTAMP_MICROS);
            w.write_field_header(10, compact::TYPE_STRUCT);
            w.write_struct_begin();
            w.write_field_header(8, compact::TYPE_STRUCT);
            w.write_struct_begin();
            w.write_bool_field(1, true);
            w.write_field_header(2, compact::TYPE_STRUCT);
            w.write_struct_begin();
            w.write_field_header(2, compact::TYPE_STRUCT);
            w.write_struct_begin();
            w.write_struct_end();
            w.write_struct_end();
            w.write_struct_end();
            w.write_struct_end();
        }
        ColKind::NestedNullableUtf8 => {
            w.write_i32_field(1, PHYS_BYTE_ARRAY);
            w.write_i32_field(3, REP_OPTIONAL);
            w.write_str_field(4, &col.name);
            w.write_i32_field(6, CONV_UTF8);
            w.write_field_header(10, compact::TYPE_STRUCT);
            w.write_struct_begin();
            w.write_field_header(1, compact::TYPE_STRUCT);
            w.write_struct_begin();
            w.write_struct_end();
            w.write_struct_end();
        }
    }
    w.write_struct_end();
}

struct WrittenColumnChunk {
    col_kind: ColKind,
    name: String,
    codec: i32,
    num_values: i64,
    total_uncompressed_size: i64,
    total_compressed_size: i64,
    data_page_offset: i64,
}

/// Encode a schema and row groups into a genuine Thrift-framed Apache Parquet
/// byte stream (`PAR1` + `DataPage`s + `FileMetaData` + `footer_len` + `PAR1`).
pub fn encode_parquet_bytes(
    schema: &[ColumnDef],
    groups: &[RowGroupInput],
) -> Result<Vec<u8>, ParquetError> {
    let mut out = Vec::new();
    out.extend_from_slice(PAR1);

    let mut written_groups: Vec<(Vec<WrittenColumnChunk>, i64, i64)> =
        Vec::with_capacity(groups.len());
    let mut total_rows: i64 = 0;

    for (gi, group) in groups.iter().enumerate() {
        let codec_id = match group.codec {
            CompressionKind::Uncompressed => CODEC_UNCOMPRESSED,
            CompressionKind::Gzip => CODEC_GZIP,
        };
        let mut col_chunks = Vec::with_capacity(schema.len());
        let mut group_byte_size: i64 = 0;
        let nrows = group.rows.len() as i64;
        total_rows += nrows;

        for (ci, col_def) in schema.iter().enumerate() {
            let uncompressed_payload = encode_plain_column_payload(gi, col_def, ci, &group.rows)?;
            let compressed_payload = if codec_id == CODEC_GZIP {
                gzip_bytes(&uncompressed_payload)
                    .map_err(|_| page_err(gi, &col_def.name, "gzip failed"))?
            } else {
                uncompressed_payload.clone()
            };
            let crc = crc32_ieee(&compressed_payload);
            let page_header = write_data_page_header_bytes(
                uncompressed_payload.len(),
                compressed_payload.len(),
                crc,
                group.rows.len(),
            );
            let data_page_offset = out.len() as i64;
            let total_uncompressed_size = (page_header.len() + uncompressed_payload.len()) as i64;
            let total_compressed_size = (page_header.len() + compressed_payload.len()) as i64;
            group_byte_size += total_uncompressed_size;

            out.extend_from_slice(&page_header);
            out.extend_from_slice(&compressed_payload);

            col_chunks.push(WrittenColumnChunk {
                col_kind: col_def.kind.clone(),
                name: col_def.name.clone(),
                codec: codec_id,
                num_values: nrows,
                total_uncompressed_size,
                total_compressed_size,
                data_page_offset,
            });
        }
        written_groups.push((col_chunks, group_byte_size, nrows));
    }

    let mut fw = compact::Writer::new();
    fw.write_struct_begin();
    fw.write_i32_field(1, 1); // version = 1

    // field 2: schema
    fw.write_field_header(2, compact::TYPE_LIST);
    fw.write_list_header(compact::TYPE_STRUCT, 1 + schema.len());
    fw.write_struct_begin();
    fw.write_str_field(4, "schema");
    fw.write_i32_field(5, schema.len() as i32);
    fw.write_struct_end();
    for col in schema {
        write_schema_element(&mut fw, col);
    }

    // field 3: num_rows
    fw.write_i64_field(3, total_rows);

    // field 4: row_groups
    fw.write_field_header(4, compact::TYPE_LIST);
    fw.write_list_header(compact::TYPE_STRUCT, written_groups.len());
    for (chunks, total_byte_size, num_rows) in &written_groups {
        fw.write_struct_begin();
        fw.write_field_header(1, compact::TYPE_LIST);
        fw.write_list_header(compact::TYPE_STRUCT, chunks.len());
        for ch in chunks {
            let phys_type = match ch.col_kind {
                ColKind::Int64 | ColKind::TimestampUtcMicros => PHYS_INT64,
                ColKind::Decimal { .. } => PHYS_FIXED_LEN_BYTE_ARRAY,
                ColKind::Utf8 | ColKind::NestedNullableUtf8 => PHYS_BYTE_ARRAY,
            };
            let is_nullable = matches!(ch.col_kind, ColKind::NestedNullableUtf8);
            fw.write_struct_begin();
            fw.write_i64_field(2, ch.data_page_offset);
            fw.write_field_header(3, compact::TYPE_STRUCT);
            fw.write_struct_begin();
            fw.write_i32_field(1, phys_type);
            fw.write_field_header(2, compact::TYPE_LIST);
            if is_nullable {
                fw.write_list_header(compact::TYPE_I32, 2);
                fw.write_uvarint(u64::from(compact::encode_zigzag32(ENC_PLAIN)));
                fw.write_uvarint(u64::from(compact::encode_zigzag32(ENC_RLE)));
            } else {
                fw.write_list_header(compact::TYPE_I32, 1);
                fw.write_uvarint(u64::from(compact::encode_zigzag32(ENC_PLAIN)));
            }
            fw.write_field_header(3, compact::TYPE_LIST);
            fw.write_list_header(compact::TYPE_BINARY, 1);
            fw.write_uvarint(ch.name.len() as u64);
            fw.buf.extend_from_slice(ch.name.as_bytes());
            fw.write_i32_field(4, ch.codec);
            fw.write_i64_field(5, ch.num_values);
            fw.write_i64_field(6, ch.total_uncompressed_size);
            fw.write_i64_field(7, ch.total_compressed_size);
            fw.write_i64_field(9, ch.data_page_offset);
            fw.write_struct_end();
            fw.write_struct_end();
        }
        fw.write_i64_field(2, *total_byte_size);
        fw.write_i64_field(3, *num_rows);
        fw.write_struct_end();
    }

    // field 5: key_value_metadata (partition paths when any partition is present)
    let partitions: Vec<Option<String>> = groups.iter().map(|g| g.partition_path.clone()).collect();
    if partitions.iter().any(Option::is_some) {
        let json = serde_json::to_string(&partitions).unwrap_or_else(|_| "[]".to_string());
        fw.write_field_header(5, compact::TYPE_LIST);
        fw.write_list_header(compact::TYPE_STRUCT, 1);
        fw.write_struct_begin();
        fw.write_str_field(1, PARTITION_KV_KEY);
        fw.write_str_field(2, &json);
        fw.write_struct_end();
    }

    fw.write_str_field(6, "diff-formats parquet_scan");
    fw.write_struct_end();

    let footer_bytes = fw.buf;
    out.extend_from_slice(&footer_bytes);
    out.extend_from_slice(&(footer_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(PAR1);
    Ok(out)
}

// ---------------------------------------------------------------------------
// File decoding & comparison
// ---------------------------------------------------------------------------

type DecodedGroup = (Option<String>, Vec<Vec<DecodedDatum>>);

fn decode_file(
    bytes: &[u8],
    used: &mut usize,
    limit: usize,
) -> Result<(Vec<LeafColumn>, Vec<DecodedGroup>), ParquetError> {
    if bytes.len() < 12 || &bytes[..4] != PAR1 || &bytes[bytes.len() - 4..] != PAR1 {
        return Err(ParquetError::InvalidMagic);
    }
    let fpos = bytes.len() - 8;
    let flen = u32::from_le_bytes(bytes[fpos..fpos + 4].try_into().unwrap()) as usize;
    let footer_start = fpos.checked_sub(flen).ok_or(ParquetError::InvalidMagic)?;
    if footer_start < 4 {
        return Err(ParquetError::InvalidMagic);
    }
    let meta =
        read_file_metadata(&bytes[footer_start..fpos]).map_err(|_| ParquetError::InvalidMagic)?;
    if meta.version < 1 || meta.num_rows < 0 {
        return Err(ParquetError::InvalidMagic);
    }
    let leaves = flatten_schema(&meta.schema)?;
    let partitions: Vec<Option<String>> = meta
        .key_value_metadata
        .iter()
        .find(|kv| kv.key == PARTITION_KV_KEY)
        .and_then(|kv| kv.value.as_deref())
        .and_then(|s| serde_json::from_str::<Vec<Option<String>>>(s).ok())
        .filter(|v| v.len() == meta.row_groups.len())
        .unwrap_or_else(|| vec![None; meta.row_groups.len()]);

    let mut groups = Vec::with_capacity(meta.row_groups.len());
    for (gi, rg) in meta.row_groups.iter().enumerate() {
        let nrows = usize::try_from(rg.num_rows).map_err(|_| ParquetError::InvalidMagic)?;
        let mut cols: Vec<Vec<DecodedDatum>> = Vec::with_capacity(leaves.len());

        for leaf in &leaves {
            let chunk = rg
                .columns
                .iter()
                .find(|c| {
                    c.meta_data
                        .as_ref()
                        .is_some_and(|m| m.path_in_schema == leaf.path)
                })
                .ok_or_else(|| page_err(gi, &leaf.name, "missing column chunk metadata"))?;
            let cm = chunk
                .meta_data
                .as_ref()
                .ok_or_else(|| page_err(gi, &leaf.name, "missing ColumnMetaData"))?;
            let decoded =
                decode_column_chunk(bytes, footer_start, gi, leaf, cm, nrows, used, limit)?;
            cols.push(decoded);
        }

        let rows = (0..nrows)
            .map(|r| cols.iter().map(|c| c[r].clone()).collect())
            .collect();
        groups.push((partitions[gi].clone(), rows));
    }

    Ok((leaves, groups))
}

fn row_repr(row: &[DecodedDatum]) -> String {
    row.iter()
        .map(DecodedDatum::repr)
        .collect::<Vec<_>>()
        .join("\x1f")
}

fn key_str(partition: &Option<String>, row: &[DecodedDatum], key_idx: &[usize]) -> String {
    let parts: Vec<String> = key_idx
        .iter()
        .map(|&i| {
            row.get(i)
                .map(DecodedDatum::repr)
                .unwrap_or_else(|| "n".to_string())
        })
        .collect();
    format!(
        "{}#{}",
        escape_wire(partition.as_deref().unwrap_or("")),
        parts.join("\x1f")
    )
}

fn collect_side(
    groups: &[DecodedGroup],
    key_idx: &[usize],
) -> HashMap<String, HashMap<String, usize>> {
    let mut map: HashMap<String, HashMap<String, usize>> = HashMap::new();
    for (partition, rows) in groups {
        for row in rows {
            let key = key_str(partition, row, key_idx);
            *map.entry(key)
                .or_default()
                .entry(row_repr(row))
                .or_insert(0) += 1;
        }
    }
    map
}

fn phys_type_name(t: i32) -> &'static str {
    match t {
        PHYS_BOOLEAN => "BOOLEAN",
        PHYS_INT32 => "INT32",
        PHYS_INT64 => "INT64",
        PHYS_INT96 => "INT96",
        PHYS_FLOAT => "FLOAT",
        PHYS_DOUBLE => "DOUBLE",
        PHYS_BYTE_ARRAY => "BYTE_ARRAY",
        PHYS_FIXED_LEN_BYTE_ARRAY => "FIXED_LEN_BYTE_ARRAY",
        _ => "UNKNOWN",
    }
}

fn repetition_name(r: i32) -> &'static str {
    match r {
        REP_REQUIRED => "REQUIRED",
        REP_OPTIONAL => "OPTIONAL",
        REP_REPEATED => "REPEATED",
        _ => "UNKNOWN",
    }
}

fn logical_summary(l: &Option<LogicalTypeInfo>) -> String {
    match l {
        None => "none".to_string(),
        Some(LogicalTypeInfo::String) => "string".to_string(),
        Some(LogicalTypeInfo::Decimal { scale, precision }) => format!(
            "decimal(scale={scale},precision={})",
            precision.map_or_else(|| "none".to_string(), |v| v.to_string())
        ),
        Some(LogicalTypeInfo::Date) => "date".to_string(),
        Some(LogicalTypeInfo::Timestamp { unit }) => format!("timestamp({unit:?})"),
        Some(LogicalTypeInfo::Integer {
            bit_width,
            is_signed,
        }) => format!("integer(bit_width={bit_width},signed={is_signed})"),
        Some(LogicalTypeInfo::Other) => "other".to_string(),
    }
}

fn describe_schema_column(c: &LeafColumn) -> String {
    let opt_i32 = |v: Option<i32>| v.map_or_else(|| "none".to_string(), |n| n.to_string());
    format!(
        concat!(
            "{} phys={} type_length={} converted={} logical={} ",
            "repetition={} scale={} precision={} max_def={} max_rep={}"
        ),
        escape_wire(&c.path.join(".")),
        phys_type_name(c.phys_type),
        opt_i32(c.type_length),
        opt_i32(c.converted_type),
        logical_summary(&c.logical_type),
        repetition_name(c.repetition),
        opt_i32(c.scale),
        opt_i32(c.precision),
        c.max_def_level,
        c.max_rep_level,
    )
}

fn schema_summary(schema: &[LeafColumn]) -> String {
    let cols: Vec<String> = schema.iter().map(describe_schema_column).collect();
    format!("schema: [{}]", cols.join("; "))
}

fn compare_schemas(left: &[LeafColumn], right: &[LeafColumn]) -> Vec<String> {
    let mut diffs = Vec::new();
    if left.len() != right.len() {
        diffs.push(format!(
            "schema column count differs: left={} right={}",
            left.len(),
            right.len()
        ));
    }
    for i in 0..left.len().max(right.len()) {
        match (left.get(i), right.get(i)) {
            (Some(a), None) => diffs.push(format!(
                "column {i} only in left: {}",
                describe_schema_column(a)
            )),
            (None, Some(b)) => diffs.push(format!(
                "column {i} only in right: {}",
                describe_schema_column(b)
            )),
            (Some(a), Some(b)) => {
                let mut fields = Vec::new();
                if a.path != b.path {
                    fields.push(format!(
                        "name left={} right={}",
                        escape_wire(&a.path.join(".")),
                        escape_wire(&b.path.join("."))
                    ));
                }
                if a.phys_type != b.phys_type {
                    fields.push(format!(
                        "physical_type left={} right={}",
                        phys_type_name(a.phys_type),
                        phys_type_name(b.phys_type)
                    ));
                }
                if a.type_length != b.type_length {
                    fields.push(format!(
                        "type_length left={:?} right={:?}",
                        a.type_length, b.type_length
                    ));
                }
                if a.converted_type != b.converted_type {
                    fields.push(format!(
                        "converted_type left={:?} right={:?}",
                        a.converted_type, b.converted_type
                    ));
                }
                if a.logical_type != b.logical_type {
                    fields.push(format!(
                        "logical_type left={} right={}",
                        logical_summary(&a.logical_type),
                        logical_summary(&b.logical_type)
                    ));
                }
                if a.repetition != b.repetition {
                    fields.push(format!(
                        "repetition left={} right={}",
                        repetition_name(a.repetition),
                        repetition_name(b.repetition)
                    ));
                }
                if a.scale != b.scale {
                    fields.push(format!("scale left={:?} right={:?}", a.scale, b.scale));
                }
                if a.precision != b.precision {
                    fields.push(format!(
                        "precision left={:?} right={:?}",
                        a.precision, b.precision
                    ));
                }
                if a.max_def_level != b.max_def_level || a.max_rep_level != b.max_rep_level {
                    fields.push(format!(
                        "max_levels left=({},{}) right=({},{})",
                        a.max_def_level, a.max_rep_level, b.max_def_level, b.max_rep_level
                    ));
                }
                if !fields.is_empty() {
                    diffs.push(format!(
                        "column {i} ({}) differs: {}",
                        escape_wire(&a.path.join(".")),
                        fields.join(", ")
                    ));
                }
            }
            (None, None) => {}
        }
    }
    diffs
}

/// Decoded leaf column descriptor extracted from a Parquet file schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedParquetColumn {
    /// Column name (leaf name).
    pub name: String,
    /// Dot-joined schema path.
    pub path: String,
    /// Human-readable physical/logical summary string.
    pub summary: String,
}

/// Decoded Parquet table rows in schema column order, preserving `None` for NULLs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedParquetTable {
    /// Ordered leaf columns in schema order.
    pub columns: Vec<DecodedParquetColumn>,
    /// Partition tag per row (matching each row's row-group partition path if present).
    pub row_partitions: Vec<Option<String>>,
    /// Row cells in schema column order (`None` = SQL/Parquet NULL, distinct from `Some("")`).
    pub rows: Vec<Vec<Option<String>>>,
}

/// Decode all row groups of a Parquet file into readable cell strings under `max_decoded_bytes`.
pub fn read_parquet_table(
    bytes: &[u8],
    max_decoded_bytes: usize,
) -> Result<DecodedParquetTable, ParquetError> {
    let mut used = 0usize;
    let (leaves, groups) = decode_file(bytes, &mut used, max_decoded_bytes)?;
    let columns: Vec<DecodedParquetColumn> = leaves
        .iter()
        .map(|leaf| DecodedParquetColumn {
            name: leaf
                .path
                .last()
                .cloned()
                .unwrap_or_else(|| leaf.name.clone()),
            path: leaf.path.join("."),
            summary: describe_schema_column(leaf),
        })
        .collect();
    let mut row_partitions: Vec<Option<String>> = Vec::new();
    let mut rows: Vec<Vec<Option<String>>> = Vec::new();
    for (partition, group_rows) in groups {
        for row in group_rows {
            row_partitions.push(partition.clone());
            rows.push(row.iter().map(DecodedDatum::to_display_cell).collect());
        }
    }
    Ok(DecodedParquetTable {
        columns,
        row_partitions,
        rows,
    })
}

/// Compare two Apache Parquet byte streams with a hard decoded-byte budget.
///
/// The budget counts page bytes consumed across both inputs; exceeding it
/// yields [`ParquetError::BudgetExceeded`]. Unsupported compression codecs
/// return [`ParquetError::UnsupportedCompression`]. Row differences are reported
/// grouped by key (key cells joined with `\x1f`, prefixed with the partition
/// location when present; `%`, `\x1f` and `#` inside cell text or partition
/// paths are percent-escaped); a row version missing from one side gets `""`
/// there. Normalized schema differences are reported in `schema_diffs`, and
/// when schemas differ with no row differences a synthetic `__schema__` row
/// diff carries the left/right schema summaries. `equivalent` is true iff both
/// `row_diffs` and `schema_diffs` are empty; duplicate keys — the same key
/// occurring more than once across all groups of either side — are flagged
/// independently. Unknown key column names yield [`ParquetError::InvalidMagic`].
pub fn compare_parquet_bytes(
    left: &[u8],
    right: &[u8],
    key_columns: &[String],
    max_decoded_bytes: usize,
) -> Result<ParquetCompareReport, ParquetError> {
    let mut used = 0usize;
    let (schema_a, groups_a) = decode_file(left, &mut used, max_decoded_bytes)?;
    let (schema_b, groups_b) = decode_file(right, &mut used, max_decoded_bytes)?;
    let key_idx = |schema: &[LeafColumn]| -> Result<Vec<usize>, ParquetError> {
        key_columns
            .iter()
            .map(|name| {
                schema
                    .iter()
                    .position(|c| c.name == *name || c.path.last().is_some_and(|p| p == name))
                    .ok_or(ParquetError::InvalidMagic)
            })
            .collect()
    };
    let ka = key_idx(&schema_a)?;
    let kb = key_idx(&schema_b)?;
    let schema_diffs = compare_schemas(&schema_a, &schema_b);
    let side_a = collect_side(&groups_a, &ka);
    let side_b = collect_side(&groups_b, &kb);

    let mut duplicate_keys: Vec<String> = Vec::new();
    for side in [&side_a, &side_b] {
        for (key, rows) in side {
            let total: usize = rows.values().sum();
            if total > 1 {
                duplicate_keys.push(format!("{key}\u{1}x{total}"));
            }
        }
    }
    duplicate_keys.sort();
    duplicate_keys.dedup();

    let mut keys: Vec<&String> = side_a.keys().chain(side_b.keys()).collect();
    keys.sort();
    keys.dedup();
    let mut row_diffs = Vec::new();
    for key in keys {
        let la = side_a.get(key).cloned().unwrap_or_default();
        let rb = side_b.get(key).cloned().unwrap_or_default();
        if la == rb {
            continue;
        }
        for (repr, cnt) in &la {
            let surplus = cnt.saturating_sub(rb.get(repr).copied().unwrap_or(0));
            for _ in 0..surplus {
                row_diffs.push((key.to_string(), repr.clone(), String::new()));
            }
        }
        for (repr, cnt) in &rb {
            let surplus = cnt.saturating_sub(la.get(repr).copied().unwrap_or(0));
            for _ in 0..surplus {
                row_diffs.push((key.to_string(), String::new(), repr.clone()));
            }
        }
    }
    if !schema_diffs.is_empty() && row_diffs.is_empty() {
        row_diffs.push((
            "__schema__".to_string(),
            schema_summary(&schema_a),
            schema_summary(&schema_b),
        ));
    }
    Ok(ParquetCompareReport {
        equivalent: row_diffs.is_empty() && schema_diffs.is_empty(),
        row_groups_compared: groups_a.len() + groups_b.len(),
        duplicate_keys,
        row_diffs,
        schema_diffs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> Vec<String> {
        vec!["id".to_string()]
    }

    fn schema() -> Vec<ColumnDef> {
        vec![
            ColumnDef {
                name: "id".into(),
                kind: ColKind::Utf8,
            },
            ColumnDef {
                name: "val".into(),
                kind: ColKind::Int64,
            },
        ]
    }

    fn grp(codec: CompressionKind, part: Option<&str>, rows: Vec<Vec<CellDatum>>) -> RowGroupInput {
        RowGroupInput {
            partition_path: part.map(String::from),
            codec,
            rows,
        }
    }

    fn row(id: &str, v: i64) -> Vec<CellDatum> {
        vec![CellDatum::Text(id.into()), CellDatum::Int64(v)]
    }

    #[test]
    fn gzip_and_row_group_reorder_are_equivalent() {
        let s = schema();
        let g1 = grp(
            CompressionKind::Uncompressed,
            Some("p1"),
            vec![row("a", 1), row("b", 2)],
        );
        let g2 = grp(
            CompressionKind::Gzip,
            Some("p2"),
            vec![row("c", 3), row("d", 4)],
        );
        let left = encode_parquet_bytes(&s, &[g1.clone(), g2.clone()]).unwrap();
        assert_eq!(&left[..4], b"PAR1");
        assert_eq!(&left[left.len() - 4..], b"PAR1");

        let g1z = grp(CompressionKind::Gzip, Some("p1"), g1.rows.clone());
        let g2u = grp(CompressionKind::Uncompressed, Some("p2"), g2.rows.clone());
        let right = encode_parquet_bytes(&s, &[g2u, g1z]).unwrap();
        let rep = compare_parquet_bytes(&left, &right, &keys(), 100_000).unwrap();
        assert!(rep.equivalent);
        assert_eq!(rep.row_groups_compared, 4);
        assert!(rep.duplicate_keys.is_empty());

        let bad = grp(
            CompressionKind::Uncompressed,
            Some("other"),
            vec![row("a", 1), row("b", 2)],
        );
        let left2 = encode_parquet_bytes(&s, &[bad]).unwrap();
        let rep2 = compare_parquet_bytes(&left2, &left, &keys(), 100_000).unwrap();
        assert!(
            !rep2.equivalent,
            "partition location must participate in row identity"
        );
    }

    #[test]
    fn duplicate_keys_across_groups_are_flagged() {
        let s = schema();
        let g1 = grp(CompressionKind::Uncompressed, Some("p1"), vec![row("k", 1)]);
        let g2 = grp(CompressionKind::Gzip, Some("p1"), vec![row("k", 2)]);
        let bytes = encode_parquet_bytes(&s, &[g1, g2]).unwrap();
        let rep = compare_parquet_bytes(&bytes, &bytes, &keys(), 100_000).unwrap();
        assert!(rep.equivalent);
        assert_eq!(rep.duplicate_keys, vec!["p1#uk\u{1}x2".to_string()]);
    }

    #[test]
    fn corrupt_page_is_located_by_group_and_column() {
        let s = schema();
        let g = grp(
            CompressionKind::Uncompressed,
            Some("p1"),
            vec![row("a", 1), row("b", 2)],
        );
        let bytes = encode_parquet_bytes(&s, &[g]).unwrap();
        // Locate the "val" column chunk in the Thrift FileMetaData and flip
        // the last byte of its page payload so the CRC-32 check trips.
        let fpos = bytes.len() - 8;
        let flen = u32::from_le_bytes(bytes[fpos..fpos + 4].try_into().unwrap()) as usize;
        let meta = read_file_metadata(&bytes[fpos - flen..fpos]).unwrap();
        let val_cm = meta.row_groups[0].columns[1].meta_data.as_ref().unwrap();
        let corrupt_at = (val_cm.data_page_offset + val_cm.total_compressed_size - 1) as usize;

        let mut bad = bytes.clone();
        bad[corrupt_at] ^= 0xFF;
        match compare_parquet_bytes(&bad, &bytes, &keys(), 100_000) {
            Err(ParquetError::CorruptPage {
                row_group, column, ..
            }) => {
                assert_eq!(row_group, 0);
                assert_eq!(column, "val");
            }
            other => panic!("expected CorruptPage, got {other:?}"),
        }
        let mut trunc = bytes.clone();
        trunc.truncate(bytes.len() - 4);
        assert_eq!(
            compare_parquet_bytes(&trunc, &bytes, &keys(), 100_000),
            Err(ParquetError::InvalidMagic)
        );
    }

    #[test]
    fn nested_null_vs_empty_string_differs() {
        let s = vec![
            ColumnDef {
                name: "id".into(),
                kind: ColKind::Utf8,
            },
            ColumnDef {
                name: "note".into(),
                kind: ColKind::NestedNullableUtf8,
            },
        ];
        let left = encode_parquet_bytes(
            &s,
            &[grp(
                CompressionKind::Uncompressed,
                Some("p"),
                vec![vec![
                    CellDatum::Text("a".into()),
                    CellDatum::Text(String::new()),
                ]],
            )],
        )
        .unwrap();
        let right = encode_parquet_bytes(
            &s,
            &[grp(
                CompressionKind::Uncompressed,
                Some("p"),
                vec![vec![CellDatum::Text("a".into()), CellDatum::Null]],
            )],
        )
        .unwrap();
        let rep = compare_parquet_bytes(&left, &right, &keys(), 100_000).unwrap();
        assert!(!rep.equivalent);
        assert_eq!(rep.row_diffs.len(), 2);
    }

    #[test]
    fn read_parquet_table_decodes_codecs_nulls_and_scaled_decimals() {
        let s = vec![
            ColumnDef {
                name: "id".into(),
                kind: ColKind::Utf8,
            },
            ColumnDef {
                name: "note".into(),
                kind: ColKind::NestedNullableUtf8,
            },
            ColumnDef {
                name: "price".into(),
                kind: ColKind::Decimal { scale: 2 },
            },
        ];
        let rows = vec![
            vec![
                CellDatum::Text("a".into()),
                CellDatum::Text(String::new()),
                CellDatum::DecimalScaled {
                    mantissa: -5,
                    scale: 2,
                },
            ],
            vec![
                CellDatum::Text("b".into()),
                CellDatum::Null,
                CellDatum::DecimalScaled {
                    mantissa: 123_450,
                    scale: 2,
                },
            ],
        ];
        for codec in [CompressionKind::Uncompressed, CompressionKind::Gzip] {
            let group = grp(codec, Some("p1"), rows.clone());
            let bytes = encode_parquet_bytes(&s, &[group]).unwrap();
            let table = read_parquet_table(&bytes, 100_000).unwrap();
            assert_eq!(table.columns.len(), 3);
            assert_eq!(table.columns[0].name, "id");
            assert_eq!(table.columns[1].name, "note");
            assert_eq!(table.columns[2].name, "price");
            assert_eq!(table.columns[0].path, "id");
            assert_eq!(table.columns[2].path, "price");
            assert!(table.columns[2].summary.contains("decimal"));
            assert_eq!(
                table.row_partitions,
                vec![Some("p1".to_string()), Some("p1".to_string())]
            );
            assert_eq!(table.rows.len(), 2);
            assert_eq!(
                table.rows[0],
                vec![
                    Some("a".to_string()),
                    Some(String::new()),
                    Some("-0.05".to_string()),
                ]
            );
            assert_eq!(
                table.rows[1],
                vec![Some("b".to_string()), None, Some("1234.50".to_string()),]
            );
            assert!(matches!(
                read_parquet_table(&bytes, 10),
                Err(ParquetError::BudgetExceeded { limit: 10, .. })
            ));
        }

        let expected_rows = vec![
            vec![Some("a".to_string()), Some("10".to_string())],
            vec![Some("b".to_string()), Some("-20".to_string())],
        ];
        for (codec, use_v2) in [
            (CODEC_UNCOMPRESSED, false),
            (CODEC_SNAPPY, false),
            (CODEC_SNAPPY, true),
            (CODEC_ZSTD, false),
            (CODEC_ZSTD, true),
        ] {
            let pq = two_col_codec_file(codec, use_v2);
            let table = read_parquet_table(&pq, 100_000)
                .unwrap_or_else(|e| panic!("codec {codec} v2={use_v2} failed: {e:?}"));
            assert_eq!(table.rows, expected_rows);
            assert_eq!(table.row_partitions, vec![None::<String>, None]);
            assert_eq!(table.columns.len(), 2);
            assert_eq!(table.columns[0].name, "id");
            assert_eq!(table.columns[1].name, "val");
            assert!(table.columns[0].summary.contains("phys=BYTE_ARRAY"));
        }
    }

    #[test]
    fn display_cell_formatting_handles_edge_values() {
        assert_eq!(DecodedDatum::Null.to_display_cell(), None);
        assert_eq!(
            DecodedDatum::Bool(true).to_display_cell().as_deref(),
            Some("true")
        );
        assert_eq!(
            DecodedDatum::Int64(-7).to_display_cell().as_deref(),
            Some("-7")
        );
        assert_eq!(
            DecodedDatum::Uint64(7).to_display_cell().as_deref(),
            Some("7")
        );
        let neg_zero = DecodedDatum::Float32Bits((-0.0f32).to_bits());
        assert_eq!(neg_zero.to_display_cell().as_deref(), Some("0"));
        let nan = DecodedDatum::Float64Bits(f64::NAN.to_bits());
        assert_eq!(nan.to_display_cell().as_deref(), Some("NaN"));
        let dec = DecodedDatum::DecimalScaled {
            mantissa: -5,
            scale: 2,
        };
        assert_eq!(dec.to_display_cell().as_deref(), Some("-0.05"));
        assert_eq!(
            DecodedDatum::DateDays(3).to_display_cell().as_deref(),
            Some("3")
        );
        let ts = DecodedDatum::TimestampMicros(42);
        assert_eq!(ts.to_display_cell().as_deref(), Some("42"));
        let bytes = DecodedDatum::Bytes(vec![0x0a, 0xff]);
        assert_eq!(bytes.to_display_cell().as_deref(), Some("0aff"));
        let repeated = DecodedDatum::Repeated(vec![
            DecodedDatum::Text("x".into()),
            DecodedDatum::Null,
            DecodedDatum::Int64(2),
        ]);
        assert_eq!(repeated.to_display_cell().as_deref(), Some("[x, 2]"));
        assert_eq!(format_scaled_decimal(-5, 2), "-0.05");
        assert_eq!(format_scaled_decimal(123_450, 2), "1234.50");
        assert_eq!(format_scaled_decimal(-5, 0), "-5");
    }

    #[test]
    fn decimal_scale_mismatch_and_overflow_rejected() {
        let s = vec![
            ColumnDef {
                name: "id".into(),
                kind: ColKind::Utf8,
            },
            ColumnDef {
                name: "price".into(),
                kind: ColKind::Decimal { scale: 2 },
            },
        ];
        let mismatch = RowGroupInput {
            partition_path: None,
            codec: CompressionKind::Uncompressed,
            rows: vec![vec![
                CellDatum::Text("a".into()),
                CellDatum::DecimalScaled {
                    mantissa: 12_345,
                    scale: 3,
                },
            ]],
        };
        assert!(matches!(
            encode_parquet_bytes(&s, &[mismatch]),
            Err(ParquetError::DecimalOutOfRange { column, .. }) if column == "price"
        ));
        let overflow = RowGroupInput {
            partition_path: None,
            codec: CompressionKind::Uncompressed,
            rows: vec![vec![
                CellDatum::Text("a".into()),
                CellDatum::DecimalScaled {
                    mantissa: i128::from(i64::MAX) + 1,
                    scale: 2,
                },
            ]],
        };
        assert!(matches!(
            encode_parquet_bytes(&s, &[overflow]),
            Err(ParquetError::DecimalOutOfRange { column, .. }) if column == "price"
        ));
        let ok = RowGroupInput {
            partition_path: None,
            codec: CompressionKind::Gzip,
            rows: vec![vec![
                CellDatum::Text("a".into()),
                CellDatum::DecimalScaled {
                    mantissa: 12_345,
                    scale: 2,
                },
            ]],
        };
        let good = encode_parquet_bytes(&s, &[ok]).unwrap();
        assert!(
            compare_parquet_bytes(&good, &good, &keys(), 100_000)
                .unwrap()
                .equivalent
        );
    }

    #[test]
    fn budget_exceeded_is_enforced() {
        let s = schema();
        let g = grp(
            CompressionKind::Uncompressed,
            Some("p1"),
            vec![row("a", 1), row("b", 2)],
        );
        let bytes = encode_parquet_bytes(&s, &[g]).unwrap();
        match compare_parquet_bytes(&bytes, &bytes, &keys(), 10) {
            Err(ParquetError::BudgetExceeded { used, limit }) => {
                assert!(used > 10 && limit == 10);
            }
            other => panic!("expected BudgetExceeded, got {other:?}"),
        }
    }

    #[test]
    fn thrift_compact_protocol_skips_unknown_fields_and_roundtrips() {
        let mut w = compact::Writer::new();
        w.write_struct_begin();
        w.write_i32_field(1, -12345);
        w.write_i64_field(2, i64::MIN + 7);
        w.write_bool_field(3, true);
        w.write_bool_field(4, false);
        w.write_str_field(5, "hello");
        // Unknown map field id 30 (exercises >15 field delta + map skip)
        w.write_field_header(30, compact::TYPE_MAP);
        w.write_uvarint(2);
        w.buf.push((compact::TYPE_BINARY << 4) | compact::TYPE_I32);
        w.write_uvarint(1);
        w.buf.push(b'a');
        w.write_uvarint(u64::from(compact::encode_zigzag32(99)));
        w.write_uvarint(1);
        w.buf.push(b'b');
        w.write_uvarint(u64::from(compact::encode_zigzag32(-5)));
        // Unknown double field id 31
        w.write_field_header(31, compact::TYPE_DOUBLE);
        w.buf.extend_from_slice(&3.5f64.to_le_bytes());
        w.write_struct_end();

        let mut r = compact::Reader::new(&w.buf);
        let mut last = 0i16;
        let mut got_i32 = 0;
        let mut got_i64 = 0;
        let mut got_str = String::new();
        while let Some((fid, tid)) = r.read_field_header(&mut last).unwrap() {
            match (fid, tid) {
                (1, compact::TYPE_I32) => got_i32 = r.read_i32().unwrap(),
                (2, compact::TYPE_I64) => got_i64 = r.read_i64().unwrap(),
                (5, compact::TYPE_BINARY) => got_str = r.read_string().unwrap(),
                _ => r.skip_field(tid, 0).unwrap(),
            }
        }
        assert_eq!(got_i32, -12345);
        assert_eq!(got_i64, i64::MIN + 7);
        assert_eq!(got_str, "hello");
        assert_eq!(r.pos(), w.buf.len());
    }

    type TestSchemaElem<'a> = (
        &'a str,
        Option<i32>,
        Option<i32>,
        i32,
        Option<i32>,
        Option<i32>,
        Option<i32>,
    );
    type TestColChunk = (Vec<String>, i32, i32, i64, Vec<u8>, Option<usize>, usize);

    /// Helper to assemble a raw Parquet file with custom SchemaElements, pages, and codecs.
    fn build_custom_parquet(
        schema_elements: &[TestSchemaElem<'_>],
        // Per column: (codec, num_values, pages_bytes, dict_offset_rel_to_chunk, data_offset_rel_to_chunk)
        col_chunks: Vec<TestColChunk>,
        num_rows: i64,
    ) -> Vec<u8> {
        build_custom_parquet_with_dict_offsets(schema_elements, col_chunks, num_rows, &[])
    }

    /// Like [`build_custom_parquet`], but allows overriding absolute
    /// `dictionary_page_offset` values for adversarial offset tests.
    fn build_custom_parquet_with_dict_offsets(
        schema_elements: &[TestSchemaElem<'_>],
        col_chunks: Vec<TestColChunk>,
        num_rows: i64,
        abs_dict_offsets: &[Option<i64>],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(PAR1);
        let mut offsets = Vec::new();
        for (ci, (_, _, _, _, chunk_bytes, dict_rel, data_rel)) in col_chunks.iter().enumerate() {
            let base = out.len();
            out.extend_from_slice(chunk_bytes);
            let dict_offset = abs_dict_offsets
                .get(ci)
                .copied()
                .flatten()
                .or_else(|| dict_rel.map(|r| (base + r) as i64));
            offsets.push((
                dict_offset,
                (base + *data_rel) as i64,
                chunk_bytes.len() as i64,
            ));
        }

        let mut fw = compact::Writer::new();
        fw.write_struct_begin();
        fw.write_i32_field(1, 2);
        fw.write_field_header(2, compact::TYPE_LIST);
        fw.write_list_header(compact::TYPE_STRUCT, 1 + schema_elements.len());
        fw.write_struct_begin();
        fw.write_str_field(4, "schema");
        fw.write_i32_field(5, schema_elements.len() as i32);
        fw.write_struct_end();
        for &(name, phys, type_len, rep, conv, scale, prec) in schema_elements {
            fw.write_struct_begin();
            if let Some(pt) = phys {
                fw.write_i32_field(1, pt);
            }
            if let Some(tl) = type_len {
                fw.write_i32_field(2, tl);
            }
            fw.write_i32_field(3, rep);
            fw.write_str_field(4, name);
            if let Some(ct) = conv {
                fw.write_i32_field(6, ct);
            }
            if let Some(sc) = scale {
                fw.write_i32_field(7, sc);
            }
            if let Some(pr) = prec {
                fw.write_i32_field(8, pr);
            }
            fw.write_struct_end();
        }
        fw.write_i64_field(3, num_rows);
        fw.write_field_header(4, compact::TYPE_LIST);
        fw.write_list_header(compact::TYPE_STRUCT, 1);
        fw.write_struct_begin();
        fw.write_field_header(1, compact::TYPE_LIST);
        fw.write_list_header(compact::TYPE_STRUCT, col_chunks.len());
        for (i, (path, phys, codec, nvals, _, _, _)) in col_chunks.iter().enumerate() {
            let (dict_off, data_off, comp_sz) = offsets[i];
            fw.write_struct_begin();
            fw.write_i64_field(2, data_off);
            fw.write_field_header(3, compact::TYPE_STRUCT);
            fw.write_struct_begin();
            fw.write_i32_field(1, *phys);
            fw.write_field_header(2, compact::TYPE_LIST);
            fw.write_list_header(compact::TYPE_I32, 1);
            fw.write_uvarint(u64::from(compact::encode_zigzag32(ENC_PLAIN)));
            fw.write_field_header(3, compact::TYPE_LIST);
            fw.write_list_header(compact::TYPE_BINARY, path.len());
            for seg in path {
                fw.write_uvarint(seg.len() as u64);
                fw.buf.extend_from_slice(seg.as_bytes());
            }
            fw.write_i32_field(4, *codec);
            fw.write_i64_field(5, *nvals);
            fw.write_i64_field(6, comp_sz);
            fw.write_i64_field(7, comp_sz);
            fw.write_i64_field(9, data_off);
            if let Some(doff) = dict_off {
                fw.write_i64_field(11, doff);
            }
            fw.write_struct_end();
            fw.write_struct_end();
        }
        fw.write_i64_field(2, 100);
        fw.write_i64_field(3, num_rows);
        fw.write_struct_end();
        fw.write_struct_end();

        out.extend_from_slice(&fw.buf);
        out.extend_from_slice(&(fw.buf.len() as u32).to_le_bytes());
        out.extend_from_slice(PAR1);
        out
    }

    fn snap_compress(raw: &[u8]) -> Vec<u8> {
        let mut encoder = snap::raw::Encoder::new();
        encoder.compress_vec(raw).unwrap()
    }

    fn hadoop_lz4_frame(raw: &[u8]) -> Vec<u8> {
        let compressed = lz4_flex::block::compress(raw);
        let mut out = Vec::with_capacity(8 + compressed.len());
        out.extend_from_slice(&(raw.len() as u32).to_be_bytes());
        out.extend_from_slice(&(compressed.len() as u32).to_be_bytes());
        out.extend_from_slice(&compressed);
        out
    }

    /// Build a valid single-segment Zstandard frame holding `raw` in one raw
    /// (stored) block, so tests exercise real `ruzstd` decoding without a
    /// compression dependency.
    fn zstd_raw_block_frame(raw: &[u8]) -> Vec<u8> {
        assert!(raw.len() <= 128 * 1024);
        let mut out = Vec::new();
        out.extend_from_slice(&0xFD2F_B528u32.to_le_bytes());
        if raw.len() <= 255 {
            out.push(0x20); // Single_Segment=1, FCS_flag=0: 1-byte content size.
            out.push(raw.len() as u8);
        } else if raw.len() <= 255 + usize::from(u16::MAX) {
            out.push(0x60); // Single_Segment=1, FCS_flag=1: 2-byte content size - 256.
            out.extend_from_slice(&((raw.len() - 256) as u16).to_le_bytes());
        } else {
            out.push(0xA0); // Single_Segment=1, FCS_flag=2: 4-byte content size.
            out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        }
        let block_header = ((raw.len() as u32) << 3) | 1; // type=Raw, last=1.
        out.extend_from_slice(&block_header.to_le_bytes()[..3]);
        out.extend_from_slice(raw);
        out
    }

    fn compress_payload_for_codec(codec: i32, raw: &[u8]) -> Vec<u8> {
        match codec {
            CODEC_UNCOMPRESSED => raw.to_vec(),
            CODEC_GZIP => gzip_bytes(raw).unwrap(),
            CODEC_SNAPPY => snap_compress(raw),
            CODEC_ZSTD => zstd_raw_block_frame(raw),
            CODEC_LZ4_RAW => lz4_flex::block::compress(raw),
            CODEC_LZ4 => hadoop_lz4_frame(raw),
            _ => panic!("unsupported test codec {codec}"),
        }
    }

    fn data_page_v1_chunk(codec: i32, raw: &[u8], num_values: usize) -> Vec<u8> {
        let comp = compress_payload_for_codec(codec, raw);
        let mut chunk =
            write_data_page_header_bytes(raw.len(), comp.len(), crc32_ieee(&comp), num_values);
        chunk.extend_from_slice(&comp);
        chunk
    }

    fn data_page_v2_chunk(codec: i32, raw: &[u8], num_values: usize) -> Vec<u8> {
        let comp = compress_payload_for_codec(codec, raw);
        let mut header = compact::Writer::new();
        header.write_struct_begin();
        header.write_i32_field(1, PAGE_DATA_V2);
        header.write_i32_field(2, raw.len() as i32);
        header.write_i32_field(3, comp.len() as i32);
        header.write_i32_field(4, crc32_ieee(&comp) as i32);
        header.write_field_header(8, compact::TYPE_STRUCT);
        header.write_struct_begin();
        header.write_i32_field(1, num_values as i32);
        header.write_i32_field(2, 0);
        header.write_i32_field(3, num_values as i32);
        header.write_i32_field(4, ENC_PLAIN);
        header.write_i32_field(5, 0);
        header.write_i32_field(6, 0);
        header.write_bool_field(7, true);
        header.write_struct_end();
        header.write_struct_end();
        let mut chunk = header.buf;
        chunk.extend_from_slice(&comp);
        chunk
    }

    /// Build a two-column Parquet file (`id` UTF8 key, `val` INT64) using the
    /// given codec and either DataPage v1 or DataPage v2 for every column.
    fn two_col_codec_file(codec: i32, use_v2: bool) -> Vec<u8> {
        let mut id_raw = Vec::new();
        for s in ["a", "b"] {
            id_raw.extend_from_slice(&(s.len() as u32).to_le_bytes());
            id_raw.extend_from_slice(s.as_bytes());
        }
        let mut val_raw = Vec::new();
        for v in [10i64, -20i64] {
            val_raw.extend_from_slice(&v.to_le_bytes());
        }
        let id_chunk = if use_v2 {
            data_page_v2_chunk(codec, &id_raw, 2)
        } else {
            data_page_v1_chunk(codec, &id_raw, 2)
        };
        let val_chunk = if use_v2 {
            data_page_v2_chunk(codec, &val_raw, 2)
        } else {
            data_page_v1_chunk(codec, &val_raw, 2)
        };
        build_custom_parquet(
            &[
                (
                    "id",
                    Some(PHYS_BYTE_ARRAY),
                    None,
                    REP_REQUIRED,
                    Some(CONV_UTF8),
                    None,
                    None,
                ),
                (
                    "val",
                    Some(PHYS_INT64),
                    None,
                    REP_REQUIRED,
                    None,
                    None,
                    None,
                ),
            ],
            vec![
                (
                    vec!["id".to_string()],
                    PHYS_BYTE_ARRAY,
                    codec,
                    2,
                    id_chunk,
                    None,
                    0,
                ),
                (
                    vec!["val".to_string()],
                    PHYS_INT64,
                    codec,
                    2,
                    val_chunk,
                    None,
                    0,
                ),
            ],
            2,
        )
    }

    /// Build a single-column file whose `id` DataPage v1 carries a raw
    /// compressed payload with caller-chosen declared sizes.
    fn build_custom_codec_file(
        codec: i32,
        comp_payload: &[u8],
        uncompressed_len: usize,
        num_values: usize,
    ) -> Vec<u8> {
        let mut chunk = write_data_page_header_bytes(
            uncompressed_len,
            comp_payload.len(),
            crc32_ieee(comp_payload),
            num_values,
        );
        chunk.extend_from_slice(comp_payload);
        build_custom_parquet(
            &[(
                "id",
                Some(PHYS_BYTE_ARRAY),
                None,
                REP_REQUIRED,
                Some(CONV_UTF8),
                None,
                None,
            )],
            vec![(
                vec!["id".to_string()],
                PHYS_BYTE_ARRAY,
                codec,
                num_values as i64,
                chunk,
                None,
                0,
            )],
            num_values as i64,
        )
    }

    #[test]
    fn unsupported_compression_codecs_return_explicit_error() {
        for (codec, expected_name) in [(CODEC_LZO, "LZO"), (CODEC_BROTLI, "BROTLI")] {
            let pq = build_custom_parquet(
                &[("id", Some(PHYS_INT32), None, REP_REQUIRED, None, None, None)],
                vec![(
                    vec!["id".to_string()],
                    PHYS_INT32,
                    codec,
                    1,
                    vec![0u8; 8],
                    None,
                    0,
                )],
                1,
            );
            match compare_parquet_bytes(&pq, &pq, &keys(), 100_000) {
                Err(ParquetError::UnsupportedCompression {
                    row_group,
                    column,
                    codec: got_codec,
                    name,
                }) => {
                    assert_eq!(row_group, 0);
                    assert_eq!(column, "id");
                    assert_eq!(got_codec, codec);
                    assert_eq!(name, expected_name);
                }
                other => {
                    panic!("expected UnsupportedCompression for {expected_name}, got {other:?}")
                }
            }
        }
    }

    #[test]
    fn snappy_lz4_lz4raw_and_zstd_pages_decode_equivalent() {
        let reference = two_col_codec_file(CODEC_UNCOMPRESSED, false);
        for codec in [CODEC_SNAPPY, CODEC_LZ4, CODEC_LZ4_RAW, CODEC_ZSTD] {
            for use_v2 in [false, true] {
                let candidate = two_col_codec_file(codec, use_v2);
                let rep = compare_parquet_bytes(&reference, &candidate, &keys(), 100_000)
                    .unwrap_or_else(|e| {
                        panic!("codec {codec} v2={use_v2} failed to decode: {e:?}")
                    });
                assert!(
                    rep.equivalent,
                    "codec {codec} v2={use_v2} must match uncompressed reference: {:?}",
                    rep.row_diffs
                );
                assert!(rep.schema_diffs.is_empty());
                assert!(rep.row_diffs.is_empty());
                assert!(rep.duplicate_keys.is_empty());
                assert_eq!(rep.row_groups_compared, 2);
            }
        }

        // Legacy LZ4 accepts both Hadoop-framed and bare raw blocks.
        let sample = b"\x02\x00\x00\x00ab";
        let raw_lz4 = lz4_flex::block::compress(sample);
        assert_eq!(
            decompress_page_payload(CODEC_LZ4, &raw_lz4, sample.len(), 100_000).unwrap(),
            sample.to_vec()
        );
        assert_eq!(
            decompress_page_payload(CODEC_LZ4, &hadoop_lz4_frame(sample), sample.len(), 100_000)
                .unwrap(),
            sample.to_vec()
        );

        // Corrupt compressed payloads fail closed as CorruptPage.
        let corrupt_cases: [(i32, Vec<u8>); 4] = [
            (CODEC_SNAPPY, vec![0xFF; 6]),
            (CODEC_ZSTD, vec![0xDE, 0xAD, 0xBE, 0xEF, 0x00]),
            (CODEC_LZ4_RAW, vec![0xFF; 6]),
            (CODEC_LZ4, vec![0xFF; 12]),
        ];
        for (codec, payload) in corrupt_cases {
            let pq = build_custom_codec_file(codec, &payload, 2, 1);
            match compare_parquet_bytes(&pq, &pq, &keys(), 100_000) {
                Err(ParquetError::CorruptPage {
                    row_group: 0,
                    ref column,
                    ..
                }) => assert_eq!(column, "id"),
                other => panic!("expected CorruptPage for corrupt codec {codec}, got {other:?}"),
            }
        }

        // Snappy header declaring more output than expected_len is rejected
        // before allocation.
        let oversized_snappy = snap_compress(&[b'x'; 64]);
        assert!(decompress_page_payload(CODEC_SNAPPY, &oversized_snappy, 4, 16).is_err());
        let pq = build_custom_codec_file(CODEC_SNAPPY, &oversized_snappy, 4, 1);
        assert!(matches!(
            compare_parquet_bytes(&pq, &pq, &keys(), 100_000),
            Err(ParquetError::CorruptPage {
                row_group: 0,
                ref column,
                ..
            }) if column == "id"
        ));

        // Raw LZ4 declaring more output than expected_len is rejected too.
        let oversized_lz4 = lz4_flex::block::compress(&[b'z'; 64]);
        assert!(decompress_page_payload(CODEC_LZ4_RAW, &oversized_lz4, 4, 100_000).is_err());

        // ZSTD streaming decode is capped at max_allowed + 1 bytes, and a
        // compressed expansion bomb fails closed or trips the budget.
        let zstd_oversized = zstd_raw_block_frame(&[b'y'; 200]);
        assert!(decompress_page_payload(CODEC_ZSTD, &zstd_oversized, 10, 50).is_err());
        let pq = build_custom_codec_file(CODEC_ZSTD, &zstd_oversized, 4, 1);
        match compare_parquet_bytes(&pq, &pq, &keys(), 100_000) {
            Err(ParquetError::CorruptPage { row_group: 0, .. })
            | Err(ParquetError::BudgetExceeded { .. }) => {}
            other => panic!("expected bounded failure for zstd expansion, got {other:?}"),
        }
        match compare_parquet_bytes(&pq, &pq, &keys(), 64) {
            Err(ParquetError::BudgetExceeded { limit: 64, .. })
            | Err(ParquetError::CorruptPage { .. }) => {}
            other => {
                panic!("expected BudgetExceeded or CorruptPage for tight budget, got {other:?}")
            }
        }
    }

    #[test]
    fn invalid_dictionary_page_offset_rejected() {
        let raw = {
            let mut v = Vec::new();
            v.extend_from_slice(&1u32.to_le_bytes());
            v.push(b'a');
            v
        };
        let chunk = data_page_v1_chunk(CODEC_UNCOMPRESSED, &raw, 1);
        let schema_els = [(
            "id",
            Some(PHYS_BYTE_ARRAY),
            None,
            REP_REQUIRED,
            Some(CONV_UTF8),
            None,
            None,
        )];
        // The only chunk begins immediately after PAR1, so data_page_offset == 4.
        for dict_offset in [0i64, 2, 4, 8] {
            let pq = build_custom_parquet_with_dict_offsets(
                &schema_els,
                vec![(
                    vec!["id".to_string()],
                    PHYS_BYTE_ARRAY,
                    CODEC_UNCOMPRESSED,
                    1,
                    chunk.clone(),
                    None,
                    0,
                )],
                1,
                &[Some(dict_offset)],
            );
            match compare_parquet_bytes(&pq, &pq, &keys(), 100_000) {
                Err(ParquetError::CorruptPage {
                    row_group: 0,
                    ref column,
                    ref detail,
                }) => {
                    assert_eq!(column, "id");
                    assert_eq!(detail, "invalid dictionary page offset");
                }
                other => panic!(
                    "expected CorruptPage for dictionary_page_offset={dict_offset}, got {other:?}"
                ),
            }
        }
    }

    #[test]
    fn data_page_v2_dictionary_and_all_physical_types_decode() {
        // DictionaryPage (id: BYTE_ARRAY UTF8) + DataPageV2 (RLE_DICTIONARY, GZIP)
        let mut dict_raw = Vec::new();
        for s in ["k0", "k1"] {
            dict_raw.extend_from_slice(&(s.len() as u32).to_le_bytes());
            dict_raw.extend_from_slice(s.as_bytes());
        }
        let dict_gz = gzip_bytes(&dict_raw).unwrap();
        let mut dw = compact::Writer::new();
        dw.write_struct_begin();
        dw.write_i32_field(1, PAGE_DICTIONARY);
        dw.write_i32_field(2, dict_raw.len() as i32);
        dw.write_i32_field(3, dict_gz.len() as i32);
        dw.write_field_header(7, compact::TYPE_STRUCT);
        dw.write_struct_begin();
        dw.write_i32_field(1, 2);
        dw.write_i32_field(2, ENC_PLAIN);
        dw.write_struct_end();
        dw.write_struct_end();

        // DataPageV2 for id: indices [1, 0, 1] with bit_width=1 in bit-packed run (1 group = 8 vals)
        let id_vals_raw = vec![1u8, 0b11u8, 0b0000_0101u8]; // bit_width=1, header=3(1 group), bits=1,0,1
        let id_vals_gz = gzip_bytes(&id_vals_raw).unwrap();
        let mut pw2 = compact::Writer::new();
        pw2.write_struct_begin();
        pw2.write_i32_field(1, PAGE_DATA_V2);
        pw2.write_i32_field(2, id_vals_raw.len() as i32);
        pw2.write_i32_field(3, id_vals_gz.len() as i32);
        pw2.write_field_header(8, compact::TYPE_STRUCT);
        pw2.write_struct_begin();
        pw2.write_i32_field(1, 3); // num_values
        pw2.write_i32_field(2, 0); // num_nulls
        pw2.write_i32_field(3, 3); // num_rows
        pw2.write_i32_field(4, ENC_RLE_DICTIONARY);
        pw2.write_i32_field(5, 0); // def_len
        pw2.write_i32_field(6, 0); // rep_len
        pw2.write_bool_field(7, true);
        pw2.write_struct_end();
        pw2.write_struct_end();

        let mut id_chunk = Vec::new();
        id_chunk.extend_from_slice(&dw.buf);
        id_chunk.extend_from_slice(&dict_gz);
        let id_data_rel = id_chunk.len();
        id_chunk.extend_from_slice(&pw2.buf);
        id_chunk.extend_from_slice(&id_vals_gz);

        // Boolean column (PLAIN bit-packed: [true, false, true] = 0b0000_0101)
        let flag_raw = vec![0b0000_0101u8];
        let flag_hdr =
            write_data_page_header_bytes(flag_raw.len(), flag_raw.len(), crc32_ieee(&flag_raw), 3);
        let mut flag_chunk = flag_hdr;
        flag_chunk.extend_from_slice(&flag_raw);

        // INT32 DATE column
        let mut date_raw = Vec::new();
        for d in [19000i32, 19001, 19002] {
            date_raw.extend_from_slice(&d.to_le_bytes());
        }
        let mut date_chunk =
            write_data_page_header_bytes(date_raw.len(), date_raw.len(), crc32_ieee(&date_raw), 3);
        date_chunk.extend_from_slice(&date_raw);

        // FLOAT + DOUBLE + INT96 + FIXED_LEN_BYTE_ARRAY DECIMAL
        let mut flt_raw = Vec::new();
        for f in [-0.0f32, 1.5, 2.25] {
            flt_raw.extend_from_slice(&f.to_le_bytes());
        }
        let mut flt_chunk =
            write_data_page_header_bytes(flt_raw.len(), flt_raw.len(), crc32_ieee(&flt_raw), 3);
        flt_chunk.extend_from_slice(&flt_raw);

        let mut dbl_raw = Vec::new();
        for d in [0.0f64, -12.5, 6.25] {
            dbl_raw.extend_from_slice(&d.to_le_bytes());
        }
        let mut dbl_chunk =
            write_data_page_header_bytes(dbl_raw.len(), dbl_raw.len(), crc32_ieee(&dbl_raw), 3);
        dbl_chunk.extend_from_slice(&dbl_raw);

        let mut i96_raw = Vec::new();
        for j in [2_440_588u32, 2_440_589, 2_440_590] {
            i96_raw.extend_from_slice(&1_000_000u64.to_le_bytes());
            i96_raw.extend_from_slice(&j.to_le_bytes());
        }
        let mut i96_chunk =
            write_data_page_header_bytes(i96_raw.len(), i96_raw.len(), crc32_ieee(&i96_raw), 3);
        i96_chunk.extend_from_slice(&i96_raw);

        let mut dec_raw = Vec::new();
        for m in [-123i32, 0, 456] {
            dec_raw.extend_from_slice(&m.to_be_bytes());
        }
        let mut dec_chunk =
            write_data_page_header_bytes(dec_raw.len(), dec_raw.len(), crc32_ieee(&dec_raw), 3);
        dec_chunk.extend_from_slice(&dec_raw);

        let schema_els = [
            (
                "id",
                Some(PHYS_BYTE_ARRAY),
                None,
                REP_REQUIRED,
                Some(CONV_UTF8),
                None,
                None,
            ),
            (
                "flag",
                Some(PHYS_BOOLEAN),
                None,
                REP_REQUIRED,
                None,
                None,
                None,
            ),
            (
                "dt",
                Some(PHYS_INT32),
                None,
                REP_REQUIRED,
                Some(CONV_DATE),
                None,
                None,
            ),
            (
                "flt",
                Some(PHYS_FLOAT),
                None,
                REP_REQUIRED,
                None,
                None,
                None,
            ),
            (
                "dbl",
                Some(PHYS_DOUBLE),
                None,
                REP_REQUIRED,
                None,
                None,
                None,
            ),
            (
                "ts96",
                Some(PHYS_INT96),
                None,
                REP_REQUIRED,
                None,
                None,
                None,
            ),
            (
                "dec",
                Some(PHYS_FIXED_LEN_BYTE_ARRAY),
                Some(4),
                REP_REQUIRED,
                Some(CONV_DECIMAL),
                Some(2),
                Some(9),
            ),
        ];

        let pq_a = build_custom_parquet(
            &schema_els,
            vec![
                (
                    vec!["id".into()],
                    PHYS_BYTE_ARRAY,
                    CODEC_GZIP,
                    3,
                    id_chunk,
                    Some(0),
                    id_data_rel,
                ),
                (
                    vec!["flag".into()],
                    PHYS_BOOLEAN,
                    CODEC_UNCOMPRESSED,
                    3,
                    flag_chunk.clone(),
                    None,
                    0,
                ),
                (
                    vec!["dt".into()],
                    PHYS_INT32,
                    CODEC_UNCOMPRESSED,
                    3,
                    date_chunk.clone(),
                    None,
                    0,
                ),
                (
                    vec!["flt".into()],
                    PHYS_FLOAT,
                    CODEC_UNCOMPRESSED,
                    3,
                    flt_chunk.clone(),
                    None,
                    0,
                ),
                (
                    vec!["dbl".into()],
                    PHYS_DOUBLE,
                    CODEC_UNCOMPRESSED,
                    3,
                    dbl_chunk.clone(),
                    None,
                    0,
                ),
                (
                    vec!["ts96".into()],
                    PHYS_INT96,
                    CODEC_UNCOMPRESSED,
                    3,
                    i96_chunk.clone(),
                    None,
                    0,
                ),
                (
                    vec!["dec".into()],
                    PHYS_FIXED_LEN_BYTE_ARRAY,
                    CODEC_UNCOMPRESSED,
                    3,
                    dec_chunk.clone(),
                    None,
                    0,
                ),
            ],
            3,
        );
        let rep = compare_parquet_bytes(&pq_a, &pq_a, &keys(), 100_000).unwrap();
        assert!(rep.equivalent);
        assert_eq!(rep.duplicate_keys, vec!["#uk1\u{1}x2".to_string()]);

        // Change negative float -0.0 to +0.0 -> still equivalent after normalization;
        // change boolean bit -> not equivalent!
        let mut flt_pos_raw = Vec::new();
        for f in [0.0f32, 1.5, 2.25] {
            flt_pos_raw.extend_from_slice(&f.to_le_bytes());
        }
        let mut flt_pos_chunk = write_data_page_header_bytes(
            flt_pos_raw.len(),
            flt_pos_raw.len(),
            crc32_ieee(&flt_pos_raw),
            3,
        );
        flt_pos_chunk.extend_from_slice(&flt_pos_raw);

        // Rebuild pq_b with +0.0 float (equivalent) and then with flipped flag (different)
        let mut id_dict_plain = Vec::new();
        for s in ["k1", "k0", "k1"] {
            id_dict_plain.extend_from_slice(&(s.len() as u32).to_le_bytes());
            id_dict_plain.extend_from_slice(s.as_bytes());
        }
        let mut id_plain_chunk = write_data_page_header_bytes(
            id_dict_plain.len(),
            id_dict_plain.len(),
            crc32_ieee(&id_dict_plain),
            3,
        );
        id_plain_chunk.extend_from_slice(&id_dict_plain);

        let pq_b_equiv = build_custom_parquet(
            &schema_els,
            vec![
                (
                    vec!["id".into()],
                    PHYS_BYTE_ARRAY,
                    CODEC_UNCOMPRESSED,
                    3,
                    id_plain_chunk.clone(),
                    None,
                    0,
                ),
                (
                    vec!["flag".into()],
                    PHYS_BOOLEAN,
                    CODEC_UNCOMPRESSED,
                    3,
                    flag_chunk,
                    None,
                    0,
                ),
                (
                    vec!["dt".into()],
                    PHYS_INT32,
                    CODEC_UNCOMPRESSED,
                    3,
                    date_chunk.clone(),
                    None,
                    0,
                ),
                (
                    vec!["flt".into()],
                    PHYS_FLOAT,
                    CODEC_UNCOMPRESSED,
                    3,
                    flt_pos_chunk.clone(),
                    None,
                    0,
                ),
                (
                    vec!["dbl".into()],
                    PHYS_DOUBLE,
                    CODEC_UNCOMPRESSED,
                    3,
                    dbl_chunk.clone(),
                    None,
                    0,
                ),
                (
                    vec!["ts96".into()],
                    PHYS_INT96,
                    CODEC_UNCOMPRESSED,
                    3,
                    i96_chunk.clone(),
                    None,
                    0,
                ),
                (
                    vec!["dec".into()],
                    PHYS_FIXED_LEN_BYTE_ARRAY,
                    CODEC_UNCOMPRESSED,
                    3,
                    dec_chunk.clone(),
                    None,
                    0,
                ),
            ],
            3,
        );
        assert!(
            compare_parquet_bytes(&pq_a, &pq_b_equiv, &keys(), 100_000)
                .unwrap()
                .equivalent
        );

        let flag_flipped_raw = vec![0b0000_0111u8];
        let mut flag_flipped_chunk = write_data_page_header_bytes(
            flag_flipped_raw.len(),
            flag_flipped_raw.len(),
            crc32_ieee(&flag_flipped_raw),
            3,
        );
        flag_flipped_chunk.extend_from_slice(&flag_flipped_raw);
        let pq_b_diff = build_custom_parquet(
            &schema_els,
            vec![
                (
                    vec!["id".into()],
                    PHYS_BYTE_ARRAY,
                    CODEC_UNCOMPRESSED,
                    3,
                    id_plain_chunk,
                    None,
                    0,
                ),
                (
                    vec!["flag".into()],
                    PHYS_BOOLEAN,
                    CODEC_UNCOMPRESSED,
                    3,
                    flag_flipped_chunk,
                    None,
                    0,
                ),
                (
                    vec!["dt".into()],
                    PHYS_INT32,
                    CODEC_UNCOMPRESSED,
                    3,
                    date_chunk,
                    None,
                    0,
                ),
                (
                    vec!["flt".into()],
                    PHYS_FLOAT,
                    CODEC_UNCOMPRESSED,
                    3,
                    flt_pos_chunk,
                    None,
                    0,
                ),
                (
                    vec!["dbl".into()],
                    PHYS_DOUBLE,
                    CODEC_UNCOMPRESSED,
                    3,
                    dbl_chunk,
                    None,
                    0,
                ),
                (
                    vec!["ts96".into()],
                    PHYS_INT96,
                    CODEC_UNCOMPRESSED,
                    3,
                    i96_chunk,
                    None,
                    0,
                ),
                (
                    vec!["dec".into()],
                    PHYS_FIXED_LEN_BYTE_ARRAY,
                    CODEC_UNCOMPRESSED,
                    3,
                    dec_chunk,
                    None,
                    0,
                ),
            ],
            3,
        );
        let diff_rep = compare_parquet_bytes(&pq_a, &pq_b_diff, &keys(), 100_000).unwrap();
        assert!(!diff_rep.equivalent);
        assert_eq!(diff_rep.row_diffs.len(), 2);
    }

    #[test]
    fn hybrid_rle_decodes_both_rle_and_bitpacked_runs() {
        // 10 values with bit_width=2: RLE run of 4x(3) + bit-packed group of 8 (take 6: 0,1,2,3,1,2)
        let stream = vec![
            // RLE run: len=4 -> header = 8, val = 3
            8,
            3,
            // Bit-packed: 1 group of 8 -> header = 3, 2 bytes: [0,1,2,3] = 0b11_10_01_00, [1,2,0,0] = 0b00_00_10_01
            3,
            0b11_10_01_00,
            0b00_00_10_01,
        ];

        let mut pos = 0usize;
        let got = decode_hybrid_rle(&stream, &mut pos, 2, 10).unwrap();
        assert_eq!(got, vec![3, 3, 3, 3, 0, 1, 2, 3, 1, 2]);
        assert_eq!(pos, stream.len());

        // bit_width = 0 emits zeros without consuming bytes
        let mut zpos = 0usize;
        assert_eq!(decode_hybrid_rle(&[], &mut zpos, 0, 5).unwrap(), vec![0; 5]);
    }

    #[test]
    fn remaining_logical_types_rle_bool_plain_dict_and_corrupt_gzip() {
        // Test INT32 DECIMAL, INT64 DECIMAL, TIMESTAMP_MILLIS, BYTE_ARRAY DECIMAL (negative),
        // raw non-UTF-8 BYTE_ARRAY, RLE BOOLEAN (DataPage v1), and PLAIN_DICTIONARY.
        let mut id_dict_raw = Vec::new();
        for s in ["row0", "row1"] {
            id_dict_raw.extend_from_slice(&(s.len() as u32).to_le_bytes());
            id_dict_raw.extend_from_slice(s.as_bytes());
        }
        let mut dw = compact::Writer::new();
        dw.write_struct_begin();
        dw.write_i32_field(1, PAGE_DICTIONARY);
        dw.write_i32_field(2, id_dict_raw.len() as i32);
        dw.write_i32_field(3, id_dict_raw.len() as i32);
        dw.write_field_header(7, compact::TYPE_STRUCT);
        dw.write_struct_begin();
        dw.write_i32_field(1, 2);
        dw.write_i32_field(2, ENC_PLAIN);
        dw.write_struct_end();
        dw.write_struct_end();

        // PLAIN_DICTIONARY indices [0, 1] using RLE runs at bit_width=1
        let id_vals = vec![1u8, 2, 0, 2, 1];
        let mut id_hdr = compact::Writer::new();
        id_hdr.write_struct_begin();
        id_hdr.write_i32_field(1, PAGE_DATA);
        id_hdr.write_i32_field(2, id_vals.len() as i32);
        id_hdr.write_i32_field(3, id_vals.len() as i32);
        id_hdr.write_field_header(5, compact::TYPE_STRUCT);
        id_hdr.write_struct_begin();
        id_hdr.write_i32_field(1, 2);
        id_hdr.write_i32_field(2, ENC_PLAIN_DICTIONARY);
        id_hdr.write_i32_field(3, ENC_RLE);
        id_hdr.write_i32_field(4, ENC_RLE);
        id_hdr.write_struct_end();
        id_hdr.write_struct_end();

        let mut id_chunk = Vec::new();
        id_chunk.extend_from_slice(&dw.buf);
        id_chunk.extend_from_slice(&id_dict_raw);
        let id_data_rel = id_chunk.len();
        id_chunk.extend_from_slice(&id_hdr.buf);
        id_chunk.extend_from_slice(&id_vals);

        // RLE boolean DataPage v1 (4-byte length prefix + RLE [true, false])
        let rle_bool_payload = encode_rle_levels(&[1, 0], 1);
        let mut bool_hdr = compact::Writer::new();
        bool_hdr.write_struct_begin();
        bool_hdr.write_i32_field(1, PAGE_DATA);
        bool_hdr.write_i32_field(2, rle_bool_payload.len() as i32);
        bool_hdr.write_i32_field(3, rle_bool_payload.len() as i32);
        bool_hdr.write_field_header(5, compact::TYPE_STRUCT);
        bool_hdr.write_struct_begin();
        bool_hdr.write_i32_field(1, 2);
        bool_hdr.write_i32_field(2, ENC_RLE);
        bool_hdr.write_i32_field(3, ENC_RLE);
        bool_hdr.write_i32_field(4, ENC_RLE);
        bool_hdr.write_struct_end();
        bool_hdr.write_struct_end();
        let mut bool_chunk = bool_hdr.buf;
        bool_chunk.extend_from_slice(&rle_bool_payload);

        // INT32 DECIMAL(2)
        let mut d32 = Vec::new();
        d32.extend_from_slice(&(-50i32).to_le_bytes());
        d32.extend_from_slice(&(125i32).to_le_bytes());
        let mut d32_chunk = write_data_page_header_bytes(d32.len(), d32.len(), crc32_ieee(&d32), 2);
        d32_chunk.extend_from_slice(&d32);

        // INT64 DECIMAL(3)
        let mut d64 = Vec::new();
        d64.extend_from_slice(&(1000i64).to_le_bytes());
        d64.extend_from_slice(&(-2000i64).to_le_bytes());
        let mut d64_chunk = write_data_page_header_bytes(d64.len(), d64.len(), crc32_ieee(&d64), 2);
        d64_chunk.extend_from_slice(&d64);

        // INT64 TIMESTAMP_MILLIS
        let mut ts_ms = Vec::new();
        ts_ms.extend_from_slice(&(1000i64).to_le_bytes());
        ts_ms.extend_from_slice(&(2000i64).to_le_bytes());
        let mut ts_chunk =
            write_data_page_header_bytes(ts_ms.len(), ts_ms.len(), crc32_ieee(&ts_ms), 2);
        ts_chunk.extend_from_slice(&ts_ms);

        // BYTE_ARRAY DECIMAL(2): -1 (0xFF) and 256 (0x01, 0x00)
        let mut dba = Vec::new();
        dba.extend_from_slice(&1u32.to_le_bytes());
        dba.push(0xFF);
        dba.extend_from_slice(&2u32.to_le_bytes());
        dba.extend_from_slice(&[0x01, 0x00]);
        let mut dba_chunk = write_data_page_header_bytes(dba.len(), dba.len(), crc32_ieee(&dba), 2);
        dba_chunk.extend_from_slice(&dba);

        // Raw non-UTF-8 BYTE_ARRAY
        let mut raw_ba = Vec::new();
        raw_ba.extend_from_slice(&3u32.to_le_bytes());
        raw_ba.extend_from_slice(&[0xFF, 0xFE, 0x01]);
        raw_ba.extend_from_slice(&2u32.to_le_bytes());
        raw_ba.extend_from_slice(&[0x80, 0x99]);
        let mut raw_chunk =
            write_data_page_header_bytes(raw_ba.len(), raw_ba.len(), crc32_ieee(&raw_ba), 2);
        raw_chunk.extend_from_slice(&raw_ba);

        let els = [
            (
                "id",
                Some(PHYS_BYTE_ARRAY),
                None,
                REP_REQUIRED,
                Some(CONV_UTF8),
                None,
                None,
            ),
            (
                "b",
                Some(PHYS_BOOLEAN),
                None,
                REP_REQUIRED,
                None,
                None,
                None,
            ),
            (
                "d32",
                Some(PHYS_INT32),
                None,
                REP_REQUIRED,
                Some(CONV_DECIMAL),
                Some(2),
                Some(9),
            ),
            (
                "d64",
                Some(PHYS_INT64),
                None,
                REP_REQUIRED,
                Some(CONV_DECIMAL),
                Some(3),
                Some(18),
            ),
            (
                "ts",
                Some(PHYS_INT64),
                None,
                REP_REQUIRED,
                Some(CONV_TIMESTAMP_MILLIS),
                None,
                None,
            ),
            (
                "dba",
                Some(PHYS_BYTE_ARRAY),
                None,
                REP_REQUIRED,
                Some(CONV_DECIMAL),
                Some(2),
                Some(10),
            ),
            (
                "bin",
                Some(PHYS_BYTE_ARRAY),
                None,
                REP_REQUIRED,
                None,
                None,
                None,
            ),
        ];

        let pq = build_custom_parquet(
            &els,
            vec![
                (
                    vec!["id".into()],
                    PHYS_BYTE_ARRAY,
                    CODEC_UNCOMPRESSED,
                    2,
                    id_chunk,
                    Some(0),
                    id_data_rel,
                ),
                (
                    vec!["b".into()],
                    PHYS_BOOLEAN,
                    CODEC_UNCOMPRESSED,
                    2,
                    bool_chunk,
                    None,
                    0,
                ),
                (
                    vec!["d32".into()],
                    PHYS_INT32,
                    CODEC_UNCOMPRESSED,
                    2,
                    d32_chunk,
                    None,
                    0,
                ),
                (
                    vec!["d64".into()],
                    PHYS_INT64,
                    CODEC_UNCOMPRESSED,
                    2,
                    d64_chunk,
                    None,
                    0,
                ),
                (
                    vec!["ts".into()],
                    PHYS_INT64,
                    CODEC_UNCOMPRESSED,
                    2,
                    ts_chunk,
                    None,
                    0,
                ),
                (
                    vec!["dba".into()],
                    PHYS_BYTE_ARRAY,
                    CODEC_UNCOMPRESSED,
                    2,
                    dba_chunk,
                    None,
                    0,
                ),
                (
                    vec!["bin".into()],
                    PHYS_BYTE_ARRAY,
                    CODEC_UNCOMPRESSED,
                    2,
                    raw_chunk,
                    None,
                    0,
                ),
            ],
            2,
        );
        let rep = compare_parquet_bytes(&pq, &pq, &keys(), 100_000).unwrap();
        assert!(rep.equivalent);

        // Corrupt GZIP page fails closed with CorruptPage (never silent empty rows).
        let gz_bytes = encode_parquet_bytes(
            &schema(),
            &[grp(CompressionKind::Gzip, None, vec![row("a", 1)])],
        )
        .unwrap();
        let fpos = gz_bytes.len() - 8;
        let flen = u32::from_le_bytes(gz_bytes[fpos..fpos + 4].try_into().unwrap()) as usize;
        let meta = read_file_metadata(&gz_bytes[fpos - flen..fpos]).unwrap();
        let id_cm = meta.row_groups[0].columns[0].meta_data.as_ref().unwrap();
        let bad_at = (id_cm.data_page_offset + id_cm.total_compressed_size - 1) as usize;
        let mut bad_gz = gz_bytes.clone();
        bad_gz[bad_at] ^= 0xFF;
        assert!(matches!(
            compare_parquet_bytes(&bad_gz, &gz_bytes, &keys(), 100_000),
            Err(ParquetError::CorruptPage { row_group: 0, ref column, .. }) if column == "id"
        ));
    }

    #[test]
    fn delimiter_injection_in_text_and_partition_does_not_collide() {
        let s = vec![
            ColumnDef {
                name: "k1".into(),
                kind: ColKind::Utf8,
            },
            ColumnDef {
                name: "k2".into(),
                kind: ColKind::Utf8,
            },
            ColumnDef {
                name: "val".into(),
                kind: ColKind::Utf8,
            },
        ];
        let key_cols = vec!["k1".to_string(), "k2".to_string()];
        let left = encode_parquet_bytes(
            &s,
            &[grp(
                CompressionKind::Uncompressed,
                None,
                vec![vec![
                    CellDatum::Text("a\x1fub".into()),
                    CellDatum::Text("c".into()),
                    CellDatum::Text("x".into()),
                ]],
            )],
        )
        .unwrap();
        let right = encode_parquet_bytes(
            &s,
            &[grp(
                CompressionKind::Uncompressed,
                None,
                vec![vec![
                    CellDatum::Text("a".into()),
                    CellDatum::Text("b\x1fuc".into()),
                    CellDatum::Text("x".into()),
                ]],
            )],
        )
        .unwrap();
        let rep = compare_parquet_bytes(&left, &right, &key_cols, 100_000).unwrap();
        assert!(!rep.equivalent);
        assert!(rep.schema_diffs.is_empty());
        assert_eq!(rep.row_diffs.len(), 2);
        assert_eq!(escape_wire("a\x1fb#c%d"), "a%1Fb%23c%25d");
        let row = [DecodedDatum::Text("a\x1fb#c".into())];
        assert_eq!(row_repr(&row), "ua%1Fb%23c");
        assert_eq!(key_str(&Some("p#q".into()), &row, &[0]), "p%23q#ua%1Fb%23c");
    }

    #[test]
    fn schema_only_drift_is_not_equivalent_and_preserves_column_addition() {
        let left_schema = schema();
        let left_empty = encode_parquet_bytes(&left_schema, &[]).unwrap();
        let retyped_schema = vec![
            ColumnDef {
                name: "id".into(),
                kind: ColKind::Utf8,
            },
            ColumnDef {
                name: "val".into(),
                kind: ColKind::Utf8,
            },
        ];
        let right_retyped = encode_parquet_bytes(&retyped_schema, &[]).unwrap();
        let rep = compare_parquet_bytes(&left_empty, &right_retyped, &keys(), 100_000).unwrap();
        assert!(!rep.equivalent);
        assert!(!rep.schema_diffs.is_empty());
        assert_eq!(rep.row_diffs.len(), 1);
        assert_eq!(rep.row_diffs[0].0, "__schema__");
        assert!(!rep.row_diffs[0].1.contains('\u{1f}'));
        assert!(!rep.row_diffs[0].2.contains('\u{1f}'));

        // Same cell values under a renamed column still produce schema evidence.
        let left_one = encode_parquet_bytes(
            &left_schema,
            &[grp(
                CompressionKind::Uncompressed,
                Some("p"),
                vec![row("a", 1)],
            )],
        )
        .unwrap();
        let renamed_schema = vec![
            ColumnDef {
                name: "id".into(),
                kind: ColKind::Utf8,
            },
            ColumnDef {
                name: "amount".into(),
                kind: ColKind::Int64,
            },
        ];
        let right_renamed = encode_parquet_bytes(
            &renamed_schema,
            &[grp(
                CompressionKind::Uncompressed,
                Some("p"),
                vec![row("a", 1)],
            )],
        )
        .unwrap();
        let renamed = compare_parquet_bytes(&left_one, &right_renamed, &keys(), 100_000).unwrap();
        assert!(!renamed.equivalent);
        assert!(!renamed.schema_diffs.is_empty());
        assert_eq!(renamed.row_diffs.len(), 1);
        assert_eq!(renamed.row_diffs[0].0, "__schema__");

        // Column addition with row data keeps ordinary row diffs so the
        // workbench can still pair rows and apply projection filters.
        let extra_schema = vec![
            ColumnDef {
                name: "id".into(),
                kind: ColKind::Utf8,
            },
            ColumnDef {
                name: "val".into(),
                kind: ColKind::Int64,
            },
            ColumnDef {
                name: "extra".into(),
                kind: ColKind::Utf8,
            },
        ];
        let right_extra = encode_parquet_bytes(
            &extra_schema,
            &[grp(
                CompressionKind::Uncompressed,
                Some("p"),
                vec![vec![
                    CellDatum::Text("a".into()),
                    CellDatum::Int64(1),
                    CellDatum::Text("e".into()),
                ]],
            )],
        )
        .unwrap();
        let added = compare_parquet_bytes(&left_one, &right_extra, &keys(), 100_000).unwrap();
        assert!(!added.equivalent);
        assert!(!added.schema_diffs.is_empty());
        assert!(added
            .row_diffs
            .iter()
            .all(|(key, _, _)| key != "__schema__"));
        assert!(!added.row_diffs.is_empty());
    }

    enum TestSchemaNode<'a> {
        Group {
            name: &'a str,
            rep: i32,
            children: Vec<TestSchemaNode<'a>>,
        },
        Leaf {
            name: &'a str,
            phys: i32,
            type_len: Option<i32>,
            rep: i32,
            conv: Option<i32>,
            scale: Option<i32>,
            prec: Option<i32>,
        },
    }

    fn count_test_schema_nodes(nodes: &[TestSchemaNode<'_>]) -> usize {
        nodes
            .iter()
            .map(|node| match node {
                TestSchemaNode::Leaf { .. } => 1,
                TestSchemaNode::Group { children, .. } => 1 + count_test_schema_nodes(children),
            })
            .sum()
    }

    fn write_test_schema_node(w: &mut compact::Writer, node: &TestSchemaNode<'_>) {
        w.write_struct_begin();
        match node {
            TestSchemaNode::Group {
                name,
                rep,
                children,
            } => {
                w.write_i32_field(3, *rep);
                w.write_str_field(4, name);
                w.write_i32_field(5, children.len() as i32);
                w.write_struct_end();
                for child in children {
                    write_test_schema_node(w, child);
                }
            }
            TestSchemaNode::Leaf {
                name,
                phys,
                type_len,
                rep,
                conv,
                scale,
                prec,
            } => {
                w.write_i32_field(1, *phys);
                if let Some(tl) = type_len {
                    w.write_i32_field(2, *tl);
                }
                w.write_i32_field(3, *rep);
                w.write_str_field(4, name);
                if let Some(ct) = conv {
                    w.write_i32_field(6, *ct);
                }
                if let Some(sc) = scale {
                    w.write_i32_field(7, *sc);
                }
                if let Some(pr) = prec {
                    w.write_i32_field(8, *pr);
                }
                w.write_struct_end();
            }
        }
    }

    type NestedTestColChunk = (Vec<String>, i32, i32, i64, Vec<u8>, Vec<i32>);

    /// Assemble a Parquet file from a possibly nested schema and raw column chunks.
    fn build_nested_parquet(
        schema_nodes: &[TestSchemaNode<'_>],
        col_chunks: Vec<NestedTestColChunk>,
        num_rows: i64,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(PAR1);
        let mut offsets = Vec::with_capacity(col_chunks.len());
        for (_, _, _, _, chunk_bytes, _) in &col_chunks {
            let base = out.len();
            out.extend_from_slice(chunk_bytes);
            offsets.push((base as i64, chunk_bytes.len() as i64));
        }

        let mut fw = compact::Writer::new();
        fw.write_struct_begin();
        fw.write_i32_field(1, 2);
        fw.write_field_header(2, compact::TYPE_LIST);
        fw.write_list_header(
            compact::TYPE_STRUCT,
            1 + count_test_schema_nodes(schema_nodes),
        );
        fw.write_struct_begin();
        fw.write_str_field(4, "schema");
        fw.write_i32_field(5, schema_nodes.len() as i32);
        fw.write_struct_end();
        for node in schema_nodes {
            write_test_schema_node(&mut fw, node);
        }
        fw.write_i64_field(3, num_rows);
        fw.write_field_header(4, compact::TYPE_LIST);
        fw.write_list_header(compact::TYPE_STRUCT, 1);
        fw.write_struct_begin();
        fw.write_field_header(1, compact::TYPE_LIST);
        fw.write_list_header(compact::TYPE_STRUCT, col_chunks.len());
        for (i, (path, phys, codec, nvals, _, encodings)) in col_chunks.iter().enumerate() {
            let (data_off, comp_sz) = offsets[i];
            fw.write_struct_begin();
            fw.write_i64_field(2, data_off);
            fw.write_field_header(3, compact::TYPE_STRUCT);
            fw.write_struct_begin();
            fw.write_i32_field(1, *phys);
            fw.write_field_header(2, compact::TYPE_LIST);
            fw.write_list_header(compact::TYPE_I32, encodings.len());
            for &enc in encodings {
                fw.write_uvarint(u64::from(compact::encode_zigzag32(enc)));
            }
            fw.write_field_header(3, compact::TYPE_LIST);
            fw.write_list_header(compact::TYPE_BINARY, path.len());
            for seg in path {
                fw.write_uvarint(seg.len() as u64);
                fw.buf.extend_from_slice(seg.as_bytes());
            }
            fw.write_i32_field(4, *codec);
            fw.write_i64_field(5, *nvals);
            fw.write_i64_field(6, comp_sz);
            fw.write_i64_field(7, comp_sz);
            fw.write_i64_field(9, data_off);
            fw.write_struct_end();
            fw.write_struct_end();
        }
        fw.write_i64_field(2, 100);
        fw.write_i64_field(3, num_rows);
        fw.write_struct_end();
        fw.write_struct_end();

        out.extend_from_slice(&fw.buf);
        out.extend_from_slice(&(fw.buf.len() as u32).to_le_bytes());
        out.extend_from_slice(PAR1);
        out
    }

    fn data_page_v1_chunk_with_encoding(
        codec: i32,
        encoding: i32,
        raw: &[u8],
        num_values: usize,
    ) -> Vec<u8> {
        let comp = compress_payload_for_codec(codec, raw);
        let mut w = compact::Writer::new();
        w.write_struct_begin();
        w.write_i32_field(1, PAGE_DATA);
        w.write_i32_field(2, raw.len() as i32);
        w.write_i32_field(3, comp.len() as i32);
        w.write_i32_field(4, crc32_ieee(&comp) as i32);
        w.write_field_header(5, compact::TYPE_STRUCT);
        w.write_struct_begin();
        w.write_i32_field(1, num_values as i32);
        w.write_i32_field(2, encoding);
        w.write_i32_field(3, ENC_RLE);
        w.write_i32_field(4, ENC_RLE);
        w.write_struct_end();
        w.write_struct_end();
        let mut chunk = w.buf;
        chunk.extend_from_slice(&comp);
        chunk
    }

    fn three_level_list_parquet(reps: &[u16], defs: &[u16], values: &[&str]) -> Vec<u8> {
        let mut id_raw = Vec::new();
        id_raw.extend_from_slice(&1u32.to_le_bytes());
        id_raw.extend_from_slice(b"k");
        let id_chunk = data_page_v1_chunk(CODEC_UNCOMPRESSED, &id_raw, 1);

        let mut tags_raw = Vec::new();
        tags_raw.extend_from_slice(&encode_rle_levels(reps, bit_width_for_max(1)));
        tags_raw.extend_from_slice(&encode_rle_levels(defs, bit_width_for_max(3)));
        for value in values {
            tags_raw.extend_from_slice(&(value.len() as u32).to_le_bytes());
            tags_raw.extend_from_slice(value.as_bytes());
        }
        let tags_chunk = data_page_v1_chunk(CODEC_UNCOMPRESSED, &tags_raw, reps.len());

        let schema = vec![
            TestSchemaNode::Leaf {
                name: "id",
                phys: PHYS_BYTE_ARRAY,
                type_len: None,
                rep: REP_REQUIRED,
                conv: Some(CONV_UTF8),
                scale: None,
                prec: None,
            },
            TestSchemaNode::Group {
                name: "tags",
                rep: REP_OPTIONAL,
                children: vec![TestSchemaNode::Group {
                    name: "list",
                    rep: REP_REPEATED,
                    children: vec![TestSchemaNode::Leaf {
                        name: "element",
                        phys: PHYS_BYTE_ARRAY,
                        type_len: None,
                        rep: REP_OPTIONAL,
                        conv: Some(CONV_UTF8),
                        scale: None,
                        prec: None,
                    }],
                }],
            },
        ];
        build_nested_parquet(
            &schema,
            vec![
                (
                    vec!["id".to_string()],
                    PHYS_BYTE_ARRAY,
                    CODEC_UNCOMPRESSED,
                    1,
                    id_chunk,
                    vec![ENC_PLAIN],
                ),
                (
                    vec![
                        "tags".to_string(),
                        "list".to_string(),
                        "element".to_string(),
                    ],
                    PHYS_BYTE_ARRAY,
                    CODEC_UNCOMPRESSED,
                    reps.len() as i64,
                    tags_chunk,
                    vec![ENC_PLAIN],
                ),
            ],
            1,
        )
    }

    fn write_test_uvarint(out: &mut Vec<u8>, mut v: u64) {
        loop {
            let byte = (v & 0x7F) as u8;
            v >>= 7;
            if v == 0 {
                out.push(byte);
                break;
            }
            out.push(byte | 0x80);
        }
    }

    fn write_test_zigzag_i64(out: &mut Vec<u8>, v: i64) {
        write_test_uvarint(out, compact::encode_zigzag64(v));
    }

    fn pack_test_bits_lsb(values: &[u64], width: u8) -> Vec<u8> {
        let total_bits = values
            .len()
            .checked_mul(usize::from(width))
            .expect("bit count overflow");
        assert_eq!(total_bits % 8, 0);
        let mut out = vec![0u8; total_bits / 8];
        let mut bit_idx = 0usize;
        for &v in values {
            for bit in 0..usize::from(width) {
                if (v >> bit) & 1 != 0 {
                    out[bit_idx / 8] |= 1u8 << (bit_idx % 8);
                }
                bit_idx += 1;
            }
        }
        out
    }

    fn encode_test_delta_binary_packed(values: &[i64]) -> Vec<u8> {
        assert!(!values.is_empty());
        const BLOCK_SIZE: usize = 128;
        const MINIBLOCKS: usize = 4;
        const VALUES_PER_MINIBLOCK: usize = BLOCK_SIZE / MINIBLOCKS;

        let mut out = Vec::new();
        write_test_uvarint(&mut out, BLOCK_SIZE as u64);
        write_test_uvarint(&mut out, MINIBLOCKS as u64);
        write_test_uvarint(&mut out, values.len() as u64);
        write_test_zigzag_i64(&mut out, values[0]);

        let deltas: Vec<i64> = values.windows(2).map(|pair| pair[1] - pair[0]).collect();
        let mut block_start = 0usize;
        while block_start < deltas.len() {
            let block_end = (block_start + BLOCK_SIZE).min(deltas.len());
            let block = &deltas[block_start..block_end];
            let min_delta = *block.iter().min().unwrap();
            write_test_zigzag_i64(&mut out, min_delta);

            let offsets: Vec<u64> = block
                .iter()
                .map(|&delta| (delta - min_delta) as u64)
                .collect();
            let mut widths = vec![0u8; MINIBLOCKS];
            let mut packed_miniblocks: Vec<Vec<u8>> = Vec::with_capacity(MINIBLOCKS);
            for (mb, offsets_chunk) in offsets.chunks(VALUES_PER_MINIBLOCK).enumerate() {
                let mut padded = offsets_chunk.to_vec();
                padded.resize(VALUES_PER_MINIBLOCK, 0);
                let max_offset = padded.iter().copied().max().unwrap_or(0);
                let width = if max_offset == 0 {
                    0
                } else {
                    (64 - max_offset.leading_zeros()) as u8
                };
                widths[mb] = width;
                packed_miniblocks.push(pack_test_bits_lsb(&padded, width));
            }
            out.extend_from_slice(&widths);
            for packed in packed_miniblocks {
                out.extend_from_slice(&packed);
            }
            block_start = block_end;
        }
        out
    }

    fn encode_test_delta_length_byte_array(items: &[&[u8]]) -> Vec<u8> {
        let lengths: Vec<i64> = items.iter().map(|item| item.len() as i64).collect();
        let mut out = encode_test_delta_binary_packed(&lengths);
        for item in items {
            out.extend_from_slice(item);
        }
        out
    }

    fn encode_test_delta_byte_array(items: &[&[u8]]) -> Vec<u8> {
        let mut prefixes = Vec::with_capacity(items.len());
        let mut suffixes: Vec<&[u8]> = Vec::with_capacity(items.len());
        let mut prev: &[u8] = &[];
        for &item in items {
            let mut prefix_len = 0usize;
            while prefix_len < prev.len()
                && prefix_len < item.len()
                && prev[prefix_len] == item[prefix_len]
            {
                prefix_len += 1;
            }
            prefixes.push(prefix_len as i64);
            suffixes.push(&item[prefix_len..]);
            prev = item;
        }
        let mut out = encode_test_delta_binary_packed(&prefixes);
        out.extend_from_slice(&encode_test_delta_length_byte_array(&suffixes));
        out
    }

    #[test]
    fn repeated_null_empty_list_and_singleton_null_never_collide() {
        let encoded = [
            three_level_list_parquet(&[0], &[0], &[]),
            three_level_list_parquet(&[0], &[1], &[]),
            three_level_list_parquet(&[0], &[2], &[]),
        ];
        let expected_reprs = ["n", "[]", "[n]"];

        for (bytes, expected_repr) in encoded.iter().zip(expected_reprs) {
            let mut used = 0usize;
            let (schema, groups) = decode_file(bytes, &mut used, 100_000).unwrap();
            let tags_leaf = schema
                .iter()
                .find(|column| column.name == "tags.list.element")
                .unwrap();
            assert_eq!(tags_leaf.max_def_level, 3);
            assert_eq!(tags_leaf.max_rep_level, 1);
            assert_eq!(tags_leaf.outer_rep_min_def, 2);
            assert_eq!(groups[0].1[0][1].repr().as_str(), expected_repr);
        }

        for i in 0..encoded.len() {
            for j in (i + 1)..encoded.len() {
                let rep =
                    compare_parquet_bytes(&encoded[i], &encoded[j], &keys(), 100_000).unwrap();
                assert!(!rep.equivalent, "pair ({i},{j}) must not collide");
                assert!(rep.schema_diffs.is_empty());
                assert_eq!(rep.row_diffs.len(), 2);
            }
        }
        assert_ne!("n", "[]");
        assert_ne!("[]", "[n]");
        assert_ne!("n", "[n]");

        // Sanity-check the non-empty paths of the same 3-level layout.
        let one = three_level_list_parquet(&[0], &[3], &["alpha"]);
        let mut used = 0usize;
        let (_, one_groups) = decode_file(&one, &mut used, 100_000).unwrap();
        assert_eq!(one_groups[0].1[0][1].repr(), "[ualpha]");

        let multi = three_level_list_parquet(&[0, 1], &[3, 3], &["a", "b"]);
        let mut used = 0usize;
        let (_, multi_groups) = decode_file(&multi, &mut used, 100_000).unwrap();
        assert_eq!(multi_groups[0].1[0][1].repr(), "[ua,ub]");
    }

    #[test]
    fn delta_binary_packed_length_and_byte_array_decode_equivalent_to_plain() {
        let ids = ["r0", "r1", "r2"];
        let v64 = [10i64, -5, 1_000_000_000_000i64];
        let v32 = [7i32, -3, 100_000i32];
        let strings = ["alpha_1", "alpha_12", "beta"];
        let string_slices: Vec<&[u8]> = strings.iter().map(|s| s.as_bytes()).collect();

        let schema = vec![
            TestSchemaNode::Leaf {
                name: "id",
                phys: PHYS_BYTE_ARRAY,
                type_len: None,
                rep: REP_REQUIRED,
                conv: Some(CONV_UTF8),
                scale: None,
                prec: None,
            },
            TestSchemaNode::Leaf {
                name: "v64",
                phys: PHYS_INT64,
                type_len: None,
                rep: REP_REQUIRED,
                conv: None,
                scale: None,
                prec: None,
            },
            TestSchemaNode::Leaf {
                name: "v32",
                phys: PHYS_INT32,
                type_len: None,
                rep: REP_REQUIRED,
                conv: None,
                scale: None,
                prec: None,
            },
            TestSchemaNode::Leaf {
                name: "s_len",
                phys: PHYS_BYTE_ARRAY,
                type_len: None,
                rep: REP_REQUIRED,
                conv: Some(CONV_UTF8),
                scale: None,
                prec: None,
            },
            TestSchemaNode::Leaf {
                name: "s_delta",
                phys: PHYS_BYTE_ARRAY,
                type_len: None,
                rep: REP_REQUIRED,
                conv: Some(CONV_UTF8),
                scale: None,
                prec: None,
            },
        ];

        let mut plain_id_raw = Vec::new();
        for id in ids {
            plain_id_raw.extend_from_slice(&(id.len() as u32).to_le_bytes());
            plain_id_raw.extend_from_slice(id.as_bytes());
        }
        let mut plain_v64_raw = Vec::new();
        for value in v64 {
            plain_v64_raw.extend_from_slice(&value.to_le_bytes());
        }
        let mut plain_v32_raw = Vec::new();
        for value in v32 {
            plain_v32_raw.extend_from_slice(&value.to_le_bytes());
        }
        let mut plain_str_raw = Vec::new();
        for s in strings {
            plain_str_raw.extend_from_slice(&(s.len() as u32).to_le_bytes());
            plain_str_raw.extend_from_slice(s.as_bytes());
        }

        let plain_pq = build_nested_parquet(
            &schema,
            vec![
                (
                    vec!["id".to_string()],
                    PHYS_BYTE_ARRAY,
                    CODEC_UNCOMPRESSED,
                    3,
                    data_page_v1_chunk(CODEC_UNCOMPRESSED, &plain_id_raw, 3),
                    vec![ENC_PLAIN],
                ),
                (
                    vec!["v64".to_string()],
                    PHYS_INT64,
                    CODEC_UNCOMPRESSED,
                    3,
                    data_page_v1_chunk(CODEC_UNCOMPRESSED, &plain_v64_raw, 3),
                    vec![ENC_PLAIN],
                ),
                (
                    vec!["v32".to_string()],
                    PHYS_INT32,
                    CODEC_UNCOMPRESSED,
                    3,
                    data_page_v1_chunk(CODEC_UNCOMPRESSED, &plain_v32_raw, 3),
                    vec![ENC_PLAIN],
                ),
                (
                    vec!["s_len".to_string()],
                    PHYS_BYTE_ARRAY,
                    CODEC_UNCOMPRESSED,
                    3,
                    data_page_v1_chunk(CODEC_UNCOMPRESSED, &plain_str_raw, 3),
                    vec![ENC_PLAIN],
                ),
                (
                    vec!["s_delta".to_string()],
                    PHYS_BYTE_ARRAY,
                    CODEC_UNCOMPRESSED,
                    3,
                    data_page_v1_chunk(CODEC_UNCOMPRESSED, &plain_str_raw, 3),
                    vec![ENC_PLAIN],
                ),
            ],
            3,
        );

        let delta_v64_raw = encode_test_delta_binary_packed(&v64);
        let delta_v32_raw = encode_test_delta_binary_packed(&[7i64, -3, 100_000]);
        let delta_len_raw = encode_test_delta_length_byte_array(&string_slices);
        let delta_byte_raw = encode_test_delta_byte_array(&string_slices);

        let delta_pq = build_nested_parquet(
            &schema,
            vec![
                (
                    vec!["id".to_string()],
                    PHYS_BYTE_ARRAY,
                    CODEC_UNCOMPRESSED,
                    3,
                    data_page_v1_chunk(CODEC_UNCOMPRESSED, &plain_id_raw, 3),
                    vec![ENC_PLAIN],
                ),
                (
                    vec!["v64".to_string()],
                    PHYS_INT64,
                    CODEC_UNCOMPRESSED,
                    3,
                    data_page_v1_chunk_with_encoding(
                        CODEC_UNCOMPRESSED,
                        ENC_DELTA_BINARY_PACKED,
                        &delta_v64_raw,
                        3,
                    ),
                    vec![ENC_DELTA_BINARY_PACKED],
                ),
                (
                    vec!["v32".to_string()],
                    PHYS_INT32,
                    CODEC_UNCOMPRESSED,
                    3,
                    data_page_v1_chunk_with_encoding(
                        CODEC_UNCOMPRESSED,
                        ENC_DELTA_BINARY_PACKED,
                        &delta_v32_raw,
                        3,
                    ),
                    vec![ENC_DELTA_BINARY_PACKED],
                ),
                (
                    vec!["s_len".to_string()],
                    PHYS_BYTE_ARRAY,
                    CODEC_UNCOMPRESSED,
                    3,
                    data_page_v1_chunk_with_encoding(
                        CODEC_UNCOMPRESSED,
                        ENC_DELTA_LENGTH_BYTE_ARRAY,
                        &delta_len_raw,
                        3,
                    ),
                    vec![ENC_DELTA_LENGTH_BYTE_ARRAY],
                ),
                (
                    vec!["s_delta".to_string()],
                    PHYS_BYTE_ARRAY,
                    CODEC_UNCOMPRESSED,
                    3,
                    data_page_v1_chunk_with_encoding(
                        CODEC_UNCOMPRESSED,
                        ENC_DELTA_BYTE_ARRAY,
                        &delta_byte_raw,
                        3,
                    ),
                    vec![ENC_DELTA_BYTE_ARRAY],
                ),
            ],
            3,
        );

        let rep = compare_parquet_bytes(&plain_pq, &delta_pq, &keys(), 100_000).unwrap();
        assert!(
            rep.equivalent,
            "row diffs: {:?}; schema diffs: {:?}",
            rep.row_diffs, rep.schema_diffs
        );
        assert!(rep.row_diffs.is_empty());
        assert!(rep.schema_diffs.is_empty());
        assert!(rep.duplicate_keys.is_empty());

        // Malformed delta streams fail closed as CorruptPage.
        let bad_raw = encode_test_delta_binary_packed(&[1, 2]);
        let bad_chunk = data_page_v1_chunk_with_encoding(
            CODEC_UNCOMPRESSED,
            ENC_DELTA_BINARY_PACKED,
            &bad_raw,
            3,
        );
        let bad_pq = build_nested_parquet(
            &[TestSchemaNode::Leaf {
                name: "v",
                phys: PHYS_INT64,
                type_len: None,
                rep: REP_REQUIRED,
                conv: None,
                scale: None,
                prec: None,
            }],
            vec![(
                vec!["v".to_string()],
                PHYS_INT64,
                CODEC_UNCOMPRESSED,
                3,
                bad_chunk,
                vec![ENC_DELTA_BINARY_PACKED],
            )],
            3,
        );
        let no_keys: Vec<String> = Vec::new();
        match compare_parquet_bytes(&bad_pq, &bad_pq, &no_keys, 100_000) {
            Err(ParquetError::CorruptPage {
                row_group: 0,
                column,
                ..
            }) => assert_eq!(column, "v"),
            other => panic!("expected CorruptPage for mismatched delta count, got {other:?}"),
        }

        // A DELTA_BYTE_ARRAY prefix longer than the previous value is rejected.
        let bad_suffixes: [&[u8]; 3] = [&b"abc"[..], &b"x"[..], &b"y"[..]];
        let mut bad_delta_bytes = encode_test_delta_binary_packed(&[0, 5, 0]);
        bad_delta_bytes.extend_from_slice(&encode_test_delta_length_byte_array(&bad_suffixes));
        let leaf = LeafColumn {
            name: "s".to_string(),
            path: vec!["s".to_string()],
            phys_type: PHYS_BYTE_ARRAY,
            type_length: None,
            repetition: REP_REQUIRED,
            converted_type: Some(CONV_UTF8),
            scale: None,
            precision: None,
            logical_type: None,
            max_def_level: 0,
            max_rep_level: 0,
            outer_rep_min_def: 0,
        };
        assert!(decode_delta_byte_array(&leaf, &bad_delta_bytes, 3).is_err());
    }
}
