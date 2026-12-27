//! Read-only PE/COFF version metadata and offline registry export comparison.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Version metadata parsed from a PE/COFF image header.
///
/// Only caller-supplied byte slices are parsed; the file extension is never
/// consulted, so a `.exe`-named blob without `MZ`/`PE` magic is not guessed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeVersionInfo {
    /// COFF machine type (e.g. `0x8664` for x86-64).
    pub machine: u16,
    /// Optional header `MajorImageVersion`.
    pub major_image_version: u16,
    /// Optional header `MinorImageVersion`.
    pub minor_image_version: u16,
    /// COFF `TimeDateStamp`. Parsed and reported, but deliberately excluded
    /// from equivalence decisions because rebuilds change it.
    pub timestamp: u32,
    /// First embedded `VS_FIXEDFILEINFO` file version `(major, minor, patch,
    /// build)` if a well-formed one was found by bounded resource scan.
    pub vs_fixed_file_version: Option<(u16, u16, u16, u16)>,
}

/// Media tag fields extracted from a WAV/RIFF `LIST`/`INFO` chunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaTagRecord {
    /// `INAM` title chunk text, if present.
    pub title: Option<String>,
    /// `IART` artist chunk text, if present.
    pub artist: Option<String>,
}

/// One deterministic difference between two record sources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordDiffEntry {
    /// Fully-qualified record key (e.g. `HKEY...\Name` or a field name).
    pub key: String,
    /// Value kind for present values (`string`, `dword`, `title`, ...);
    /// missing sides are signalled by `None` in the corresponding value.
    pub kind: String,
    /// Left-side value, `None` when the record only exists on the right.
    pub left_value: Option<String>,
    /// Right-side value, `None` when the record only exists on the left.
    pub right_value: Option<String>,
}

/// Support status of a record comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecordSupportStatus {
    /// Both sides were parsed and compared.
    Supported,
    /// The bytes were supplied but no version/tag record could be parsed;
    /// equivalence is never claimed in this state.
    UnparsedNoVersionInfo,
    /// A live OS registry query was requested; live access is disabled.
    DisabledPlatformRegistry,
}

/// Result of comparing two record sources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordDiffReport {
    /// Whether this comparison was supported at all.
    pub support_status: RecordSupportStatus,
    /// True only when both sides parsed and every compared field matched.
    pub equivalent: bool,
    /// Deterministic, key-sorted difference entries (empty when equivalent).
    pub diffs: Vec<RecordDiffEntry>,
    /// Human-readable notes; never empty when equivalence was not claimed.
    pub warnings: Vec<String>,
}

/// One parsed registry value from an offline `.reg` export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegEntry {
    /// Registry key path exactly as written in the `[HKEY_...]` section.
    pub key: String,
    /// Value name (unescaped).
    pub name: String,
    /// Value kind: `string`, `dword`, `qword`, `hex` or `raw`.
    pub kind: String,
    /// Value text; numeric values keep their `dword:`/`hex:`-style prefix.
    pub value: String,
}

// ---------------------------------------------------------------------------
// PE/COFF parsing
// ---------------------------------------------------------------------------

/// Reads a little-endian `u16` at `off`, returning `None` past the buffer end.
fn read_u16(data: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    data.get(off..end).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

/// Reads a little-endian `u32` at `off`, returning `None` past the buffer end.
fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    data.get(off..end)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn pe_diff_value_u16(v: u16) -> String {
    v.to_string()
}

fn format_vs_fixed(v: Option<&(u16, u16, u16, u16)>) -> Option<String> {
    v.map(|(a, b, c, d)| format!("{a}.{b}.{c}.{d}"))
}

/// Scans for the first well-formed `VS_FIXEDFILEINFO` (`0xFEEF04BD`) block.
///
/// Every candidate must have 52 readable bytes from the signature onward;
/// otherwise the scan simply keeps looking with a strict bound.
fn scan_vs_fixed_file_info(data: &[u8]) -> Option<(u16, u16, u16, u16)> {
    const SIG: u32 = 0xFEEF_04BD;
    let mut off = 0usize;
    while off + 52 <= data.len() {
        if read_u32(data, off) == Some(SIG) {
            let file_ms = read_u32(data, off + 8)?;
            let file_ls = read_u32(data, off + 12)?;
            return Some((
                ((file_ms >> 16) & 0xFFFF) as u16,
                (file_ms & 0xFFFF) as u16,
                ((file_ls >> 16) & 0xFFFF) as u16,
                (file_ls & 0xFFFF) as u16,
            ));
        }
        off += 4;
    }
    None
}

/// Parses PE/COFF version metadata from raw image bytes.
///
/// The chain is `MZ` -> `e_lfanew` -> `PE\0\0` -> COFF header -> optional
/// header. File names and extensions are never consulted. Returns `None`
/// whenever any link of the chain or any required field is unreadable, so a
/// `.exe`-named blob without the magic bytes yields no version info at all.
pub fn parse_pe_version_info(data: &[u8]) -> Option<PeVersionInfo> {
    if read_u16(data, 0)? != 0x5A4D {
        return None;
    }
    let lfanew = read_u32(data, 0x3C)? as usize;
    let pe_sig = read_u32(data, lfanew)?;
    if pe_sig != 0x0000_4550 {
        return None;
    }
    let coff = lfanew.checked_add(4)?;
    let machine = read_u16(data, coff)?;
    let timestamp = read_u32(data, coff.checked_add(4)?)?;
    // SizeOfOptionalHeader lives at COFF-header offset 16.
    let size_of_optional_header = read_u16(data, coff.checked_add(16)?)? as usize;
    if size_of_optional_header < 48 {
        return None;
    }
    let opt = coff.checked_add(20)?;
    let magic = read_u16(data, opt)?;
    let is_pe32 = magic == 0x010B;
    let is_pe32_plus = magic == 0x20B;
    if !is_pe32 && !is_pe32_plus {
        return None;
    }
    // MajorImageVersion/MinorImageVersion sit at optional-header offset 44/46
    // in both PE32 and PE32+ layouts.
    let major = read_u16(data, opt + 44)?;
    let minor = read_u16(data, opt + 46)?;
    let vs_fixed = scan_vs_fixed_file_info(data);
    Some(PeVersionInfo {
        machine,
        major_image_version: major,
        minor_image_version: minor,
        timestamp,
        vs_fixed_file_version: vs_fixed,
    })
}

/// Compares two PE/COFF images by their parsed version metadata.
///
/// `timestamp` is reported but excluded from the equivalence decision. If
/// either side fails to parse, the report is `UnparsedNoVersionInfo` with
/// `equivalent = false` — two versionless blobs are never declared equal.
pub fn diff_pe_versions(left: &[u8], right: &[u8]) -> RecordDiffReport {
    match (parse_pe_version_info(left), parse_pe_version_info(right)) {
        (Some(a), Some(b)) => {
            let mut diffs = Vec::new();
            if a.machine != b.machine {
                diffs.push(RecordDiffEntry {
                    key: "machine".into(),
                    kind: "coff_machine".into(),
                    left_value: Some(pe_diff_value_u16(a.machine)),
                    right_value: Some(pe_diff_value_u16(b.machine)),
                });
            }
            if a.major_image_version != b.major_image_version {
                diffs.push(RecordDiffEntry {
                    key: "major_image_version".into(),
                    kind: "pe_version".into(),
                    left_value: Some(pe_diff_value_u16(a.major_image_version)),
                    right_value: Some(pe_diff_value_u16(b.major_image_version)),
                });
            }
            if a.minor_image_version != b.minor_image_version {
                diffs.push(RecordDiffEntry {
                    key: "minor_image_version".into(),
                    kind: "pe_version".into(),
                    left_value: Some(pe_diff_value_u16(a.minor_image_version)),
                    right_value: Some(pe_diff_value_u16(b.minor_image_version)),
                });
            }
            if a.vs_fixed_file_version != b.vs_fixed_file_version {
                diffs.push(RecordDiffEntry {
                    key: "vs_fixed_file_version".into(),
                    kind: "vs_fixedfileinfo".into(),
                    left_value: format_vs_fixed(a.vs_fixed_file_version.as_ref()),
                    right_value: format_vs_fixed(b.vs_fixed_file_version.as_ref()),
                });
            }
            RecordDiffReport {
                support_status: RecordSupportStatus::Supported,
                equivalent: diffs.is_empty(),
                diffs,
                warnings: Vec::new(),
            }
        }
        _ => RecordDiffReport {
            support_status: RecordSupportStatus::UnparsedNoVersionInfo,
            equivalent: false,
            diffs: Vec::new(),
            warnings: vec![
                "PE/COFF version header could not be parsed; equivalence is not claimed".into(),
            ],
        },
    }
}

// ---------------------------------------------------------------------------
// Offline .reg export parsing
// ---------------------------------------------------------------------------

/// Unescapes a `.reg` quoted string (`\"`, `\\`, `\0`).
fn unescape_reg_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('0') => out.push('\u{0}'),
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

/// Parses one `"Name"=<value>` line into `out`.
///
/// Scanning is byte-wise but only breaks on ASCII quotes/backslashes, so
/// multi-byte UTF-8 names and values survive intact. Unterminated constructs
/// are skipped deterministically.
fn parse_reg_value_line(key: &str, line: &str, out: &mut Vec<RegEntry>) {
    let bytes = line.as_bytes();
    debug_assert!(bytes.first() == Some(&b'"'));
    let mut i = 1usize;
    let name_end = loop {
        if i >= bytes.len() {
            return;
        }
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => break i,
            _ => i += 1,
        }
    };
    let name = unescape_reg_string(&line[1..name_end]);
    let rest = line.get(name_end + 1..).unwrap_or_default();
    let rest = rest.trim_start();
    let Some(rest) = rest.strip_prefix('=') else {
        return;
    };
    let vpart = rest.trim_start();
    if let Some(vpart) = vpart.strip_prefix('"') {
        let vb = vpart.as_bytes();
        // Find the closing quote, accounting for backslash escapes.
        let mut j = 0usize;
        let end = loop {
            if j >= vb.len() {
                return;
            }
            match vb[j] {
                b'\\' => j += 2,
                b'"' => break j,
                _ => j += 1,
            }
        };
        let value = unescape_reg_string(&vpart[..end]);
        out.push(RegEntry {
            key: key.to_string(),
            name,
            kind: "string".into(),
            value,
        });
    } else {
        let value = vpart.trim_end().to_string();
        let kind = if value.starts_with("dword:") {
            "dword"
        } else if value.starts_with("qword:") {
            "qword"
        } else if value.starts_with("hex") {
            "hex"
        } else {
            "raw"
        };
        out.push(RegEntry {
            key: key.to_string(),
            name,
            kind: kind.to_string(),
            value,
        });
    }
}

/// Parses an offline Windows Registry Editor v5 (UTF-8) `.reg` export.
///
/// Handles `[HKEY_...]` sections, quoted value lines (`"Name"="Value"`,
/// `dword:`, `hex:`), `;` comments and backslash line continuations. The host
/// live OS registry is never touched; only caller-supplied text is parsed.
pub fn parse_reg_export(text: &str) -> Vec<RegEntry> {
    // Strip a leading UTF-8 BOM so the first header/comment line never
    // carries a stray U+FEFF that would break prefix checks.
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let mut entries = Vec::new();
    let mut current_key = String::new();
    let mut carry: Option<String> = None;
    for raw in text.lines() {
        let mut line: String = match carry.take() {
            Some(mut buf) => {
                buf.push_str(raw);
                buf
            }
            None => raw.to_string(),
        };
        // A trailing odd run of backslashes means "the line continues".
        let trailing = line.chars().rev().take_while(|&c| c == '\\').count();
        if trailing % 2 == 1 {
            line.pop();
            carry = Some(line);
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') {
            if let Some(close) = trimmed.rfind(']') {
                current_key = trimmed[1..close].to_string();
            }
            continue;
        }
        if trimmed.starts_with('"') {
            parse_reg_value_line(&current_key, trimmed, &mut entries);
        }
    }
    entries
}

fn index_reg(entries: &[RegEntry]) -> BTreeMap<(String, String), (String, String)> {
    let mut map = BTreeMap::new();
    for e in entries {
        map.insert(
            (e.key.clone(), e.name.clone()),
            (e.kind.clone(), e.value.clone()),
        );
    }
    map
}

fn reg_display(kind: &str, value: &str) -> String {
    if matches!(kind, "dword" | "qword" | "hex") {
        value.to_string()
    } else {
        format!("{kind}:{value}")
    }
}

/// Compares two offline `.reg` export texts deterministically.
///
/// Entries are indexed by `(key, name)` in a `BTreeMap`, so differences come
/// out sorted and identical inputs always yield identical reports.
pub fn diff_reg_exports(left: &str, right: &str) -> RecordDiffReport {
    let left_map = index_reg(&parse_reg_export(left));
    let right_map = index_reg(&parse_reg_export(right));
    let mut diffs = Vec::new();
    for ((key, name), (left_kind, left_value)) in &left_map {
        match right_map.get(&(key.clone(), name.clone())) {
            Some((right_kind, right_value))
                if right_kind == left_kind && right_value == left_value => {}
            Some((right_kind, right_value)) => diffs.push(RecordDiffEntry {
                key: format!("{key}\\{name}"),
                kind: left_kind.clone(),
                left_value: Some(reg_display(left_kind, left_value)),
                right_value: Some(reg_display(right_kind, right_value)),
            }),
            None => diffs.push(RecordDiffEntry {
                key: format!("{key}\\{name}"),
                kind: left_kind.clone(),
                left_value: Some(reg_display(left_kind, left_value)),
                right_value: None,
            }),
        }
    }
    for ((key, name), (right_kind, right_value)) in &right_map {
        if !left_map.contains_key(&(key.clone(), name.clone())) {
            diffs.push(RecordDiffEntry {
                key: format!("{key}\\{name}"),
                kind: right_kind.clone(),
                left_value: None,
                right_value: Some(reg_display(right_kind, right_value)),
            });
        }
    }
    let warnings = if left_map.is_empty() && right_map.is_empty() {
        vec!["no [HKEY_*] value lines were parsed from either .reg export".to_string()]
    } else {
        Vec::new()
    };
    RecordDiffReport {
        support_status: RecordSupportStatus::Supported,
        equivalent: diffs.is_empty(),
        diffs,
        warnings,
    }
}

/// Compares two registry sources where `None` stands for "live registry".
///
/// Live OS registry access is disabled by design: passing `None` on either
/// side yields `RecordSupportStatus::DisabledPlatformRegistry` with
/// `equivalent = false`, cleanly and without touching the host registry.
pub fn diff_registry_exports(left: Option<&str>, right: Option<&str>) -> RecordDiffReport {
    if left.is_none() || right.is_none() {
        return RecordDiffReport {
            support_status: RecordSupportStatus::DisabledPlatformRegistry,
            equivalent: false,
            diffs: Vec::new(),
            warnings: vec![
                "live registry access is disabled; supply offline .reg export text instead".into(),
            ],
        };
    }
    let (Some(left), Some(right)) = (left, right) else {
        unreachable!()
    };
    diff_reg_exports(left, right)
}

/// Decodes raw `.reg` export bytes into UTF-8 text.
///
/// Supported encodings, in order:
/// 1. Explicit BOM via `encoding_rs` (`UTF-16LE`, `UTF-16BE` or `UTF-8`); the
///    BOM (and any residual leading `U+FEFF`) is stripped.
/// 2. Clean UTF-8 without a BOM; a leading `U+FEFF` is stripped if present.
/// 3. BOM-less UTF-16LE/BE when the byte pattern looks like `.reg` text
///    (ASCII bytes interleaved with NULs).
/// 4. `GB18030` as a last resort.
///
/// Empty input decodes to an empty string. Invalid byte sequences in a
/// detected encoding (for example unpaired UTF-16 surrogates) return `Err`
/// instead of lossily substituting replacement characters.
pub fn decode_reg_bytes(bytes: &[u8]) -> Result<String, String> {
    if bytes.is_empty() {
        return Ok(String::new());
    }
    if let Some((encoding, bom_len)) = encoding_rs::Encoding::for_bom(bytes) {
        if matches!(encoding.name(), "UTF-16LE" | "UTF-16BE" | "UTF-8") {
            let decoded = encoding
                .decode_without_bom_handling_and_without_replacement(&bytes[bom_len..])
                .ok_or_else(|| {
                    format!(
                        "unable to decode .reg bytes as {} after BOM",
                        encoding.name()
                    )
                })?;
            return Ok(decoded
                .strip_prefix('\u{FEFF}')
                .unwrap_or(&decoded)
                .to_string());
        }
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        return Ok(text.strip_prefix('\u{FEFF}').unwrap_or(text).to_string());
    }
    if bytes.len() >= 4 && bytes.len().is_multiple_of(2) {
        // BOM-less UTF-16 heuristic: `.reg` headers are ASCII, so ASCII
        // characters appear at even offsets for UTF-16LE or odd offsets for
        // UTF-16BE, with the other byte of each code unit being NUL.
        let looks_utf16le = bytes[1] == 0 && bytes[3] == 0 && bytes[0].is_ascii();
        let looks_utf16be = bytes[0] == 0 && bytes[2] == 0 && bytes[1].is_ascii();
        if looks_utf16le {
            return encoding_rs::UTF_16LE
                .decode_without_bom_handling_and_without_replacement(bytes)
                .map(|s| s.strip_prefix('\u{FEFF}').unwrap_or(&s).to_string())
                .ok_or_else(|| "unable to decode .reg bytes as BOM-less UTF-16LE".to_string());
        }
        if looks_utf16be {
            return encoding_rs::UTF_16BE
                .decode_without_bom_handling_and_without_replacement(bytes)
                .map(|s| s.strip_prefix('\u{FEFF}').unwrap_or(&s).to_string())
                .ok_or_else(|| "unable to decode .reg bytes as BOM-less UTF-16BE".to_string());
        }
    }
    encoding_rs::GB18030
        .decode_without_bom_handling_and_without_replacement(bytes)
        .map(|s| s.into_owned())
        .ok_or_else(|| "unable to decode .reg bytes as UTF-8, UTF-16, or GB18030".to_string())
}

/// Decodes and parses raw offline `.reg` export bytes into registry entries.
///
/// Accepts the same encodings as [`decode_reg_bytes`] and then parses the
/// resulting text with [`parse_reg_export`].
pub fn parse_reg_export_bytes(bytes: &[u8]) -> Result<Vec<RegEntry>, String> {
    let text = decode_reg_bytes(bytes)?;
    Ok(parse_reg_export(&text))
}

/// Decodes and compares two offline `.reg` export byte slices.
///
/// Both sides are decoded with [`decode_reg_bytes`] before being compared by
/// [`diff_reg_exports`]. If either side fails to decode, the report is
/// `RecordSupportStatus::UnparsedNoVersionInfo` with `equivalent = false`,
/// no diffs and a warning naming each undecodable side.
pub fn diff_reg_export_bytes(left: &[u8], right: &[u8]) -> RecordDiffReport {
    match (decode_reg_bytes(left), decode_reg_bytes(right)) {
        (Ok(left_text), Ok(right_text)) => diff_reg_exports(&left_text, &right_text),
        (left_result, right_result) => {
            let mut warnings = Vec::new();
            if let Err(err) = &left_result {
                warnings.push(format!(
                    "left .reg export bytes could not be decoded: {err}"
                ));
            }
            if let Err(err) = &right_result {
                warnings.push(format!(
                    "right .reg export bytes could not be decoded: {err}"
                ));
            }
            warnings
                .push(".reg export bytes could not be decoded; equivalence is not claimed".into());
            RecordDiffReport {
                support_status: RecordSupportStatus::UnparsedNoVersionInfo,
                equivalent: false,
                diffs: Vec::new(),
                warnings,
            }
        }
    }
}

/// Compares two registry byte sources where `None` stands for "live registry".
///
/// Mirrors [`diff_registry_exports`]: if either side is `None`, live registry
/// access is reported as `RecordSupportStatus::DisabledPlatformRegistry`
/// without touching the host registry. Otherwise both sides are decoded and
/// compared by [`diff_reg_export_bytes`].
pub fn diff_registry_export_bytes(left: Option<&[u8]>, right: Option<&[u8]>) -> RecordDiffReport {
    if left.is_none() || right.is_none() {
        return RecordDiffReport {
            support_status: RecordSupportStatus::DisabledPlatformRegistry,
            equivalent: false,
            diffs: Vec::new(),
            warnings: vec![
                "live registry access is disabled; supply offline .reg export text instead".into(),
            ],
        };
    }
    let (Some(left), Some(right)) = (left, right) else {
        unreachable!()
    };
    diff_reg_export_bytes(left, right)
}

/// Probes whether the live OS registry could be compared.
///
/// This implementation never queries the host registry; it always reports
/// `RecordSupportStatus::DisabledPlatformRegistry`.
pub fn probe_live_registry() -> RecordSupportStatus {
    RecordSupportStatus::DisabledPlatformRegistry
}

// ---------------------------------------------------------------------------
// WAV/RIFF INFO tag parsing
// ---------------------------------------------------------------------------

/// Strips RIFF padding: trailing NUL bytes and trailing whitespace.
fn clean_tag_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .trim_end_matches('\u{0}')
        .trim_end()
        .to_string()
}

/// Walks RIFF chunks (word-aligned) over `data`, invoking `visit(id, payload)`.
fn walk_riff_chunks(data: &[u8], mut visit: impl FnMut(&[u8], &[u8])) {
    let mut pos = 0usize;
    while pos + 8 <= data.len() {
        let size = match read_u32(data, pos + 4) {
            Some(s) => s as usize,
            None => break,
        };
        let start = pos + 8;
        if start > data.len() {
            break;
        }
        let take = size.min(data.len() - start);
        visit(&data[pos..pos + 4], &data[start..start + take]);
        pos = pos.saturating_add(8 + size + (size & 1));
    }
}

/// Parses media tag fields from WAV/RIFF bytes.
///
/// Looks for a `LIST`/`INFO` container (also accepting bare top-level `INAM`
/// /`IART` chunks) inside a `RIFF`/`WAVE` file. Returns `None` when the RIFF
/// header is invalid or the file carries no tag chunks at all.
pub fn parse_media_tag_record(data: &[u8]) -> Option<MediaTagRecord> {
    if data.len() < 12 {
        return None;
    }
    if &data[0..4] != b"RIFF" {
        return None;
    }
    let riff_size = read_u32(data, 4)? as usize;
    let end = 8usize.saturating_add(riff_size).min(data.len());
    if end < 12 {
        return None;
    }
    let mut title: Option<String> = None;
    let mut artist: Option<String> = None;
    walk_riff_chunks(&data[12..end], |id, payload| {
        if id == b"LIST" {
            if payload.len() >= 4 && &payload[0..4] == b"INFO" {
                walk_riff_chunks(&payload[4..], |sub_id, sub_payload| match sub_id {
                    b"INAM" => {
                        if title.is_none() {
                            title = Some(clean_tag_text(sub_payload));
                        }
                    }
                    b"IART" if artist.is_none() => {
                        artist = Some(clean_tag_text(sub_payload));
                    }
                    _ => {}
                });
            }
            return;
        }
        match id {
            b"INAM" => {
                if title.is_none() {
                    title = Some(clean_tag_text(payload));
                }
            }
            b"IART" if artist.is_none() => {
                artist = Some(clean_tag_text(payload));
            }
            _ => {}
        }
    });
    if title.is_none() && artist.is_none() {
        return None;
    }
    Some(MediaTagRecord { title, artist })
}

/// Compares two WAV/RIFF byte slices by their parsed `INFO` tags.
///
/// A changed media title or artist produces a deterministic `RecordDiffEntry`
/// keyed `title`/`artist`. This is the same code path a directory-scan caller
/// uses: it operates purely on the caller-supplied file bytes. If either side
/// carries no parsable tags, the report is `UnparsedNoVersionInfo` with
/// `equivalent = false`.
pub fn diff_media_tags(left: &[u8], right: &[u8]) -> RecordDiffReport {
    match (parse_media_tag_record(left), parse_media_tag_record(right)) {
        (Some(a), Some(b)) => {
            let mut diffs = Vec::new();
            if a.title != b.title {
                diffs.push(RecordDiffEntry {
                    key: "title".into(),
                    kind: "title".into(),
                    left_value: a.title,
                    right_value: b.title,
                });
            }
            if a.artist != b.artist {
                diffs.push(RecordDiffEntry {
                    key: "artist".into(),
                    kind: "artist".into(),
                    left_value: a.artist,
                    right_value: b.artist,
                });
            }
            RecordDiffReport {
                support_status: RecordSupportStatus::Supported,
                equivalent: diffs.is_empty(),
                diffs,
                warnings: Vec::new(),
            }
        }
        _ => RecordDiffReport {
            support_status: RecordSupportStatus::UnparsedNoVersionInfo,
            equivalent: false,
            diffs: Vec::new(),
            warnings: vec![
                "WAV/RIFF INFO tags could not be parsed; equivalence is not claimed".into(),
            ],
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a tiny but structurally valid PE32 image (128-byte stub prefix
    /// plus headers). Version fields land at optional-header offset 44/46.
    fn build_pe(machine: u16, major: u16, minor: u16, timestamp: u32) -> Vec<u8> {
        let lfanew = 0x80usize;
        let mut buf = vec![0u8; lfanew + 4 + 20 + 64];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3C..0x40].copy_from_slice(&(lfanew as u32).to_le_bytes());
        buf[lfanew..lfanew + 4].copy_from_slice(b"PE\0\0");
        let coff = lfanew + 4;
        buf[coff..coff + 2].copy_from_slice(&machine.to_le_bytes());
        buf[coff + 4..coff + 8].copy_from_slice(&timestamp.to_le_bytes());
        buf[coff + 16..coff + 18].copy_from_slice(&48u16.to_le_bytes());
        let opt = coff + 20;
        buf[opt..opt + 2].copy_from_slice(&0x010Bu16.to_le_bytes());
        buf[opt + 44..opt + 46].copy_from_slice(&major.to_le_bytes());
        buf[opt + 46..opt + 48].copy_from_slice(&minor.to_le_bytes());
        buf
    }

    /// Builds a well-formed 52-byte `VS_FIXEDFILEINFO` block.
    fn build_vs_fixed(major: u16, minor: u16, patch: u16, build: u16) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&0xFEEF_04BDu32.to_le_bytes()); // dwSignature
        v.extend_from_slice(&0x0001_0000u32.to_le_bytes()); // dwStrucVersion
        v.extend_from_slice(&(((major as u32) << 16) | minor as u32).to_le_bytes());
        v.extend_from_slice(&(((patch as u32) << 16) | build as u32).to_le_bytes());
        v.extend_from_slice(&[0u8; 36]); // remaining fields, unused here
        debug_assert_eq!(v.len(), 52);
        v
    }

    fn riff_chunk(id: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut v = id.to_vec();
        v.extend_from_slice(&(body.len() as u32).to_le_bytes());
        v.extend_from_slice(body);
        if body.len() % 2 == 1 {
            v.push(0); // RIFF word-aligns odd chunks.
        }
        v
    }

    /// Builds a `RIFF/WAVE` file carrying a `LIST/INFO` with an `INAM` title.
    fn build_wav(title: &str, artist: Option<&str>) -> Vec<u8> {
        let mut info = b"INFO".to_vec();
        info.extend_from_slice(&riff_chunk(b"INAM", title.as_bytes()));
        if let Some(a) = artist {
            info.extend_from_slice(&riff_chunk(b"IART", a.as_bytes()));
        }
        let mut wave = b"WAVE".to_vec();
        wave.extend_from_slice(&riff_chunk(b"LIST", &info));
        let mut out = b"RIFF".to_vec();
        out.extend_from_slice(&(wave.len() as u32).to_le_bytes());
        out.extend_from_slice(&wave);
        out
    }

    #[test]
    fn pe_version_change_is_detected() {
        let left = build_pe(0x8664, 1, 0, 100);
        let right = build_pe(0x8664, 1, 2, 100);
        let report = diff_pe_versions(&left, &right);
        assert_eq!(report.support_status, RecordSupportStatus::Supported);
        assert!(!report.equivalent);
        assert!(report
            .diffs
            .iter()
            .any(|d| d.key == "minor_image_version" && d.kind == "pe_version"));
        assert!(report.warnings.is_empty());
    }

    #[test]
    fn pe_identical_versions_are_equivalent() {
        let a = build_pe(0x14C, 6, 1, 7);
        let b = build_pe(0x14C, 6, 1, 7);
        let report = diff_pe_versions(&a, &b);
        assert_eq!(report.support_status, RecordSupportStatus::Supported);
        assert!(report.equivalent);
        assert!(report.diffs.is_empty());
    }

    #[test]
    fn pe_timestamp_difference_alone_is_equivalent() {
        // Timestamps differ (rebuild noise); version fields are identical, so
        // the images must still compare equivalent.
        let report = diff_pe_versions(&build_pe(0x8664, 2, 0, 1), &build_pe(0x8664, 2, 0, 2));
        assert!(report.equivalent);
        assert!(report.diffs.is_empty());
    }

    #[test]
    fn vs_fixed_file_info_scan_extracts_version() {
        let mut pe = build_pe(0x8664, 10, 0, 0);
        pe.extend_from_slice(&build_vs_fixed(3, 4, 5, 6));
        let info = parse_pe_version_info(&pe).expect("parses");
        assert_eq!(info.vs_fixed_file_version, Some((3, 4, 5, 6)));
        // A truncated (bounds-violating) block must be rejected, not guessed.
        let mut truncated = build_pe(0x8664, 10, 0, 0);
        truncated.extend_from_slice(&build_vs_fixed(3, 4, 5, 6)[..40]);
        let info = parse_pe_version_info(&truncated).expect("pe still parses");
        assert_eq!(info.vs_fixed_file_version, None);
    }

    #[test]
    fn missing_version_returns_unparsed_no_version_info() {
        let blob = vec![0xABu8; 256];
        let report = diff_pe_versions(&blob, &build_pe(0x8664, 1, 0, 0));
        assert_eq!(
            report.support_status,
            RecordSupportStatus::UnparsedNoVersionInfo
        );
        assert!(!report.equivalent);
        assert!(!report.warnings.is_empty());
    }

    #[test]
    fn exe_named_blob_without_magic_is_never_guessed() {
        // MZ present but no valid PE\0\0 signature at e_lfanew: a filename or
        // bare MZ stub must never be treated as a versioned image.
        let mut fake = vec![0u8; 0x200];
        fake[0..2].copy_from_slice(b"MZ");
        fake[0x3C..0x40].copy_from_slice(&0x100u32.to_le_bytes());
        assert!(parse_pe_version_info(&fake).is_none());
        // MZ signature alone with a truncated header also fails cleanly.
        let tiny = b"MZ".to_vec();
        assert!(parse_pe_version_info(&tiny).is_none());
    }

    #[test]
    fn media_title_change_is_detected() {
        let left = build_wav("Song A", Some("Artist X"));
        let right = build_wav("Song B", Some("Artist X"));
        let report = diff_media_tags(&left, &right);
        assert_eq!(report.support_status, RecordSupportStatus::Supported);
        assert!(!report.equivalent);
        assert_eq!(report.diffs.len(), 1);
        assert_eq!(report.diffs[0].key, "title");
        assert_eq!(report.diffs[0].kind, "title");
        assert_eq!(report.diffs[0].left_value.as_deref(), Some("Song A"));
        assert_eq!(report.diffs[0].right_value.as_deref(), Some("Song B"));
    }

    #[test]
    fn media_identical_tags_are_equivalent() {
        let a = build_wav("Same", Some("Same Artist"));
        let b = build_wav("Same", Some("Same Artist"));
        let report = diff_media_tags(&a, &b);
        assert!(report.equivalent);
        assert!(report.diffs.is_empty());
    }

    #[test]
    fn media_without_tags_is_not_claimed_equivalent() {
        let empty_riff = build_wav("", None); // empty title parses as Some("")
        let mut bare = b"RIFF".to_vec();
        bare.extend_from_slice(&4u32.to_le_bytes());
        bare.extend_from_slice(b"WAVE");
        let report = diff_media_tags(&empty_riff, &bare);
        assert_eq!(
            report.support_status,
            RecordSupportStatus::UnparsedNoVersionInfo
        );
        assert!(!report.equivalent);
    }

    #[test]
    fn reg_value_change_is_detected_deterministically() {
        let left =
            "[HKEY_LOCAL_MACHINE\\Software\\Test]\n\"Version\"=dword:00000001\n\"Name\"=\"old\"\n";
        let right =
            "[HKEY_LOCAL_MACHINE\\Software\\Test]\n\"Version\"=dword:00000002\n\"Name\"=\"old\"\n";
        let report = diff_reg_exports(left, right);
        assert_eq!(report.support_status, RecordSupportStatus::Supported);
        assert!(!report.equivalent);
        assert_eq!(report.diffs.len(), 1);
        assert_eq!(
            report.diffs[0].key,
            "HKEY_LOCAL_MACHINE\\Software\\Test\\Version"
        );
        assert_eq!(
            report.diffs[0].left_value.as_deref(),
            Some("dword:00000001")
        );
        assert_eq!(
            report.diffs[0].right_value.as_deref(),
            Some("dword:00000002")
        );
    }

    #[test]
    fn reg_missing_value_and_identical_exports() {
        let text = "[HKEY_CURRENT_USER\\A]\n\"X\"=\"1\"\n";
        let report = diff_reg_exports(text, "[HKEY_CURRENT_USER\\A]\n");
        assert!(!report.equivalent);
        assert_eq!(report.diffs[0].key, "HKEY_CURRENT_USER\\A\\X");
        assert_eq!(report.diffs[0].left_value.as_deref(), Some("string:1"));
        assert_eq!(report.diffs[0].right_value, None);

        let same = diff_reg_exports(text, text);
        assert!(same.equivalent);
        assert!(same.diffs.is_empty());

        // Line continuation and escapes must round-trip.
        let entries =
            parse_reg_export("[HKEY_LOCAL_MACHINE\\B]\r\n\"Q\"=\"a\\\"b\\\\c\\\r\nmore\"\r\n");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].value, "a\"b\\cmore");
    }

    #[test]
    fn live_registry_probe_is_disabled() {
        assert_eq!(
            probe_live_registry(),
            RecordSupportStatus::DisabledPlatformRegistry
        );
        let report = diff_registry_exports(None, Some("[HKEY_X]\n\"A\"=dword:1\n"));
        assert_eq!(
            report.support_status,
            RecordSupportStatus::DisabledPlatformRegistry
        );
        assert!(!report.equivalent);
        assert!(!report.warnings.is_empty());
        // Offline bytes on both sides still compare normally.
        let offline = diff_registry_exports(
            Some("[HKEY_X]\n\"A\"=dword:1\n"),
            Some("[HKEY_X]\n\"A\"=dword:1\n"),
        );
        assert_eq!(offline.support_status, RecordSupportStatus::Supported);
        assert!(offline.equivalent);
    }

    /// Encodes `text` as UTF-16LE bytes prefixed with the `FF FE` BOM.
    fn utf16le_with_bom(text: &str) -> Vec<u8> {
        let mut out = vec![0xFFu8, 0xFE];
        for unit in text.encode_utf16() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    }

    #[test]
    fn reg_bytes_decode_utf16le_bom_and_diff_against_utf8() {
        let text = "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\测试]\r\n\"DisplayName\"=\"中文标题\"\r\n\"Flag\"=dword:00000007\r\n";
        let utf16 = utf16le_with_bom(text);

        // A UTF-8 BOM on the &str parser must not disturb the header line.
        let with_utf8_bom = format!("\u{FEFF}{text}");
        assert_eq!(parse_reg_export(&with_utf8_bom), parse_reg_export(text));

        let entries = parse_reg_export_bytes(&utf16).expect("UTF-16LE BOM export decodes");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].key, "HKEY_CURRENT_USER\\Software\\测试");
        assert_eq!(entries[0].name, "DisplayName");
        assert_eq!(entries[0].kind, "string");
        assert_eq!(entries[0].value, "中文标题");
        assert_eq!(entries[1].key, "HKEY_CURRENT_USER\\Software\\测试");
        assert_eq!(entries[1].name, "Flag");
        assert_eq!(entries[1].kind, "dword");
        assert_eq!(entries[1].value, "dword:00000007");

        // UTF-16LE BOM bytes vs plain UTF-8 with identical values.
        let equivalent = diff_reg_export_bytes(&utf16, text.as_bytes());
        assert_eq!(equivalent.support_status, RecordSupportStatus::Supported);
        assert!(equivalent.equivalent);
        assert!(equivalent.diffs.is_empty());

        // One changed string value must surface as an exact value diff.
        let changed = text.replace("中文标题", "新标题");
        let report = diff_reg_export_bytes(&utf16, changed.as_bytes());
        assert_eq!(report.support_status, RecordSupportStatus::Supported);
        assert!(!report.equivalent);
        assert_eq!(report.diffs.len(), 1);
        assert_eq!(
            report.diffs[0].key,
            "HKEY_CURRENT_USER\\Software\\测试\\DisplayName"
        );
        assert_eq!(report.diffs[0].kind, "string");
        assert_eq!(
            report.diffs[0].left_value.as_deref(),
            Some("string:中文标题")
        );
        assert_eq!(
            report.diffs[0].right_value.as_deref(),
            Some("string:新标题")
        );
    }

    #[test]
    fn reg_bytes_invalid_utf16le_surrogate_returns_err() {
        // UTF-16LE BOM followed by an unpaired high surrogate (U+D800).
        let bytes = [0xFFu8, 0xFE, 0x00, 0xD8];
        assert!(decode_reg_bytes(&bytes).is_err());

        // The comparison surface must fail closed rather than panic.
        let report = diff_reg_export_bytes(&bytes, b"[HKEY_X]\n\"A\"=dword:1\n");
        assert_eq!(
            report.support_status,
            RecordSupportStatus::UnparsedNoVersionInfo
        );
        assert!(!report.equivalent);
        assert!(report.diffs.is_empty());
        assert!(!report.warnings.is_empty());
    }
}
