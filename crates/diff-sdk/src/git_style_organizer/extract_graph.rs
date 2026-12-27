//! Workspace walk, document extraction and association-graph construction for the
//! Git-style workspace organizer.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::{Cursor, Read};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use diff_core::ContentRevision;
use diff_formats::document::{extract_docx_parts, extract_pdf_pages, DocumentExtractLimits};
use diff_formats::xlsx::{read_workbook, CellValue, XlsxLimits, XlsxSide};
use quick_xml::events::Event;
use quick_xml::{Reader as XmlReader, XmlVersion};
use zip::ZipArchive;

use super::types::{
    detect_code_repo_marker, is_ai_model_cache_path, parse_canonical_doc_stem, AssociationEdge,
    AssociationEdgeKind, ExemptReason, ExtractGraphOutput, ExtractedDocument, OrganizerOptions,
};

const MAX_ZIP_MEMBER_BYTES: usize = 1024 * 1024;
const MINHASH_LANES: usize = 128;
const MAX_SHINGLES: usize = 1500;
const EXTERNAL_EXTS: [&str; 5] = [".xlsx", ".xlsm", ".xlsb", ".xls", ".csv"];
const SKIP_DIRS: [&str; 14] = [
    ".git",
    "target",
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
    "__pycache__",
    ".diffspan",
    "intermediate",
    "deriveddatacache",
    "offline-cache",
    ".next",
    ".turbo",
];

const MAX_WALK_DEPTH: usize = 64;

#[cfg(windows)]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

fn is_skip_dir(name: &str) -> bool {
    SKIP_DIRS.iter().any(|skip| skip.eq_ignore_ascii_case(name))
}
const EXTRACT_EXTS: [&str; 11] = [
    "docx", "xlsx", "xlsm", "pptx", "pdf", "md", "txt", "csv", "tsv", "toml", "json",
];
const TITLE_EXTS: [&str; 11] = [
    ".docx", ".xlsx", ".xlsm", ".pptx", ".pdf", ".md", ".txt", ".csv", ".tsv", ".toml", ".json",
];
const MENTION_STOPS: &str = ",.;:!?()[]{}<>\"'/\\，。；：！？（）【】、《》";
const FORMULA_STOPS: &[u8] = b"[]'\"!(),;=+*&<>%^| \t\r\n";

/// Walk `workspace_root`, extract document features, and build association edges.
pub(crate) fn collect_workspace_and_graph(
    workspace_root: &Path,
    opts: &OrganizerOptions,
) -> ExtractGraphOutput {
    collect_workspace_and_graph_inner(workspace_root, opts, false)
}

/// Walk `workspace_root` in strictly read-only discovery mode, descending into
/// code-repository subdirectories while skipping heavy build/cache folders and
/// non-document files.
pub(crate) fn collect_workspace_and_graph_readonly(
    workspace_root: &Path,
    opts: &OrganizerOptions,
) -> ExtractGraphOutput {
    collect_workspace_and_graph_inner(workspace_root, opts, true)
}

fn collect_workspace_and_graph_inner(
    workspace_root: &Path,
    opts: &OrganizerOptions,
    readonly_discovery: bool,
) -> ExtractGraphOutput {
    let mut output = ExtractGraphOutput {
        docs: Vec::new(),
        edges: Vec::new(),
        exempted: Vec::new(),
        before_entries: Vec::new(),
    };
    if let Some(provider) = is_ai_model_cache_path(workspace_root) {
        output.exempted.push(ExemptReason::AiModelCache {
            provider: provider.to_string(),
            rel_path: ".".to_string(),
        });
        return output;
    }
    let mut walker = Walker {
        root: workspace_root,
        opts,
        readonly_discovery,
        visited: HashSet::new(),
        output: &mut output,
    };
    walker.walk(workspace_root, 0);
    output.docs.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    output.before_entries.sort_by(|a, b| a.0.cmp(&b.0));
    output.exempted.sort_by_key(|reason| format!("{reason:?}"));
    output.exempted.dedup();
    output.edges = build_edges(&output.docs, opts);
    output
}
struct Walker<'a> {
    root: &'a Path,
    opts: &'a OrganizerOptions,
    readonly_discovery: bool,
    visited: HashSet<PathBuf>,
    output: &'a mut ExtractGraphOutput,
}
impl<'a> Walker<'a> {
    fn rel(&self, path: &Path) -> String {
        path.strip_prefix(self.root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/")
    }
    fn walk(&mut self, dir: &Path, depth: usize) {
        if depth > MAX_WALK_DEPTH {
            return;
        }
        let identity = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        if !self.visited.insert(identity) {
            return;
        }
        let Ok(read) = fs::read_dir(dir) else { return };
        let mut entries: Vec<_> = read.flatten().collect();
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let abs = entry.path();
            let rel = self.rel(&abs);
            let name = entry.file_name().to_string_lossy().into_owned();
            let Ok(meta) = fs::symlink_metadata(&abs) else {
                continue;
            };
            if is_symlink_or_reparse(&meta) {
                self.output
                    .exempted
                    .push(ExemptReason::SymlinkSkipped { rel_path: rel });
            } else if is_organizer_artifact(&rel) {
                self.output
                    .exempted
                    .push(ExemptReason::OrganizerArtifact { rel_path: rel });
            } else if meta.is_dir() && is_skip_dir(&name) {
            } else if let Some(provider) = is_ai_model_cache_path(&abs) {
                self.output.exempted.push(ExemptReason::AiModelCache {
                    provider: provider.to_string(),
                    rel_path: rel,
                });
            } else if meta.is_dir() {
                if depth >= MAX_WALK_DEPTH {
                    continue;
                }
                match detect_code_repo_marker(&abs) {
                    Some(marker) => {
                        self.output.exempted.push(ExemptReason::CodeRepository {
                            marker,
                            rel_path: rel,
                        });
                        if self.readonly_discovery {
                            self.walk(&abs, depth + 1);
                        }
                    }
                    None => self.walk(&abs, depth + 1),
                }
            } else if meta.is_file() {
                self.process_file(&abs, rel, &meta);
            }
        }
    }
    fn process_file(&mut self, path: &Path, rel: String, meta: &fs::Metadata) {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        let ext_str = ext.as_deref().unwrap_or("");
        if self.readonly_discovery && !is_extractable_doc_ext(ext_str) {
            return;
        }
        let size_bytes = meta.len();
        let modified_nanos = meta
            .modified()
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
        let max = self.opts.max_extract_bytes;
        let (bytes, revision) = if matches!(usize::try_from(size_bytes), Ok(n) if n <= max) {
            let Some(bytes) = read_capped(path, max) else {
                return;
            };
            let revision = ContentRevision::of_bytes(&bytes);
            (Some(bytes), revision)
        } else if self.readonly_discovery {
            return;
        } else {
            let Ok(file) = File::open(path) else { return };
            let Ok(revision) = ContentRevision::of_reader(file) else {
                return;
            };
            (None, revision)
        };
        if !self.readonly_discovery {
            self.output
                .before_entries
                .push((rel.clone(), size_bytes, revision.clone()));
        }
        let Some(bytes) = bytes else { return };
        let Some((text, embedded_ts_ms, xlsx_formula_targets)) = extract_document(ext_str, &bytes)
        else {
            return;
        };
        let (canonical_group_key, version_hint) = parse_canonical_doc_stem(&rel);
        let group_name = canonical_group_key
            .rsplit('/')
            .next()
            .unwrap_or("")
            .to_string();
        let title_mentions = extract_title_mentions(&text);
        let identifier_refs = extract_identifiers(&text);
        let minhash_128 = compute_minhash(&text);
        self.output.docs.push(ExtractedDocument {
            rel_path: rel,
            canonical_group_key,
            group_name,
            version_hint,
            size_bytes,
            modified_nanos,
            embedded_ts_ms,
            revision,
            text,
            xlsx_formula_targets,
            title_mentions,
            identifier_refs,
            minhash_128,
        });
    }
}
fn is_organizer_artifact(rel_path: &str) -> bool {
    let name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    rel_path == ".diffspan/WORKSPACE_MANUAL.md"
        || rel_path.ends_with("/.diffspan/WORKSPACE_MANUAL.md")
        || name.starts_with("_历史版本_")
        || [
            "_版本演进记录.md",
            "_目录索引.md",
            ".diffspan",
            ".diffspan-organizer",
            ".diffspan-fts",
            ".diffspan-store",
        ]
        .contains(&name)
}
fn read_capped(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
    let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    let mut bytes = Vec::new();
    File::open(path)
        .ok()?
        .take(limit)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(bytes)
}
fn guarded<T>(f: impl FnOnce() -> T) -> Option<T> {
    catch_unwind(AssertUnwindSafe(f)).ok()
}
fn is_extractable_doc_ext(ext: &str) -> bool {
    EXTRACT_EXTS.contains(&ext)
}
fn extract_document(ext: &str, bytes: &[u8]) -> Option<(String, Option<i64>, Vec<String>)> {
    match ext {
        "md" | "txt" | "csv" | "tsv" | "toml" | "json" => Some((
            String::from_utf8_lossy(bytes).into_owned(),
            None,
            Vec::new(),
        )),
        "docx" => Some(extract_docx(bytes)),
        "xlsx" | "xlsm" => Some(extract_xlsx(bytes)),
        "pptx" => Some(extract_pptx(bytes)),
        "pdf" => Some(extract_pdf(bytes)),
        _ => None,
    }
}
fn extract_pptx(bytes: &[u8]) -> (String, Option<i64>, Vec<String>) {
    let mut slides = zip_members(bytes, |name| {
        let name = name.trim_start_matches('/');
        name.starts_with("ppt/slides/slide") && name.ends_with(".xml")
    });
    slides.sort_by(|a, b| a.0.cmp(&b.0));
    let mut lines = Vec::new();
    for (_, data) in slides {
        let text = xml_local_text(&data, "t");
        if !text.trim().is_empty() {
            lines.push(text);
        }
    }
    let embedded = zip_member(bytes, "docProps/core.xml")
        .as_deref()
        .and_then(core_timestamp);
    (lines.join("\n"), embedded, Vec::new())
}
fn xml_local_text(xml: &[u8], tag: &str) -> String {
    let Ok(text) = std::str::from_utf8(xml) else {
        return String::new();
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut reader = XmlReader::from_str(text);
    let mut in_tag = false;
    let mut out = String::new();
    loop {
        match reader.read_event() {
            Ok(Event::Eof) | Err(_) => break,
            Ok(Event::Start(e)) if local_name(e.name().as_ref()) == tag => {
                in_tag = true;
            }
            Ok(Event::End(e)) if local_name(e.name().as_ref()) == tag => {
                in_tag = false;
                if !out.is_empty() && !out.ends_with('\n') {
                    out.push('\n');
                }
            }
            Ok(Event::Text(t)) if in_tag => {
                let chunk = t.xml10_content();
                out.push_str(&chunk);
            }
            _ => {}
        }
    }
    out
}
fn extract_docx(bytes: &[u8]) -> (String, Option<i64>, Vec<String>) {
    let text = guarded(|| extract_docx_parts(bytes, &DocumentExtractLimits::default()))
        .and_then(|result| result.ok())
        .map(|extraction| {
            extraction
                .parts
                .into_iter()
                .map(|part| part.visible_text)
                .filter(|text| !text.trim().is_empty())
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default();
    let embedded = zip_member(bytes, "docProps/core.xml")
        .as_deref()
        .and_then(core_timestamp);
    (text, embedded, Vec::new())
}
fn extract_xlsx(bytes: &[u8]) -> (String, Option<i64>, Vec<String>) {
    let (mut lines, mut targets) = (Vec::new(), Vec::new());
    if let Ok(workbook) = read_workbook(bytes, &XlsxLimits::default(), XlsxSide::Left) {
        for sheet in workbook.sheets {
            lines.push(sheet.name);
            for cell in sheet.cells {
                let shown = cell.display_value().map(|v| v.trim().to_string());
                lines.extend(shown.filter(|v| !v.is_empty()));
                if let CellValue::Formula { formula, .. } = &cell.value {
                    collect_formula_targets(formula, &mut targets);
                }
            }
        }
    }
    let rels = zip_members(bytes, |name| {
        let name = name.trim_start_matches('/');
        name == "xl/_rels/workbook.xml.rels"
            || (name.starts_with("xl/externalLinks/_rels/") && name.ends_with(".rels"))
    });
    for (name, data) in rels {
        let external = name.contains("externalLinks");
        targets.extend(
            xml_target_attrs(&data)
                .into_iter()
                .filter(|t| external || has_ext(t)),
        );
    }
    let embedded = zip_member(bytes, "docProps/core.xml")
        .as_deref()
        .and_then(core_timestamp);
    (lines.join("\n"), embedded, dedup_sorted(targets))
}
fn extract_pdf(bytes: &[u8]) -> (String, Option<i64>, Vec<String>) {
    let text = extract_pdf_pages(bytes, &DocumentExtractLimits::default())
        .into_iter()
        .filter(|page| !page.undecodable && !page.text.trim().is_empty())
        .map(|page| page.text)
        .collect::<Vec<_>>()
        .join("\n");
    let lossy = String::from_utf8_lossy(bytes);
    let lossy: &str = &lossy;
    let embedded = pdf_date(lossy, "/ModDate").or_else(|| pdf_date(lossy, "/CreationDate"));
    (text, embedded, Vec::new())
}
fn zip_members(bytes: &[u8], select: impl Fn(&str) -> bool) -> Vec<(String, Vec<u8>)> {
    guarded(|| {
        let Ok(mut archive) = ZipArchive::new(Cursor::new(bytes)) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for index in 0..archive.len() {
            let Ok(mut entry) = archive.by_index(index) else {
                continue;
            };
            let Ok(name) = entry.name() else { continue };
            let name = name.into_owned();
            if !select(&name) {
                continue;
            }
            let mut data = Vec::new();
            let _ = (&mut entry)
                .take(MAX_ZIP_MEMBER_BYTES as u64)
                .read_to_end(&mut data);
            out.push((name, data));
        }
        out
    })
    .unwrap_or_default()
}
fn zip_member(bytes: &[u8], target: &str) -> Option<Vec<u8>> {
    let target = target.trim_start_matches('/').to_string();
    zip_members(bytes, move |name| {
        name.trim_start_matches('/') == target.as_str()
    })
    .into_iter()
    .next()
    .map(|(_, data)| data)
}
fn is_token_byte(byte: u8) -> bool {
    byte >= 0x80 || !FORMULA_STOPS.contains(&byte)
}
fn collect_formula_targets(formula: &str, out: &mut Vec<String>) {
    let bytes = formula.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            if let Some(rel) = bytes[i + 1..].iter().position(|&b| b == b']') {
                let end = i + 1 + rel;
                let inner = formula[i + 1..end].trim();
                if has_ext(inner) {
                    out.push(inner.to_string());
                }
                i = end + 1;
                continue;
            }
        }
        if !is_token_byte(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_token_byte(bytes[i]) {
            i += 1;
        }
        let token = formula[start..i].trim();
        if has_ext(token) {
            out.push(token.to_string());
        }
    }
}
fn has_ext(value: &str) -> bool {
    let lower = value
        .trim()
        .trim_matches(|ch| ch == '\'' || ch == '"')
        .to_ascii_lowercase();
    EXTERNAL_EXTS.iter().any(|ext| lower.ends_with(*ext))
}
fn xml_target_attrs(xml: &[u8]) -> Vec<String> {
    let Ok(text) = std::str::from_utf8(xml) else {
        return Vec::new();
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut reader = XmlReader::from_str(text);
    let mut out = Vec::new();
    loop {
        match reader.read_event() {
            Ok(Event::Eof) | Err(_) => break,
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                for a in e.attributes().flatten() {
                    let key = a.key.as_ref().to_string();
                    if key.rsplit(':').next().unwrap_or(key.as_str()) != "Target" {
                        continue;
                    }
                    if let Ok(value) = a.normalized_value(XmlVersion::Implicit1_0) {
                        let value = value.trim();
                        if !value.is_empty() {
                            out.push(value.to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }
    out
}
fn local_name(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}
fn core_timestamp(xml: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(xml).ok()?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut reader = XmlReader::from_str(text);
    let (mut modified, mut created) = (None::<String>, None::<String>);
    let mut current: Option<bool> = None;
    loop {
        match reader.read_event() {
            Ok(Event::Eof) | Err(_) => break,
            Ok(Event::Start(e)) if local_name(e.name().as_ref()) == "modified" => {
                modified = Some(String::new());
                current = Some(true);
            }
            Ok(Event::Start(e)) if local_name(e.name().as_ref()) == "created" => {
                created = Some(String::new());
                current = Some(false);
            }
            Ok(Event::End(e))
                if matches!(local_name(e.name().as_ref()), "modified" | "created") =>
            {
                current = None;
            }
            Ok(Event::Text(t)) if current.is_some() => {
                let chunk = t.xml10_content();
                let slot = if current == Some(true) {
                    &mut modified
                } else {
                    &mut created
                };
                if let Some(slot) = slot {
                    slot.push_str(&chunk);
                }
            }
            _ => {}
        }
    }
    let parse = |value: Option<&str>| value.and_then(iso8601_ms);
    parse(modified.as_deref()).or_else(|| parse(created.as_deref()))
}
fn iso8601_ms(raw: &str) -> Option<i64> {
    let s = raw.trim();
    let bytes = s.as_bytes();
    let digits = [(0, 4), (5, 2), (8, 2), (11, 2), (14, 2), (17, 2)];
    if bytes.len() < 19
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || !matches!(bytes[10], b'T' | b't' | b' ')
        || !digits
            .iter()
            .all(|&(s, l)| bytes[s..s + l].iter().all(u8::is_ascii_digit))
    {
        return None;
    }
    let num = |a: usize, b: usize| s[a..b].parse::<i64>().ok();
    let (y, mo, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (h, mi, se) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    let (mut millis, mut rest) = (0i64, &s[19..]);
    if let Some(fraction) = rest.strip_prefix('.') {
        let len = fraction.bytes().take_while(u8::is_ascii_digit).count();
        if len == 0 {
            return None;
        }
        for (index, byte) in fraction.bytes().take(len.min(3)).enumerate() {
            millis += i64::from(byte - b'0') * [100, 10, 1][index];
        }
        rest = &fraction[len..];
    }
    let tail = rest.trim();
    let offset_ms = if tail.is_empty() || tail.eq_ignore_ascii_case("z") {
        0
    } else {
        parse_utc_offset_ms(tail)?
    };
    civil_to_ms(y, mo, d, h, mi, se).map(|ms| ms + millis - offset_ms)
}

/// Parse an RFC3339/ISO-8601 numeric UTC offset (`+HH:MM`, `+HHMM`, or `+HH`,
/// with either sign) into signed milliseconds east of UTC.
fn parse_utc_offset_ms(tail: &str) -> Option<i64> {
    let bytes = tail.as_bytes();
    let sign = match bytes.first()? {
        b'+' => 1i64,
        b'-' => -1i64,
        _ => return None,
    };
    let body = &tail[1..];
    let body_bytes = body.as_bytes();
    let (hour_part, minute_part) = match body_bytes.len() {
        2 => {
            if !body_bytes.iter().all(u8::is_ascii_digit) {
                return None;
            }
            (body, "0")
        }
        4 => {
            if !body_bytes.iter().all(u8::is_ascii_digit) {
                return None;
            }
            (&body[..2], &body[2..])
        }
        5 => {
            if body_bytes[2] != b':'
                || !body_bytes[..2].iter().all(u8::is_ascii_digit)
                || !body_bytes[3..].iter().all(u8::is_ascii_digit)
            {
                return None;
            }
            (&body[..2], &body[3..])
        }
        _ => return None,
    };
    let hours = hour_part.parse::<i64>().ok()?;
    let minutes = minute_part.parse::<i64>().ok()?;
    if !(0..=23).contains(&hours) || !(0..=59).contains(&minutes) {
        return None;
    }
    Some(sign * (hours * 60 + minutes) * 60_000)
}
fn pdf_date(text: &str, marker: &str) -> Option<i64> {
    let rest = &text[text.find(marker)? + marker.len()..];
    let after = &rest[rest.find('(')? + 1..];
    let digits = after[..after.find(')')?].trim().strip_prefix("D:")?;
    let bytes = digits.as_bytes();
    if bytes.len() < 14 || !bytes[..14].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let num = |range: std::ops::Range<usize>| digits[range].parse::<i64>().ok();
    civil_to_ms(
        num(0..4)?,
        num(4..6)?,
        num(6..8)?,
        num(8..10)?,
        num(10..12)?,
        num(12..14)?,
    )
}
fn civil_to_ms(
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    minute: i64,
    second: i64,
) -> Option<i64> {
    let valid = (1900..=9999).contains(&year)
        && (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && (0..=23).contains(&hour)
        && (0..=59).contains(&minute)
        && (0..=60).contains(&second);
    if !valid {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let month_shift = month + (if month > 2 { -3 } else { 9 });
    let doy = (153 * month_shift + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let seconds = ((days * 24 + hour) * 60 + minute) * 60 + second.min(59);
    Some(seconds * 1000)
}
fn skip_separators(rest: &str) -> (&str, bool) {
    let trimmed = rest.trim_start_matches(|c: char| c == ':' || c == '：' || c.is_whitespace());
    (trimmed, trimmed.len() != rest.len())
}
fn extract_title_mentions(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(open) = rest.find('《') {
        rest = &rest[open + '《'.len_utf8()..];
        let Some(close) = rest.find('》') else { break };
        let inner = rest[..close].trim();
        if !inner.is_empty() {
            out.push(inner.to_string());
        }
        rest = &rest[close + '》'.len_utf8()..];
    }
    let bytes = text.as_bytes();
    for i in 0..bytes.len() {
        let boundary = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if boundary && i + 8 <= bytes.len() && bytes[i..i + 8].eq_ignore_ascii_case(b"appendix") {
            out.extend(take_name_token(&text[i + 8..], true));
        }
    }
    for (pos, _) in text.match_indices("附件") {
        out.extend(take_name_token(&text[pos + "附件".len()..], false));
    }
    dedup_sorted(out)
}
fn take_name_token(rest: &str, require_separator: bool) -> Option<String> {
    let (rest, consumed) = skip_separators(rest);
    if require_separator && !consumed {
        return None;
    }
    let len = rest
        .char_indices()
        .take_while(|(_, ch)| !ch.is_whitespace() && !MENTION_STOPS.contains(*ch))
        .map(|(index, ch)| index + ch.len_utf8())
        .last()
        .unwrap_or(0);
    let token = rest[..len].trim();
    (!token.is_empty()).then(|| token.to_string())
}
fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}
fn match_prefixed_id(text: &str) -> Option<(usize, String)> {
    for (prefix, require_digit) in [
        ("CONTRACT-", false),
        ("DOSSIER-", false),
        ("CON-", true),
        ("HT-", true),
        ("PO-", true),
        ("INV-", true),
    ] {
        let Some(rest) = text.strip_prefix(prefix) else {
            continue;
        };
        let bytes = rest.as_bytes();
        if require_digit && !bytes.first().is_some_and(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let mut len = 0;
        while len < bytes.len() && is_ident_byte(bytes[len]) {
            len += 1;
        }
        if len > 0 {
            let total = prefix.len() + len;
            return Some((total, text[..total].to_string()));
        }
    }
    None
}
fn extract_identifiers(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if text.is_char_boundary(i) && (i == 0 || !is_ident_byte(bytes[i - 1])) {
            if let Some((len, matched)) = match_prefixed_id(&text[i..]) {
                out.push(matched);
                i += len;
                continue;
            }
        }
        i += 1;
    }
    for label in ["合同编号", "案卷号", "卷宗号"] {
        for (pos, _) in text.match_indices(label) {
            let (rest, consumed) = skip_separators(&text[pos + label.len()..]);
            if !consumed {
                continue;
            }
            let len = rest
                .char_indices()
                .take_while(|(_, ch)| ch.is_alphanumeric() || *ch == '_' || *ch == '-')
                .map(|(index, ch)| index + ch.len_utf8())
                .last()
                .unwrap_or(0);
            if len > 0 {
                out.push(rest[..len].to_string());
            }
        }
    }
    dedup_sorted(out)
}
fn revision_words(revision: &ContentRevision) -> [u64; 4] {
    let raw = revision.as_str();
    let hex = raw.strip_prefix("blake3:").unwrap_or(raw);
    let mut words = [0u64; 4];
    for (i, word) in words.iter_mut().enumerate() {
        if let Some(chunk) = hex.get(i * 16..i * 16 + 16) {
            *word = u64::from_str_radix(chunk, 16).unwrap_or(0);
        }
    }
    words
}
fn splitmix64(mut state: u64) -> u64 {
    state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}
fn lane_hash(words: [u64; 4], lane: usize) -> u64 {
    let seed = words[0]
        ^ words[1].rotate_left(17)
        ^ words[2].rotate_left(31)
        ^ words[3].rotate_left(47)
        ^ (lane as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    splitmix64(seed)
}
fn compute_minhash(text: &str) -> [u64; MINHASH_LANES] {
    let mut sig = [u64::MAX; MINHASH_LANES];
    let normalized = text
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let chars: Vec<char> = normalized.chars().collect();
    if chars.len() < 4 {
        return sig;
    }
    let mut seen: HashSet<[char; 4]> = HashSet::new();
    let mut processed = 0;
    for window in chars.windows(4) {
        let shingle = [window[0], window[1], window[2], window[3]];
        if !seen.insert(shingle) {
            continue;
        }
        let value: String = shingle.iter().copied().collect();
        let words = revision_words(&ContentRevision::of_bytes(value.as_bytes()));
        for (lane, slot) in sig.iter_mut().enumerate() {
            let hash = lane_hash(words, lane);
            if hash < *slot {
                *slot = hash;
            }
        }
        processed += 1;
        if processed >= MAX_SHINGLES {
            break;
        }
    }
    sig
}
fn normalize_title(raw: &str) -> String {
    let cleaned: String = raw
        .to_lowercase()
        .chars()
        .filter(|ch: &char| !matches!(*ch, '_' | '-' | ' ') && !ch.is_whitespace())
        .collect();
    TITLE_EXTS
        .iter()
        .find_map(|ext| cleaned.strip_suffix(*ext))
        .unwrap_or(&cleaned)
        .to_string()
}
fn normalize_target(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches(|ch| ch == '\'' || ch == '"');
    let lower = trimmed.to_lowercase();
    let path = lower.strip_prefix("file://").unwrap_or(lower.as_str());
    path.replace('\\', "/")
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_string()
}
fn target_matches_doc(normalized: &str, basename: &str, rel_path: &str) -> bool {
    let rel_lower = rel_path.to_lowercase();
    let file_name = rel_lower.rsplit('/').next().unwrap_or(rel_lower.as_str());
    if !basename.is_empty() && file_name == basename {
        return true;
    }
    !normalized.is_empty()
        && (rel_lower == normalized
            || normalized.ends_with(&format!("/{rel_lower}"))
            || rel_lower.ends_with(&format!("/{normalized}")))
}
fn extend_pairs(
    edges: &mut Vec<AssociationEdge>,
    docs: &[ExtractedDocument],
    pairs: BTreeMap<(usize, usize), BTreeSet<String>>,
    kind: AssociationEdgeKind,
    label: &str,
) {
    for ((i, j), values) in pairs {
        let joined = values.into_iter().collect::<Vec<_>>().join(", ");
        edges.push(AssociationEdge {
            from_rel_path: docs[i].rel_path.clone(),
            to_rel_path: docs[j].rel_path.clone(),
            kind,
            evidence: format!("{label}: {joined}"),
            similarity_per_mille: 1000,
        });
    }
}
fn build_edges(docs: &[ExtractedDocument], opts: &OrganizerOptions) -> Vec<AssociationEdge> {
    let mut edges = Vec::new();
    let mut excel: BTreeMap<(usize, usize), BTreeSet<String>> = BTreeMap::new();
    for (i, doc) in docs.iter().enumerate() {
        for target in &doc.xlsx_formula_targets {
            let normalized = normalize_target(target);
            let base = normalized.rsplit('/').next().unwrap_or("");
            if base.is_empty() {
                continue;
            }
            for (j, other) in docs.iter().enumerate() {
                if i != j && target_matches_doc(&normalized, base, &other.rel_path) {
                    excel.entry((i, j)).or_default().insert(target.clone());
                }
            }
        }
    }
    let kind = AssociationEdgeKind::ExcelExternalLink;
    extend_pairs(&mut edges, docs, excel, kind, "xlsx external link");
    let titles: Vec<String> = docs
        .iter()
        .map(|doc| normalize_title(doc.rel_path.rsplit('/').next().unwrap_or("")))
        .collect();
    let mut by_title: BTreeMap<(usize, usize), BTreeSet<String>> = BTreeMap::new();
    for (i, doc) in docs.iter().enumerate() {
        for mention in &doc.title_mentions {
            let normalized = normalize_title(mention);
            if normalized.is_empty() {
                continue;
            }
            for (j, title) in titles.iter().enumerate() {
                if i != j && title.as_str() == normalized.as_str() {
                    by_title.entry((i, j)).or_default().insert(mention.clone());
                }
            }
        }
    }
    extend_pairs(
        &mut edges,
        docs,
        by_title,
        AssociationEdgeKind::TitleMention,
        "title mention",
    );
    let mut by_id: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    for (i, doc) in docs.iter().enumerate() {
        for id in &doc.identifier_refs {
            by_id.entry(id.clone()).or_default().insert(i);
        }
    }
    let mut by_pair: BTreeMap<(usize, usize), BTreeSet<String>> = BTreeMap::new();
    for (id, indices) in by_id {
        // Skip boilerplate identifiers that appear in too few documents (no
        // cluster value) or too many documents (template/shared codes that
        // would fuse unrelated groups into one cluster).
        if !(2..=12).contains(&indices.len()) {
            continue;
        }
        let indices: Vec<usize> = indices.into_iter().collect();
        for a in 0..indices.len() {
            for b in (a + 1)..indices.len() {
                let pair = (indices[a].min(indices[b]), indices[a].max(indices[b]));
                by_pair.entry(pair).or_default().insert(id.clone());
            }
        }
    }
    let kind = AssociationEdgeKind::IdentifierRef;
    extend_pairs(&mut edges, docs, by_pair, kind, "shared identifiers");
    for i in 0..docs.len() {
        if !docs[i].minhash_128.iter().any(|&lane| lane != u64::MAX) {
            continue;
        }
        for j in (i + 1)..docs.len() {
            if !docs[j].minhash_128.iter().any(|&lane| lane != u64::MAX) {
                continue;
            }
            let matching = docs[i]
                .minhash_128
                .iter()
                .zip(docs[j].minhash_128.iter())
                .filter(|&(a, b)| a == b)
                .count();
            let per_mille = (matching as u32) * 1000 / MINHASH_LANES as u32;
            if per_mille >= opts.minhash_jaccard_per_mille {
                edges.push(AssociationEdge {
                    from_rel_path: docs[i].rel_path.clone(),
                    to_rel_path: docs[j].rel_path.clone(),
                    kind: AssociationEdgeKind::MinHash128Cluster,
                    evidence: format!("minhash128 matching lanes {matching}/{MINHASH_LANES}"),
                    similarity_per_mille: per_mille,
                });
            }
        }
    }
    edges.sort_by(|a, b| {
        (&a.from_rel_path, &a.to_rel_path, a.kind as u8, &a.evidence).cmp(&(
            &b.from_rel_path,
            &b.to_rel_path,
            b.kind as u8,
            &b.evidence,
        ))
    });
    edges
}
fn dedup_sorted(mut values: Vec<String>) -> Vec<String> {
    values.sort();
    values.dedup();
    values
}

#[cfg(test)]
mod tests {
    use super::{build_edges, is_organizer_artifact, iso8601_ms, MINHASH_LANES};
    use crate::git_style_organizer::types::{
        AssociationEdgeKind, ExtractedDocument, OrganizerOptions,
    };
    use diff_core::ContentRevision;

    fn doc_with_ids(rel_path: &str, identifiers: &[&str]) -> ExtractedDocument {
        ExtractedDocument {
            rel_path: rel_path.to_string(),
            canonical_group_key: rel_path.to_lowercase(),
            group_name: String::new(),
            version_hint: None,
            size_bytes: 0,
            modified_nanos: 0,
            embedded_ts_ms: None,
            revision: ContentRevision::of_bytes(rel_path.as_bytes()),
            text: String::new(),
            xlsx_formula_targets: Vec::new(),
            title_mentions: Vec::new(),
            identifier_refs: identifiers.iter().map(|id| (*id).to_string()).collect(),
            minhash_128: [u64::MAX; MINHASH_LANES],
        }
    }

    #[test]
    fn identifier_edges_respect_document_frequency_window() {
        let mut docs: Vec<ExtractedDocument> = (0..13)
            .map(|i| doc_with_ids(&format!("template_{i:02}.md"), &["HT-9999"]))
            .collect();
        docs.push(doc_with_ids("alpha.md", &["HT-2026-01"]));
        docs.push(doc_with_ids("beta.md", &["HT-2026-01"]));
        let edges = build_edges(&docs, &OrganizerOptions::default());
        assert!(
            edges.iter().all(|edge| {
                edge.kind != AssociationEdgeKind::IdentifierRef
                    || !edge.evidence.contains("HT-9999")
            }),
            "boilerplate identifier with df=13 must not create edges: {edges:?}"
        );
        assert!(
            edges.iter().any(|edge| {
                edge.kind == AssociationEdgeKind::IdentifierRef
                    && edge.from_rel_path == "alpha.md"
                    && edge.to_rel_path == "beta.md"
                    && edge.evidence.contains("HT-2026-01")
            }),
            "identifier with df=2 must create an edge: {edges:?}"
        );
    }

    #[test]
    fn organizer_artifacts_include_diffspan_manual() {
        assert!(is_organizer_artifact(".diffspan"));
        assert!(is_organizer_artifact(".diffspan/WORKSPACE_MANUAL.md"));
        assert!(is_organizer_artifact(
            "nested/.diffspan/WORKSPACE_MANUAL.md"
        ));
        assert!(!is_organizer_artifact("docs/notes.md"));
    }

    #[test]
    fn iso8601_ms_parses_timezone_offsets() {
        let utc = iso8601_ms("2026-05-01T00:00:00Z");
        assert!(utc.is_some());
        assert_eq!(iso8601_ms("2026-05-01T08:00:00+08:00"), utc);
        assert_eq!(iso8601_ms("2026-04-30T19:00:00-05:00"), utc);
        assert_eq!(iso8601_ms("2026-05-01T08:00:00+0800"), utc);
        assert_eq!(iso8601_ms("2026-05-01T08:00:00+08"), utc);
        assert_eq!(iso8601_ms("2026-05-01T00:00:00+00:00"), utc);
        assert_eq!(iso8601_ms("2026-05-01T00:00:00z"), utc);
        assert!(iso8601_ms("2026-05-01T00:00:00+25:00").is_none());
        assert!(iso8601_ms("2026-05-01T00:00:00-00:60").is_none());
        assert!(iso8601_ms("2026-05-01T00:00:00+080").is_none());
        assert!(iso8601_ms("2026-05-01T00:00:00garbage").is_none());
    }
}
