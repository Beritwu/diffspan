//! Consumer-side and directory integration tests for the document, archive,
//! syntax, and media semantic adapters through the public `diff_sdk` surface.
//!
//! Covers:
//! * Capability advertisement and real `diff_sdk::compare` dispatch for
//!   `"document"` (`"document-extract/1"`), `"archive"` (`"archive-container/1"`),
//!   `"syntax"` (`"code-syntax/1"`), and `"media"` (`"media-manifest/1"`).
//! * Fail-closed handling of corrupt/malformed containers, unbalanced or
//!   unterminated syntax, and invalid or partially verified media manifests.
//! * Independence of the byte layer from the semantic layer, plus JSON/JSONL
//!   wire and paged job-runtime round-trips.
//! * Agreement between single-file comparisons and `local_directory` scans
//!   across `.docx`, `.pdf`, `.zip`, `.syntax.rs`, and `.media.json` fixtures,
//!   including honest `Partial` degradation under tight read budgets.

#![forbid(unsafe_code)]

use diff_sdk::wire::WireEvent;
use diff_sdk::{
    capabilities, compare, AdapterCapability, Basis, ByteInput, BytesVerdict, CompareError,
    CompareInput, CompareMode, CompareOutcome, CompareRequest, CompareResponse, CompareResult,
    CoverageState, ErrorCode, Fallbacks, FormatCapability, ResponseStatus, RunState, SdkErrorCode,
    SdkRequest, SemanticVerdict, SourceInput,
};
#[cfg(feature = "directory")]
use diff_sdk::{GapReason, LimitKind, Limits, SCHEMA_VERSION};
#[cfg(feature = "directory")]
use std::path::{Path, PathBuf};
#[cfg(feature = "directory")]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(feature = "directory")]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Deterministic pure-Rust fixture builders
// ---------------------------------------------------------------------------

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (0u32.wrapping_sub(crc & 1)));
        }
    }
    !crc
}

/// Encodes `bytes` as a single RFC 1951 uncompressed deflate block (`BFINAL=1`,
/// `BTYPE=00`) so `flate2::read::DeflateDecoder` decodes `method=8` payloads
/// cleanly without requiring an external compression crate in test targets.
fn raw_deflate_stored_block(bytes: &[u8]) -> Vec<u8> {
    assert!(bytes.len() <= usize::from(u16::MAX));
    let len = bytes.len() as u16;
    let nlen = !len;
    let mut out = Vec::with_capacity(5 + bytes.len());
    out.push(0x01);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&nlen.to_le_bytes());
    out.extend_from_slice(bytes);
    out
}

fn build_zip(members: &[(&str, &[u8], bool)]) -> Vec<u8> {
    let mut local = Vec::new();
    let mut central = Vec::new();
    for (name, content, compressed) in members {
        let name_bytes = name.as_bytes();
        let crc = crc32(content);
        let (method, payload): (u16, Vec<u8>) = if *compressed {
            (8, raw_deflate_stored_block(content))
        } else {
            (0, content.to_vec())
        };
        let offset = local.len() as u32;
        local.extend_from_slice(b"PK\x03\x04");
        local.extend_from_slice(&20u16.to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(&method.to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(&crc.to_le_bytes());
        local.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        local.extend_from_slice(&(content.len() as u32).to_le_bytes());
        local.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(name_bytes);
        local.extend_from_slice(&payload);

        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        central.extend_from_slice(&(content.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }
    let mut zip = local;
    let cd_offset = zip.len() as u32;
    zip.extend_from_slice(&central);
    zip.extend_from_slice(b"PK\x05\x06");
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&(members.len() as u16).to_le_bytes());
    zip.extend_from_slice(&(members.len() as u16).to_le_bytes());
    zip.extend_from_slice(&(central.len() as u32).to_le_bytes());
    zip.extend_from_slice(&cd_offset.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip
}

fn build_corrupt_deflate_zip(member_name: &str) -> Vec<u8> {
    let bad_payload: &[u8] = &[0xff, 0xff, 0x00, 0x01, 0xfe];
    let name_bytes = member_name.as_bytes();
    let mut local = Vec::new();
    local.extend_from_slice(b"PK\x03\x04");
    local.extend_from_slice(&20u16.to_le_bytes());
    local.extend_from_slice(&0u16.to_le_bytes());
    local.extend_from_slice(&8u16.to_le_bytes());
    local.extend_from_slice(&0u16.to_le_bytes());
    local.extend_from_slice(&0u16.to_le_bytes());
    local.extend_from_slice(&0u32.to_le_bytes());
    local.extend_from_slice(&(bad_payload.len() as u32).to_le_bytes());
    local.extend_from_slice(&16u32.to_le_bytes());
    local.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    local.extend_from_slice(&0u16.to_le_bytes());
    local.extend_from_slice(name_bytes);
    local.extend_from_slice(bad_payload);

    let cd_offset = local.len() as u32;
    let mut central = Vec::new();
    central.extend_from_slice(b"PK\x01\x02");
    central.extend_from_slice(&20u16.to_le_bytes());
    central.extend_from_slice(&20u16.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&8u16.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&0u32.to_le_bytes());
    central.extend_from_slice(&(bad_payload.len() as u32).to_le_bytes());
    central.extend_from_slice(&16u32.to_le_bytes());
    central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&0u16.to_le_bytes());
    central.extend_from_slice(&0u32.to_le_bytes());
    central.extend_from_slice(&0u32.to_le_bytes());
    central.extend_from_slice(name_bytes);

    let mut zip = local;
    zip.extend_from_slice(&central);
    zip.extend_from_slice(b"PK\x05\x06");
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&1u16.to_le_bytes());
    zip.extend_from_slice(&1u16.to_le_bytes());
    zip.extend_from_slice(&(central.len() as u32).to_le_bytes());
    zip.extend_from_slice(&cd_offset.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip
}

fn docx_bytes(doc_text: &str, header_text: &str, compressed: bool) -> Vec<u8> {
    let document = format!(
        "<w:document><w:body><w:p><w:r><w:t>{doc_text}</w:t></w:r></w:p></w:body></w:document>"
    );
    let header = format!("<w:hdr><w:p><w:r><w:t>{header_text}</w:t></w:r></w:p></w:hdr>");
    let styles = "<w:styles/>";
    build_zip(&[
        ("word/document.xml", document.as_bytes(), compressed),
        ("word/header1.xml", header.as_bytes(), compressed),
        ("word/styles.xml", styles.as_bytes(), compressed),
    ])
}

/// Builds a spec-valid PDF 1.5 document with one uncompressed content stream
/// per page.
fn simple_pdf(pages: &[&[u8]]) -> Vec<u8> {
    let streams: Vec<(&[u8], bool)> = pages.iter().map(|page| (*page, false)).collect();
    build_pdf_with_page_streams(&streams)
}

/// Builds a spec-valid PDF 1.5 document whose pages each reference a
/// `/Contents` stream. Each entry is `(stream_bytes, flate)`: when `flate` is
/// true, the stream object declares `/Filter /FlateDecode` and `stream_bytes`
/// must already be zlib-compressed.
fn build_pdf_with_page_streams(streams: &[(&[u8], bool)]) -> Vec<u8> {
    let mut pdf = b"%PDF-1.5\n%\xE2\xE3\xCF\xD3\n".to_vec();
    let mut offsets: Vec<(u32, usize)> = Vec::new();
    let write_obj = |pdf: &mut Vec<u8>, offsets: &mut Vec<(u32, usize)>, id: u32, body: &[u8]| {
        offsets.push((id, pdf.len()));
        pdf.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(b"\nendobj\n");
    };

    write_obj(
        &mut pdf,
        &mut offsets,
        1,
        b"<< /Type /Catalog /Pages 2 0 R >>",
    );
    let kids = (0..streams.len())
        .map(|i| format!("{} 0 R", 3 + 2 * i))
        .collect::<Vec<_>>()
        .join(" ");
    write_obj(
        &mut pdf,
        &mut offsets,
        2,
        format!(
            "<< /Type /Pages /Kids [{kids}] /Count {} /MediaBox [0 0 612 792] /Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >> >> >> >>",
            streams.len()
        )
        .as_bytes(),
    );
    for (i, (stream, flate)) in streams.iter().enumerate() {
        let page_id = (3 + 2 * i) as u32;
        let stream_id = (4 + 2 * i) as u32;
        write_obj(
            &mut pdf,
            &mut offsets,
            page_id,
            format!("<< /Type /Page /Parent 2 0 R /Contents {stream_id} 0 R >>").as_bytes(),
        );
        let filter = if *flate { " /Filter /FlateDecode" } else { "" };
        let mut stream_body =
            format!("<< /Length {}{filter} >>\nstream\n", stream.len()).into_bytes();
        stream_body.extend_from_slice(stream);
        stream_body.extend_from_slice(b"\nendstream");
        write_obj(&mut pdf, &mut offsets, stream_id, &stream_body);
    }

    let max_id = offsets.iter().map(|(id, _)| *id).max().unwrap_or(0);
    let xref_pos = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", max_id + 1).as_bytes());
    for id in 1..=max_id {
        let off = offsets
            .iter()
            .find(|(oid, _)| *oid == id)
            .map(|(_, off)| *off)
            .unwrap_or(0);
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n",
            max_id + 1
        )
        .as_bytes(),
    );
    pdf
}

/// Builds a PDF with a valid first page and a second page whose content stream
/// declares `/Filter /FlateDecode` over a zlib header followed by an invalid
/// deflate block, so page 2 genuinely fails stream decoding while page 1
/// succeeds.
fn simple_pdf_with_corrupt_flate_page2(good_page: &[u8]) -> Vec<u8> {
    let corrupt_flate: &[u8] = b"\x78\x9c\xff\xff\x00\x01\x02\x03";
    build_pdf_with_page_streams(&[(good_page, false), (corrupt_flate, true)])
}

fn media_manifest_json(
    timebase_num: u32,
    expected_frames: u64,
    digests: &[&str],
    verified: bool,
    audio_required: bool,
    audio_digests: &[&str],
    pretty: bool,
) -> String {
    let frames: Vec<serde_json::Value> = digests
        .iter()
        .enumerate()
        .map(|(i, digest)| {
            serde_json::json!({
                "index": i as u64,
                "pts": (i as i64) * 3000,
                "duration": 3000,
                "digest_hex": digest,
                "verified_bytes": verified,
            })
        })
        .collect();
    let chunks: Vec<serde_json::Value> = audio_digests
        .iter()
        .enumerate()
        .map(|(i, digest)| {
            serde_json::json!({
                "index": i as u64,
                "pts": (i as i64) * 2000,
                "digest_hex": digest,
                "verified_bytes": verified,
            })
        })
        .collect();
    let value = if pretty {
        serde_json::json!({
            "audio_track_required": audio_required,
            "audio_chunks": chunks,
            "video_frames": frames,
            "expected_frame_count": expected_frames,
            "timebase_den": 90000,
            "timebase_num": timebase_num,
        })
    } else {
        serde_json::json!({
            "timebase_num": timebase_num,
            "timebase_den": 90000,
            "expected_frame_count": expected_frames,
            "video_frames": frames,
            "audio_chunks": chunks,
            "audio_track_required": audio_required,
        })
    };
    if pretty {
        serde_json::to_string_pretty(&value).expect("serialize pretty media manifest")
    } else {
        serde_json::to_string(&value).expect("serialize compact media manifest")
    }
}

// ---------------------------------------------------------------------------
// Shared SDK request & assertion helpers
// ---------------------------------------------------------------------------

fn inline_bytes_request(
    id: &str,
    format: Option<&str>,
    mode: CompareMode,
    scope: &str,
    left: &[u8],
    right: &[u8],
) -> SdkRequest {
    SdkRequest {
        format: format.map(str::to_string),
        request: CompareRequest::new(
            id,
            scope,
            mode,
            SourceInput::new(format!("left/{scope}")),
            SourceInput::new(format!("right/{scope}")),
        ),
        input: CompareInput::Inline {
            left: ByteInput::bytes(left),
            right: ByteInput::bytes(right),
        },
    }
}

fn inline_utf8_request(
    id: &str,
    format: Option<&str>,
    mode: CompareMode,
    scope: &str,
    left: &str,
    right: &str,
) -> SdkRequest {
    SdkRequest {
        format: format.map(str::to_string),
        request: CompareRequest::new(
            id,
            scope,
            mode,
            SourceInput::new(format!("left/{scope}")),
            SourceInput::new(format!("right/{scope}")),
        ),
        input: CompareInput::Inline {
            left: ByteInput::utf8(left),
            right: ByteInput::utf8(right),
        },
    }
}

fn pair_result(response: &CompareResponse) -> &CompareResult {
    match &response.outcome {
        CompareOutcome::Pair { result } => result,
        other => panic!("expected Pair outcome, got {other:?}"),
    }
}

fn format_capability<'a>(caps: &'a diff_sdk::Capabilities, id: &str) -> &'a FormatCapability {
    caps.formats
        .iter()
        .find(|f| f.id == id)
        .unwrap_or_else(|| panic!("capabilities must advertise format `{id}`"))
}

fn adapter_capability<'a>(caps: &'a diff_sdk::Capabilities, id: &str) -> &'a AdapterCapability {
    caps.adapters
        .iter()
        .find(|a| a.id == id)
        .unwrap_or_else(|| panic!("capabilities must advertise adapter `{id}`"))
}

fn assert_format_advertised(format_id: &str, adapter_id: &str) {
    let caps = capabilities();
    let format = format_capability(&caps, format_id);
    assert!(format.available, "format `{format_id}` must be available");
    assert_eq!(format.unavailable_reason, None);
    assert!(
        format.adapters.iter().any(|a| a == adapter_id),
        "format `{format_id}` must advertise `{adapter_id}`, got {:?}",
        format.adapters
    );
    let adapter = adapter_capability(&caps, adapter_id);
    assert!(
        adapter.available,
        "adapter `{adapter_id}` must be available"
    );
}

fn assert_unknown_format_refused(format_name: &str) {
    let req = inline_utf8_request(
        "unknown-fmt",
        Some(format_name),
        CompareMode::Semantic,
        "unknown.txt",
        "alpha",
        "beta",
    );
    let response = compare(&req);
    assert_eq!(response.status, ResponseStatus::Failed);
    assert_eq!(response.format.as_deref(), Some(format_name));
    match &response.outcome {
        CompareOutcome::Error { error } => {
            assert_eq!(error.code, SdkErrorCode::UnsupportedFormat);
            assert_eq!(error.format.as_deref(), Some(format_name));
        }
        other => panic!("expected UnsupportedFormat error, got {other:?}"),
    }
}

fn assert_completed_semantic_verdict(
    response: &CompareResponse,
    expected_format: &str,
    expected_adapter: &str,
    expected_bytes: BytesVerdict,
    expected_semantic: SemanticVerdict,
) {
    assert_eq!(response.status, ResponseStatus::Completed);
    assert_eq!(response.format.as_deref(), Some(expected_format));
    assert!(response.read_only);
    assert!(!response.applicable);
    let result = pair_result(response);
    assert_eq!(result.validate(), Ok(()));
    assert_eq!(result.state, RunState::Completed);
    assert_eq!(result.adapter_version.as_deref(), Some(expected_adapter));
    assert!(result.semantic_adapter_invoked);
    assert_eq!(result.bytes.verdict, expected_bytes);
    assert_eq!(result.bytes.basis, Basis::Bytewise);
    assert_eq!(result.semantic.verdict, expected_semantic);
    assert_eq!(result.semantic.basis, Basis::Structured);
    assert_eq!(result.semantic.coverage, CoverageState::Complete);
    assert_eq!(result.coverage.state, CoverageState::Complete);
    assert_eq!(result.fallback_reason, None);
    assert!(result.errors.is_empty());
}

fn assert_failure_never_equal(
    response: &CompareResponse,
    expected_format: &str,
    expected_adapter: &str,
    require_decode_error: bool,
    context: &str,
) {
    assert_ne!(
        response.status,
        ResponseStatus::Completed,
        "{context}: failed/incomplete input must not report Completed"
    );
    assert_eq!(
        response.format.as_deref(),
        Some(expected_format),
        "{context}"
    );
    let result = pair_result(response);
    assert_eq!(result.validate(), Ok(()), "{context}");
    assert_eq!(
        result.adapter_version.as_deref(),
        Some(expected_adapter),
        "{context}"
    );
    assert!(result.semantic_adapter_invoked, "{context}");
    assert_eq!(
        result.semantic.verdict,
        SemanticVerdict::Unknown,
        "{context}: must never conclude equivalence or difference on failed input"
    );
    assert_ne!(
        result.semantic.verdict,
        SemanticVerdict::Equivalent,
        "{context}"
    );
    assert_ne!(
        result.coverage.state,
        CoverageState::Complete,
        "{context}: coverage must remain incomplete"
    );
    assert_ne!(
        result.semantic.coverage,
        CoverageState::Complete,
        "{context}: semantic coverage must remain incomplete"
    );
    if require_decode_error {
        assert_eq!(result.state, RunState::Failed, "{context}");
        assert_eq!(response.status, ResponseStatus::Failed, "{context}");
        let decode_errors: Vec<&CompareError> = result
            .errors
            .iter()
            .filter(|e| e.code == ErrorCode::DecodeError)
            .collect();
        assert!(
            !decode_errors.is_empty(),
            "{context}: expected DecodeError, got {:?}",
            result.errors
        );
        assert!(result.changes.is_empty(), "{context}");
    } else {
        assert!(
            !result.errors.is_empty() || result.coverage.state == CoverageState::Partial,
            "{context}: expected error or Partial coverage"
        );
    }
}

fn assert_wire_roundtrip_and_jsonl_events(response: &CompareResponse) {
    let text = serde_json::to_string(response).expect("serialize CompareResponse");
    let roundtrip: CompareResponse = serde_json::from_str(&text).expect("parse CompareResponse");
    assert_eq!(&roundtrip, response);

    let events = diff_sdk::wire::events_for_response(response);
    assert_eq!(events.len(), 3);
    assert!(matches!(events[1], WireEvent::Item { .. }));
    let lines: Vec<String> = events
        .iter()
        .map(|ev| serde_json::to_string(ev).expect("serialize WireEvent"))
        .collect();
    let rebuilt = diff_sdk::wire::reassemble_jsonl(&lines.join("\n")).expect("reassemble jsonl");
    assert_eq!(rebuilt.as_slice(), std::slice::from_ref(response));
}

// ---------------------------------------------------------------------------
// Temp directory helpers for `directory` tests
// ---------------------------------------------------------------------------

#[cfg(feature = "directory")]
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "directory")]
struct TempDir {
    path: PathBuf,
}

#[cfg(feature = "directory")]
impl TempDir {
    fn new(label: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = NEXT_TEMP.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "diff-sdk-dsm-{label}-{}-{nonce}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(feature = "directory")]
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[cfg(feature = "directory")]
fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent dir");
    }
    std::fs::write(path, bytes).expect("write fixture file");
}

#[cfg(all(feature = "directory", windows))]
fn set_directory_mtime(path: &Path, seconds: u64) -> std::io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    let file = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    file.set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
}

#[cfg(all(feature = "directory", not(windows)))]
fn set_directory_mtime(path: &Path, seconds: u64) -> std::io::Result<()> {
    std::fs::File::open(path)?.set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
}

#[cfg(feature = "directory")]
fn stabilize_directory_mtimes(root: &Path) {
    fn walk(dir: &Path) {
        if let Ok(items) = std::fs::read_dir(dir) {
            for item in items.flatten() {
                let Ok(ft) = item.file_type() else {
                    continue;
                };
                if ft.is_dir() && !ft.is_symlink() {
                    let child = item.path();
                    walk(&child);
                    let _ = set_directory_mtime(&child, 1_700_000_000);
                }
            }
        }
    }
    walk(root);
    let _ = set_directory_mtime(root, 1_700_000_000);
}

#[cfg(feature = "directory")]
fn directory_request(id: &str, left: &Path, right: &Path, limits: Limits) -> SdkRequest {
    SdkRequest {
        format: None,
        request: CompareRequest::new(
            id,
            "dir",
            CompareMode::Semantic,
            SourceInput::new("left/dir"),
            SourceInput::new("right/dir"),
        )
        .with_limits(limits),
        input: CompareInput::LocalDirectory {
            left_root: left.to_string_lossy().into_owned(),
            right_root: right.to_string_lossy().into_owned(),
            semantic_threshold_bytes: None,
            quick_skip_on_metadata_match: None,
        },
    }
}

#[cfg(feature = "directory")]
fn dir_report(response: &CompareResponse) -> &diff_sdk::scan::DirectoryReport {
    match &response.outcome {
        CompareOutcome::Directory { report } => report,
        other => panic!("expected Directory outcome, got {other:?}"),
    }
}

#[cfg(feature = "directory")]
fn dir_entry<'a>(
    report: &'a diff_sdk::scan::DirectoryReport,
    rel: &str,
) -> &'a diff_sdk::scan::PairReport {
    report
        .entries
        .iter()
        .find(|pair| pair.rel == rel)
        .unwrap_or_else(|| panic!("missing directory entry `{rel}`"))
}

#[cfg(feature = "directory")]
fn dir_compared<'a>(report: &'a diff_sdk::scan::DirectoryReport, rel: &str) -> &'a CompareResult {
    match &dir_entry(report, rel).outcome {
        diff_sdk::scan::PairOutcome::Compared { result, .. } => result,
        other => panic!("expected Compared for `{rel}`, got {other:?}"),
    }
}

#[cfg(feature = "directory")]
fn assert_dir_matches_single(dir_result: &CompareResult, single: &CompareResult, rel: &str) {
    assert_eq!(dir_result.validate(), Ok(()), "{rel}");
    assert_eq!(dir_result.state, RunState::Completed, "{rel}");
    assert_eq!(
        dir_result.left.size_bytes, single.left.size_bytes,
        "{rel} left size"
    );
    assert_eq!(
        dir_result.right.size_bytes, single.right.size_bytes,
        "{rel} right size"
    );
    assert_eq!(dir_result.bytes, single.bytes, "{rel} bytes layer");
    assert_eq!(dir_result.semantic, single.semantic, "{rel} semantic layer");
    assert_eq!(
        dir_result.adapter_version, single.adapter_version,
        "{rel} adapter"
    );
    assert_eq!(dir_result.coverage, single.coverage, "{rel} coverage");
    assert_eq!(dir_result.changes, single.changes, "{rel} changes");
    assert_eq!(
        dir_result.total_changes, single.total_changes,
        "{rel} total"
    );
}

#[cfg(feature = "directory")]
fn assert_budgeted_directory_never_equivalent(left: &Path, right: &Path, expected_rels: &[&str]) {
    let tight = Limits {
        read_bytes: 1,
        ..Limits::default()
    };
    let budgeted = compare(&directory_request("dir-budget", left, right, tight));
    assert_eq!(budgeted.status, ResponseStatus::Partial);
    let report = dir_report(&budgeted);
    assert_eq!(report.state, diff_sdk::scan::DirectoryState::Partial);
    assert!(report.results_valid);
    assert_eq!(report.adapter_calls.total, 0);
    for rel in expected_rels {
        let result = dir_compared(report, rel);
        assert_eq!(result.state, RunState::Failed, "{rel}");
        assert_eq!(result.bytes.verdict, BytesVerdict::Unknown, "{rel}");
        assert_eq!(result.semantic.verdict, SemanticVerdict::Unknown, "{rel}");
        assert_ne!(
            result.semantic.verdict,
            SemanticVerdict::Equivalent,
            "{rel}"
        );
        assert_eq!(
            result.coverage.reason,
            Some(GapReason::LimitExceeded),
            "{rel}"
        );
        assert!(
            result.errors.iter().any(
                |e| e.code == ErrorCode::LimitExceeded && e.limit == Some(LimitKind::ReadBytes)
            ),
            "{rel}: {:?}",
            result.errors
        );
    }
}

#[cfg(not(feature = "directory"))]
fn assert_directory_disabled_fallback(
    single_request: SdkRequest,
    expected_format: &str,
    adapter: &str,
) {
    let caps = capabilities();
    assert!(!caps.features.directory_inputs);
    let dir_fmt = format_capability(&caps, "local_directory");
    assert!(!dir_fmt.available);
    assert!(dir_fmt.unavailable_reason.is_some());

    let dir_req = SdkRequest {
        format: None,
        request: CompareRequest::new(
            "dir-disabled",
            "dir",
            CompareMode::Semantic,
            SourceInput::new("left/dir"),
            SourceInput::new("right/dir"),
        ),
        input: CompareInput::LocalDirectory {
            left_root: "C:/diff-sdk-nonexistent-left".to_string(),
            right_root: "C:/diff-sdk-nonexistent-right".to_string(),
            semantic_threshold_bytes: None,
            quick_skip_on_metadata_match: None,
        },
    };
    let dir_resp = compare(&dir_req);
    assert_eq!(dir_resp.status, ResponseStatus::Failed);
    match &dir_resp.outcome {
        CompareOutcome::Error { error } => {
            assert_eq!(error.code, SdkErrorCode::UnsupportedFormat);
            assert_eq!(error.format.as_deref(), Some("local_directory"));
        }
        other => panic!("expected UnsupportedFormat error, got {other:?}"),
    }

    let single = compare(&single_request);
    assert_eq!(single.status, ResponseStatus::Completed);
    assert_eq!(single.format.as_deref(), Some(expected_format));
    let result = pair_result(&single);
    assert_eq!(result.adapter_version.as_deref(), Some(adapter));
    assert_eq!(result.semantic.basis, Basis::Structured);
}

// ===========================================================================
// Document + Archive tests (4 roles: consumer, failure, sdk, directory)
// ===========================================================================

#[test]
fn document_archive_consumer_matches_capabilities_and_dispatches() {
    assert_format_advertised("document", "document-extract/1");
    assert_format_advertised("archive", "archive-container/1");
    assert_unknown_format_refused("yaml");

    // Valid DOCX pair with identical parts but stored vs deflated compression.
    let docx_stored = docx_bytes("Hello World", "DocHeader", false);
    let docx_deflated = docx_bytes("Hello World", "DocHeader", true);
    let docx_eq_resp = compare(&inline_bytes_request(
        "doc-docx-eq",
        Some("document"),
        CompareMode::Semantic,
        "report.docx",
        &docx_stored,
        &docx_deflated,
    ));
    assert_completed_semantic_verdict(
        &docx_eq_resp,
        "document",
        "document-extract/1",
        BytesVerdict::Different,
        SemanticVerdict::Equivalent,
    );

    // Valid DOCX pair with changed visible text.
    let docx_changed = docx_bytes("Updated World", "DocHeader", false);
    let docx_diff_resp = compare(&inline_bytes_request(
        "doc-docx-diff",
        Some("document"),
        CompareMode::Semantic,
        "report.docx",
        &docx_stored,
        &docx_changed,
    ));
    assert_completed_semantic_verdict(
        &docx_diff_resp,
        "document",
        "document-extract/1",
        BytesVerdict::Different,
        SemanticVerdict::Different,
    );
    let docx_diff_res = pair_result(&docx_diff_resp);
    assert!(!docx_diff_res.changes.is_empty());

    // Valid PDF pair.
    let pdf_left = simple_pdf(&[b"BT (Alpha) Tj ET", b"BT (Beta) Tj ET"]);
    let pdf_right = simple_pdf(&[b"BT (Alpha) Tj ET", b"BT (Gamma) Tj ET"]);
    let pdf_resp = compare(&inline_bytes_request(
        "doc-pdf-diff",
        Some("document"),
        CompareMode::Semantic,
        "spec.pdf",
        &pdf_left,
        &pdf_right,
    ));
    assert_completed_semantic_verdict(
        &pdf_resp,
        "document",
        "document-extract/1",
        BytesVerdict::Different,
        SemanticVerdict::Different,
    );
    assert!(!pair_result(&pdf_resp).changes.is_empty());

    // Valid archive pair: stored vs deflated identical members -> Equivalent.
    let zip_stored = build_zip(&[
        ("a.txt", b"payload alpha", false),
        ("b.txt", b"payload beta", false),
    ]);
    let zip_deflated = build_zip(&[
        ("a.txt", b"payload alpha", true),
        ("b.txt", b"payload beta", true),
    ]);
    let zip_eq_resp = compare(&inline_bytes_request(
        "arch-zip-eq",
        Some("archive"),
        CompareMode::Semantic,
        "bundle.zip",
        &zip_stored,
        &zip_deflated,
    ));
    assert_completed_semantic_verdict(
        &zip_eq_resp,
        "archive",
        "archive-container/1",
        BytesVerdict::Different,
        SemanticVerdict::Equivalent,
    );

    // Valid archive pair with modified member.
    let zip_modified = build_zip(&[
        ("a.txt", b"payload omega", false),
        ("b.txt", b"payload beta", false),
    ]);
    let zip_diff_resp = compare(&inline_bytes_request(
        "arch-zip-diff",
        Some("archive"),
        CompareMode::Semantic,
        "bundle.zip",
        &zip_stored,
        &zip_modified,
    ));
    assert_completed_semantic_verdict(
        &zip_diff_resp,
        "archive",
        "archive-container/1",
        BytesVerdict::Different,
        SemanticVerdict::Different,
    );
    assert!(!pair_result(&zip_diff_resp).changes.is_empty());

    // Exact mode never claims a semantic verdict.
    for (fmt, scope, left, right) in [
        (
            "document",
            "exact.docx",
            docx_stored.as_slice(),
            docx_changed.as_slice(),
        ),
        (
            "archive",
            "exact.zip",
            zip_stored.as_slice(),
            zip_modified.as_slice(),
        ),
    ] {
        let exact = compare(&inline_bytes_request(
            &format!("exact-{fmt}"),
            Some(fmt),
            CompareMode::Exact,
            scope,
            left,
            right,
        ));
        assert_eq!(exact.status, ResponseStatus::Completed);
        let res = pair_result(&exact);
        assert_eq!(res.bytes.verdict, BytesVerdict::Different);
        assert_eq!(res.semantic.verdict, SemanticVerdict::Unknown);
        assert_eq!(res.semantic.basis, Basis::None);
    }
}

#[test]
fn document_archive_failure_rejects_corrupt_inputs_never_equal() {
    let valid_docx = docx_bytes("Clean Text", "Clean Header", false);
    let valid_zip = build_zip(&[("a.txt", b"clean", false)]);
    let corrupt_bytes = b"not-a-valid-zip-or-pdf-container";

    for allow_byte_fallback in [true, false] {
        let policy = if allow_byte_fallback {
            "byte-fallback-on"
        } else {
            "byte-fallback-off"
        };

        // Broken DOCX bytes.
        let mut bad_doc = inline_bytes_request(
            "bad-docx",
            Some("document"),
            CompareMode::Semantic,
            "broken.docx",
            corrupt_bytes,
            &valid_docx,
        );
        bad_doc.request.fallbacks = Fallbacks {
            allow_byte_fallback_on_decode_error: allow_byte_fallback,
        };
        let resp = compare(&bad_doc);
        assert_failure_never_equal(
            &resp,
            "document",
            "document-extract/1",
            true,
            &format!("bad-docx {policy}"),
        );

        // Broken archive bytes and corrupt deflate stream inside ZIP.
        let mut bad_arch = inline_bytes_request(
            "bad-archive",
            Some("archive"),
            CompareMode::Semantic,
            "broken.zip",
            corrupt_bytes,
            &valid_zip,
        );
        bad_arch.request.fallbacks = Fallbacks {
            allow_byte_fallback_on_decode_error: allow_byte_fallback,
        };
        let arch_resp = compare(&bad_arch);
        assert_failure_never_equal(
            &arch_resp,
            "archive",
            "archive-container/1",
            true,
            &format!("bad-archive {policy}"),
        );

        let corrupt_member_zip = build_corrupt_deflate_zip("corrupt.txt");
        let mut bad_member = inline_bytes_request(
            "bad-zip-member",
            Some("archive"),
            CompareMode::Semantic,
            "corrupt.zip",
            &corrupt_member_zip,
            &valid_zip,
        );
        bad_member.request.fallbacks = Fallbacks {
            allow_byte_fallback_on_decode_error: allow_byte_fallback,
        };
        let member_resp = compare(&bad_member);
        assert_failure_never_equal(
            &member_resp,
            "archive",
            "archive-container/1",
            false,
            &format!("bad-zip-member {policy}"),
        );
    }

    // PDF with undecodable page 2 stream: page 1 matches, page 2 is corrupt.
    let good_page = b"BT (Page One) Tj ET";
    let bad_pdf = simple_pdf_with_corrupt_flate_page2(good_page);
    let ok_pdf = simple_pdf(&[good_page, good_page]);
    let pdf_resp = compare(&inline_bytes_request(
        "corrupt-pdf-page2",
        Some("document"),
        CompareMode::Semantic,
        "broken.pdf",
        &bad_pdf,
        &ok_pdf,
    ));
    assert_failure_never_equal(
        &pdf_resp,
        "document",
        "document-extract/1",
        false,
        "corrupt-pdf-page2",
    );

    // Wire compare_json also preserves the decode failure without upgrading to Equivalent.
    let envelope = serde_json::to_string(&inline_bytes_request(
        "bad-docx-wire",
        Some("document"),
        CompareMode::Semantic,
        "broken.docx",
        corrupt_bytes,
        &valid_docx,
    ))
    .expect("serialize request");
    let decoded = diff_sdk::wire::compare_json(&envelope);
    assert!(decoded.framing_ok);
    assert_failure_never_equal(
        &decoded.value,
        "document",
        "document-extract/1",
        true,
        "wire-bad-docx",
    );
}

#[test]
fn document_archive_sdk_preserves_byte_verdict_and_coverage() {
    // Byte-layer vs semantic-layer independence for document (DOCX with extra
    // non-extracted metadata member so both visible text and extracted OOXML
    // part hashes are identical, while container raw bytes differ).
    let base_doc = build_zip(&[
        (
            "word/document.xml",
            b"<w:document><w:body><w:p><w:r><w:t>Invariant</w:t></w:r></w:p></w:body></w:document>",
            false,
        ),
        ("word/styles.xml", b"<w:styles/>", false),
    ]);
    let rewrapped_doc = build_zip(&[
        (
            "word/document.xml",
            b"<w:document><w:body><w:p><w:r><w:t>Invariant</w:t></w:r></w:p></w:body></w:document>",
            true,
        ),
        ("word/styles.xml", b"<w:styles/>", true),
    ]);
    let doc_resp = compare(&inline_bytes_request(
        "sdk-doc-layers",
        Some("document"),
        CompareMode::Semantic,
        "layers.docx",
        &base_doc,
        &rewrapped_doc,
    ));
    assert_completed_semantic_verdict(
        &doc_resp,
        "document",
        "document-extract/1",
        BytesVerdict::Different,
        SemanticVerdict::Equivalent,
    );
    assert_wire_roundtrip_and_jsonl_events(&doc_resp);

    // Byte-layer vs semantic-layer independence for archive (stored vs deflated).
    let stored_zip = build_zip(&[("item.txt", b"deterministic content", false)]);
    let deflated_zip = build_zip(&[("item.txt", b"deterministic content", true)]);
    let arch_resp = compare(&inline_bytes_request(
        "sdk-arch-layers",
        Some("archive"),
        CompareMode::Semantic,
        "layers.zip",
        &stored_zip,
        &deflated_zip,
    ));
    assert_completed_semantic_verdict(
        &arch_resp,
        "archive",
        "archive-container/1",
        BytesVerdict::Different,
        SemanticVerdict::Equivalent,
    );
    assert_wire_roundtrip_and_jsonl_events(&arch_resp);
}

#[test]
fn document_archive_directory_agrees_with_single_file_results() {
    #[cfg(feature = "directory")]
    {
        let dir = TempDir::new("doc-arch");
        let left = dir.path().join("left");
        let right = dir.path().join("right");

        let docx_l = docx_bytes("Left Body", "Header", false);
        let docx_r = docx_bytes("Right Body", "Header", false);
        let pdf_l = simple_pdf(&[b"BT (Page1) Tj ET"]);
        let pdf_r = simple_pdf(&[b"BT (Page1 Updated) Tj ET"]);
        let zip_l = build_zip(&[("entry.txt", b"left payload", false)]);
        let zip_r = build_zip(&[("entry.txt", b"right payload", true)]);

        write_file(&left.join("doc.docx"), &docx_l);
        write_file(&right.join("doc.docx"), &docx_r);
        write_file(&left.join("paper.pdf"), &pdf_l);
        write_file(&right.join("paper.pdf"), &pdf_r);
        write_file(&left.join("bundle.zip"), &zip_l);
        write_file(&right.join("bundle.zip"), &zip_r);
        write_file(&left.join("left-only.txt"), b"left only\n");
        stabilize_directory_mtimes(&left);
        stabilize_directory_mtimes(&right);

        let dir_resp = compare(&directory_request(
            "dir-doc-arch",
            &left,
            &right,
            Limits::default(),
        ));
        assert_eq!(dir_resp.schema_version, SCHEMA_VERSION);
        assert_eq!(dir_resp.status, ResponseStatus::Completed);
        assert_eq!(dir_resp.format.as_deref(), Some("local_directory"));
        let report = dir_report(&dir_resp);
        assert_eq!(report.state, diff_sdk::scan::DirectoryState::Complete);
        assert!(report.results_valid);

        let single_docx = compare(&inline_bytes_request(
            "single-docx",
            Some("document"),
            CompareMode::Semantic,
            "doc.docx",
            &docx_l,
            &docx_r,
        ));
        let single_pdf = compare(&inline_bytes_request(
            "single-pdf",
            Some("document"),
            CompareMode::Semantic,
            "paper.pdf",
            &pdf_l,
            &pdf_r,
        ));
        let single_zip = compare(&inline_bytes_request(
            "single-zip",
            Some("archive"),
            CompareMode::Semantic,
            "bundle.zip",
            &zip_l,
            &zip_r,
        ));

        assert_dir_matches_single(
            dir_compared(report, "doc.docx"),
            pair_result(&single_docx),
            "doc.docx",
        );
        assert_dir_matches_single(
            dir_compared(report, "paper.pdf"),
            pair_result(&single_pdf),
            "paper.pdf",
        );
        assert_dir_matches_single(
            dir_compared(report, "bundle.zip"),
            pair_result(&single_zip),
            "bundle.zip",
        );

        assert!(matches!(
            dir_entry(report, "left-only.txt").outcome,
            diff_sdk::scan::PairOutcome::LeftOnly { is_dir: false }
        ));

        assert_budgeted_directory_never_equivalent(
            &left,
            &right,
            &["doc.docx", "paper.pdf", "bundle.zip"],
        );
    }
    #[cfg(not(feature = "directory"))]
    {
        let docx_l = docx_bytes("Left Body", "Header", false);
        let docx_r = docx_bytes("Right Body", "Header", false);
        assert_directory_disabled_fallback(
            inline_bytes_request(
                "single-docx",
                Some("document"),
                CompareMode::Semantic,
                "doc.docx",
                &docx_l,
                &docx_r,
            ),
            "document",
            "document-extract/1",
        );
    }
}

// ===========================================================================
// Syntax tests (4 roles: consumer, failure, sdk, directory)
// ===========================================================================

const SYNTAX_LEFT: &str =
    "fn alpha(x: i32) -> i32 {\n    let v = 1;\n    let s = \"// left\";\n    v + x\n}\n";
const SYNTAX_REFORMATTED: &str =
    "fn   alpha( x: i32 )  ->  i32 { /* note */ let v = 1; let s = \"// left\"; v + x }\n";
const SYNTAX_CHANGED: &str =
    "fn beta(x: i32) -> i32 {\n    let v = 2;\n    let s = \"// right\";\n    v + x\n}\n";

#[test]
fn syntax_consumer_matches_capabilities_and_dispatches() {
    assert_format_advertised("syntax", "code-syntax/1");
    assert_unknown_format_refused("toml");

    // Formatting and comment-only changes are syntax-equivalent.
    let eq_resp = compare(&inline_utf8_request(
        "syntax-eq",
        Some("syntax"),
        CompareMode::Semantic,
        "lib.syntax.rs",
        SYNTAX_LEFT,
        SYNTAX_REFORMATTED,
    ));
    assert_completed_semantic_verdict(
        &eq_resp,
        "syntax",
        "code-syntax/1",
        BytesVerdict::Different,
        SemanticVerdict::Equivalent,
    );

    // Real rename/expression/string changes are detected with typed evidence.
    let diff_resp = compare(&inline_utf8_request(
        "syntax-diff",
        Some("syntax"),
        CompareMode::Semantic,
        "lib.syntax.rs",
        SYNTAX_LEFT,
        SYNTAX_CHANGED,
    ));
    assert_completed_semantic_verdict(
        &diff_resp,
        "syntax",
        "code-syntax/1",
        BytesVerdict::Different,
        SemanticVerdict::Different,
    );
    let diff_res = pair_result(&diff_resp);
    assert!(!diff_res.changes.is_empty());
    assert!(diff_res.total_changes.is_some_and(|n| n >= 1));

    // Exact mode preserves byte verdict and emits no semantic verdict.
    let exact = compare(&inline_utf8_request(
        "syntax-exact",
        Some("syntax"),
        CompareMode::Exact,
        "lib.syntax.rs",
        SYNTAX_LEFT,
        SYNTAX_REFORMATTED,
    ));
    assert_eq!(exact.status, ResponseStatus::Completed);
    let exact_res = pair_result(&exact);
    assert_eq!(exact_res.bytes.verdict, BytesVerdict::Different);
    assert_eq!(exact_res.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(exact_res.semantic.basis, Basis::None);
}

#[test]
fn syntax_failure_rejects_unbalanced_or_unterminated_never_equal() {
    let cases = [
        ("unbalanced-brace", "fn broken() { let x = 1;"),
        ("mismatched-paren", "fn broken() { let x = (1 + 2]; }"),
        ("unterminated-str", "fn broken() { let s = \"oops; }"),
        ("unterminated-block", "/* open forever\nfn broken() {}"),
    ];
    for (label, bad_src) in cases {
        for allow_byte_fallback in [true, false] {
            let mut req = inline_utf8_request(
                &format!("syntax-{label}"),
                Some("syntax"),
                CompareMode::Semantic,
                "bad.syntax.rs",
                bad_src,
                "fn ok() {}",
            );
            req.request.fallbacks = Fallbacks {
                allow_byte_fallback_on_decode_error: allow_byte_fallback,
            };
            let resp = compare(&req);
            assert_failure_never_equal(
                &resp,
                "syntax",
                "code-syntax/1",
                true,
                &format!("{label} fallback={allow_byte_fallback}"),
            );
        }
    }

    let envelope = serde_json::to_string(&inline_utf8_request(
        "syntax-bad-wire",
        Some("syntax"),
        CompareMode::Semantic,
        "bad.syntax.rs",
        "fn broken() { ( }",
        "fn ok() {}",
    ))
    .expect("serialize request");
    let decoded = diff_sdk::wire::compare_json(&envelope);
    assert!(decoded.framing_ok);
    assert_failure_never_equal(
        &decoded.value,
        "syntax",
        "code-syntax/1",
        true,
        "wire-bad-syntax",
    );
}

#[test]
fn syntax_sdk_preserves_byte_verdict_and_non_executable_patch() {
    // Reformatting/comment change: raw bytes differ, syntax is equivalent.
    let eq_resp = compare(&inline_utf8_request(
        "sdk-syntax-layers",
        Some("syntax"),
        CompareMode::Semantic,
        "layers.syntax.rs",
        SYNTAX_LEFT,
        SYNTAX_REFORMATTED,
    ));
    assert_completed_semantic_verdict(
        &eq_resp,
        "syntax",
        "code-syntax/1",
        BytesVerdict::Different,
        SemanticVerdict::Equivalent,
    );
    assert_wire_roundtrip_and_jsonl_events(&eq_resp);

    // Differing tokens keep bounded, 1-based source spans.
    let diff_resp = compare(&inline_utf8_request(
        "sdk-syntax-spans",
        Some("syntax"),
        CompareMode::Semantic,
        "spans.syntax.rs",
        SYNTAX_LEFT,
        SYNTAX_CHANGED,
    ));
    assert_completed_semantic_verdict(
        &diff_resp,
        "syntax",
        "code-syntax/1",
        BytesVerdict::Different,
        SemanticVerdict::Different,
    );
    let result = pair_result(&diff_resp);
    assert!(!result.changes.is_empty());
    for change in &result.changes {
        if let Some(loc) = &change.left {
            let (s, e) = (loc.span.start as usize, loc.span.end as usize);
            assert!(s <= e && e <= SYNTAX_LEFT.len());
            assert!(loc.line.is_none_or(|l| l >= 1));
        }
        if let Some(loc) = &change.right {
            let (s, e) = (loc.span.start as usize, loc.span.end as usize);
            assert!(s <= e && e <= SYNTAX_CHANGED.len());
            assert!(loc.line.is_none_or(|l| l >= 1));
        }
    }
    assert_wire_roundtrip_and_jsonl_events(&diff_resp);
}

#[test]
fn syntax_directory_agrees_with_single_file_results() {
    #[cfg(feature = "directory")]
    {
        let dir = TempDir::new("syntax");
        let left = dir.path().join("left");
        let right = dir.path().join("right");

        write_file(&left.join("mod.syntax.rs"), SYNTAX_LEFT.as_bytes());
        write_file(&right.join("mod.syntax.rs"), SYNTAX_CHANGED.as_bytes());
        write_file(&left.join("left-only.txt"), b"left only\n");
        stabilize_directory_mtimes(&left);
        stabilize_directory_mtimes(&right);

        let dir_resp = compare(&directory_request(
            "dir-syntax",
            &left,
            &right,
            Limits::default(),
        ));
        assert_eq!(dir_resp.status, ResponseStatus::Completed);
        let report = dir_report(&dir_resp);
        assert_eq!(report.state, diff_sdk::scan::DirectoryState::Complete);
        assert!(report.results_valid);

        let single = compare(&inline_utf8_request(
            "single-syntax",
            Some("syntax"),
            CompareMode::Semantic,
            "mod.syntax.rs",
            SYNTAX_LEFT,
            SYNTAX_CHANGED,
        ));
        assert_dir_matches_single(
            dir_compared(report, "mod.syntax.rs"),
            pair_result(&single),
            "mod.syntax.rs",
        );
        assert_budgeted_directory_never_equivalent(&left, &right, &["mod.syntax.rs"]);
    }
    #[cfg(not(feature = "directory"))]
    {
        assert_directory_disabled_fallback(
            inline_utf8_request(
                "single-syntax",
                Some("syntax"),
                CompareMode::Semantic,
                "mod.syntax.rs",
                SYNTAX_LEFT,
                SYNTAX_CHANGED,
            ),
            "syntax",
            "code-syntax/1",
        );
    }
}

// ===========================================================================
// Media tests (4 roles: consumer, failure, sdk, directory)
// ===========================================================================

#[test]
fn media_consumer_matches_capabilities_and_dispatches() {
    assert_format_advertised("media", "media-manifest/1");

    // Compact vs pretty/reordered identical verified manifest -> Equivalent.
    let left_eq = media_manifest_json(1, 3, &["d0", "d1", "d2"], true, true, &["a0", "a1"], false);
    let right_eq = media_manifest_json(1, 3, &["d0", "d1", "d2"], true, true, &["a0", "a1"], true);
    let eq_resp = compare(&inline_utf8_request(
        "media-eq",
        Some("media"),
        CompareMode::Semantic,
        "clip.media.json",
        &left_eq,
        &right_eq,
    ));
    assert_completed_semantic_verdict(
        &eq_resp,
        "media",
        "media-manifest/1",
        BytesVerdict::Different,
        SemanticVerdict::Equivalent,
    );

    // Differing verified frame digests -> Different.
    let right_diff = media_manifest_json(
        1,
        3,
        &["d0", "CHANGED", "d2"],
        true,
        true,
        &["a0", "a1"],
        false,
    );
    let diff_resp = compare(&inline_utf8_request(
        "media-diff",
        Some("media"),
        CompareMode::Semantic,
        "clip.media.json",
        &left_eq,
        &right_diff,
    ));
    assert_completed_semantic_verdict(
        &diff_resp,
        "media",
        "media-manifest/1",
        BytesVerdict::Different,
        SemanticVerdict::Different,
    );
    assert!(!pair_result(&diff_resp).changes.is_empty());

    // Exact mode reports byte diff and no semantic verdict.
    let exact = compare(&inline_utf8_request(
        "media-exact",
        Some("media"),
        CompareMode::Exact,
        "clip.media.json",
        &left_eq,
        &right_eq,
    ));
    assert_eq!(exact.status, ResponseStatus::Completed);
    let exact_res = pair_result(&exact);
    assert_eq!(exact_res.bytes.verdict, BytesVerdict::Different);
    assert_eq!(exact_res.semantic.verdict, SemanticVerdict::Unknown);
    assert_eq!(exact_res.semantic.basis, Basis::None);
}

#[test]
fn media_failure_rejects_invalid_manifest_or_timeline_never_equal() {
    let valid = media_manifest_json(1, 2, &["d0", "d1"], true, false, &[], false);

    // 1. Malformed JSON manifest.
    let broken_json = r#"{"timebase_num": 1, "video_frames": ["#;
    for allow_byte_fallback in [true, false] {
        let mut req = inline_utf8_request(
            "media-bad-json",
            Some("media"),
            CompareMode::Semantic,
            "bad.media.json",
            broken_json,
            &valid,
        );
        req.request.fallbacks = Fallbacks {
            allow_byte_fallback_on_decode_error: allow_byte_fallback,
        };
        let resp = compare(&req);
        assert_failure_never_equal(
            &resp,
            "media",
            "media-manifest/1",
            true,
            &format!("media-bad-json fallback={allow_byte_fallback}"),
        );
    }

    // 2. Invalid timebase (timebase_num == 0).
    let zero_tb = media_manifest_json(0, 2, &["d0", "d1"], true, false, &[], false);
    let tb_resp = compare(&inline_utf8_request(
        "media-zero-tb",
        Some("media"),
        CompareMode::Semantic,
        "zero_tb.media.json",
        &zero_tb,
        &valid,
    ));
    assert_failure_never_equal(&tb_resp, "media", "media-manifest/1", false, "zero-tb");

    // 3. Required audio track missing (`audio_track_required: true`, empty chunks).
    let missing_audio = media_manifest_json(1, 2, &["d0", "d1"], true, true, &[], false);
    let audio_resp = compare(&inline_utf8_request(
        "media-missing-audio",
        Some("media"),
        CompareMode::Semantic,
        "audio.media.json",
        &missing_audio,
        &valid,
    ));
    assert_failure_never_equal(
        &audio_resp,
        "media",
        "media-manifest/1",
        false,
        "missing-required-audio",
    );

    // 4. Unverified frame bytes (`verified_bytes: false`) must never claim equality.
    let unverified = media_manifest_json(1, 2, &["d0", "d1"], false, false, &[], false);
    let unverified_resp = compare(&inline_utf8_request(
        "media-unverified",
        Some("media"),
        CompareMode::Semantic,
        "unverified.media.json",
        &valid,
        &unverified,
    ));
    assert_failure_never_equal(
        &unverified_resp,
        "media",
        "media-manifest/1",
        false,
        "unverified-bytes",
    );

    // Wire compare_json preserves failure.
    let envelope = serde_json::to_string(&inline_utf8_request(
        "media-bad-wire",
        Some("media"),
        CompareMode::Semantic,
        "bad.media.json",
        broken_json,
        &valid,
    ))
    .expect("serialize request");
    let decoded = diff_sdk::wire::compare_json(&envelope);
    assert!(decoded.framing_ok);
    assert_failure_never_equal(
        &decoded.value,
        "media",
        "media-manifest/1",
        true,
        "wire-bad-media",
    );
}

#[test]
fn media_sdk_preserves_byte_verdict_and_coverage() {
    let left = media_manifest_json(1, 3, &["d0", "d1", "d2"], true, true, &["a0"], false);
    let right_eq = media_manifest_json(1, 3, &["d0", "d1", "d2"], true, true, &["a0"], true);
    let eq_resp = compare(&inline_utf8_request(
        "sdk-media-layers",
        Some("media"),
        CompareMode::Semantic,
        "layers.media.json",
        &left,
        &right_eq,
    ));
    assert_completed_semantic_verdict(
        &eq_resp,
        "media",
        "media-manifest/1",
        BytesVerdict::Different,
        SemanticVerdict::Equivalent,
    );
    assert_wire_roundtrip_and_jsonl_events(&eq_resp);

    let right_diff = media_manifest_json(1, 3, &["x0", "d1", "x2"], true, true, &["a0"], false);
    let diff_resp = compare(&inline_utf8_request(
        "sdk-media-diff",
        Some("media"),
        CompareMode::Semantic,
        "diff.media.json",
        &left,
        &right_diff,
    ));
    assert_completed_semantic_verdict(
        &diff_resp,
        "media",
        "media-manifest/1",
        BytesVerdict::Different,
        SemanticVerdict::Different,
    );
    assert!(!pair_result(&diff_resp).changes.is_empty());
    assert_wire_roundtrip_and_jsonl_events(&diff_resp);
}

#[test]
fn media_directory_agrees_with_single_file_results() {
    let left_m = media_manifest_json(1, 3, &["d0", "d1", "d2"], true, true, &["a0"], false);
    let right_m = media_manifest_json(1, 3, &["d0", "MOD", "d2"], true, true, &["a0"], false);

    #[cfg(feature = "directory")]
    {
        let dir = TempDir::new("media");
        let left = dir.path().join("left");
        let right = dir.path().join("right");

        write_file(&left.join("stream.media.json"), left_m.as_bytes());
        write_file(&right.join("stream.media.json"), right_m.as_bytes());
        write_file(&left.join("left-only.txt"), b"left only\n");
        stabilize_directory_mtimes(&left);
        stabilize_directory_mtimes(&right);

        let dir_resp = compare(&directory_request(
            "dir-media",
            &left,
            &right,
            Limits::default(),
        ));
        assert_eq!(dir_resp.status, ResponseStatus::Completed);
        let report = dir_report(&dir_resp);
        assert_eq!(report.state, diff_sdk::scan::DirectoryState::Complete);
        assert!(report.results_valid);

        let single = compare(&inline_utf8_request(
            "single-media",
            Some("media"),
            CompareMode::Semantic,
            "stream.media.json",
            &left_m,
            &right_m,
        ));
        assert_dir_matches_single(
            dir_compared(report, "stream.media.json"),
            pair_result(&single),
            "stream.media.json",
        );
        assert_budgeted_directory_never_equivalent(&left, &right, &["stream.media.json"]);
    }
    #[cfg(not(feature = "directory"))]
    {
        assert_directory_disabled_fallback(
            inline_utf8_request(
                "single-media",
                Some("media"),
                CompareMode::Semantic,
                "stream.media.json",
                &left_m,
                &right_m,
            ),
            "media",
            "media-manifest/1",
        );
    }
}
