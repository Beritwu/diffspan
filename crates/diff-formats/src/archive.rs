//! Bounded read-only archive container (ZIP, TAR, TAR.GZ) vs decoded member
//! comparison.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::BTreeSet;
use std::io::{Cursor, Read};
use std::panic::{catch_unwind, AssertUnwindSafe};

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use tar::Archive;
use zip::{CompressionMethod, ZipArchive};

/// Extra decompressed bytes allowed on top of `max_uncompressed_bytes` for
/// gzip-compressed TAR streams so that 512-byte TAR headers and padding blocks
/// do not consume the payload budget. Caps header-driven CPU/memory work.
const TAR_GZIP_HEADER_SLACK: u64 = 4 * 1024 * 1024;

/// Upper bounds for a single bounded comparison pass over one archive side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveLimits {
    /// Maximum number of path segments (depth) allowed for a member path.
    pub max_depth: usize,
    /// Maximum number of members expanded per side.
    pub max_members: usize,
    /// Maximum total decoded (uncompressed) bytes consumed per side.
    pub max_uncompressed_bytes: usize,
}

impl Default for ArchiveLimits {
    /// Returns depth 4, 1024 members, 32 MiB of decoded bytes.
    fn default() -> Self {
        Self {
            max_depth: 4,
            max_members: 1024,
            max_uncompressed_bytes: 32 * 1024 * 1024,
        }
    }
}

/// Classification of a single member between the two compared archives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemberDiffKind {
    /// Member content is byte-identical on both sides.
    Identical,
    /// Member exists on both sides but decoded content differs.
    Modified,
    /// Member exists only on the left side.
    LeftOnly,
    /// Member exists only on the right side.
    RightOnly,
    /// Member was not expanded because an `ArchiveLimits` budget was hit;
    /// its content is unknown and it must never be read as a deletion.
    UncoveredByBudget,
}

/// Per-member result of an archive comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveMemberDiff {
    /// Member path inside the container.
    pub member_path: String,
    /// How the member classified between the two sides.
    pub kind: MemberDiffKind,
    /// Declared uncompressed size on the left side, if the member is known there.
    pub left_uncompressed_bytes: Option<u64>,
    /// Declared uncompressed size on the right side, if the member is known there.
    pub right_uncompressed_bytes: Option<u64>,
    /// True when the compression method differs between the two sides.
    pub compression_changed: bool,
}

/// Full outcome of comparing two ZIP containers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveComparisonReport {
    /// True when the raw container bytes are exactly equal.
    pub raw_container_bytes_equal: bool,
    /// True only when both sides were fully covered and every member is identical.
    pub decoded_members_equivalent: bool,
    /// True when both sides were scanned and expanded completely.
    pub complete_coverage: bool,
    /// True when a member-count, byte-budget or depth limit stopped a side.
    pub budget_exceeded: bool,
    /// Member paths that exist but were not expanded due to budget limits.
    pub uncovered_members: Vec<String>,
    /// Per-member diffs in deterministic (sorted by path) order.
    pub member_diffs: Vec<ArchiveMemberDiff>,
}

#[derive(Debug, Clone)]
struct MemberMeta {
    name: String,
    method: u16,
    uncomp_size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StopReason {
    MemberLimit,
    ByteBudget,
    DepthLimit,
    Malformed,
}

#[derive(Debug, Clone)]
struct SideScan {
    metas: Vec<MemberMeta>,
    contents: Vec<Option<Vec<u8>>>,
    parse_ok: bool,
    stop: Option<StopReason>,
}

impl SideScan {
    fn covered_fully(&self) -> bool {
        self.parse_ok && self.stop.is_none()
    }

    fn budget_hit(&self) -> bool {
        matches!(
            self.stop,
            Some(StopReason::MemberLimit | StopReason::ByteBudget | StopReason::DepthLimit)
        )
    }

    fn index_of(&self, name: &str) -> Option<usize> {
        self.metas.iter().position(|m| m.name == name)
    }
}

enum DecodeIssue {
    Malformed,
    BudgetExceeded,
}

/// Maps a `zip` compression method onto the stable numeric tag used for
/// compression-change detection in comparison reports.
fn method_code(method: CompressionMethod) -> u16 {
    match method {
        CompressionMethod::Stored => 0,
        CompressionMethod::Deflated => 8,
        _ => u16::MAX,
    }
}

/// Rejects member paths that could escape a destination root or confuse
/// path handling: empty names, NUL bytes, backslashes, absolute/drive paths,
/// and `.` or `..` path segments.
fn is_safe_member_path(name: &str) -> bool {
    if name.is_empty() || name.contains('\0') || name.contains('\\') || name.starts_with('/') {
        return false;
    }
    let bytes = name.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return false;
    }
    name.split('/')
        .all(|segment| segment != "." && segment != "..")
}

/// Walks raw central-directory headers to catch duplicate or unsafe entry
/// names that the `zip` crate's `IndexMap`-backed loader silently collapses
/// before `ZipArchive::len()` can observe them. Also fails closed on truncated
/// records, bad signatures/lengths, or a raw CD entry count that disagrees
/// with the loaded archive.
fn zip_cd_has_duplicate_or_unsafe(zip: &[u8], archive: &ZipArchive<Cursor<&[u8]>>) -> bool {
    let Ok(mut pos) = usize::try_from(archive.central_directory_start()) else {
        return true;
    };
    let mut cd_seen: BTreeSet<String> = BTreeSet::new();
    let mut cd_count: usize = 0;
    while pos.checked_add(46).is_some_and(|end| end <= zip.len())
        && &zip[pos..pos + 4] == b"PK\x01\x02"
    {
        let name_len = u16::from_le_bytes([zip[pos + 28], zip[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([zip[pos + 30], zip[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([zip[pos + 32], zip[pos + 33]]) as usize;
        let Some(name_start) = pos.checked_add(46) else {
            return true;
        };
        let Some(name_end) = name_start.checked_add(name_len).filter(|&e| e <= zip.len()) else {
            return true;
        };
        let name = String::from_utf8_lossy(&zip[name_start..name_end]);
        if !is_safe_member_path(&name) || !cd_seen.insert(name.into_owned()) {
            return true;
        }
        pos = match name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .filter(|&e| e <= zip.len())
        {
            Some(next) => next,
            None => return true,
        };
        cd_count += 1;
    }
    cd_count != archive.len()
}

fn unreadable_scan(metas: Vec<MemberMeta>) -> SideScan {
    let len = metas.len();
    SideScan {
        metas,
        contents: vec![None; len],
        parse_ok: false,
        stop: Some(StopReason::Malformed),
    }
}

/// Streams a member payload through a bounded reader, never trusting the
/// archive's declared size fields. Reads at most `budget_left + 1` bytes so
/// that crossing the budget is detected without materializing a bomb.
fn read_bounded(reader: &mut impl Read, budget_left: u64) -> Result<Vec<u8>, DecodeIssue> {
    let mut limited = reader.take(budget_left.saturating_add(1));
    let mut out = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        let read = limited
            .read(&mut chunk)
            .map_err(|_| DecodeIssue::Malformed)?;
        if read == 0 {
            break;
        }
        let produced = (out.len() as u64).saturating_add(read as u64);
        if produced > budget_left {
            return Err(DecodeIssue::BudgetExceeded);
        }
        out.extend_from_slice(&chunk[..read]);
    }
    Ok(out)
}

fn scan_side(bytes: &[u8], limits: &ArchiveLimits) -> SideScan {
    match catch_unwind(AssertUnwindSafe(|| scan_side_inner(bytes, limits))) {
        Ok(scan) => scan,
        Err(_) => SideScan {
            metas: Vec::new(),
            contents: Vec::new(),
            parse_ok: false,
            stop: Some(StopReason::Malformed),
        },
    }
}

/// Detects the container format from raw bytes and dispatches to the matching
/// bounded scanner. Gzip magic always routes to the TAR.GZ scanner; a valid
/// 512-byte TAR header routes to the TAR scanner; everything else is treated
/// as ZIP (which fails closed when malformed).
fn scan_side_inner(bytes: &[u8], limits: &ArchiveLimits) -> SideScan {
    if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        return scan_tar_gzip_side(bytes, limits);
    }
    if looks_like_tar(bytes) {
        return scan_tar_side(bytes, limits);
    }
    scan_zip_side(bytes, limits)
}

fn scan_zip_side(zip: &[u8], limits: &ArchiveLimits) -> SideScan {
    let open_result = catch_unwind(AssertUnwindSafe(|| ZipArchive::new(Cursor::new(zip))));
    let mut archive = match open_result {
        Ok(Ok(archive)) => archive,
        Ok(Err(_)) | Err(_) => {
            return SideScan {
                metas: Vec::new(),
                contents: Vec::new(),
                parse_ok: false,
                stop: Some(StopReason::Malformed),
            }
        }
    };
    let count = archive.len();
    let mut metas: Vec<MemberMeta> = Vec::with_capacity(count.min(1024));
    // Duplicate central-directory names enable ZIP smuggling (two different
    // payloads behind one path). Track every safe member name and fail closed.
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for i in 0..count {
        let meta_result = catch_unwind(AssertUnwindSafe(|| {
            let entry = archive.by_index(i)?;
            let name = entry.name()?.into_owned();
            Ok::<_, zip::result::ZipError>((name, method_code(entry.compression()), entry.size()))
        }));
        let (name, method, uncomp_size) = match meta_result {
            Ok(Ok(values)) => values,
            Ok(Err(_)) | Err(_) => return unreadable_scan(metas),
        };
        if !is_safe_member_path(&name) {
            return unreadable_scan(metas);
        }
        if !seen.insert(name.clone()) {
            return unreadable_scan(metas);
        }
        metas.push(MemberMeta {
            name,
            method,
            uncomp_size,
        });
    }

    if zip_cd_has_duplicate_or_unsafe(zip, &archive) {
        return unreadable_scan(metas);
    }

    let mut contents: Vec<Option<Vec<u8>>> = vec![None; metas.len()];
    let mut used: u64 = 0;
    let mut stop: Option<StopReason> = None;
    for (i, meta) in metas.iter().enumerate() {
        if i >= limits.max_members {
            stop = Some(StopReason::MemberLimit);
            break;
        }
        let segments = meta.name.split('/').count();
        if segments > limits.max_depth {
            stop = Some(StopReason::DepthLimit);
            break;
        }
        let budget_left = (limits.max_uncompressed_bytes as u64).saturating_sub(used);
        let read_result = catch_unwind(AssertUnwindSafe(|| -> Result<Vec<u8>, DecodeIssue> {
            let mut entry = archive.by_index(i).map_err(|_| DecodeIssue::Malformed)?;
            read_bounded(&mut entry, budget_left)
        }));
        match read_result {
            Ok(Ok(decoded)) => {
                used = used.saturating_add(decoded.len() as u64);
                contents[i] = Some(decoded);
            }
            Ok(Err(DecodeIssue::BudgetExceeded)) => {
                stop = Some(StopReason::ByteBudget);
                break;
            }
            Ok(Err(DecodeIssue::Malformed)) | Err(_) => {
                return SideScan {
                    metas,
                    contents,
                    parse_ok: false,
                    stop: Some(StopReason::Malformed),
                };
            }
        }
    }
    SideScan {
        metas,
        contents,
        parse_ok: true,
        stop,
    }
}

/// Returns true when `bytes` starts with a plausible 512-byte TAR header:
/// either the POSIX/GNU `ustar` magic or a non-zero valid octal header
/// checksum. Arbitrary non-archive bytes (e.g. `b"not a zip"`) return false.
fn looks_like_tar(bytes: &[u8]) -> bool {
    if bytes.len() < 512 {
        return false;
    }
    let header = &bytes[..512];
    if header.get(257..262) == Some(&b"ustar"[..]) {
        return true;
    }
    tar_header_checksum_valid(header)
}

fn parse_tar_octal(field: &[u8]) -> Option<u32> {
    let mut value: u32 = 0;
    let mut saw_digit = false;
    for &byte in field {
        match byte {
            b'0'..=b'7' => {
                value = value.checked_mul(8)?.checked_add(u32::from(byte - b'0'))?;
                saw_digit = true;
            }
            b' ' | b'\0' => {
                if saw_digit {
                    break;
                }
            }
            _ => return None,
        }
    }
    if saw_digit {
        Some(value)
    } else {
        None
    }
}

fn tar_header_checksum_valid(header: &[u8]) -> bool {
    let declared = match parse_tar_octal(&header[148..156]) {
        Some(value) if value != 0 => value,
        _ => return false,
    };
    let mut sum: u32 = 0;
    for (i, &byte) in header.iter().enumerate() {
        let value = if (148..156).contains(&i) { b' ' } else { byte };
        sum = sum.wrapping_add(u32::from(value));
    }
    sum == declared
}

/// Strips any leading `./` prefixes emitted by common TAR archivers. The
/// caller must still validate the returned path with `is_safe_member_path`.
fn strip_tar_dot_prefix(name: &str) -> &str {
    let mut rest = name;
    while let Some(stripped) = rest.strip_prefix("./") {
        rest = stripped;
    }
    rest
}

/// Returns true for a pure root directory header (`"."`, `"./"`, `"././"`).
fn is_tar_root_dir_header(raw: &str) -> bool {
    if raw == "." {
        return true;
    }
    raw.starts_with("./") && raw.ends_with('/') && strip_tar_dot_prefix(raw).is_empty()
}

fn scan_tar_side(bytes: &[u8], limits: &ArchiveLimits) -> SideScan {
    let mut archive = Archive::new(Cursor::new(bytes));
    scan_tar_archive(&mut archive, limits, 0)
}

fn scan_tar_gzip_side(bytes: &[u8], limits: &ArchiveLimits) -> SideScan {
    let cap = (limits.max_uncompressed_bytes as u64)
        .saturating_add(TAR_GZIP_HEADER_SLACK)
        .saturating_add(1);
    let decoder = GzDecoder::new(Cursor::new(bytes));
    let mut limited = decoder.take(cap);
    let mut scan = {
        let mut archive = Archive::new(&mut limited);
        scan_tar_archive(&mut archive, limits, 8)
    };
    if !scan.parse_ok {
        return scan;
    }
    // Drain the remaining decompressed stream so the gzip CRC/ISIZE trailer is
    // verified and a stream exceeding the cap cannot silently look like a
    // clean end-of-archive.
    let mut drain = [0u8; 8192];
    let mut drain_ok = true;
    loop {
        match limited.read(&mut drain) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => {
                drain_ok = false;
                break;
            }
        }
    }
    if !drain_ok {
        return unreadable_scan(scan.metas);
    }
    if limited.limit() == 0 && scan.stop.is_none() {
        scan.stop = Some(StopReason::ByteBudget);
    }
    scan
}

fn scan_tar_archive<R: Read>(
    archive: &mut Archive<R>,
    limits: &ArchiveLimits,
    method: u16,
) -> SideScan {
    let mut metas: Vec<MemberMeta> = Vec::new();
    let mut contents: Vec<Option<Vec<u8>>> = Vec::new();
    let mut used: u64 = 0;
    let mut stop: Option<StopReason> = None;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut entries_seen: usize = 0;

    let entries = match archive.entries() {
        Ok(entries) => entries,
        Err(_) => return unreadable_scan(metas),
    };
    for entry_result in entries {
        let mut entry = match entry_result {
            Ok(entry) => entry,
            Err(_) => {
                if stop.is_some() {
                    break;
                }
                return unreadable_scan(metas);
            }
        };
        entries_seen = entries_seen.saturating_add(1);
        let raw_name = match std::str::from_utf8(&entry.path_bytes()) {
            Ok(name) => name.to_owned(),
            Err(_) => return unreadable_scan(metas),
        };
        let entry_type = entry.header().entry_type();

        if entry_type.is_dir() {
            if is_tar_root_dir_header(&raw_name) {
                continue;
            }
            let normalized = strip_tar_dot_prefix(&raw_name);
            let dir_key = normalized.trim_end_matches('/');
            if dir_key.is_empty() || !is_safe_member_path(dir_key) {
                return unreadable_scan(metas);
            }
            if !seen.insert(dir_key.to_owned()) {
                return unreadable_scan(metas);
            }
            continue;
        }

        // Symlinks, hard links, devices, FIFOs, sparse/PAX/GNU meta entries and
        // any unknown type are rejected fail-closed.
        if !entry_type.is_file() {
            return unreadable_scan(metas);
        }

        let normalized = strip_tar_dot_prefix(&raw_name).to_owned();
        if normalized.is_empty() || !is_safe_member_path(&normalized) {
            return unreadable_scan(metas);
        }
        if !seen.insert(normalized.clone()) {
            return unreadable_scan(metas);
        }
        let depth = normalized.split('/').count();
        let meta = MemberMeta {
            name: normalized,
            method,
            uncomp_size: entry.size(),
        };
        metas.push(meta);
        contents.push(None);
        let idx = metas.len() - 1;

        if stop.is_some() {
            // Already budget-stopped: keep collecting member names (matching
            // ZIP's pre-known inventory) while skipping payloads. The tar
            // `Entries` iterator skips any unread entry bytes when advancing.
            continue;
        }
        if idx >= limits.max_members {
            stop = Some(StopReason::MemberLimit);
            continue;
        }
        if depth > limits.max_depth {
            stop = Some(StopReason::DepthLimit);
            continue;
        }
        let budget_left = (limits.max_uncompressed_bytes as u64).saturating_sub(used);
        let read_result = catch_unwind(AssertUnwindSafe(|| read_bounded(&mut entry, budget_left)));
        match read_result {
            Ok(Ok(decoded)) => {
                used = used.saturating_add(decoded.len() as u64);
                contents[idx] = Some(decoded);
            }
            Ok(Err(DecodeIssue::BudgetExceeded)) => {
                stop = Some(StopReason::ByteBudget);
            }
            Ok(Err(DecodeIssue::Malformed)) | Err(_) => {
                return SideScan {
                    metas,
                    contents,
                    parse_ok: false,
                    stop: Some(StopReason::Malformed),
                };
            }
        }
    }

    if stop.is_none() && entries_seen == 0 {
        return unreadable_scan(metas);
    }
    SideScan {
        metas,
        contents,
        parse_ok: true,
        stop,
    }
}

/// Reads a single member from `zip_bytes` under strict decompression budget
/// `max_bytes`, failing closed on malformed containers, unsafe paths,
/// duplicate central-directory entry names, or budget overflow.
pub fn extract_zip_member_bounded(
    zip_bytes: &[u8],
    target: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let open_result = catch_unwind(AssertUnwindSafe(|| ZipArchive::new(Cursor::new(zip_bytes))));
    let mut archive = match open_result {
        Ok(Ok(archive)) => archive,
        Ok(Err(_)) => return Err("malformed zip container".to_string()),
        Err(_) => return Err("malformed zip container: parser panicked".to_string()),
    };
    if zip_cd_has_duplicate_or_unsafe(zip_bytes, &archive) {
        return Err("duplicate or unsafe zip central-directory entries".to_string());
    }
    let count = archive.len();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut target_index: Option<usize> = None;
    for i in 0..count {
        let name_result = catch_unwind(AssertUnwindSafe(
            || -> Result<String, zip::result::ZipError> {
                let entry = archive.by_index(i)?;
                Ok(entry.name()?.into_owned())
            },
        ));
        let name = match name_result {
            Ok(Ok(name)) => name,
            Ok(Err(_)) => return Err("malformed zip entry metadata".to_string()),
            Err(_) => return Err("malformed zip entry metadata: parser panicked".to_string()),
        };
        if !is_safe_member_path(&name) {
            return Err(format!("unsafe zip member path `{name}`"));
        }
        if !seen.insert(name.clone()) {
            return Err(format!("duplicate zip member path `{name}`"));
        }
        if name == target {
            target_index = Some(i);
        }
    }
    let index = target_index.ok_or_else(|| format!("zip member `{target}` not found"))?;
    let budget = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    let read_result = catch_unwind(AssertUnwindSafe(|| -> Result<Vec<u8>, DecodeIssue> {
        let mut entry = archive
            .by_index(index)
            .map_err(|_| DecodeIssue::Malformed)?;
        read_bounded(&mut entry, budget)
    }));
    match read_result {
        Ok(Ok(bytes)) => Ok(bytes),
        Ok(Err(DecodeIssue::BudgetExceeded)) => Err(format!(
            "zip member `{target}` exceeds size limit of {max_bytes} bytes"
        )),
        Ok(Err(DecodeIssue::Malformed)) | Err(_) => Err(format!("malformed zip member `{target}`")),
    }
}

/// One scanned archive entry returned by [`scan_archive_members`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedArchiveMember {
    /// Slash-normalized safe member path inside the archive.
    pub path: String,
    /// Compression method tag (`0` stored / TAR, `8` deflated, `u16::MAX` other).
    pub method: u16,
    /// Declared uncompressed size in bytes.
    pub declared_size: u64,
    /// Bounded decompressed bytes when within `ArchiveLimits`; `None` if skipped by budget.
    pub bytes: Option<Vec<u8>>,
}

/// Result of a bounded container inspection without full disk extraction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveMemberScan {
    /// True when the ZIP, TAR, or TAR.GZ container parsed without structural errors.
    pub parse_ok: bool,
    /// True when depth, member count, or uncompressed byte budget stopped expansion.
    pub budget_exceeded: bool,
    /// Scanned members paired with optional bounded payloads.
    pub members: Vec<ScannedArchiveMember>,
}

/// Inspect a ZIP, TAR, or TAR.GZ archive strictly bounded by `limits` without disk extraction.
pub fn scan_archive_members(bytes: &[u8], limits: &ArchiveLimits) -> ArchiveMemberScan {
    let scan = scan_side(bytes, limits);
    let parse_ok = scan.parse_ok;
    let budget_exceeded = scan.budget_hit();
    let members = scan
        .metas
        .into_iter()
        .zip(scan.contents)
        .map(|(meta, bytes)| ScannedArchiveMember {
            path: meta.name,
            method: meta.method,
            declared_size: meta.uncomp_size,
            bytes,
        })
        .collect();
    ArchiveMemberScan {
        parse_ok,
        budget_exceeded,
        members,
    }
}

/// Compares two archive containers (ZIP, uncompressed TAR, or gzip-compressed
/// TAR): raw bytes first, then decoded member payloads, bounded by `limits`.
/// Duplicate member paths and unsafe/special entries fail closed as malformed.
/// Budget exhaustion never produces deletion claims: unexpanded members are
/// reported as `UncoveredByBudget`.
pub fn compare_archives(
    left: &[u8],
    right: &[u8],
    limits: &ArchiveLimits,
) -> ArchiveComparisonReport {
    let raw_container_bytes_equal = left == right;
    let left_scan = scan_side(left, limits);
    let right_scan = scan_side(right, limits);

    let mut names: BTreeSet<&str> = BTreeSet::new();
    for meta in left_scan.metas.iter().chain(right_scan.metas.iter()) {
        names.insert(meta.name.as_str());
    }

    let mut member_diffs = Vec::new();
    let mut uncovered_members = Vec::new();
    for name in names {
        let li = left_scan.index_of(name);
        let ri = right_scan.index_of(name);
        let left_size = li.map(|i| left_scan.metas[i].uncomp_size);
        let right_size = ri.map(|i| right_scan.metas[i].uncomp_size);
        let diff = match (li, ri) {
            (Some(li), Some(ri)) => {
                let compression_changed = left_scan.metas[li].method != right_scan.metas[ri].method;
                match (&left_scan.contents[li], &right_scan.contents[ri]) {
                    (Some(a), Some(b)) => {
                        let kind = if a == b {
                            MemberDiffKind::Identical
                        } else {
                            MemberDiffKind::Modified
                        };
                        ArchiveMemberDiff {
                            member_path: name.to_string(),
                            kind,
                            left_uncompressed_bytes: left_size,
                            right_uncompressed_bytes: right_size,
                            compression_changed,
                        }
                    }
                    _ => {
                        uncovered_members.push(name.to_string());
                        ArchiveMemberDiff {
                            member_path: name.to_string(),
                            kind: MemberDiffKind::UncoveredByBudget,
                            left_uncompressed_bytes: left_size,
                            right_uncompressed_bytes: right_size,
                            compression_changed,
                        }
                    }
                }
            }
            (Some(li), None) => {
                // Only claim LeftOnly when the right side's member inventory is
                // known complete; otherwise the member might sit beyond a stop.
                if left_scan.contents[li].is_some()
                    && right_scan.parse_ok
                    && right_scan.stop.is_none()
                {
                    ArchiveMemberDiff {
                        member_path: name.to_string(),
                        kind: MemberDiffKind::LeftOnly,
                        left_uncompressed_bytes: left_size,
                        right_uncompressed_bytes: None,
                        compression_changed: false,
                    }
                } else {
                    uncovered_members.push(name.to_string());
                    ArchiveMemberDiff {
                        member_path: name.to_string(),
                        kind: MemberDiffKind::UncoveredByBudget,
                        left_uncompressed_bytes: left_size,
                        right_uncompressed_bytes: None,
                        compression_changed: false,
                    }
                }
            }
            (None, Some(ri)) => {
                if right_scan.contents[ri].is_some()
                    && left_scan.parse_ok
                    && left_scan.stop.is_none()
                {
                    ArchiveMemberDiff {
                        member_path: name.to_string(),
                        kind: MemberDiffKind::RightOnly,
                        left_uncompressed_bytes: None,
                        right_uncompressed_bytes: right_size,
                        compression_changed: false,
                    }
                } else {
                    uncovered_members.push(name.to_string());
                    ArchiveMemberDiff {
                        member_path: name.to_string(),
                        kind: MemberDiffKind::UncoveredByBudget,
                        left_uncompressed_bytes: None,
                        right_uncompressed_bytes: right_size,
                        compression_changed: false,
                    }
                }
            }
            (None, None) => continue,
        };
        member_diffs.push(diff);
    }

    let complete_coverage = left_scan.covered_fully() && right_scan.covered_fully();
    let budget_exceeded = left_scan.budget_hit() || right_scan.budget_hit();
    let decoded_members_equivalent = complete_coverage
        && !budget_exceeded
        && member_diffs
            .iter()
            .all(|d| d.kind == MemberDiffKind::Identical);

    ArchiveComparisonReport {
        raw_container_bytes_equal,
        decoded_members_equivalent,
        complete_coverage,
        budget_exceeded,
        uncovered_members,
        member_diffs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::{DeflateEncoder, GzEncoder};
    use flate2::Compression;
    use std::io::Write;

    const EOCD_SIGNATURE: u32 = 0x0605_4b50;
    const CENTRAL_SIGNATURE: u32 = 0x0201_4b50;
    const LOCAL_SIGNATURE: u32 = 0x0403_4b50;

    struct Entry {
        name: &'static str,
        payload: &'static [u8],
        method: u16,
    }

    fn entry(name: &'static str, payload: &'static [u8], method: u16) -> Entry {
        Entry {
            name,
            payload,
            method,
        }
    }

    fn put_u16(buf: &mut Vec<u8>, v: u16) {
        buf.extend_from_slice(&v.to_le_bytes());
    }

    fn put_u32(buf: &mut Vec<u8>, v: u32) {
        buf.extend_from_slice(&v.to_le_bytes());
    }

    fn deflate_payload(payload: &[u8]) -> Vec<u8> {
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(payload).unwrap();
        enc.finish().unwrap()
    }

    /// Minimal ZIP writer: local headers, central directory, EOCD with a valid
    /// CRC32 so the `zip` crate can validate member payloads on read.
    fn build_zip(entries: &[Entry]) -> Vec<u8> {
        let mut zip = Vec::new();
        let mut central = Vec::new();
        for e in entries {
            let data = if e.method == 8 {
                deflate_payload(e.payload)
            } else {
                e.payload.to_vec()
            };
            let crc = crc32fast::hash(e.payload);
            let offset = u32::try_from(zip.len()).unwrap();
            put_u32(&mut zip, LOCAL_SIGNATURE);
            put_u16(&mut zip, 20);
            put_u16(&mut zip, 0);
            put_u16(&mut zip, e.method);
            put_u16(&mut zip, 0);
            put_u16(&mut zip, 0x2821);
            put_u32(&mut zip, crc);
            put_u32(&mut zip, data.len() as u32);
            put_u32(&mut zip, e.payload.len() as u32);
            put_u16(&mut zip, e.name.len() as u16);
            put_u16(&mut zip, 0);
            zip.extend_from_slice(e.name.as_bytes());
            zip.extend_from_slice(&data);

            put_u32(&mut central, CENTRAL_SIGNATURE);
            put_u16(&mut central, 20);
            put_u16(&mut central, 20);
            put_u16(&mut central, 0);
            put_u16(&mut central, e.method);
            put_u16(&mut central, 0);
            put_u16(&mut central, 0x2821);
            put_u32(&mut central, crc);
            put_u32(&mut central, data.len() as u32);
            put_u32(&mut central, e.payload.len() as u32);
            put_u16(&mut central, e.name.len() as u16);
            put_u16(&mut central, 0);
            put_u16(&mut central, 0);
            put_u16(&mut central, 0);
            put_u16(&mut central, 0);
            put_u32(&mut central, 0);
            put_u32(&mut central, offset);
            central.extend_from_slice(e.name.as_bytes());
        }
        let cd_offset = u32::try_from(zip.len()).unwrap();
        let cd_size = u32::try_from(central.len()).unwrap();
        let count = u16::try_from(entries.len()).unwrap();
        zip.extend_from_slice(&central);
        put_u32(&mut zip, EOCD_SIGNATURE);
        put_u16(&mut zip, 0);
        put_u16(&mut zip, 0);
        put_u16(&mut zip, count);
        put_u16(&mut zip, count);
        put_u32(&mut zip, cd_size);
        put_u32(&mut zip, cd_offset);
        put_u16(&mut zip, 0);
        zip
    }

    fn diff_kind<'a>(report: &'a ArchiveComparisonReport, path: &str) -> &'a MemberDiffKind {
        &report
            .member_diffs
            .iter()
            .find(|d| d.member_path == path)
            .expect("member diff missing")
            .kind
    }

    #[test]
    fn stored_vs_deflated_same_payload_is_decoded_equivalent() {
        let left = build_zip(&[entry("a.txt", b"hello world, hello world", 0)]);
        let right = build_zip(&[entry("a.txt", b"hello world, hello world", 8)]);
        let report = compare_archives(&left, &right, &ArchiveLimits::default());
        assert!(!report.raw_container_bytes_equal);
        assert!(report.decoded_members_equivalent);
        assert!(report.complete_coverage);
        assert!(!report.budget_exceeded);
        assert!(report.uncovered_members.is_empty());
        assert_eq!(report.member_diffs.len(), 1);
        assert_eq!(report.member_diffs[0].kind, MemberDiffKind::Identical);
        assert!(report.member_diffs[0].compression_changed);
    }

    #[test]
    fn identical_containers_are_raw_and_decoded_equal() {
        let zip = build_zip(&[entry("a.txt", b"payload", 8)]);
        let report = compare_archives(&zip, &zip, &ArchiveLimits::default());
        assert!(report.raw_container_bytes_equal);
        assert!(report.decoded_members_equivalent);
        assert!(report.complete_coverage);
        assert!(!report.member_diffs[0].compression_changed);
    }

    #[test]
    fn modified_member_content_is_detected() {
        let left = build_zip(&[entry("a.txt", b"original content", 8)]);
        let right = build_zip(&[entry("a.txt", b"modified content", 8)]);
        let report = compare_archives(&left, &right, &ArchiveLimits::default());
        assert!(!report.raw_container_bytes_equal);
        assert!(!report.decoded_members_equivalent);
        assert!(report.complete_coverage);
        assert_eq!(diff_kind(&report, "a.txt"), &MemberDiffKind::Modified);
        assert_eq!(report.member_diffs[0].left_uncompressed_bytes, Some(16));
    }

    #[test]
    fn member_present_only_on_one_side_when_other_is_complete() {
        let left = build_zip(&[
            entry("a.txt", b"shared", 0),
            entry("only-left.txt", b"extra", 0),
        ]);
        let right = build_zip(&[entry("a.txt", b"shared", 0)]);
        let report = compare_archives(&left, &right, &ArchiveLimits::default());
        assert!(report.complete_coverage);
        assert!(!report.budget_exceeded);
        assert_eq!(
            diff_kind(&report, "only-left.txt"),
            &MemberDiffKind::LeftOnly
        );
        assert_eq!(diff_kind(&report, "a.txt"), &MemberDiffKind::Identical);
        assert!(!report.decoded_members_equivalent);
    }

    #[test]
    fn byte_budget_hit_marks_uncovered_never_deletion() {
        let a_payload: &'static [u8] = Box::leak(vec![b'a'; 120].into_boxed_slice());
        let b_payload: &'static [u8] = Box::leak(vec![b'b'; 80].into_boxed_slice());
        let left = build_zip(&[entry("a.txt", a_payload, 0), entry("b.txt", b_payload, 0)]);
        let limits = ArchiveLimits {
            max_uncompressed_bytes: 150,
            ..ArchiveLimits::default()
        };
        let report = compare_archives(&left, &left, &limits);
        assert!(report.budget_exceeded);
        assert!(!report.complete_coverage);
        assert!(!report.decoded_members_equivalent);
        assert_eq!(diff_kind(&report, "a.txt"), &MemberDiffKind::Identical);
        assert_eq!(
            diff_kind(&report, "b.txt"),
            &MemberDiffKind::UncoveredByBudget
        );
        assert_eq!(report.uncovered_members, vec!["b.txt".to_string()]);
        assert!(report
            .member_diffs
            .iter()
            .all(|d| d.kind != MemberDiffKind::LeftOnly && d.kind != MemberDiffKind::RightOnly));
    }

    #[test]
    fn member_limit_hit_marks_uncovered_never_deletion() {
        let left = build_zip(&[
            entry("m0.txt", b"zero", 0),
            entry("m1.txt", b"one", 0),
            entry("m2.txt", b"two", 0),
        ]);
        let limits = ArchiveLimits {
            max_members: 2,
            ..ArchiveLimits::default()
        };
        let report = compare_archives(&left, &left, &limits);
        assert!(report.budget_exceeded);
        assert!(!report.complete_coverage);
        assert!(!report.decoded_members_equivalent);
        assert_eq!(diff_kind(&report, "m0.txt"), &MemberDiffKind::Identical);
        assert_eq!(diff_kind(&report, "m1.txt"), &MemberDiffKind::Identical);
        assert_eq!(
            diff_kind(&report, "m2.txt"),
            &MemberDiffKind::UncoveredByBudget
        );
        assert_eq!(report.uncovered_members, vec!["m2.txt".to_string()]);
    }

    #[test]
    fn depth_limit_hit_marks_member_uncovered() {
        let zip = build_zip(&[entry("a/b/c/d/e.txt", b"deep", 0)]);
        let limits = ArchiveLimits {
            max_depth: 4,
            ..ArchiveLimits::default()
        };
        let report = compare_archives(&zip, &zip, &limits);
        assert!(report.budget_exceeded);
        assert!(!report.decoded_members_equivalent);
        assert_eq!(
            diff_kind(&report, "a/b/c/d/e.txt"),
            &MemberDiffKind::UncoveredByBudget
        );
        assert_eq!(report.uncovered_members, vec!["a/b/c/d/e.txt".to_string()]);
    }

    #[test]
    fn exact_budget_boundary_member_expands_fully() {
        let payload_64: &'static [u8] = Box::leak(vec![b'x'; 64].into_boxed_slice());
        let zip = build_zip(&[entry("exact.txt", payload_64, 0)]);
        let limits = ArchiveLimits {
            max_uncompressed_bytes: 64,
            ..ArchiveLimits::default()
        };
        let report = compare_archives(&zip, &zip, &limits);
        assert!(!report.budget_exceeded);
        assert!(report.complete_coverage);
        assert!(report.decoded_members_equivalent);
        assert!(report.uncovered_members.is_empty());
        assert_eq!(diff_kind(&report, "exact.txt"), &MemberDiffKind::Identical);
    }

    #[test]
    fn multi_member_exact_budget_boundary_expands_fully() {
        let first: &'static [u8] = Box::leak(vec![b'a'; 32].into_boxed_slice());
        let second: &'static [u8] = Box::leak(vec![b'b'; 32].into_boxed_slice());
        let zip = build_zip(&[entry("first.txt", first, 0), entry("second.txt", second, 0)]);
        let limits = ArchiveLimits {
            max_uncompressed_bytes: 64,
            ..ArchiveLimits::default()
        };
        let report = compare_archives(&zip, &zip, &limits);
        assert!(!report.budget_exceeded);
        assert!(report.complete_coverage);
        assert!(report.decoded_members_equivalent);
        assert!(report.uncovered_members.is_empty());
        assert_eq!(diff_kind(&report, "first.txt"), &MemberDiffKind::Identical);
        assert_eq!(diff_kind(&report, "second.txt"), &MemberDiffKind::Identical);
    }

    #[test]
    fn one_byte_over_budget_fails_closed_as_uncovered() {
        let payload_65: &'static [u8] = Box::leak(vec![b'x'; 65].into_boxed_slice());
        let zip = build_zip(&[entry("over.txt", payload_65, 0)]);
        let limits = ArchiveLimits {
            max_uncompressed_bytes: 64,
            ..ArchiveLimits::default()
        };
        let report = compare_archives(&zip, &zip, &limits);
        assert!(report.budget_exceeded);
        assert!(!report.complete_coverage);
        assert!(!report.decoded_members_equivalent);
        assert_eq!(
            diff_kind(&report, "over.txt"),
            &MemberDiffKind::UncoveredByBudget
        );
        assert_eq!(report.uncovered_members, vec!["over.txt".to_string()]);
    }

    #[test]
    fn malformed_zip_fails_closed_without_budget_claim() {
        let report = compare_archives(b"not a zip", b"also not a zip", &ArchiveLimits::default());
        assert!(!report.raw_container_bytes_equal);
        assert!(!report.decoded_members_equivalent);
        assert!(!report.complete_coverage);
        assert!(!report.budget_exceeded);
        assert!(report.member_diffs.is_empty());
    }

    fn build_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, payload) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(payload.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, *name, *payload).unwrap();
        }
        builder.into_inner().unwrap()
    }

    fn gzip_bytes(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    fn tar_octal(value: u64, width: usize) -> Vec<u8> {
        let digits = width - 1;
        format!("{:0width$o}\0", value, width = digits).into_bytes()
    }

    struct RawTarEntry<'a> {
        name: &'a str,
        typeflag: u8,
        linkname: &'a str,
        payload: &'a [u8],
    }

    /// Builds a raw TAR stream so adversarial headers (traversal names,
    /// symlinks, duplicate paths) can be encoded even when `tar::Builder`
    /// would refuse to emit them.
    fn raw_tar(entries: &[RawTarEntry<'_>]) -> Vec<u8> {
        let mut out = Vec::new();
        for entry in entries {
            let mut header = [0u8; 512];
            let name_bytes = entry.name.as_bytes();
            assert!(name_bytes.len() <= 100);
            header[..name_bytes.len()].copy_from_slice(name_bytes);
            header[100..108].copy_from_slice(&tar_octal(0o644, 8));
            header[108..116].copy_from_slice(&tar_octal(0, 8));
            header[116..124].copy_from_slice(&tar_octal(0, 8));
            header[124..136].copy_from_slice(&tar_octal(entry.payload.len() as u64, 12));
            header[136..148].copy_from_slice(&tar_octal(0, 12));
            header[148..156].copy_from_slice(b"        ");
            header[156] = entry.typeflag;
            let link_bytes = entry.linkname.as_bytes();
            assert!(link_bytes.len() <= 100);
            header[157..157 + link_bytes.len()].copy_from_slice(link_bytes);
            header[257..262].copy_from_slice(b"ustar");
            header[263..265].copy_from_slice(b"00");
            let checksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
            let checksum_text = format!("{:06o}\0 ", checksum);
            header[148..156].copy_from_slice(checksum_text.as_bytes());
            out.extend_from_slice(&header);
            if !entry.payload.is_empty() {
                out.extend_from_slice(entry.payload);
                let remainder = entry.payload.len() % 512;
                if remainder != 0 {
                    out.extend(std::iter::repeat_n(0u8, 512 - remainder));
                }
            }
        }
        out.extend_from_slice(&[0u8; 1024]);
        out
    }

    #[test]
    fn duplicate_zip_member_fails_closed() {
        let duplicate = build_zip(&[
            entry("payload.txt", b"first payload", 0),
            entry("payload.txt", b"second payload", 8),
        ]);
        let clean = build_zip(&[entry("payload.txt", b"first payload", 0)]);
        let report = compare_archives(&duplicate, &clean, &ArchiveLimits::default());
        assert!(!report.complete_coverage);
        assert!(!report.decoded_members_equivalent);
        assert!(!report.budget_exceeded);
        assert_eq!(
            diff_kind(&report, "payload.txt"),
            &MemberDiffKind::UncoveredByBudget
        );

        // Even matching duplicate containers fail closed instead of claiming
        // decoded equivalence.
        let both = compare_archives(&duplicate, &duplicate, &ArchiveLimits::default());
        assert!(both.raw_container_bytes_equal);
        assert!(!both.complete_coverage);
        assert!(!both.decoded_members_equivalent);
        assert!(!both.budget_exceeded);
    }

    #[test]
    fn tar_and_tar_gz_compare_and_enforce_limits() {
        let left_tar = build_tar(&[("a.txt", b"hello"), ("dir/b.txt", b"world")]);
        let right_tar = build_tar(&[("a.txt", b"hello"), ("dir/b.txt", b"world")]);
        let left_tgz = gzip_bytes(&left_tar);
        let right_tgz = gzip_bytes(&right_tar);

        let report = compare_archives(&left_tar, &left_tgz, &ArchiveLimits::default());
        assert!(!report.raw_container_bytes_equal);
        assert!(report.complete_coverage);
        assert!(report.decoded_members_equivalent);
        assert!(!report.budget_exceeded);
        assert!(report.uncovered_members.is_empty());
        assert_eq!(diff_kind(&report, "a.txt"), &MemberDiffKind::Identical);
        assert_eq!(diff_kind(&report, "dir/b.txt"), &MemberDiffKind::Identical);

        let tgz_report = compare_archives(&left_tgz, &right_tgz, &ArchiveLimits::default());
        assert!(tgz_report.decoded_members_equivalent);
        assert!(tgz_report.complete_coverage);

        let modified_tar = build_tar(&[("a.txt", b"hello"), ("dir/b.txt", b"WORLD")]);
        let modified = compare_archives(&left_tar, &modified_tar, &ArchiveLimits::default());
        assert!(modified.complete_coverage);
        assert!(!modified.decoded_members_equivalent);
        assert_eq!(diff_kind(&modified, "dir/b.txt"), &MemberDiffKind::Modified);
        assert_eq!(diff_kind(&modified, "a.txt"), &MemberDiffKind::Identical);

        // Member-limit degradation matches ZIP semantics.
        let member_limits = ArchiveLimits {
            max_members: 1,
            ..ArchiveLimits::default()
        };
        let member_report = compare_archives(&left_tar, &left_tgz, &member_limits);
        assert!(member_report.budget_exceeded);
        assert!(!member_report.complete_coverage);
        assert!(!member_report.decoded_members_equivalent);
        assert_eq!(
            diff_kind(&member_report, "a.txt"),
            &MemberDiffKind::Identical
        );
        assert_eq!(
            diff_kind(&member_report, "dir/b.txt"),
            &MemberDiffKind::UncoveredByBudget
        );
        assert_eq!(
            member_report.uncovered_members,
            vec!["dir/b.txt".to_string()]
        );

        // Byte-budget degradation: the first 5-byte member fits, the second
        // does not under a 7-byte budget.
        let byte_limits = ArchiveLimits {
            max_uncompressed_bytes: 7,
            ..ArchiveLimits::default()
        };
        let byte_report = compare_archives(&left_tar, &left_tar, &byte_limits);
        assert!(byte_report.budget_exceeded);
        assert!(!byte_report.complete_coverage);
        assert!(!byte_report.decoded_members_equivalent);
        assert_eq!(diff_kind(&byte_report, "a.txt"), &MemberDiffKind::Identical);
        assert_eq!(
            diff_kind(&byte_report, "dir/b.txt"),
            &MemberDiffKind::UncoveredByBudget
        );

        // Archiver-emitted "./" paths and pure directory headers normalize
        // cleanly and directory headers do not become members.
        let dotted = raw_tar(&[
            RawTarEntry {
                name: "./",
                typeflag: b'5',
                linkname: "",
                payload: b"",
            },
            RawTarEntry {
                name: "./dir/",
                typeflag: b'5',
                linkname: "",
                payload: b"",
            },
            RawTarEntry {
                name: "./a.txt",
                typeflag: b'0',
                linkname: "",
                payload: b"hello",
            },
            RawTarEntry {
                name: "./dir/b.txt",
                typeflag: b'0',
                linkname: "",
                payload: b"world",
            },
        ]);
        let dotted_report = compare_archives(&dotted, &left_tgz, &ArchiveLimits::default());
        assert!(dotted_report.complete_coverage);
        assert!(dotted_report.decoded_members_equivalent);
        assert!(!dotted_report.budget_exceeded);

        // Symlink entries are rejected fail-closed.
        let symlink = raw_tar(&[
            RawTarEntry {
                name: "a.txt",
                typeflag: b'0',
                linkname: "",
                payload: b"hello",
            },
            RawTarEntry {
                name: "link",
                typeflag: b'2',
                linkname: "/etc/passwd",
                payload: b"",
            },
        ]);
        let symlink_report = compare_archives(&symlink, &symlink, &ArchiveLimits::default());
        assert!(!symlink_report.complete_coverage);
        assert!(!symlink_report.decoded_members_equivalent);
        assert!(!symlink_report.budget_exceeded);

        // `..` traversal is rejected fail-closed for TAR and TAR.GZ.
        let traversal = raw_tar(&[RawTarEntry {
            name: "../evil.txt",
            typeflag: b'0',
            linkname: "",
            payload: b"evil",
        }]);
        let traversal_tgz = gzip_bytes(&traversal);
        let traversal_report =
            compare_archives(&traversal, &traversal_tgz, &ArchiveLimits::default());
        assert!(!traversal_report.complete_coverage);
        assert!(!traversal_report.decoded_members_equivalent);
        assert!(!traversal_report.budget_exceeded);

        // Corrupted gzip trailer (CRC/ISIZE) fails closed as malformed.
        let mut corrupted_tgz = left_tgz.clone();
        let last = corrupted_tgz.len() - 1;
        corrupted_tgz[last] ^= 0xff;
        let corrupted_report =
            compare_archives(&left_tar, &corrupted_tgz, &ArchiveLimits::default());
        assert!(!corrupted_report.complete_coverage);
        assert!(!corrupted_report.decoded_members_equivalent);
        assert!(!corrupted_report.budget_exceeded);

        // Duplicate TAR member paths also fail closed.
        let duplicate_tar = raw_tar(&[
            RawTarEntry {
                name: "dup.txt",
                typeflag: b'0',
                linkname: "",
                payload: b"one",
            },
            RawTarEntry {
                name: "dup.txt",
                typeflag: b'0',
                linkname: "",
                payload: b"two",
            },
        ]);
        let duplicate_report =
            compare_archives(&duplicate_tar, &duplicate_tar, &ArchiveLimits::default());
        assert!(!duplicate_report.complete_coverage);
        assert!(!duplicate_report.decoded_members_equivalent);
        assert!(!duplicate_report.budget_exceeded);
    }

    #[test]
    fn extract_zip_member_bounded_reads_deflated_and_rejects_oversized() {
        const WORKBOOK: &[u8] = b"<workbook><sheets><sheet name=\"Sheet1\"/></sheets></workbook>";
        let zip = build_zip(&[
            entry("xl/workbook.xml", WORKBOOK, 8),
            entry("xl/styles.xml", b"<styleSheet/>", 0),
        ]);
        let extracted = extract_zip_member_bounded(&zip, "xl/workbook.xml", 4096).unwrap();
        assert_eq!(extracted.as_slice(), WORKBOOK);

        let exact = extract_zip_member_bounded(&zip, "xl/workbook.xml", WORKBOOK.len()).unwrap();
        assert_eq!(exact.as_slice(), WORKBOOK);

        let oversized = extract_zip_member_bounded(&zip, "xl/workbook.xml", WORKBOOK.len() - 1);
        assert!(oversized.is_err());

        let missing = extract_zip_member_bounded(&zip, "xl/missing.xml", 4096);
        assert!(missing.is_err());

        let duplicate = build_zip(&[
            entry("xl/workbook.xml", b"first", 0),
            entry("xl/workbook.xml", b"second", 8),
        ]);
        let duplicate_err = extract_zip_member_bounded(&duplicate, "xl/workbook.xml", 4096);
        assert!(duplicate_err.is_err());

        let unsafe_zip = build_zip(&[entry("../evil.xml", b"evil", 0)]);
        let unsafe_err = extract_zip_member_bounded(&unsafe_zip, "../evil.xml", 4096);
        assert!(unsafe_err.is_err());
    }

    #[test]
    fn scan_archive_members_lists_decodes_and_respects_byte_budget() {
        let zip = build_zip(&[
            entry("a.txt", b"hello", 0),
            entry("dir/b.txt", b"deflated payload", 8),
        ]);
        let scan = scan_archive_members(&zip, &ArchiveLimits::default());
        assert!(scan.parse_ok);
        assert!(!scan.budget_exceeded);
        assert_eq!(scan.members.len(), 2);
        assert_eq!(scan.members[0].path, "a.txt");
        assert_eq!(scan.members[0].method, 0);
        assert_eq!(scan.members[0].declared_size, 5);
        assert_eq!(scan.members[0].bytes.as_deref(), Some(&b"hello"[..]));
        assert_eq!(scan.members[1].path, "dir/b.txt");
        assert_eq!(scan.members[1].method, 8);
        assert_eq!(scan.members[1].declared_size, 16);
        assert_eq!(
            scan.members[1].bytes.as_deref(),
            Some(&b"deflated payload"[..])
        );

        let tar = build_tar(&[("a.txt", b"hello"), ("dir/b.txt", b"world")]);
        let tar_scan = scan_archive_members(&tar, &ArchiveLimits::default());
        assert!(tar_scan.parse_ok);
        assert!(!tar_scan.budget_exceeded);
        assert_eq!(tar_scan.members.len(), 2);
        assert_eq!(tar_scan.members[0].method, 0);
        assert_eq!(tar_scan.members[1].path, "dir/b.txt");
        assert_eq!(tar_scan.members[1].bytes.as_deref(), Some(&b"world"[..]));

        let limits = ArchiveLimits {
            max_uncompressed_bytes: 7,
            ..ArchiveLimits::default()
        };
        let budget_scan = scan_archive_members(&tar, &limits);
        assert!(budget_scan.parse_ok);
        assert!(budget_scan.budget_exceeded);
        assert_eq!(budget_scan.members.len(), 2);
        assert_eq!(budget_scan.members[0].bytes.as_deref(), Some(&b"hello"[..]));
        assert!(budget_scan.members[1].bytes.is_none());
    }
}
