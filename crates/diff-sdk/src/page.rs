//! Deterministic result paging, cursor binding and byte/item budgets.
//!
//! One comparison result is converted once into a [`PagedResult`]: a stable
//! order of [`PageItem`]s (ordinal `0..`) plus a [`CursorBinding`] that ties
//! pagination cursors to the exact job, request and result they were produced
//! for. [`PageResponse`]s are then served in slices bounded by item count and
//! serialized byte size, with opaque tamper-evident cursors
//! (`dc1.<hex>.<tag>`).
//!
//! Paging never mutates the result. Repeated or out-of-order requests for the
//! same page return identical responses and leave
//! [`ConsumptionProgress`] unchanged once the corresponding ordinals were
//! already served.

#[cfg(feature = "directory")]
use diff_core::Importance;
use diff_core::{
    Change, CompareMode, CompareResult, ContentRevision, CoverageState, LimitKind, ResolvedSource,
    SourceInput, SCHEMA_VERSION,
};
use serde::{Deserialize, Serialize};

use crate::types::{
    usable_request_id, CompareInput, CompareOutcome, CompareResponse, ResponseStatus, SdkError,
    SdkErrorCode, SdkRequest,
};

/// Version tag of the deterministic page ordering (`path-then-ordinal-v1`).
pub const PAGE_ORDER_VERSION: &str = "path-then-ordinal-v1";

/// Cursor payload format version stored in the `v` field.
const CURSOR_VERSION: u8 = 1;

/// Cursor token prefix.
const CURSOR_PREFIX: &str = "dc1.";

/// Cursor checksum domain separation prefix.
const CURSOR_TAG_CONTEXT: &[u8] = b"diff-sdk/cursor/1\0";

/// Maximum number of hex characters of the BLake3 digest used as cursor tag.
const CURSOR_TAG_HEX_LEN: usize = 32;

/// Per-page item count and serialized byte budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageLimit {
    /// Maximum number of [`PageItem`]s returned in one page.
    pub max_items: u32,
    /// Maximum total serialized JSON bytes of the returned items.
    pub max_bytes: u64,
}

impl Default for PageLimit {
    fn default() -> Self {
        Self {
            max_items: 64,
            max_bytes: 1_048_576,
        }
    }
}

/// Request for one page of a completed job result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageRequest {
    /// Job whose paged result is requested.
    pub job_id: String,
    /// Opaque continuation cursor returned as `next_cursor` by a previous page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    /// Optional per-page budget override; defaults to [`PageLimit::default`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<PageLimit>,
    /// Optional readiness wait in milliseconds for background jobs.
    #[serde(default)]
    pub wait_ms: u64,
}

/// One located change in deterministic page order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageItem {
    /// Zero-based position in the ordered paged result.
    pub ordinal: u64,
    /// Normalized scope path the change belongs to.
    pub path: String,
    /// Zero-based index of the change inside its source result.
    pub change_index: u64,
    /// The located change itself.
    pub change: Change,
}

/// One served page of a paged result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page {
    /// Ordering version, always [`PAGE_ORDER_VERSION`].
    pub order_version: String,
    /// Ordinal of the first item in this page (equal to the cursor position).
    pub start_ordinal: u64,
    /// Ordinal one past the last item in this page.
    pub end_ordinal_exclusive: u64,
    /// Items returned in this page, in ordinal order.
    pub items: Vec<PageItem>,
    /// Sum of serialized JSON byte lengths of `items`.
    pub returned_bytes: u64,
    /// Budget applied to this page.
    pub limit_applied: PageLimit,
    /// True when the byte budget (rather than only the item count) limited
    /// this page.
    pub budget_truncated: bool,
    /// Cursor to pass back to fetch the next page, when `has_more` is true.
    pub next_cursor: Option<String>,
    /// Whether more items remain after this page.
    pub has_more: bool,
}

/// Wire response returned for one served page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageResponse {
    /// Result schema version (`diff-engine/1`).
    pub schema_version: String,
    /// Job the page belongs to.
    pub job_id: String,
    /// Request identifier echoed from the original comparison request.
    pub request_id: Option<String>,
    /// Terminal status of the original comparison response.
    pub status: ResponseStatus,
    /// Paging is read-only; always `true`.
    pub read_only: bool,
    /// No write-back is ever applicable; always `false`.
    pub applicable: bool,
    /// Whether the request carried a cursor.
    pub cursor_provided: bool,
    /// The served page.
    pub page: Page,
    /// Total change count before truncation, when known.
    pub total_changes: Option<u64>,
    /// Number of items available in the paged result.
    pub available_changes: u64,
    /// Whether the original comparison changes were truncated by limits.
    pub changes_truncated: bool,
    /// Coverage state of the original comparison result.
    pub coverage_state: CoverageState,
    /// Consumption progress after serving this page.
    pub progress: ConsumptionProgress,
}

/// Consumption lifecycle state of a paged result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsumptionState {
    /// No page has been served yet.
    NotStarted,
    /// Pages were served and more items remain.
    InProgress,
    /// All paged items have been served.
    Drained,
    /// Consumption was stopped by the job layer.
    Stopped,
}

/// Monotonic consumption progress of a paged result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsumptionProgress {
    /// Current consumption state.
    pub state: ConsumptionState,
    /// Number of advancing pages served.
    pub pages_served: u64,
    /// Total items emitted by advancing pages.
    pub items_emitted_total: u64,
    /// Highest ordinal served so far.
    pub highest_ordinal_served: Option<u64>,
    /// Ordinal immediately after the last served page.
    pub next_ordinal_after_last_page: u64,
    /// Whether the result has been fully drained.
    pub drained: bool,
}

impl Default for ConsumptionProgress {
    fn default() -> Self {
        Self {
            state: ConsumptionState::NotStarted,
            pages_served: 0,
            items_emitted_total: 0,
            highest_ordinal_served: None,
            next_ordinal_after_last_page: 0,
            drained: false,
        }
    }
}

/// Immutable binding that ties a paged result and its cursors to one job,
/// request, result and ordering version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CursorBinding {
    /// Job identifier.
    pub job_id: String,
    /// Original request identifier, when present.
    pub request_id: Option<String>,
    /// Normalized comparison scope.
    pub scope: String,
    /// Effective format of the response.
    pub format: Option<String>,
    /// Compare mode of the original request.
    pub mode: CompareMode,
    /// Profile id the result was computed under.
    pub profile_id: String,
    /// Rule revision the result was computed under.
    pub rule_revision: String,
    /// Semantic adapter version used, or a format-derived fallback.
    pub adapter_version: String,
    /// Content revision digest of the request rules.
    pub rules_digest: String,
    /// Left input locator (path, inline locator or directory root).
    pub left_locator: String,
    /// Right input locator (path, inline locator or directory root).
    pub right_locator: String,
    /// Left input revision (resolved, declared fallback or snapshot digest).
    pub left_revision: String,
    /// Right input revision (resolved, declared fallback or snapshot digest).
    pub right_revision: String,
    /// Paging order version, always [`PAGE_ORDER_VERSION`].
    pub order_version: String,
}

impl CursorBinding {
    /// Canonical JSON digest of this binding (`blake3:<hex>`).
    pub fn digest(&self) -> String {
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        ContentRevision::of_bytes(&bytes).0
    }
}

/// Flattened, deterministically ordered paged result for one job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PagedResult {
    /// Cursor binding for this result.
    pub binding: CursorBinding,
    /// Ordered change items; `items[i].ordinal == i`.
    pub items: Vec<PageItem>,
    /// Total change count before truncation, when known.
    pub total_changes: Option<u64>,
    /// Whether the original comparison changes were truncated by limits.
    pub changes_truncated: bool,
    /// Coverage state of the original comparison result.
    pub coverage_state: CoverageState,
    /// Terminal status of the original comparison response.
    pub status: ResponseStatus,
}

/// Collapse duplicate `/` and strip leading `./` and `/` prefixes, preserving
/// every other byte (including backslashes).
fn fold_separators(input: &str) -> String {
    let mut collapsed = String::with_capacity(input.len());
    let mut previous_was_slash = false;
    for ch in input.chars() {
        if ch == '/' {
            if !previous_was_slash {
                collapsed.push('/');
            }
            previous_was_slash = true;
        } else {
            collapsed.push(ch);
            previous_was_slash = false;
        }
    }
    let mut current = collapsed.as_str();
    loop {
        if let Some(rest) = current.strip_prefix("./") {
            current = rest;
        } else if let Some(rest) = current.strip_prefix('/') {
            current = rest;
        } else {
            break;
        }
    }
    current.to_string()
}

/// Normalize a scope path for cursor binding on Windows.
///
/// On Windows both `\` and `/` are directory separators, so backslashes become
/// `/` before folding. Case is preserved and no other component rewriting
/// happens.
#[cfg(windows)]
fn normalize_scope(input: &str) -> String {
    fold_separators(&input.replace('\\', "/"))
}

/// Normalize a scope path for cursor binding on non-Windows platforms.
///
/// POSIX backslashes are literal filename characters, so this is folding only;
/// rewriting `\` would collapse distinct POSIX paths such as `a\b.txt` and
/// `a/b.txt` onto the same scope.
#[cfg(not(windows))]
fn normalize_scope(input: &str) -> String {
    fold_separators(input)
}

/// Normalize a directory report `entry.rel` into a page item path.
///
/// `diff-local` already slash-normalizes relative paths, and on POSIX a
/// backslash inside a file name is a literal character, so the path is used
/// directly (after separator folding for robustness) without any `\` rewriting.
#[cfg(feature = "directory")]
fn normalize_directory_rel(rel: &str) -> String {
    fold_separators(rel)
}

/// Raw flattened item before ordinal assignment.
#[cfg(feature = "directory")]
struct RawItem {
    path: String,
    original_order: usize,
    change_index: u64,
    change: Change,
}

/// Sort flattened items by path bytes, then original order, then change index,
/// assigning ordinals `0..`.
#[cfg(feature = "directory")]
fn order_items(mut raw: Vec<RawItem>) -> Vec<PageItem> {
    raw.sort_by(|a, b| {
        a.path
            .as_bytes()
            .cmp(b.path.as_bytes())
            .then_with(|| a.original_order.cmp(&b.original_order))
            .then_with(|| a.change_index.cmp(&b.change_index))
    });
    raw.into_iter()
        .enumerate()
        .map(|(ordinal, item)| PageItem {
            ordinal: ordinal as u64,
            path: item.path,
            change_index: item.change_index,
            change: item.change,
        })
        .collect()
}

/// Fallback adapter version derived from the response format.
fn fallback_adapter_version(format: Option<&str>) -> &'static str {
    match format {
        Some("text") => "text-rules/1",
        Some("csv") => "csv-table/1",
        _ => "bytes/1",
    }
}

/// Digest of the request rules (`blake3:<hex>`).
fn rules_digest(request: &SdkRequest) -> String {
    let bytes = serde_json::to_vec(&request.request.rules).unwrap_or_default();
    ContentRevision::of_bytes(&bytes).0
}

/// `declared:` revision fallback for unread sources.
fn declared_revision(source: &SourceInput) -> String {
    let bytes = serde_json::to_vec(source).unwrap_or_default();
    format!("declared:{}", ContentRevision::of_bytes(&bytes).0)
}

/// Resolved revision when present, otherwise the declared-source fallback.
fn resolved_or_declared(resolved: &ResolvedSource, declared: &SourceInput) -> String {
    match &resolved.revision {
        Some(revision) => revision.0.clone(),
        None => declared_revision(declared),
    }
}

/// Left/right locators for the binding.
fn request_locators(request: &SdkRequest) -> (String, String) {
    match &request.input {
        CompareInput::Inline { .. } => (
            request.request.left.locator.clone(),
            request.request.right.locator.clone(),
        ),
        CompareInput::Files {
            left_path,
            right_path,
        } => (left_path.clone(), right_path.clone()),
        CompareInput::LocalDirectory {
            left_root,
            right_root,
            ..
        } => (left_root.clone(), right_root.clone()),
    }
}

/// Build the shared binding defaults from the request and response.
fn request_binding(
    job_id: &str,
    request: &SdkRequest,
    response: &CompareResponse,
) -> CursorBinding {
    let format = response.format.clone();
    let (left_locator, right_locator) = request_locators(request);
    CursorBinding {
        job_id: job_id.to_string(),
        request_id: response
            .request_id
            .clone()
            .or_else(|| usable_request_id(&request.request.request_id)),
        scope: normalize_scope(&request.request.scope),
        adapter_version: fallback_adapter_version(format.as_deref()).to_string(),
        format,
        mode: request.request.mode,
        profile_id: request.request.profile.id.clone(),
        rule_revision: request.request.profile.rule_revision.clone(),
        rules_digest: rules_digest(request),
        left_locator,
        right_locator,
        left_revision: declared_revision(&request.request.left),
        right_revision: declared_revision(&request.request.right),
        order_version: PAGE_ORDER_VERSION.to_string(),
    }
}

/// Build the paged result for a single pair comparison outcome.
fn build_pair_paged(
    job_id: &str,
    request: &SdkRequest,
    response: &CompareResponse,
    result: &CompareResult,
) -> PagedResult {
    let mut binding = request_binding(job_id, request, response);
    let path = binding.scope.clone();
    binding.profile_id = result.profile_id.clone();
    binding.rule_revision = result.rule_revision.clone();
    binding.adapter_version = result
        .adapter_version
        .clone()
        .unwrap_or_else(|| fallback_adapter_version(binding.format.as_deref()).to_string());
    binding.left_revision = resolved_or_declared(&result.left, &request.request.left);
    binding.right_revision = resolved_or_declared(&result.right, &request.request.right);

    let items: Vec<PageItem> = result
        .changes
        .iter()
        .enumerate()
        .map(|(index, change)| PageItem {
            ordinal: index as u64,
            path: path.clone(),
            change_index: index as u64,
            change: change.clone(),
        })
        .collect();
    let total_changes = result.total_changes.or(Some(result.changes.len() as u64));
    PagedResult {
        binding,
        items,
        total_changes,
        changes_truncated: result.changes_truncated,
        coverage_state: result.coverage.state,
        status: response.status,
    }
}

/// Structural page item for a directory entry whose pair outcome has no
/// compared result (presence difference, type conflict, unreadable pair or
/// unknown path). The item keeps pagination complete and self-consistent:
/// `total_changes` counts one entry per such item.
#[cfg(feature = "directory")]
fn structural_directory_item(
    entry_index: usize,
    rel: &str,
    outcome: &diff_local::scan::PairOutcome,
) -> RawItem {
    use diff_core::ChangeKind;
    use diff_local::scan::PairOutcome;

    let kind = match outcome {
        // Presence difference on one side; not a deletion claim, and the
        // scanner does not carry a byte size, so no span is attached.
        PairOutcome::LeftOnly { .. } => ChangeKind::LeftOnly,
        PairOutcome::RightOnly { .. } => ChangeKind::RightOnly,
        // TypeConflict, Unreadable, Unknown and Stale all report a changed
        // shape; detail text stays in the directory report, which `Change`
        // cannot represent without a wire/schema break.
        _ => ChangeKind::Changed,
    };
    RawItem {
        path: normalize_directory_rel(rel),
        original_order: entry_index,
        change_index: 0,
        change: Change::plain(kind, Importance::Major, None, None),
    }
}

/// Build the paged result for a directory comparison report.
#[cfg(feature = "directory")]
fn build_directory_paged(
    job_id: &str,
    request: &SdkRequest,
    response: &CompareResponse,
    report: &diff_local::scan::DirectoryReport,
) -> PagedResult {
    use diff_local::scan::{DirectoryState, PairOutcome};

    let mut binding = request_binding(job_id, request, response);
    binding.profile_id = report.profile_id.clone();
    binding.rule_revision = report.rule_revision.clone();
    binding.adapter_version = report.adapter_version.clone();
    binding.left_locator = report.left_root.clone();
    binding.right_locator = report.right_root.clone();
    let left_snapshot = serde_json::to_vec(&report.left_before.entries).unwrap_or_default();
    let right_snapshot = serde_json::to_vec(&report.right_before.entries).unwrap_or_default();
    binding.left_revision = ContentRevision::of_bytes(&left_snapshot).0;
    binding.right_revision = ContentRevision::of_bytes(&right_snapshot).0;

    let mut raw: Vec<RawItem> = Vec::new();
    let mut compared_total: u64 = 0;
    let mut structural_total: u64 = 0;
    let mut changes_truncated = false;
    let mut coverage_degraded = false;
    for (entry_index, entry) in report.entries.iter().enumerate() {
        match &entry.outcome {
            PairOutcome::Compared { result, .. } => {
                let path = normalize_directory_rel(&entry.rel);
                compared_total = compared_total
                    .saturating_add(result.total_changes.unwrap_or(result.changes.len() as u64));
                changes_truncated |= result.changes_truncated;
                for (change_index, change) in result.changes.iter().enumerate() {
                    raw.push(RawItem {
                        path: path.clone(),
                        original_order: entry_index,
                        change_index: change_index as u64,
                        change: change.clone(),
                    });
                }
            }
            // Every non-Compared outcome emits exactly one structural item so
            // no directory entry is silently dropped and `total_changes`
            // always counts at least the emitted items. Unreadable/Unknown
            // entries also degrade coverage: part of the tree could not be
            // fully judged.
            outcome @ (PairOutcome::LeftOnly { .. }
            | PairOutcome::RightOnly { .. }
            | PairOutcome::TypeConflict { .. }
            | PairOutcome::Unreadable { .. }
            | PairOutcome::Unknown { .. }
            | PairOutcome::Stale { .. }) => {
                structural_total = structural_total.saturating_add(1);
                coverage_degraded |= !matches!(
                    outcome,
                    PairOutcome::LeftOnly { .. } | PairOutcome::RightOnly { .. }
                );
                raw.push(structural_directory_item(entry_index, &entry.rel, outcome));
            }
        }
    }
    let items = order_items(raw);
    // Coverage follows the directory state unless an uncomparable entry (or an
    // incomplete scan) degrades it to Partial.
    let coverage_state = if coverage_degraded || report.state != DirectoryState::Complete {
        CoverageState::Partial
    } else {
        CoverageState::Complete
    };
    PagedResult {
        binding,
        items,
        total_changes: Some(compared_total.saturating_add(structural_total)),
        changes_truncated,
        coverage_state,
        status: response.status,
    }
}

/// Build the paged result for a response with an error outcome.
fn build_error_paged(
    job_id: &str,
    request: &SdkRequest,
    response: &CompareResponse,
) -> PagedResult {
    let binding = request_binding(job_id, request, response);
    PagedResult {
        binding,
        items: Vec::new(),
        total_changes: Some(0),
        changes_truncated: false,
        coverage_state: CoverageState::None,
        status: response.status,
    }
}

/// Flatten one comparison response into a [`PagedResult`].
pub(crate) fn build_paged_result(
    job_id: &str,
    request: &SdkRequest,
    response: &CompareResponse,
) -> PagedResult {
    match &response.outcome {
        CompareOutcome::Pair { result } => build_pair_paged(job_id, request, response, result),
        #[cfg(feature = "directory")]
        CompareOutcome::Directory { report } => {
            build_directory_paged(job_id, request, response, report)
        }
        CompareOutcome::Error { .. } => build_error_paged(job_id, request, response),
    }
}

/// Decoded cursor payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CursorPayload {
    v: u8,
    job: String,
    bind: String,
    pos: u64,
    exp_ms: u64,
}

/// Lower-case hex encoding.
fn encode_lower_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(DIGITS[(byte >> 4) as usize]));
        out.push(char::from(DIGITS[(byte & 0x0f) as usize]));
    }
    out
}

/// Decode strictly lower-case hex; returns `None` on any invalid digit,
/// odd length or uppercase character.
fn decode_lower_hex(hex: &str) -> Option<Vec<u8>> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    fn nibble(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for &[hi_byte, lo_byte] in bytes.as_chunks::<2>().0 {
        let high = nibble(hi_byte)?;
        let low = nibble(lo_byte)?;
        out.push((high << 4) | low);
    }
    Some(out)
}

/// First 32 hex characters of the BLake3 checksum over
/// `b"diff-sdk/cursor/1\0" + payload + b"\0" + binding_digest`.
fn cursor_tag(payload_bytes: &[u8], binding_digest: &str) -> String {
    let mut input = Vec::with_capacity(
        CURSOR_TAG_CONTEXT.len() + payload_bytes.len() + 1 + binding_digest.len(),
    );
    input.extend_from_slice(CURSOR_TAG_CONTEXT);
    input.extend_from_slice(payload_bytes);
    input.push(0);
    input.extend_from_slice(binding_digest.as_bytes());
    let digest = ContentRevision::of_bytes(&input).0;
    let hex = digest.strip_prefix("blake3:").unwrap_or(&digest);
    hex.chars().take(CURSOR_TAG_HEX_LEN).collect()
}

/// Encode a cursor token for `next_ordinal` bound to `binding`.
pub(crate) fn encode_cursor(
    binding: &CursorBinding,
    next_ordinal: u64,
    expires_at_ms: u64,
) -> String {
    let binding_digest = binding.digest();
    let payload = CursorPayload {
        v: CURSOR_VERSION,
        job: binding.job_id.clone(),
        bind: binding_digest.clone(),
        pos: next_ordinal,
        exp_ms: expires_at_ms,
    };
    let payload_bytes = serde_json::to_vec(&payload).unwrap_or_default();
    let tag = cursor_tag(&payload_bytes, &binding_digest);
    format!("{CURSOR_PREFIX}{}.{tag}", encode_lower_hex(&payload_bytes))
}

/// Build an `invalid_cursor` error referring to the `cursor` field.
fn invalid_cursor(message: impl Into<String>) -> SdkError {
    SdkError::new(SdkErrorCode::InvalidCursor, message).with_field("cursor")
}

/// Build a `limit_exceeded` / `return_bytes` error for the given field.
fn return_bytes_error(message: impl Into<String>, field: &str) -> SdkError {
    let mut error = SdkError::new(SdkErrorCode::LimitExceeded, message).with_field(field);
    error.limit = Some(LimitKind::ReturnBytes);
    error
}

/// Decode, canonical-check, authenticate and binding-check a cursor token.
fn decode_cursor(token: &str, binding: &CursorBinding) -> Result<CursorPayload, SdkError> {
    if token.is_empty() {
        return Err(invalid_cursor("cursor must not be empty"));
    }
    let Some(rest) = token.strip_prefix(CURSOR_PREFIX) else {
        return Err(invalid_cursor("cursor does not start with `dc1.`"));
    };
    let mut parts = rest.split('.');
    let (Some(hex), Some(tag), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(invalid_cursor(
            "cursor must have the form `dc1.<hex>.<tag>`",
        ));
    };
    let Some(payload_bytes) = decode_lower_hex(hex) else {
        return Err(invalid_cursor("cursor payload is not valid lower-case hex"));
    };
    let payload: CursorPayload = serde_json::from_slice(&payload_bytes)
        .map_err(|_| invalid_cursor("cursor payload is not valid JSON"))?;
    if payload.v != CURSOR_VERSION {
        return Err(invalid_cursor(format!(
            "unsupported cursor version {}",
            payload.v
        )));
    }
    let reserialized = serde_json::to_vec(&payload)
        .map_err(|_| invalid_cursor("cursor payload cannot be canonicalized"))?;
    if reserialized != payload_bytes {
        return Err(invalid_cursor("cursor payload is not canonical JSON"));
    }
    let binding_digest = binding.digest();
    let expected_tag = cursor_tag(&payload_bytes, &binding_digest);
    if tag != expected_tag {
        return Err(invalid_cursor("cursor checksum does not match"));
    }
    if payload.job != binding.job_id {
        return Err(invalid_cursor("cursor is bound to a different job"));
    }
    if payload.bind != binding_digest {
        return Err(invalid_cursor("cursor is bound to a different result"));
    }
    Ok(payload)
}

/// Serialized byte length of one page item.
fn item_wire_len(item: &PageItem) -> u64 {
    serde_json::to_vec(item)
        .map(|bytes| bytes.len() as u64)
        .unwrap_or(u64::MAX)
}

/// Serve the next page of `paged` under `request` and update `progress`.
///
/// `now_ms` is the current clock value and `expires_at_ms` is the job
/// expiration deadline. A cursor-carrying request follows
/// `now_ms >= payload.exp_ms || now_ms >= expires_at_ms` (the same inclusive
/// boundary used by the job layer and `JobStatus.expired`) and fails with
/// [`SdkErrorCode::CursorExpired`]. A first-frame request (`cursor: None`) is
/// checked against `expires_at_ms` at the top of the function and fails with
/// [`SdkErrorCode::JobExpired`], matching the job layer's no-cursor error for
/// an expired TTL. Cursor expiry is only consulted for requests that actually
/// carry a cursor.
pub(crate) fn next_page_from_result(
    paged: &PagedResult,
    request: &PageRequest,
    now_ms: u64,
    expires_at_ms: u64,
    progress: &mut ConsumptionProgress,
) -> Result<PageResponse, SdkError> {
    if request.cursor.is_none() && now_ms >= expires_at_ms {
        return Err(
            SdkError::new(SdkErrorCode::JobExpired, "job validity window expired")
                .with_field("job_id"),
        );
    }
    let limit = request.limit.unwrap_or_default();
    if limit.max_items == 0 {
        return Err(SdkError::new(
            SdkErrorCode::InvalidRequest,
            "page limit max_items must be at least 1",
        )
        .with_field("limit.max_items"));
    }
    if limit.max_bytes == 0 {
        return Err(return_bytes_error(
            "page limit max_bytes must be at least 1",
            "limit.max_bytes",
        ));
    }

    let total_items = paged.items.len() as u64;
    let (start, cursor_provided) = match &request.cursor {
        None => (0u64, false),
        Some(token) => {
            let payload = decode_cursor(token, &paged.binding)?;
            if now_ms >= payload.exp_ms {
                return Err(
                    SdkError::new(SdkErrorCode::CursorExpired, "cursor has expired")
                        .with_field("cursor"),
                );
            }
            if now_ms >= expires_at_ms {
                return Err(SdkError::new(
                    SdkErrorCode::CursorExpired,
                    "job has expired for this cursor",
                )
                .with_field("cursor"));
            }
            (payload.pos, true)
        }
    };
    if start > total_items || (start == total_items && total_items > 0) {
        return Err(invalid_cursor(
            "cursor position is out of range for this result",
        ));
    }

    let mut items: Vec<PageItem> = Vec::new();
    let mut returned_bytes: u64 = 0;
    let mut budget_truncated = false;

    if start < total_items {
        let start_index = start as usize;
        for item in &paged.items[start_index..] {
            let cost = item_wire_len(item);
            if items.len() as u64 >= u64::from(limit.max_items) {
                if cost > limit.max_bytes - returned_bytes {
                    budget_truncated = true;
                }
                break;
            }
            if items.is_empty() {
                if cost > limit.max_bytes {
                    return Err(return_bytes_error(
                        format!(
                            "page byte budget {} too small for item at ordinal {} (serialized cost {} bytes)",
                            limit.max_bytes, item.ordinal, cost
                        ),
                        "limit.max_bytes",
                    ));
                }
            } else if cost > limit.max_bytes - returned_bytes {
                budget_truncated = true;
                break;
            }
            returned_bytes += cost;
            items.push(item.clone());
        }
    }

    let end = start + items.len() as u64;
    let has_more = end < total_items;
    let next_cursor = if has_more {
        Some(encode_cursor(&paged.binding, end, expires_at_ms))
    } else {
        None
    };

    if !matches!(progress.state, ConsumptionState::Stopped)
        && end > progress.next_ordinal_after_last_page
    {
        progress.pages_served = progress.pages_served.saturating_add(1);
        progress.items_emitted_total = progress.items_emitted_total.saturating_add(end - start);
        progress.highest_ordinal_served = Some(end - 1);
        progress.next_ordinal_after_last_page = end;
        progress.state = if has_more {
            ConsumptionState::InProgress
        } else {
            ConsumptionState::Drained
        };
        progress.drained = !has_more;
    } else if !matches!(progress.state, ConsumptionState::Stopped)
        && total_items == 0
        && start == 0
        && progress.state == ConsumptionState::NotStarted
    {
        progress.pages_served = progress.pages_served.saturating_add(1);
        progress.state = ConsumptionState::Drained;
        progress.drained = true;
    }

    let page = Page {
        order_version: paged.binding.order_version.clone(),
        start_ordinal: start,
        end_ordinal_exclusive: end,
        items,
        returned_bytes,
        limit_applied: limit,
        budget_truncated,
        next_cursor,
        has_more,
    };
    Ok(PageResponse {
        schema_version: SCHEMA_VERSION.to_string(),
        job_id: paged.binding.job_id.clone(),
        request_id: paged.binding.request_id.clone(),
        status: paged.status,
        read_only: true,
        applicable: false,
        cursor_provided,
        page,
        total_changes: paged.total_changes,
        available_changes: paged.items.len() as u64,
        changes_truncated: paged.changes_truncated,
        coverage_state: paged.coverage_state,
        progress: progress.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ByteInput;
    use diff_core::{ByteSpan, ChangeKind, CompareRequest, Importance, Location, SourceInput};

    fn sample_inline_request(scope: &str, mode: CompareMode) -> SdkRequest {
        SdkRequest {
            format: None,
            request: CompareRequest::new(
                "req-1",
                scope,
                mode,
                SourceInput::new("left/demo.txt"),
                SourceInput::new("right/demo.txt"),
            ),
            input: CompareInput::Inline {
                left: ByteInput::utf8("alpha\nbeta\n"),
                right: ByteInput::utf8("alpha\ngamma\n"),
            },
        }
    }

    fn test_binding(job_id: &str) -> CursorBinding {
        CursorBinding {
            job_id: job_id.to_string(),
            request_id: Some("req-1".to_string()),
            scope: "dir/file.txt".to_string(),
            format: Some("text".to_string()),
            mode: CompareMode::Semantic,
            profile_id: "text/default".to_string(),
            rule_revision: "1".to_string(),
            adapter_version: "text-rules/1".to_string(),
            rules_digest: "blake3:rules".to_string(),
            left_locator: "left/demo.txt".to_string(),
            right_locator: "right/demo.txt".to_string(),
            left_revision: "blake3:left".to_string(),
            right_revision: "blake3:right".to_string(),
            order_version: PAGE_ORDER_VERSION.to_string(),
        }
    }

    fn sample_paged(job_id: &str, item_count: usize) -> PagedResult {
        let items = (0..item_count)
            .map(|index| PageItem {
                ordinal: index as u64,
                path: "dir/file.txt".to_string(),
                change_index: index as u64,
                change: Change::plain(
                    ChangeKind::Changed,
                    Importance::Major,
                    Some(Location {
                        span: ByteSpan::new(index as u64, index as u64 + 1),
                        line: Some(1),
                        normalized: None,
                    }),
                    None,
                ),
            })
            .collect();
        PagedResult {
            binding: test_binding(job_id),
            items,
            total_changes: Some(item_count as u64),
            changes_truncated: false,
            coverage_state: CoverageState::Complete,
            status: ResponseStatus::Completed,
        }
    }

    fn page_request(cursor: Option<&str>, max_items: u32, max_bytes: u64) -> PageRequest {
        PageRequest {
            job_id: "job-1".to_string(),
            cursor: cursor.map(str::to_string),
            limit: Some(PageLimit {
                max_items,
                max_bytes,
            }),
            wait_ms: 0,
        }
    }

    fn wire_len(item: &PageItem) -> u64 {
        serde_json::to_vec(item).unwrap().len() as u64
    }

    #[test]
    fn normalize_scope_and_directory_rel_cases() {
        // Scope normalization: Windows separator folding on Windows, folding
        // only on POSIX (backslash is a literal filename character there).
        #[cfg(windows)]
        {
            assert_eq!(normalize_scope("a\\b\\c.txt"), "a/b/c.txt");
            assert_eq!(normalize_scope(".\\dir\\..\\file"), "dir/../file");
            assert_eq!(normalize_scope(".//./a\\\\b.txt"), "a/b.txt");
        }
        #[cfg(not(windows))]
        {
            // POSIX literal backslash names must survive normalization and
            // must not collide with the slash-separated path.
            assert_eq!(normalize_scope("a\\b.txt"), "a\\b.txt");
            assert_eq!(normalize_scope("a/b.txt"), "a/b.txt");
            assert_ne!(normalize_scope("a\\b.txt"), normalize_scope("a/b.txt"));
        }
        assert_eq!(normalize_scope("a/b/c.txt"), "a/b/c.txt");
        assert_eq!(normalize_scope("a//b///c.txt"), "a/b/c.txt");
        assert_eq!(normalize_scope("./a/b.txt"), "a/b.txt");
        assert_eq!(normalize_scope("/a/b.txt"), "a/b.txt");
        assert_eq!(normalize_scope("A/B.TXT"), "A/B.TXT");
        assert_eq!(normalize_scope("/"), "");
        assert_eq!(normalize_scope("./"), "");
        assert_eq!(normalize_scope(""), "");

        // Directory rel paths are slash-normalized by diff-local and never
        // backslash-rewritten on any platform.
        #[cfg(feature = "directory")]
        {
            assert_eq!(normalize_directory_rel("a\\b.txt"), "a\\b.txt");
            assert_eq!(normalize_directory_rel("a/b.txt"), "a/b.txt");
            assert_eq!(normalize_directory_rel("./a//b.txt"), "a/b.txt");
        }
    }

    #[test]
    fn build_paged_result_pair_binding_and_items() {
        let request = sample_inline_request("sub\\dir//file.txt", CompareMode::Semantic);
        let response = crate::compare(&request);
        assert_eq!(response.status, ResponseStatus::Completed);
        let paged = build_paged_result("job-7", &request, &response);
        let expected_scope = if cfg!(windows) {
            "sub/dir/file.txt"
        } else {
            "sub\\dir/file.txt"
        };
        assert_eq!(paged.status, ResponseStatus::Completed);
        assert_eq!(paged.binding.job_id, "job-7");
        assert_eq!(paged.binding.request_id.as_deref(), Some("req-1"));
        assert_eq!(paged.binding.scope, expected_scope);
        assert_eq!(paged.binding.format.as_deref(), Some("text"));
        assert_eq!(paged.binding.mode, CompareMode::Semantic);
        assert_eq!(paged.binding.profile_id, "text/default");
        assert_eq!(paged.binding.rule_revision, "1");
        assert_eq!(paged.binding.adapter_version, "text-rules/1");
        assert_eq!(paged.binding.order_version, PAGE_ORDER_VERSION);
        assert_eq!(paged.binding.left_locator, "left/demo.txt");
        assert_eq!(paged.binding.right_locator, "right/demo.txt");
        assert!(paged.binding.left_revision.starts_with("blake3:"));
        assert!(paged.binding.right_revision.starts_with("blake3:"));
        let expected_rules =
            ContentRevision::of_bytes(&serde_json::to_vec(&request.request.rules).unwrap()).0;
        assert_eq!(paged.binding.rules_digest, expected_rules);

        let result = match &response.outcome {
            CompareOutcome::Pair { result } => result,
            other => panic!("unexpected outcome {other:?}"),
        };
        assert!(!result.changes.is_empty());
        assert_eq!(paged.items.len(), result.changes.len());
        for (index, item) in paged.items.iter().enumerate() {
            assert_eq!(item.ordinal, index as u64);
            assert_eq!(item.change_index, index as u64);
            assert_eq!(item.path, expected_scope);
            assert_eq!(item.change, result.changes[index]);
        }
        assert_eq!(paged.total_changes, Some(result.changes.len() as u64));
        assert_eq!(paged.changes_truncated, result.changes_truncated);
        assert_eq!(paged.coverage_state, result.coverage.state);

        let again = build_paged_result("job-7", &request, &response);
        assert_eq!(paged.binding.digest(), again.binding.digest());
        assert_eq!(paged, again);
    }

    #[test]
    fn build_paged_result_quick_uses_declared_revision() {
        let request = sample_inline_request("quick.txt", CompareMode::Quick);
        let response = crate::compare(&request);
        assert!(matches!(response.outcome, CompareOutcome::Pair { .. }));
        let paged = build_paged_result("job-q", &request, &response);
        let expected_left = declared_revision(&request.request.left);
        assert!(expected_left.starts_with("declared:blake3:"));
        assert_eq!(paged.binding.left_revision, expected_left);
        assert_eq!(
            paged.binding.right_revision,
            declared_revision(&request.request.right)
        );
    }

    #[test]
    fn build_paged_result_error_outcome() {
        let mut request = sample_inline_request("err.txt", CompareMode::Exact);
        request.input = CompareInput::Files {
            left_path: "C:/tmp/left.txt".to_string(),
            right_path: "C:/tmp/right.txt".to_string(),
        };
        request.format = Some("bytes".to_string());
        let search = crate::compare(&request);
        let error = match search.outcome {
            CompareOutcome::Error { error } => error,
            other => panic!("expected error outcome, got {other:?}"),
        };
        let response = CompareResponse {
            schema_version: SCHEMA_VERSION.to_string(),
            request_id: Some("req-err".to_string()),
            format: Some("bytes".to_string()),
            status: ResponseStatus::Failed,
            read_only: true,
            applicable: false,
            outcome: CompareOutcome::Error { error },
        };
        let paged = build_paged_result("job-e", &request, &response);
        assert!(paged.items.is_empty());
        assert_eq!(paged.total_changes, Some(0));
        assert!(!paged.changes_truncated);
        assert_eq!(paged.coverage_state, CoverageState::None);
        assert_eq!(paged.status, ResponseStatus::Failed);
        assert_eq!(paged.binding.left_locator, "C:/tmp/left.txt");
        assert_eq!(paged.binding.right_locator, "C:/tmp/right.txt");
        assert_eq!(paged.binding.adapter_version, "bytes/1");
        assert_eq!(paged.binding.profile_id, "text/default");
        assert_eq!(paged.binding.rule_revision, "1");
        assert_eq!(
            paged.binding.left_revision,
            declared_revision(&request.request.left)
        );
        assert_eq!(
            paged.binding.right_revision,
            declared_revision(&request.request.right)
        );
        assert_eq!(paged.binding.scope, "err.txt");
    }

    #[test]
    fn page_request_serde_skips_none_and_defaults_wait() {
        let request = PageRequest {
            job_id: "job-1".to_string(),
            cursor: None,
            limit: None,
            wait_ms: 0,
        };
        let value = serde_json::to_value(&request).unwrap();
        assert!(value.get("cursor").is_none());
        assert!(value.get("limit").is_none());
        assert_eq!(value["wait_ms"], 0);
        let decoded: PageRequest = serde_json::from_str(r#"{"job_id":"job-1"}"#).unwrap();
        assert_eq!(decoded, request);
        assert_eq!(PageLimit::default().max_items, 64);
        assert_eq!(PageLimit::default().max_bytes, 1_048_576);
        assert_eq!(
            ConsumptionProgress::default().state,
            ConsumptionState::NotStarted
        );
    }

    #[test]
    fn zero_limits_are_rejected() {
        let paged = sample_paged("job-1", 3);
        let mut progress = ConsumptionProgress::default();

        let items_err = next_page_from_result(
            &paged,
            &page_request(None, 0, 1024),
            0,
            10_000,
            &mut progress,
        )
        .unwrap_err();
        assert_eq!(items_err.code, SdkErrorCode::InvalidRequest);
        assert_eq!(items_err.field.as_deref(), Some("limit.max_items"));

        let bytes_err =
            next_page_from_result(&paged, &page_request(None, 10, 0), 0, 10_000, &mut progress)
                .unwrap_err();
        assert_eq!(bytes_err.code, SdkErrorCode::LimitExceeded);
        assert_eq!(bytes_err.limit, Some(LimitKind::ReturnBytes));
        assert_eq!(bytes_err.field.as_deref(), Some("limit.max_bytes"));
        assert_eq!(progress, ConsumptionProgress::default());
    }

    #[test]
    fn empty_result_and_empty_cursor_pos_zero() {
        let paged = sample_paged("job-1", 0);
        let mut progress = ConsumptionProgress::default();
        let response = next_page_from_result(
            &paged,
            &page_request(None, 4, 1024),
            0,
            10_000,
            &mut progress,
        )
        .unwrap();
        assert!(response.page.items.is_empty());
        assert_eq!(response.page.start_ordinal, 0);
        assert_eq!(response.page.end_ordinal_exclusive, 0);
        assert_eq!(response.page.returned_bytes, 0);
        assert!(!response.page.has_more);
        assert!(response.page.next_cursor.is_none());
        assert!(!response.page.budget_truncated);
        assert!(!response.cursor_provided);
        assert_eq!(response.available_changes, 0);
        assert_eq!(response.total_changes, Some(0));
        assert!(response.read_only);
        assert!(!response.applicable);
        // Empty results are drained by the first served page and stay
        // idempotent on repeats.
        assert_eq!(response.progress.state, ConsumptionState::Drained);
        assert!(response.progress.drained);
        assert_eq!(response.progress.pages_served, 1);
        assert_eq!(response.progress.next_ordinal_after_last_page, 0);
        assert_eq!(progress.state, ConsumptionState::Drained);

        let token = encode_cursor(&paged.binding, 0, 10_000);
        let with_cursor = next_page_from_result(
            &paged,
            &page_request(Some(&token), 4, 1024),
            0,
            10_000,
            &mut progress,
        )
        .unwrap();
        assert!(with_cursor.page.items.is_empty());
        assert!(with_cursor.cursor_provided);
        assert!(!with_cursor.page.has_more);
        assert_eq!(with_cursor.progress, response.progress);
        assert_eq!(progress.pages_served, 1);
    }

    #[test]
    fn paging_walks_all_items_and_is_idempotent() {
        let paged = sample_paged("job-1", 5);
        let mut progress = ConsumptionProgress::default();

        // First page.
        let first = next_page_from_result(
            &paged,
            &page_request(None, 2, 1_048_576),
            10,
            5_000,
            &mut progress,
        )
        .unwrap();
        assert_eq!(first.schema_version, SCHEMA_VERSION);
        assert_eq!(first.job_id, "job-1");
        assert_eq!(first.request_id.as_deref(), Some("req-1"));
        assert_eq!(first.status, ResponseStatus::Completed);
        assert_eq!(first.available_changes, 5);
        assert_eq!(first.total_changes, Some(5));
        assert!(!first.cursor_provided);
        assert_eq!(first.page.order_version, PAGE_ORDER_VERSION);
        assert_eq!(first.page.start_ordinal, 0);
        assert_eq!(first.page.end_ordinal_exclusive, 2);
        assert_eq!(first.page.items.len(), 2);
        assert_eq!(first.page.items[0].ordinal, 0);
        assert_eq!(first.page.items[1].ordinal, 1);
        assert!(first.page.next_cursor.is_some());
        assert!(first.page.has_more);
        assert!(!first.page.budget_truncated);
        assert_eq!(
            first.page.returned_bytes,
            wire_len(&paged.items[0]) + wire_len(&paged.items[1])
        );
        assert_eq!(
            first.page.limit_applied,
            PageLimit {
                max_items: 2,
                max_bytes: 1_048_576
            }
        );
        assert_eq!(first.progress.state, ConsumptionState::InProgress);
        assert_eq!(first.progress.pages_served, 1);
        assert_eq!(first.progress.items_emitted_total, 2);
        assert_eq!(first.progress.highest_ordinal_served, Some(1));
        assert_eq!(first.progress.next_ordinal_after_last_page, 2);
        assert!(!first.progress.drained);

        // Repeating the same page yields an identical response and no progress drift.
        let repeat = next_page_from_result(
            &paged,
            &page_request(None, 2, 1_048_576),
            10,
            5_000,
            &mut progress,
        )
        .unwrap();
        assert_eq!(first, repeat);
        assert_eq!(progress.pages_served, 1);

        // Second page through the cursor.
        let cursor = first.page.next_cursor.clone().unwrap();
        let second = next_page_from_result(
            &paged,
            &page_request(Some(&cursor), 2, 1_048_576),
            10,
            5_000,
            &mut progress,
        )
        .unwrap();
        assert!(second.cursor_provided);
        assert_eq!(second.page.start_ordinal, 2);
        assert_eq!(second.page.end_ordinal_exclusive, 4);
        assert_eq!(second.page.items[0].ordinal, 2);
        assert!(second.page.has_more);
        assert_eq!(second.progress.pages_served, 2);
        assert_eq!(second.progress.items_emitted_total, 4);
        assert_eq!(second.progress.highest_ordinal_served, Some(3));
        assert_eq!(second.progress.next_ordinal_after_last_page, 4);

        // Last page.
        let last_cursor = second.page.next_cursor.clone().unwrap();
        let last = next_page_from_result(
            &paged,
            &page_request(Some(&last_cursor), 2, 1_048_576),
            10,
            5_000,
            &mut progress,
        )
        .unwrap();
        assert_eq!(last.page.start_ordinal, 4);
        assert_eq!(last.page.end_ordinal_exclusive, 5);
        assert_eq!(last.page.items.len(), 1);
        assert!(!last.page.has_more);
        assert!(last.page.next_cursor.is_none());
        assert_eq!(last.progress.state, ConsumptionState::Drained);
        assert!(last.progress.drained);
        assert_eq!(last.progress.pages_served, 3);
        assert_eq!(last.progress.items_emitted_total, 5);
        assert_eq!(last.progress.highest_ordinal_served, Some(4));
        assert_eq!(last.progress.next_ordinal_after_last_page, 5);

        // Repeating the last page is idempotent.
        let last_repeat = next_page_from_result(
            &paged,
            &page_request(Some(&last_cursor), 2, 1_048_576),
            10,
            5_000,
            &mut progress,
        )
        .unwrap();
        assert_eq!(last, last_repeat);
        assert_eq!(progress.pages_served, 3);
    }

    #[test]
    fn out_of_order_page_leaves_progress_unchanged() {
        let paged = sample_paged("job-1", 5);
        let mut progress = ConsumptionProgress::default();
        let wide = next_page_from_result(
            &paged,
            &page_request(None, 3, 1_048_576),
            0,
            5_000,
            &mut progress,
        )
        .unwrap();
        assert_eq!(wide.progress.items_emitted_total, 3);
        let narrow = next_page_from_result(
            &paged,
            &page_request(None, 2, 1_048_576),
            0,
            5_000,
            &mut progress,
        )
        .unwrap();
        assert_eq!(narrow.page.items.len(), 2);
        assert_eq!(narrow.progress, wide.progress);
        assert_eq!(progress.pages_served, 1);
    }

    #[test]
    fn byte_budget_truncation_and_over_budget_first_item() {
        let paged = sample_paged("job-1", 3);
        let costs: Vec<u64> = paged.items.iter().map(wire_len).collect();
        let mut progress = ConsumptionProgress::default();

        // First item alone exceeds the byte budget.
        let too_small = costs[0] - 1;
        let err = next_page_from_result(
            &paged,
            &page_request(None, 10, too_small),
            0,
            5_000,
            &mut progress,
        )
        .unwrap_err();
        assert_eq!(err.code, SdkErrorCode::LimitExceeded);
        assert_eq!(err.limit, Some(LimitKind::ReturnBytes));
        assert_eq!(err.field.as_deref(), Some("limit.max_bytes"));
        assert!(err.message.contains("ordinal 0"), "{}", err.message);
        assert!(
            err.message.contains(&costs[0].to_string()),
            "{}",
            err.message
        );
        assert!(
            err.message.contains(&too_small.to_string()),
            "{}",
            err.message
        );
        assert_eq!(progress, ConsumptionProgress::default());

        // Budget fits exactly two items, third is cut by the byte budget.
        let budget = costs[0] + costs[1];
        let response = next_page_from_result(
            &paged,
            &page_request(None, 10, budget),
            0,
            5_000,
            &mut progress,
        )
        .unwrap();
        assert_eq!(response.page.items.len(), 2);
        assert_eq!(response.page.returned_bytes, budget);
        assert!(response.page.budget_truncated);
        assert!(response.page.has_more);
        assert!(response.page.next_cursor.is_some());
        assert_eq!(response.page.end_ordinal_exclusive, 2);

        // Item-count stop with room in the byte budget is not budget_truncated.
        let count_stop = next_page_from_result(
            &paged,
            &page_request(None, 1, 1_048_576),
            0,
            5_000,
            &mut ConsumptionProgress::default(),
        )
        .unwrap();
        assert!(!count_stop.page.budget_truncated);
        assert!(count_stop.page.has_more);

        // Item-count stop where the next item would not fit is budget_truncated.
        let count_and_budget = next_page_from_result(
            &paged,
            &page_request(None, 1, costs[0]),
            0,
            5_000,
            &mut ConsumptionProgress::default(),
        )
        .unwrap();
        assert_eq!(count_and_budget.page.items.len(), 1);
        assert!(count_and_budget.page.budget_truncated);
        assert!(count_and_budget.page.has_more);

        // Huge budget serves everything.
        let all = next_page_from_result(
            &paged,
            &page_request(None, 10, 1_048_576),
            0,
            5_000,
            &mut ConsumptionProgress::default(),
        )
        .unwrap();
        assert_eq!(all.page.items.len(), 3);
        assert!(!all.page.budget_truncated);
        assert!(!all.page.has_more);
        assert!(all.page.next_cursor.is_none());
    }

    #[test]
    fn cursor_tamper_and_validation_errors() {
        let paged = sample_paged("job-1", 4);
        let token = encode_cursor(&paged.binding, 1, 100_000);
        let mut progress = ConsumptionProgress::default();
        let run = |cursor: &str, progress: &mut ConsumptionProgress| {
            next_page_from_result(
                &paged,
                &page_request(Some(cursor), 2, 1_048_576),
                0,
                200_000,
                progress,
            )
        };
        let assert_invalid = |err: SdkError, label: &str| {
            assert_eq!(err.code, SdkErrorCode::InvalidCursor, "{label}: {err:?}");
            assert_eq!(err.field.as_deref(), Some("cursor"), "{label}");
        };

        // Valid token works.
        let ok = run(&token, &mut progress).unwrap();
        assert!(ok.cursor_provided);
        assert_eq!(ok.page.start_ordinal, 1);

        // Empty cursor.
        assert_invalid(run("", &mut progress).unwrap_err(), "empty");

        // Wrong prefix.
        assert_invalid(run("dc2.payload.tag", &mut progress).unwrap_err(), "prefix");
        assert_invalid(
            run("not-a-cursor", &mut progress).unwrap_err(),
            "not a cursor",
        );

        // Tampered hex payload.
        let prefix_len = CURSOR_PREFIX.len();
        let mut chars: Vec<char> = token.chars().collect();
        let payload_char = chars[prefix_len];
        chars[prefix_len] = if payload_char == '0' { '1' } else { '0' };
        let tampered_payload: String = chars.into_iter().collect();
        assert_invalid(
            run(&tampered_payload, &mut progress).unwrap_err(),
            "payload",
        );

        // Tampered tag.
        let mut tag_chars: Vec<char> = token.chars().collect();
        let last_index = tag_chars.len() - 1;
        let last_char = tag_chars[last_index];
        tag_chars[last_index] = if last_char == '0' { '1' } else { '0' };
        let tampered_tag: String = tag_chars.into_iter().collect();
        assert_invalid(run(&tampered_tag, &mut progress).unwrap_err(), "tag");

        // Uppercase hex in payload is rejected even though the tag stays intact.
        let uppercase_payload = format!(
            "{}{}{}",
            &token[..prefix_len],
            token[prefix_len..prefix_len + 2].to_ascii_uppercase(),
            &token[prefix_len + 2..]
        );
        assert_invalid(
            run(&uppercase_payload, &mut progress).unwrap_err(),
            "uppercase",
        );

        // Cursor from another job / another binding.
        let other = sample_paged("job-2", 4);
        let foreign = encode_cursor(&other.binding, 1, 100_000);
        assert_invalid(run(&foreign, &mut progress).unwrap_err(), "foreign");

        // Non-canonical JSON with a valid checksum (v=2 also checked separately).
        let binding_digest = paged.binding.digest();
        let payload = CursorPayload {
            v: 1,
            job: "job-1".to_string(),
            bind: binding_digest.clone(),
            pos: 1,
            exp_ms: 100_000,
        };
        let canonical = serde_json::to_vec(&payload).unwrap();
        let spaced = String::from_utf8(canonical.clone())
            .unwrap()
            .replacen('{', "{ ", 1);
        let spaced_bytes = spaced.into_bytes();
        let spaced_token = format!(
            "dc1.{}.{}",
            encode_lower_hex(&spaced_bytes),
            cursor_tag(&spaced_bytes, &binding_digest)
        );
        assert_invalid(
            run(&spaced_token, &mut progress).unwrap_err(),
            "non canonical",
        );

        // Unknown version even with a valid checksum.
        let v2_payload = CursorPayload {
            v: 2,
            job: "job-1".to_string(),
            bind: binding_digest.clone(),
            pos: 1,
            exp_ms: 100_000,
        };
        let v2_bytes = serde_json::to_vec(&v2_payload).unwrap();
        let v2_token = format!(
            "dc1.{}.{}",
            encode_lower_hex(&v2_bytes),
            cursor_tag(&v2_bytes, &binding_digest)
        );
        assert_invalid(run(&v2_token, &mut progress).unwrap_err(), "version");

        // Position out of range: pos == len (> 0) and pos > len.
        let at_end = encode_cursor(&paged.binding, 4, 100_000);
        assert_invalid(run(&at_end, &mut progress).unwrap_err(), "pos == len");
        let beyond = encode_cursor(&paged.binding, 5, 100_000);
        assert_invalid(run(&beyond, &mut progress).unwrap_err(), "pos > len");
    }

    #[test]
    fn cursor_expiry_checks() {
        let paged = sample_paged("job-1", 4);
        let token = encode_cursor(&paged.binding, 1, 1_000);
        let mut progress = ConsumptionProgress::default();

        let just_before = next_page_from_result(
            &paged,
            &page_request(Some(&token), 2, 1_048_576),
            999,
            5_000,
            &mut progress,
        )
        .unwrap();
        assert_eq!(just_before.page.start_ordinal, 1);

        let expired = next_page_from_result(
            &paged,
            &page_request(Some(&token), 2, 1_048_576),
            1_000,
            5_000,
            &mut progress,
        )
        .unwrap_err();
        assert_eq!(expired.code, SdkErrorCode::CursorExpired);
        assert_eq!(expired.field.as_deref(), Some("cursor"));

        let long_lived = encode_cursor(&paged.binding, 1, 100_000);
        let job_expired = next_page_from_result(
            &paged,
            &page_request(Some(&long_lived), 2, 1_048_576),
            5_000,
            5_000,
            &mut progress,
        )
        .unwrap_err();
        assert_eq!(job_expired.code, SdkErrorCode::CursorExpired);
        assert_eq!(job_expired.field.as_deref(), Some("cursor"));
    }

    #[test]
    fn first_page_without_cursor_checks_job_expiry() {
        let paged = sample_paged("job-1", 4);
        let mut progress = ConsumptionProgress::default();

        // First frame one millisecond before expiry still serves.
        let ok = next_page_from_result(
            &paged,
            &page_request(None, 2, 1_048_576),
            4_999,
            5_000,
            &mut progress,
        )
        .unwrap();
        assert_eq!(ok.page.items.len(), 2);
        assert!(!ok.cursor_provided);

        // First frame exactly at (and past) the deadline fails with
        // JobExpired on `job_id`, never serving items from an expired job.
        for now_ms in [5_000u64, 9_000] {
            let error = next_page_from_result(
                &paged,
                &page_request(None, 2, 1_048_576),
                now_ms,
                5_000,
                &mut progress,
            )
            .unwrap_err();
            assert_eq!(error.code, SdkErrorCode::JobExpired, "now={now_ms}");
            assert_eq!(error.field.as_deref(), Some("job_id"));
        }

        // Zero total items: expiry is still checked before serving an empty
        // page, and rejected requests never advance progress.
        let empty = sample_paged("job-2", 0);
        let mut empty_progress = ConsumptionProgress::default();
        let error = next_page_from_result(
            &empty,
            &page_request(None, 2, 1_048_576),
            5_000,
            5_000,
            &mut empty_progress,
        )
        .unwrap_err();
        assert_eq!(error.code, SdkErrorCode::JobExpired);
        assert_eq!(empty_progress, ConsumptionProgress::default());
    }

    #[cfg(feature = "directory")]
    mod directory_tests {
        use super::*;
        use diff_local::scan::{
            AdapterCalls, DirectoryReport, DirectorySnapshot, DirectoryState, PairOutcome,
            PairReport, SnapshotEntry,
        };

        fn directory_request() -> SdkRequest {
            SdkRequest {
                format: None,
                request: CompareRequest::new(
                    "req-dir",
                    "./dir//scope",
                    CompareMode::Semantic,
                    SourceInput::new("left/scope"),
                    SourceInput::new("right/scope"),
                ),
                input: CompareInput::LocalDirectory {
                    left_root: "L/root".to_string(),
                    right_root: "R/root".to_string(),
                    semantic_threshold_bytes: None,
                    quick_skip_on_metadata_match: None,
                },
            }
        }

        fn base_result(change_count: usize) -> CompareResult {
            let request = SdkRequest {
                format: None,
                request: CompareRequest::new(
                    "seed",
                    "seed.txt",
                    CompareMode::Semantic,
                    SourceInput::new("left/seed.txt"),
                    SourceInput::new("right/seed.txt"),
                ),
                input: CompareInput::Inline {
                    left: ByteInput::utf8("alpha\nbeta\n"),
                    right: ByteInput::utf8("alpha\ngamma\n"),
                },
            };
            let response = crate::compare(&request);
            let mut result = match response.outcome {
                CompareOutcome::Pair { result } => result,
                other => panic!("unexpected seed outcome {other:?}"),
            };
            result.changes = (0..change_count)
                .map(|index| {
                    Change::plain(
                        ChangeKind::Changed,
                        Importance::Major,
                        Some(Location {
                            span: ByteSpan::new(index as u64, index as u64 + 1),
                            line: Some(1),
                            normalized: None,
                        }),
                        None,
                    )
                })
                .collect();
            result.total_changes = None;
            result.changes_truncated = false;
            result
        }

        fn compared(change_count: usize) -> PairOutcome {
            PairOutcome::Compared {
                result: base_result(change_count),
                adapter: diff_local::scan::AdapterKind::None,
                quick: None,
                semantic_skip: None,
            }
        }

        fn snapshot_entry(rel: &str) -> SnapshotEntry {
            SnapshotEntry {
                rel: rel.to_string(),
                is_dir: false,
                is_link: false,
                is_special: false,
                link_target: None,
                listing_incomplete: false,
                size: 1,
                mtime_unix_seconds: Some(1),
                mtime_nanos: Some(0),
                content_revision: Some("blake3:seed".to_string()),
                content_hash_skipped: false,
                error: None,
            }
        }

        fn report(entries: Vec<PairReport>, state: DirectoryState) -> DirectoryReport {
            let left_before = DirectorySnapshot {
                entries: vec![snapshot_entry("a.txt")],
                scan_issues: Vec::new(),
            };
            let right_before = DirectorySnapshot {
                entries: vec![snapshot_entry("b.txt")],
                scan_issues: Vec::new(),
            };
            DirectoryReport {
                adapter_version: "dir-local/1".to_string(),
                state,
                results_valid: true,
                left_root: "L/root".to_string(),
                right_root: "R/root".to_string(),
                mode: CompareMode::Semantic,
                profile_id: "dir-profile".to_string(),
                rule_revision: "7".to_string(),
                entries,
                scan_issues: Vec::new(),
                adapter_calls: AdapterCalls::default(),
                left_before,
                left_after: DirectorySnapshot::default(),
                right_before,
                right_after: DirectorySnapshot::default(),
                read_only: true,
                drift: None,
                request_errors: Vec::new(),
                move_analysis: None,
            }
        }

        fn directory_response(report: DirectoryReport, status: ResponseStatus) -> CompareResponse {
            CompareResponse {
                schema_version: SCHEMA_VERSION.to_string(),
                request_id: Some("req-dir".to_string()),
                format: Some("local_directory".to_string()),
                status,
                read_only: true,
                applicable: false,
                outcome: CompareOutcome::Directory { report },
            }
        }

        #[test]
        fn directory_flattens_orders_and_summarizes() {
            let mut b_result = base_result(2);
            b_result.total_changes = Some(5);
            b_result.changes_truncated = true;
            let mut a_result = base_result(1);
            a_result.total_changes = Some(1);

            let entries = vec![
                PairReport {
                    rel: "b.txt".to_string(),
                    outcome: PairOutcome::Compared {
                        result: b_result,
                        adapter: diff_local::scan::AdapterKind::None,
                        quick: None,
                        semantic_skip: None,
                    },
                },
                PairReport {
                    rel: "a/z.txt".to_string(),
                    outcome: compared(1),
                },
                PairReport {
                    rel: "a.txt".to_string(),
                    outcome: PairOutcome::Compared {
                        result: a_result,
                        adapter: diff_local::scan::AdapterKind::None,
                        quick: None,
                        semantic_skip: None,
                    },
                },
                PairReport {
                    rel: "only-left.txt".to_string(),
                    outcome: PairOutcome::LeftOnly { is_dir: false },
                },
                PairReport {
                    rel: "c.txt".to_string(),
                    outcome: compared(0),
                },
            ];
            let dir_report = report(entries, DirectoryState::Complete);
            let expected_left_revision = ContentRevision::of_bytes(
                &serde_json::to_vec(&dir_report.left_before.entries).unwrap(),
            )
            .0;
            let expected_right_revision = ContentRevision::of_bytes(
                &serde_json::to_vec(&dir_report.right_before.entries).unwrap(),
            )
            .0;
            let response = directory_response(dir_report, ResponseStatus::Completed);
            let request = directory_request();
            let paged = build_paged_result("job-d", &request, &response);

            let paths: Vec<&str> = paged.items.iter().map(|item| item.path.as_str()).collect();
            assert_eq!(
                paths,
                vec!["a.txt", "a/z.txt", "b.txt", "b.txt", "only-left.txt"]
            );
            let ordinals: Vec<u64> = paged.items.iter().map(|item| item.ordinal).collect();
            assert_eq!(ordinals, vec![0, 1, 2, 3, 4]);
            let indices: Vec<u64> = paged.items.iter().map(|item| item.change_index).collect();
            assert_eq!(indices, vec![0, 0, 0, 1, 0]);

            assert_eq!(paged.total_changes, Some(1 + 1 + 5 + 1));
            assert!(paged.changes_truncated);
            assert_eq!(paged.coverage_state, CoverageState::Complete);
            assert_eq!(paged.status, ResponseStatus::Completed);
            assert_eq!(paged.binding.scope, "dir/scope");
            assert_eq!(paged.binding.adapter_version, "dir-local/1");
            assert_eq!(paged.binding.profile_id, "dir-profile");
            assert_eq!(paged.binding.rule_revision, "7");
            assert_eq!(paged.binding.left_locator, "L/root");
            assert_eq!(paged.binding.right_locator, "R/root");
            assert_eq!(paged.binding.left_revision, expected_left_revision);
            assert_eq!(paged.binding.right_revision, expected_right_revision);
        }

        #[test]
        fn directory_original_order_tiebreak_and_partial_state() {
            let entries = vec![
                PairReport {
                    rel: "tie.txt".to_string(),
                    outcome: compared(2),
                },
                PairReport {
                    rel: "tie.txt".to_string(),
                    outcome: compared(1),
                },
            ];
            let dir_report = report(entries, DirectoryState::Partial);
            let response = directory_response(dir_report, ResponseStatus::Partial);
            let paged = build_paged_result("job-d", &directory_request(), &response);
            let indices: Vec<(u64, u64)> = paged
                .items
                .iter()
                .map(|item| (item.ordinal, item.change_index))
                .collect();
            assert_eq!(indices, vec![(0, 0), (1, 1), (2, 0)]);
            assert_eq!(paged.coverage_state, CoverageState::Partial);
            assert_eq!(paged.status, ResponseStatus::Partial);
            assert_eq!(paged.total_changes, Some(3));
            assert!(!paged.changes_truncated);
        }

        #[test]
        fn directory_structural_outcomes_emit_items_and_degrade_coverage() {
            let entries = vec![
                PairReport {
                    rel: "left-only.txt".to_string(),
                    outcome: PairOutcome::LeftOnly { is_dir: false },
                },
                PairReport {
                    rel: "right-only.txt".to_string(),
                    outcome: PairOutcome::RightOnly { is_dir: false },
                },
                PairReport {
                    rel: "conflict.txt".to_string(),
                    outcome: PairOutcome::TypeConflict {
                        left_is_dir: true,
                        right_is_dir: false,
                        detail: "left is dir, right is file".to_string(),
                    },
                },
                PairReport {
                    rel: "unreadable.txt".to_string(),
                    outcome: PairOutcome::Unreadable {
                        side: diff_core::Side::Left,
                        reason: "permission denied".to_string(),
                    },
                },
                PairReport {
                    rel: "unknown.txt".to_string(),
                    outcome: PairOutcome::Unknown {
                        reason: diff_local::scan::UnknownReason::Cancelled,
                        detail: "cancelled".to_string(),
                    },
                },
                PairReport {
                    rel: "stale.txt".to_string(),
                    outcome: PairOutcome::Stale {
                        reason: "inputs changed".to_string(),
                    },
                },
                PairReport {
                    rel: "same.txt".to_string(),
                    outcome: compared(1),
                },
            ];
            let dir_report = report(entries, DirectoryState::Complete);
            let response = directory_response(dir_report, ResponseStatus::Completed);
            let paged = build_paged_result("job-d", &directory_request(), &response);

            // Every structural entry yields exactly one item, in path order.
            let paths: Vec<&str> = paged.items.iter().map(|item| item.path.as_str()).collect();
            assert_eq!(
                paths,
                vec![
                    "conflict.txt",
                    "left-only.txt",
                    "right-only.txt",
                    "same.txt",
                    "stale.txt",
                    "unknown.txt",
                    "unreadable.txt"
                ]
            );
            let kinds: Vec<ChangeKind> = paged.items.iter().map(|item| item.change.kind).collect();
            assert_eq!(
                kinds,
                vec![
                    ChangeKind::Changed,
                    ChangeKind::LeftOnly,
                    ChangeKind::RightOnly,
                    ChangeKind::Changed,
                    ChangeKind::Changed,
                    ChangeKind::Changed,
                    ChangeKind::Changed,
                ]
            );
            for item in &paged.items {
                assert_eq!(item.change.importance, Importance::Major);
                if item.path == "same.txt" {
                    assert!(item.change.left.is_some());
                } else {
                    assert!(item.change.left.is_none());
                    assert!(item.change.right.is_none());
                }
                assert_eq!(item.change_index, 0);
            }
            // Six structural entries + one compared entry with one change.
            assert_eq!(paged.total_changes, Some(7));
            assert!((paged.items.len() as u64) <= paged.total_changes.unwrap());
            // Unreadable/Unknown/Stale entries mean part of the tree could not
            // be judged, so a Complete scan degrades coverage to Partial.
            assert_eq!(paged.coverage_state, CoverageState::Partial);
            assert!(!paged.changes_truncated);
        }

        #[test]
        fn directory_left_only_only_keeps_complete_coverage() {
            let entries = vec![
                PairReport {
                    rel: "gone.txt".to_string(),
                    outcome: PairOutcome::LeftOnly { is_dir: false },
                },
                PairReport {
                    rel: "new.txt".to_string(),
                    outcome: PairOutcome::RightOnly { is_dir: false },
                },
            ];
            let dir_report = report(entries, DirectoryState::Complete);
            let response = directory_response(dir_report, ResponseStatus::Completed);
            let paged = build_paged_result("job-d", &directory_request(), &response);
            let paths: Vec<&str> = paged.items.iter().map(|item| item.path.as_str()).collect();
            assert_eq!(paths, vec!["gone.txt", "new.txt"]);
            assert_eq!(paged.total_changes, Some(2));
            assert_eq!(paged.coverage_state, CoverageState::Complete);
        }
    }
}
