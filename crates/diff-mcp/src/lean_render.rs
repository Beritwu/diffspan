//! Lean Markdown rendering helpers for high-leverage DiffSpan MCP tools.
//!
//! This module provides reusable, allocation-conscious rendering primitives
//! used by the MCP adapter's default `markdown` output mode:
//!
//! * UTF-8 safe truncation and whitespace collapsing with caller-supplied
//!   redaction.
//! * Match-centered excerpt windowing for search-style payloads.
//! * Lean one-line change rendering with correct left/right file
//!   attribution, CSV `row_key` preservation, and defensive masking of
//!   sensitive columns.
//! * Workbook sheet-level overviews with rename-candidate annotation and
//!   stratified round-robin change ordering.
//! * Compact metadata-only `structuredContent` summaries that omit bulky
//!   payload arrays.
//!
//! All rendering helpers are pure functions; redaction policy is injected by
//! the caller via a `&dyn Fn(&str) -> String` closure so this module stays
//! independent from any particular secret scanner or session state.

use std::collections::{HashMap, HashSet};

use serde_json::{json, Value};

/// Plan describing how to render a workbook-shaped diff in lean Markdown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkbookRenderPlan {
    /// Concise sheet-level overview lines emitted before cell lines.
    pub overview_lines: Vec<String>,
    /// Change indices ordered by strict round-robin across sheets.
    pub stratified_indices: Vec<usize>,
}

/// Truncate `text` to at most `max_chars` Unicode scalar values.
///
/// When truncation occurs, `"..."` is appended. Multi-byte UTF-8 sequences
/// are never split because iteration is over `char`s.
pub fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars).collect();
    out.push_str("...");
    out
}

/// Redact `text` and collapse consecutive whitespace into single ASCII spaces.
///
/// Leading and trailing whitespace is removed. `redact` is invoked exactly
/// once on the full input before collapsing, matching the existing MCP
/// redaction posture.
pub fn collapse_whitespace_redacted(text: &str, redact: &dyn Fn(&str) -> String) -> String {
    let redacted = redact(text);
    let mut out = String::with_capacity(redacted.len());
    let mut pending_space = false;
    for ch in redacted.chars() {
        if ch.is_whitespace() {
            if !out.is_empty() {
                pending_space = true;
            }
        } else {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            out.push(ch);
        }
    }
    out
}

/// Collapse whitespace, redact, and truncate to `max_chars` characters.
pub fn sanitize_excerpt(text: &str, max_chars: usize, redact: &dyn Fn(&str) -> String) -> String {
    let collapsed = collapse_whitespace_redacted(text, redact);
    truncate_chars(&collapsed, max_chars)
}

/// Find the earliest occurrence of `needle` in `haystack`.
///
/// Returns the half-open `(start, end)` index range in `haystack`.
fn find_char_pattern(haystack: &[char], needle: &[char]) -> Option<(usize, usize)> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let last_start = haystack.len() - needle.len();
    for start in 0..=last_start {
        if haystack[start..start + needle.len()]
            .iter()
            .eq(needle.iter())
        {
            return Some((start, start + needle.len()));
        }
    }
    None
}

/// Build a match-centered excerpt of at most `max_chars` characters.
///
/// The text is first redacted and whitespace-collapsed. If the result already
/// fits within `max_chars`, it is returned unchanged. Otherwise the function
/// searches for `query_lower` first, then `tokens` ordered by descending
/// character length (ties broken by earliest offset), and centers a window of
/// width `max_chars` around the matched span. Unicode lowercase expansions
/// are mapped back to original character indices so windowing never panics or
/// drifts. When no pattern matches, the result falls back to
/// [`truncate_chars`].
pub fn sanitize_excerpt_around_match(
    text: &str,
    query_lower: &str,
    tokens: &[String],
    max_chars: usize,
    redact: &dyn Fn(&str) -> String,
) -> String {
    let clean = collapse_whitespace_redacted(text, redact);
    let chars: Vec<char> = clean.chars().collect();
    if chars.len() <= max_chars {
        return clean;
    }

    // Map every lowercased char back to its original char index. Some
    // Unicode characters expand to multiple lowercase chars (e.g. `İ`),
    // so `lower_chars` and `orig_idx` are not necessarily the same length
    // as `chars`.
    let mut lower_chars: Vec<char> = Vec::with_capacity(chars.len());
    let mut orig_idx: Vec<usize> = Vec::with_capacity(chars.len());
    for (index, ch) in chars.iter().enumerate() {
        for lowered in ch.to_lowercase() {
            lower_chars.push(lowered);
            orig_idx.push(index);
        }
    }

    let mut candidates: Vec<Vec<char>> = Vec::new();
    let query_trimmed = query_lower.trim();
    if !query_trimmed.is_empty() {
        let pattern: Vec<char> = query_trimmed.to_lowercase().chars().collect();
        if !pattern.is_empty() {
            candidates.push(pattern);
        }
    }

    let mut token_patterns: Vec<(Vec<char>, Option<usize>)> = tokens
        .iter()
        .filter_map(|token| {
            let pattern: Vec<char> = token.to_lowercase().chars().collect();
            if pattern.is_empty() {
                return None;
            }
            let offset = find_char_pattern(&lower_chars, &pattern).map(|(start, _)| start);
            Some((pattern, offset))
        })
        .collect();
    token_patterns.sort_by(|a, b| {
        b.0.len().cmp(&a.0.len()).then_with(|| {
            let a_offset = a.1.unwrap_or(usize::MAX);
            let b_offset = b.1.unwrap_or(usize::MAX);
            a_offset.cmp(&b_offset)
        })
    });
    candidates.extend(token_patterns.into_iter().map(|(pattern, _)| pattern));

    let matched = candidates
        .iter()
        .find_map(|pattern| find_char_pattern(&lower_chars, pattern));

    if let Some((lower_start, lower_end)) = matched {
        if max_chars > 0 {
            let match_start = orig_idx[lower_start];
            let match_end = orig_idx
                .get(lower_end - 1)
                .map(|index| index + 1)
                .unwrap_or(chars.len());

            let (start, end) = if match_end - match_start >= max_chars {
                let start = match_start;
                (start, (start + max_chars).min(chars.len()))
            } else {
                let width = max_chars.min(chars.len());
                let center = (match_start + match_end) / 2;
                let mut start = center.saturating_sub(width / 2);
                let max_start = chars.len().saturating_sub(width);
                start = start.min(max_start);
                if start > match_start {
                    start = match_start;
                }
                let mut end = start + width;
                if end < match_end {
                    end = match_end;
                    start = end.saturating_sub(width);
                }
                if start > match_start {
                    start = match_start;
                    end = (start + width).min(chars.len());
                }
                (start, end)
            };

            let mut out = String::new();
            if start > 0 {
                out.push_str("...");
            }
            out.extend(chars[start..end].iter());
            if end < chars.len() {
                out.push_str("...");
            }
            return out;
        }
    }

    truncate_chars(&clean, max_chars)
}

/// Return `true` when `column` matches any configured sensitive column name
/// using case-insensitive comparison.
fn is_sensitive_column(column: &str, sensitive_columns: &[String]) -> bool {
    sensitive_columns
        .iter()
        .any(|name| name.eq_ignore_ascii_case(column))
}

/// Extract a redacted whitespace-collapsed excerpt from a change side's byte
/// span.
fn extract_span_excerpt(
    change: &Value,
    left: bool,
    bytes: Option<&[u8]>,
    redact: &dyn Fn(&str) -> String,
) -> Option<String> {
    let bytes = bytes?;
    let location = if left {
        change.get("left")
    } else {
        change.get("right")
    }?;
    let start = location["span"]["start"].as_u64()? as usize;
    let end = location["span"]["end"].as_u64()? as usize;
    if start >= bytes.len() {
        return None;
    }
    let end = end.min(bytes.len()).max(start);
    if start >= end {
        return None;
    }
    let text = String::from_utf8_lossy(&bytes[start..end]);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(sanitize_excerpt(trimmed, 100, redact))
}

/// Derive a 1-based line number from a location's byte span start.
fn line_number_from_span(location: Option<&Value>, bytes: Option<&[u8]>) -> Option<u64> {
    let bytes = bytes?;
    let location = location?;
    let start = location["span"]["start"].as_u64()? as usize;
    let bounded = start.min(bytes.len());
    let line = bytes[..bounded]
        .iter()
        .filter(|byte| **byte == b'\n')
        .count() as u64
        + 1;
    Some(line)
}

/// Resolve a 1-based line number from a location's explicit `line` field or
/// its byte span.
fn location_line_number(location: Option<&Value>, bytes: Option<&[u8]>) -> Option<u64> {
    location
        .and_then(|loc| loc["line"].as_u64())
        .or_else(|| line_number_from_span(location, bytes))
}

/// Render one located change as a lean Markdown bullet line.
///
/// Right-only / added / inserted changes are attributed to `right_rel` and
/// left-only / removed / deleted changes to `left_rel`. CSV `row_key` values
/// are rendered first in the detail segment (unless identical to the pointer)
/// and masked when `key_column_sensitive` is true. Values for sensitive
/// columns are defensively masked to `redaction_token`.
#[allow(clippy::too_many_arguments)]
pub fn render_change_line(
    change: &Value,
    left_rel: &str,
    right_rel: &str,
    left_bytes: Option<&[u8]>,
    right_bytes: Option<&[u8]>,
    sensitive_columns: &[String],
    key_column_sensitive: bool,
    redact: &dyn Fn(&str) -> String,
    redaction_token: &str,
) -> String {
    let kind = change["kind"].as_str().unwrap_or("changed");
    let kind_lower = kind.to_ascii_lowercase();
    let left = change.get("left").filter(|value| !value.is_null());
    let right = change.get("right").filter(|value| !value.is_null());

    let column = change["column"].as_str();
    let masked_column = column.is_some_and(|name| is_sensitive_column(name, sensitive_columns));

    let raw_left = change["left_value"]
        .as_str()
        .map(|value| sanitize_excerpt(value, 100, redact))
        .or_else(|| extract_span_excerpt(change, true, left_bytes, redact));
    let raw_right = change["right_value"]
        .as_str()
        .map(|value| sanitize_excerpt(value, 100, redact))
        .or_else(|| extract_span_excerpt(change, false, right_bytes, redact));

    let left_excerpt = raw_left.map(|value| {
        if masked_column {
            redaction_token.to_string()
        } else {
            value
        }
    });
    let right_excerpt = raw_right.map(|value| {
        if masked_column {
            redaction_token.to_string()
        } else {
            value
        }
    });

    let is_right_only = matches!(kind_lower.as_str(), "right_only" | "added" | "inserted")
        || (left.is_none()
            && left_excerpt.is_none()
            && (right.is_some() || right_excerpt.is_some()));
    let is_left_only = !is_right_only
        && (matches!(kind_lower.as_str(), "left_only" | "removed" | "deleted")
            || (right.is_none()
                && right_excerpt.is_none()
                && (left.is_some() || left_excerpt.is_some())));
    let rel = if is_right_only {
        right_rel
    } else if is_left_only {
        left_rel
    } else if right.is_some() {
        right_rel
    } else {
        left_rel
    };

    let line_number = if is_right_only {
        location_line_number(right, right_bytes)
    } else if is_left_only {
        location_line_number(left, left_bytes)
    } else {
        location_line_number(right, right_bytes).or_else(|| location_line_number(left, left_bytes))
    };

    let row_key = change["row_key"]
        .as_str()
        .map(str::trim)
        .filter(|key| !key.is_empty());
    let pointer_str = change["pointer"]
        .as_str()
        .map(str::trim)
        .filter(|pointer| !pointer.is_empty());

    let anchor = match (line_number, pointer_str) {
        (Some(line), _) => format!("{rel}:{line}"),
        (None, Some(pointer)) => format!("{rel}:{pointer}"),
        (None, None) => rel.to_string(),
    };

    let mut detail = String::new();
    if let Some(row_key) = row_key {
        if pointer_str != Some(row_key) {
            let key_display = if key_column_sensitive {
                redaction_token.to_string()
            } else {
                sanitize_excerpt(row_key, 80, redact)
            };
            detail.push_str(&format!("row={key_display}: "));
        }
    }
    if let Some(column) = column {
        if masked_column {
            detail.push_str(&format!("{column} ({redaction_token}): "));
        } else {
            detail.push_str(&format!("{column}: "));
        }
    }
    if let Some(pointer) = pointer_str {
        if line_number.is_some() {
            detail.push_str(&format!("{pointer}: "));
        }
    }
    match (left_excerpt, right_excerpt) {
        (Some(left_value), Some(right_value)) => {
            detail.push_str(&format!("{left_value} -> {right_value}"));
        }
        (Some(left_value), None) => detail.push_str(&format!("left {left_value}")),
        (None, Some(right_value)) => detail.push_str(&format!("right {right_value}")),
        (None, None) => detail.push_str(kind),
    }

    format!("- {anchor}: {detail}")
}

/// Canonicalize a workbook sheet name for rename-candidate matching.
///
/// Lowercases the name and removes whitespace, underscores, and hyphens so
/// names like `"Shared A"` and `"SharedA"` compare equal.
fn canonical_sheet_name(name: &str) -> String {
    name.chars()
        .filter(|ch| !ch.is_whitespace() && *ch != '_' && *ch != '-')
        .flat_map(|ch| ch.to_lowercase())
        .collect()
}

/// One logical worksheet bucket while planning a workbook view.
struct SheetGroup {
    /// Raw sheet name extracted from change pointers.
    name: String,
    /// Count of left-only / removed / deleted changes.
    left_only: usize,
    /// Count of right-only / added / inserted changes.
    right_only: usize,
    /// Count of changed or unrecognized kinds.
    changed: usize,
    /// Change indices belonging to this sheet in input order.
    indices: Vec<usize>,
}

/// Decide whether a diff should use the workbook sheet-level view and build
/// its rendering plan.
///
/// Returns `None` when `changes` is empty or when the payload is neither a
/// workbook (`format == "xlsx"`) nor contains non-JSON-pointer sheet pointers
/// (pointers containing `!` that do not start with `/`). Sheet order is the
/// first-seen order of changes. Matching left-only and right-only sheets are
/// annotated as rename candidates on both sides and are never merged or
/// suppressed. `stratified_indices` emits one slot per sheet per pass
/// (round-robin) until every change index is included.
pub fn plan_workbook_view(value: &Value, changes: &[Value]) -> Option<WorkbookRenderPlan> {
    if changes.is_empty() {
        return None;
    }
    let format_is_xlsx = value["format"].as_str() == Some("xlsx");
    let has_sheet_pointers = changes.iter().any(|change| {
        change["pointer"]
            .as_str()
            .is_some_and(|pointer| !pointer.starts_with('/') && pointer.contains('!'))
    });
    if !format_is_xlsx && !has_sheet_pointers {
        return None;
    }

    let mut groups: Vec<SheetGroup> = Vec::new();
    let mut index_by_name: HashMap<String, usize> = HashMap::new();
    for (change_index, change) in changes.iter().enumerate() {
        let pointer = change["pointer"].as_str().unwrap_or("");
        let sheet_name = pointer
            .rsplit_once('!')
            .map(|(sheet, _)| sheet)
            .unwrap_or("(workbook)")
            .to_string();
        let existing_group = index_by_name.get(&sheet_name).copied();
        let group_index = match existing_group {
            Some(index) => index,
            None => {
                let index = groups.len();
                groups.push(SheetGroup {
                    name: sheet_name.clone(),
                    left_only: 0,
                    right_only: 0,
                    changed: 0,
                    indices: Vec::new(),
                });
                index_by_name.insert(sheet_name, index);
                index
            }
        };
        let group = &mut groups[group_index];
        group.indices.push(change_index);
        let kind_lower = change["kind"]
            .as_str()
            .unwrap_or("changed")
            .to_ascii_lowercase();
        if matches!(kind_lower.as_str(), "left_only" | "removed" | "deleted") {
            group.left_only += 1;
        } else if matches!(kind_lower.as_str(), "right_only" | "added" | "inserted") {
            group.right_only += 1;
        } else {
            group.changed += 1;
        }
    }

    let statuses: Vec<&str> = groups
        .iter()
        .map(|group| {
            if group.left_only > 0 && group.right_only == 0 && group.changed == 0 {
                "left-only"
            } else if group.right_only > 0 && group.left_only == 0 && group.changed == 0 {
                "right-only"
            } else {
                "changed"
            }
        })
        .collect();

    let mut partners: Vec<Option<String>> = vec![None; groups.len()];
    let mut claimed_right: HashSet<usize> = HashSet::new();
    for left_index in 0..groups.len() {
        if statuses[left_index] != "left-only" {
            continue;
        }
        let canonical = canonical_sheet_name(&groups[left_index].name);
        let match_index = (0..groups.len()).find(|&right_index| {
            statuses[right_index] == "right-only"
                && !claimed_right.contains(&right_index)
                && canonical_sheet_name(&groups[right_index].name) == canonical
        });
        if let Some(right_index) = match_index {
            partners[left_index] = Some(groups[right_index].name.clone());
            partners[right_index] = Some(groups[left_index].name.clone());
            claimed_right.insert(right_index);
        }
    }

    let mut overview_lines = Vec::with_capacity(groups.len() + 1);
    overview_lines.push(format!(
        "! sheet overview ({} sheets with diffs):",
        groups.len()
    ));
    for (index, group) in groups.iter().enumerate() {
        let status = statuses[index];
        let count = group.indices.len();
        match &partners[index] {
            Some(partner) => overview_lines.push(format!(
                "! sheet {} [{}, {} diffs, rename-candidate <-> {}]",
                group.name, status, count, partner
            )),
            None => overview_lines.push(format!(
                "! sheet {} [{}, {} diffs]",
                group.name, status, count
            )),
        }
    }

    let mut stratified_indices = Vec::with_capacity(changes.len());
    let mut pass = 0usize;
    while stratified_indices.len() < changes.len() {
        let mut progressed = false;
        for group in &groups {
            if let Some(&change_index) = group.indices.get(pass) {
                stratified_indices.push(change_index);
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
        pass += 1;
    }

    Some(WorkbookRenderPlan {
        overview_lines,
        stratified_indices,
    })
}

/// Build the lean Markdown diff output.
///
/// Returns `(markdown, verdict, rendered_change_count)`. Directory diffs keep
/// the existing verdict derivation, up-to-20 path listing, omitted note, and
/// sensitive-column footer. Pairwise diffs use [`render_change_line`] and,
/// when [`plan_workbook_view`] produces a plan, emit the sheet overview first
/// and render stratified indices up to the top-20 limit.
#[allow(clippy::too_many_arguments)]
pub fn build_diff_markdown(
    value: &Value,
    left_rel: &str,
    right_rel: &str,
    left_bytes: Option<&[u8]>,
    right_bytes: Option<&[u8]>,
    sensitive_columns: &[String],
    key_column_sensitive: bool,
    redact: &dyn Fn(&str) -> String,
    redaction_token: &str,
) -> (String, String, usize) {
    let outcome = &value["outcome"];
    let kind = outcome["kind"].as_str().unwrap_or("");
    if kind == "directory" {
        let report = &outcome["report"];
        let entries = report["entries"].as_array().cloned().unwrap_or_default();
        let state = report["state"]
            .as_str()
            .or_else(|| value["status"].as_str())
            .unwrap_or("unknown");
        let changed: Vec<&Value> = entries
            .iter()
            .filter(|entry| {
                let entry_outcome = &entry["outcome"];
                !(entry_outcome["kind"].as_str() == Some("compared")
                    && entry_outcome["result"]["coverage"]["state"].as_str() == Some("complete")
                    && (entry_outcome["result"]["semantic"]["verdict"].as_str()
                        == Some("equivalent")
                        || (entry_outcome["result"]["semantic"]["verdict"].as_str()
                            == Some("unknown")
                            && entry_outcome["result"]["bytes"]["verdict"].as_str()
                                == Some("same"))))
            })
            .collect();
        let verdict = if state != "complete" {
            state.to_string()
        } else if changed.is_empty() {
            "equivalent".to_string()
        } else {
            "different".to_string()
        };
        let mut out = format!(
            "== diffspan_diff: {} ({} changes) ==\n",
            verdict,
            changed.len()
        );
        let mut rendered = 0usize;
        for entry in changed.iter().take(20) {
            let path = entry["rel"]
                .as_str()
                .or_else(|| entry["path"].as_str())
                .or_else(|| entry["relative_path"].as_str())
                .unwrap_or("?");
            out.push_str(&format!("- {path}\n"));
            rendered += 1;
        }
        if changed.len() > 20 {
            out.push_str(&format!(
                "! {} more directory entries omitted from lean view\n",
                changed.len() - 20
            ));
        }
        if !sensitive_columns.is_empty() {
            out.push_str(&format!(
                "! redacted sensitive columns: {}\n",
                sensitive_columns.join(", ")
            ));
        }
        return (out.trim_end().to_string(), verdict, rendered);
    }

    let result = &outcome["result"];
    let changes = result["changes"].as_array().cloned().unwrap_or_default();
    let total = result["total_changes"]
        .as_u64()
        .map(|count| count as usize)
        .unwrap_or(changes.len())
        .max(changes.len());
    let state = result["state"]
        .as_str()
        .or_else(|| value["status"].as_str())
        .unwrap_or("unknown");
    let top_status = value["status"].as_str();
    let is_exact_mode = result["mode"].as_str() == Some("exact");
    let bytes_verdict = result["bytes"]["verdict"].as_str().unwrap_or("unknown");
    let semantic_verdict: Option<&str> = result["semantic"]["verdict"].as_str();
    let coverage_state: Option<&str> = result["coverage"]["state"].as_str();
    let partial_or_unknown = top_status == Some("partial")
        || coverage_state.is_some_and(|c| c != "complete")
        || (!is_exact_mode && semantic_verdict == Some("unknown"));
    let verdict = if state != "completed" {
        state.to_string()
    } else if partial_or_unknown {
        "partial".to_string()
    } else if semantic_verdict == Some("equivalent") {
        "equivalent".to_string()
    } else if semantic_verdict == Some("different") || bytes_verdict == "different" {
        "different".to_string()
    } else if bytes_verdict == "same" {
        "same".to_string()
    } else {
        "unknown".to_string()
    };

    let mut out = format!("== diffspan_diff: {verdict} ({total} changes) ==\n");
    let mut rendered = 0usize;
    if let Some(plan) = plan_workbook_view(value, &changes) {
        for line in &plan.overview_lines {
            out.push_str(line);
            out.push('\n');
        }
        for &index in plan.stratified_indices.iter().take(20) {
            if let Some(change) = changes.get(index) {
                out.push_str(&render_change_line(
                    change,
                    left_rel,
                    right_rel,
                    left_bytes,
                    right_bytes,
                    sensitive_columns,
                    key_column_sensitive,
                    redact,
                    redaction_token,
                ));
                out.push('\n');
                rendered += 1;
            }
        }
    } else {
        for change in changes.iter().take(20) {
            out.push_str(&render_change_line(
                change,
                left_rel,
                right_rel,
                left_bytes,
                right_bytes,
                sensitive_columns,
                key_column_sensitive,
                redact,
                redaction_token,
            ));
            out.push('\n');
            rendered += 1;
        }
    }
    if changes.len() > rendered {
        out.push_str(&format!(
            "! {} more changes omitted from lean view; pass cursor/page_size or format \"json\" for full detail\n",
            changes.len() - rendered
        ));
    }
    if result["changes_truncated"].as_bool().unwrap_or(false)
        || result["has_more"].as_bool().unwrap_or(false)
    {
        out.push_str(
            "! changes truncated by kernel limits; refine inputs or pass format \"json\"\n",
        );
    }
    if partial_or_unknown {
        if bytes_verdict == "different" || semantic_verdict == Some("different") {
            out.push_str(
                "! coverage partial; bytes differ (incomplete coverage — do not treat as equivalent)\n",
            );
        } else {
            out.push_str("! coverage partial\n");
        }
    }
    if !sensitive_columns.is_empty() {
        out.push_str(&format!(
            "! redacted sensitive columns: {}\n",
            sensitive_columns.join(", ")
        ));
    }
    if let Some(errors) = result["errors"].as_array() {
        for error in errors {
            if let Some(message) = error["message"].as_str() {
                out.push_str(&format!("! error: {message}\n"));
            }
        }
    }
    (out.trim_end().to_string(), verdict, rendered)
}

/// Build a compact metadata-only `structuredContent` summary for default
/// `format: "markdown"` replies.
///
/// The returned object is intentionally tiny (well under 1 KB for typical
/// payloads) and never copies bulky result arrays such as `changes`,
/// `entries`, `hits`, `drafts`, or `unique_units`. It always reports
/// `"format": "markdown"` and `"read_only": true`, records a differing
/// `detected_format`, copies small scalar/object metadata, computes a
/// consolidated `truncated` flag, and emits compact `summary_counts`.
pub fn build_lean_structured_summary(payload: &Value) -> Value {
    let mut summary = serde_json::Map::new();
    summary.insert("format".to_string(), json!("markdown"));
    summary.insert("read_only".to_string(), json!(true));

    if let Some(format) = payload["format"].as_str() {
        if !format.is_empty() && format != "markdown" {
            summary.insert("detected_format".to_string(), json!(format));
        }
    }

    const METADATA_KEYS: &[&str] = &[
        "left_path",
        "right_path",
        "verdict",
        "baseline_name",
        "schema_version",
        "draft_count",
        "blocked_from_removal",
        "trimmed_by_response_budget",
        "total_hits",
        "returned_hits",
        "budget_bytes",
        "truncated_by_budget",
        "scan_caps",
        "has_more",
        "changes_truncated",
        "next_cursor",
        "pre_pack_candidates",
        "pre_pack_total_bytes",
        "dedup_saved_bytes",
        "returned_fragments",
        "body_output_bytes",
        "elapsed_ms",
        "scanned_files",
        "skipped_files",
        "coverage_partial",
        "redaction_mode",
        "metrics",
    ];
    for key in METADATA_KEYS {
        if let Some(value) = payload.get(*key) {
            if !value.is_null() {
                summary.insert((*key).to_string(), value.clone());
            }
        }
    }

    let has_more = payload["has_more"].as_bool().unwrap_or(false);
    let changes_truncated = payload["changes_truncated"].as_bool().unwrap_or(false)
        || payload["outcome"]["result"]["changes_truncated"]
            .as_bool()
            .unwrap_or(false);
    let truncated_by_budget = payload["truncated_by_budget"].as_bool().unwrap_or(false);
    let trimmed = payload["trimmed_by_response_budget"]
        .as_bool()
        .unwrap_or(false);
    summary.insert(
        "truncated".to_string(),
        json!(has_more || changes_truncated || truncated_by_budget || trimmed),
    );

    let unique_units_count = payload
        .get("unique_units")
        .and_then(Value::as_array)
        .map(|units| units.len() as u64);
    if let Some(count) = unique_units_count {
        summary.insert("unique_units_count".to_string(), json!(count));
    }

    let mut counts = serde_json::Map::new();
    let total_changes = payload["outcome"]["result"]["total_changes"]
        .as_u64()
        .or_else(|| {
            payload["outcome"]["result"]["changes"]
                .as_array()
                .map(|changes| changes.len() as u64)
        })
        .or_else(|| {
            payload["outcome"]["report"]["entries"]
                .as_array()
                .map(|entries| entries.len() as u64)
        });
    if let Some(value) = total_changes {
        counts.insert("total_changes".to_string(), json!(value));
    }

    let returned_items = payload["returned_fragments"].as_u64().or_else(|| {
        payload["returned_fragments"]
            .as_array()
            .map(|items| items.len() as u64)
    });
    if let Some(value) = returned_items {
        counts.insert("returned_items".to_string(), json!(value));
    }

    for key in [
        "total_hits",
        "returned_hits",
        "draft_count",
        "blocked_from_removal",
    ] {
        if let Some(value) = payload.get(key).and_then(Value::as_u64) {
            counts.insert(key.to_string(), json!(value));
        }
    }
    if let Some(value) = unique_units_count {
        counts.insert("unique_units_count".to_string(), json!(value));
    }
    summary.insert("summary_counts".to_string(), Value::Object(counts));

    Value::Object(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity_redact(text: &str) -> String {
        text.to_string()
    }

    #[test]
    fn truncate_and_collapse_handle_utf8_and_whitespace() {
        assert_eq!(truncate_chars("héllo", 10), "héllo");
        assert_eq!(truncate_chars("héllo", 2), "hé...");
        assert_eq!(
            collapse_whitespace_redacted("  alpha\t\n beta  ", &identity_redact),
            "alpha beta"
        );
        assert_eq!(
            sanitize_excerpt("  alpha\t\n beta  ", 20, &identity_redact),
            "alpha beta"
        );
    }

    #[test]
    fn collapse_whitespace_applies_redaction_before_collapsing() {
        let redact = |text: &str| text.replace("secret", "[REDACTED]");
        assert_eq!(
            collapse_whitespace_redacted("  token   secret  value ", &redact),
            "token [REDACTED] value"
        );
    }

    #[test]
    fn right_only_xlsx_change_attributes_to_right_file() {
        let change = json!({
            "kind": "right_only",
            "left": {"line": 99},
            "right": {"line": 7},
            "pointer": "Sheet1!C3",
            "right_value": "new cell value"
        });
        let line = render_change_line(
            &change,
            "old.xlsx",
            "new.xlsx",
            None,
            None,
            &[],
            false,
            &identity_redact,
            "[REDACTED]",
        );
        assert_eq!(line, "- new.xlsx:7: Sheet1!C3: right new cell value");
    }

    #[test]
    fn added_kind_without_left_attributes_to_right() {
        let change = json!({
            "kind": "added",
            "right": {"line": 3},
            "right_value": "inserted"
        });
        let line = render_change_line(
            &change,
            "left.txt",
            "right.txt",
            None,
            None,
            &[],
            false,
            &identity_redact,
            "[REDACTED]",
        );
        assert_eq!(line, "- right.txt:3: right inserted");
    }

    #[test]
    fn workbook_overview_rename_candidate_and_stratified_top20() {
        let mut changes = Vec::new();
        for index in 0..24 {
            changes.push(json!({
                "kind": "changed",
                "pointer": format!("Big!A{}", index + 1),
                "left": {"line": index + 1},
                "right": {"line": index + 1},
                "left_value": format!("old{index}"),
                "right_value": format!("new{index}")
            }));
        }
        for index in 0..4 {
            changes.push(json!({
                "kind": "changed",
                "pointer": format!("Only Right!A{}", index + 1),
                "left": {"line": index + 1},
                "right": {"line": index + 1},
                "left_value": format!("oldr{index}"),
                "right_value": format!("newr{index}")
            }));
        }
        changes.push(json!({
            "kind": "left_only",
            "pointer": "Shared A!A1",
            "left": {"line": 1},
            "left_value": "left-sheet-cell"
        }));
        changes.push(json!({
            "kind": "right_only",
            "pointer": "SharedA!A1",
            "right": {"line": 1},
            "right_value": "right-sheet-cell"
        }));
        assert_eq!(changes.len(), 30);

        let value = json!({
            "format": "xlsx",
            "outcome": {
                "kind": "pair",
                "result": {
                    "state": "completed",
                    "total_changes": 30,
                    "changes": changes,
                    "bytes": {"verdict": "different"},
                    "semantic": {"verdict": "different"},
                    "coverage": {"state": "complete"}
                }
            }
        });

        let plan = plan_workbook_view(&value, &changes).expect("xlsx view should plan");
        assert_eq!(
            plan.overview_lines,
            vec![
                "! sheet overview (4 sheets with diffs):".to_string(),
                "! sheet Big [changed, 24 diffs]".to_string(),
                "! sheet Only Right [changed, 4 diffs]".to_string(),
                "! sheet Shared A [left-only, 1 diffs, rename-candidate <-> SharedA]".to_string(),
                "! sheet SharedA [right-only, 1 diffs, rename-candidate <-> Shared A]".to_string(),
            ]
        );
        assert_eq!(plan.stratified_indices.len(), 30);
        assert_eq!(&plan.stratified_indices[..4], &[0, 24, 28, 29]);
        let mut sorted = plan.stratified_indices.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, (0..30).collect::<Vec<_>>());

        let (markdown, verdict, rendered) = build_diff_markdown(
            &value,
            "old.xlsx",
            "new.xlsx",
            None,
            None,
            &[],
            false,
            &identity_redact,
            "[REDACTED]",
        );
        assert_eq!(verdict, "different");
        assert_eq!(rendered, 20);
        let lines: Vec<&str> = markdown.lines().collect();
        assert_eq!(lines[0], "== diffspan_diff: different (30 changes) ==");
        assert_eq!(lines[1], "! sheet overview (4 sheets with diffs):");
        assert_eq!(
            lines[4],
            "! sheet Shared A [left-only, 1 diffs, rename-candidate <-> SharedA]"
        );
        assert!(markdown.contains("Only Right!A1: oldr0 -> newr0"));
        assert!(markdown.contains("Shared A!A1: left left-sheet-cell"));
        assert!(markdown.contains("SharedA!A1: right right-sheet-cell"));
        assert!(markdown.contains(
            "! 10 more changes omitted from lean view; pass cursor/page_size or format \"json\" for full detail"
        ));
    }

    #[test]
    fn csv_row_key_preserved_and_redacted() {
        let change = json!({
            "kind": "changed",
            "column": "Email",
            "row_key": "  alice@example.com  ",
            "pointer": "row:2",
            "left": {"line": 2},
            "right": {"line": 2},
            "left_value": "alice@example.com",
            "right_value": "alicia@example.com"
        });
        let sensitive = vec!["Email".to_string()];
        let line = render_change_line(
            &change,
            "a.csv",
            "b.csv",
            None,
            None,
            &sensitive,
            true,
            &identity_redact,
            "[REDACTED]",
        );
        assert_eq!(
            line,
            "- b.csv:2: row=[REDACTED]: Email ([REDACTED]): row:2: [REDACTED] -> [REDACTED]"
        );

        let non_sensitive_key = json!({
            "kind": "changed",
            "column": "Note",
            "row_key": "secret-token",
            "pointer": "row:3",
            "left": {"line": 3},
            "right": {"line": 3},
            "left_value": "old secret",
            "right_value": "new secret"
        });
        let redact = |text: &str| text.replace("secret", "[REDACTED]");
        let line = render_change_line(
            &non_sensitive_key,
            "a.csv",
            "b.csv",
            None,
            None,
            &[],
            false,
            &redact,
            "[REDACTED]",
        );
        assert!(line.starts_with("- b.csv:3: row=[REDACTED]-token: Note: row:3: "));
        assert!(line.ends_with("[REDACTED] -> new [REDACTED]"));
    }

    #[test]
    fn match_centered_excerpt_handles_cjk_and_utf8_lowercase_expansion() {
        let text = format!("{}needle{}", "甲".repeat(300), "乙".repeat(300));
        let excerpt = sanitize_excerpt_around_match(&text, "needle", &[], 160, &identity_redact);
        assert!(excerpt.starts_with("..."));
        assert!(excerpt.ends_with("..."));
        assert!(excerpt.contains("needle"));
        assert_eq!(excerpt.chars().count(), 166);

        // `İ` lowercases to `i` plus a combining dot, so lower_chars is longer
        // than chars; orig_idx must keep windowing aligned without panicking.
        let expanded = format!("{}NEEDLE{}", "İ".repeat(200), "乙".repeat(200));
        let excerpt =
            sanitize_excerpt_around_match(&expanded, "needle", &[], 100, &identity_redact);
        assert!(excerpt.starts_with("..."));
        assert!(excerpt.ends_with("..."));
        assert!(excerpt.contains("NEEDLE"));
        assert_eq!(excerpt.chars().count(), 106);
    }

    #[test]
    fn match_centered_excerpt_prefers_longer_token_and_falls_back_when_unmatched() {
        let text = format!(
            "{}aaaa{}bbbbbb{}",
            "x".repeat(200),
            "y".repeat(200),
            "z".repeat(200)
        );
        let tokens = vec!["aaaa".to_string(), "bbbbbb".to_string()];
        let excerpt = sanitize_excerpt_around_match(&text, "", &tokens, 80, &identity_redact);
        assert!(excerpt.contains("bbbbbb"));
        assert!(!excerpt.contains("aaaa"));

        let unmatched = "甲".repeat(50);
        let excerpt =
            sanitize_excerpt_around_match(&unmatched, "absent", &[], 20, &identity_redact);
        assert_eq!(excerpt, truncate_chars(&unmatched, 20));
        assert_eq!(excerpt.chars().count(), 23);
    }

    #[test]
    fn lean_structured_summary_is_compact_and_omits_large_arrays() {
        let payload = json!({
            "format": "json",
            "left_path": "a.csv",
            "right_path": "b.csv",
            "verdict": "different",
            "has_more": true,
            "changes_truncated": false,
            "total_hits": 12,
            "returned_hits": 4,
            "returned_fragments": 5,
            "draft_count": 3,
            "blocked_from_removal": 1,
            "unique_units": ["a", "b", "c"],
            "metrics": {"elapsed_ms": 12, "scanned_files": 2},
            "changes": [1, 2, 3, 4, 5, 6, 7],
            "outcome": {
                "result": {
                    "total_changes": 7,
                    "changes_truncated": true,
                    "changes": [1, 2, 3, 4, 5, 6, 7]
                },
                "report": {"entries": [1, 2]},
                "hits": [1, 2],
                "entries": [1],
                "group_report": {"groups": [1]},
                "removal_report": {"items": [1]},
                "drafts": [1, 2],
                "content_groups": [[1]],
                "normalized_groups": [[1]],
                "assessments": [1]
            }
        });
        let summary = build_lean_structured_summary(&payload);
        assert_eq!(summary["format"], json!("markdown"));
        assert_eq!(summary["read_only"], json!(true));
        assert_eq!(summary["detected_format"], json!("json"));
        assert_eq!(summary["truncated"], json!(true));
        assert_eq!(summary["unique_units_count"], json!(3));
        assert_eq!(summary["left_path"], json!("a.csv"));
        assert_eq!(summary["verdict"], json!("different"));
        assert_eq!(summary["summary_counts"]["total_changes"], json!(7));
        assert_eq!(summary["summary_counts"]["returned_items"], json!(5));
        assert_eq!(summary["summary_counts"]["total_hits"], json!(12));
        assert_eq!(summary["summary_counts"]["returned_hits"], json!(4));
        assert_eq!(summary["summary_counts"]["draft_count"], json!(3));
        assert_eq!(summary["summary_counts"]["blocked_from_removal"], json!(1));
        assert_eq!(summary["summary_counts"]["unique_units_count"], json!(3));

        let object = summary.as_object().expect("summary is an object");
        for forbidden in [
            "outcome",
            "changes",
            "entries",
            "hits",
            "group_report",
            "removal_report",
            "drafts",
            "content_groups",
            "normalized_groups",
            "unique_units",
            "assessments",
        ] {
            assert!(
                !object.contains_key(forbidden),
                "{forbidden} must be omitted"
            );
        }
        assert!(serde_json::to_string(&summary).unwrap().len() < 1024);
    }

    #[test]
    fn lean_structured_summary_defaults_to_markdown_without_detected_format() {
        let payload = json!({"format": "markdown", "verdict": "same"});
        let summary = build_lean_structured_summary(&payload);
        assert_eq!(summary["format"], json!("markdown"));
        assert_eq!(summary["read_only"], json!(true));
        assert!(summary.get("detected_format").is_none());
        assert_eq!(summary["truncated"], json!(false));
    }

    #[test]
    fn partial_coverage_with_unknown_semantic_and_same_bytes_reports_partial_verdict() {
        let value = json!({
            "status": "partial",
            "outcome": {
                "kind": "pair",
                "result": {
                    "state": "completed",
                    "total_changes": 1,
                    "changes": [],
                    "bytes": {"verdict": "same"},
                    "semantic": {"verdict": "unknown"},
                    "coverage": {"state": "partial"}
                }
            }
        });
        let (markdown, verdict, _rendered) = build_diff_markdown(
            &value,
            "left.pdf",
            "right.pdf",
            None,
            None,
            &[],
            false,
            &identity_redact,
            "[REDACTED]",
        );
        assert_eq!(verdict, "partial");
        assert!(markdown.starts_with("== diffspan_diff: partial"));
        assert!(markdown.contains("! coverage partial"));
    }

    #[test]
    fn coverage_partial_with_equivalent_semantic_reports_partial_verdict() {
        let value = json!({
            "status": "completed",
            "outcome": {
                "kind": "pair",
                "result": {
                    "state": "completed",
                    "total_changes": 1,
                    "changes": [],
                    "bytes": {"verdict": "same"},
                    "semantic": {"verdict": "equivalent"},
                    "coverage": {"state": "partial"}
                }
            }
        });
        let (markdown, verdict, _rendered) = build_diff_markdown(
            &value,
            "left.pdf",
            "right.pdf",
            None,
            None,
            &[],
            false,
            &identity_redact,
            "[REDACTED]",
        );
        assert_eq!(verdict, "partial");
        assert!(markdown.contains("! coverage partial"));
    }

    #[test]
    fn complete_coverage_with_unknown_semantic_and_same_bytes_reports_partial_verdict() {
        let value = json!({
            "status": "completed",
            "outcome": {
                "kind": "pair",
                "result": {
                    "state": "completed",
                    "total_changes": 1,
                    "changes": [],
                    "bytes": {"verdict": "same"},
                    "semantic": {"verdict": "unknown"},
                    "coverage": {"state": "complete"}
                }
            }
        });
        let (markdown, verdict, _rendered) = build_diff_markdown(
            &value,
            "left.pdf",
            "right.pdf",
            None,
            None,
            &[],
            false,
            &identity_redact,
            "[REDACTED]",
        );
        assert_eq!(verdict, "partial");
        assert!(markdown.contains("! coverage partial"));
    }

    #[test]
    fn top_level_partial_status_with_different_bytes_reports_partial_and_surfaces_byte_diff() {
        let value = json!({
            "status": "partial",
            "outcome": {
                "kind": "pair",
                "result": {
                    "state": "completed",
                    "total_changes": 1,
                    "changes": [],
                    "bytes": {"verdict": "different"},
                    "coverage": {"state": "complete"}
                }
            }
        });
        let (markdown, verdict, _rendered) = build_diff_markdown(
            &value,
            "left.pdf",
            "right.pdf",
            None,
            None,
            &[],
            false,
            &identity_redact,
            "[REDACTED]",
        );
        assert_eq!(verdict, "partial");
        assert!(markdown.starts_with("== diffspan_diff: partial"));
        assert!(markdown.contains("bytes differ"));
    }

    #[test]
    fn exact_mode_without_semantic_and_same_bytes_reports_same_verdict() {
        let synthetic = json!({
            "status": "completed",
            "outcome": {
                "kind": "pair",
                "result": {
                    "mode": "exact",
                    "state": "completed",
                    "total_changes": 0,
                    "changes": [],
                    "bytes": {"verdict": "same"},
                    "coverage": {"state": "complete"}
                }
            }
        });
        let (markdown, verdict, _rendered) = build_diff_markdown(
            &synthetic,
            "left.pdf",
            "right.pdf",
            None,
            None,
            &[],
            false,
            &identity_redact,
            "[REDACTED]",
        );
        assert_eq!(verdict, "same");
        assert!(!markdown.contains("! coverage partial"));

        let diff_core = json!({
            "status": "completed",
            "outcome": {
                "kind": "pair",
                "result": {
                    "mode": "exact",
                    "state": "completed",
                    "total_changes": 0,
                    "changes": [],
                    "semantic": {"verdict": "unknown"},
                    "bytes": {"verdict": "same"},
                    "coverage": {"state": "complete"}
                }
            }
        });
        let (markdown, verdict, _rendered) = build_diff_markdown(
            &diff_core,
            "left.pdf",
            "right.pdf",
            None,
            None,
            &[],
            false,
            &identity_redact,
            "[REDACTED]",
        );
        assert_eq!(verdict, "same");
        assert!(!markdown.contains("! coverage partial"));
    }
}
