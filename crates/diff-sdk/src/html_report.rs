#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Offline, self-contained HTML report rendering for comparison results.

use std::fmt::Write as _;
use std::path::Path;

use crate::types::{CompareOutcome, CompareResponse, ResponseStatus, SdkError};
#[cfg(feature = "directory")]
use diff_core::manifest_delta::{MoveAnalysisReport, MoveCandidate, MoveStatus};
use diff_core::{
    BytesVerdict, Change, ChangeKind, CompareError, CompareMode, CompareResult, CoverageState,
    ErrorCode, Importance, SemanticVerdict, Side,
};
#[cfg(feature = "directory")]
use diff_local::scan::{DirectoryReport, DirectoryState, PairOutcome, SemanticSkip, UnknownReason};

const PATH_TOKEN: &str = "\u{E000}";
const USER_TOKEN: &str = "\u{E001}";

/// Sanitize report text by redacting local paths and user names.
pub fn sanitize_report_text(raw: &str) -> String {
    let mut text = raw.to_string();
    let mut env_paths: Vec<String> = ["USERPROFILE", "HOME", "LOCALAPPDATA", "APPDATA"]
        .iter()
        .filter_map(|name| std::env::var(name).ok())
        .map(|value| value.trim_end_matches(['\\', '/']).to_string())
        .filter(|value| value.chars().count() >= 2)
        .collect();
    env_paths.sort_by_key(|value| std::cmp::Reverse(value.chars().count()));
    env_paths.dedup();
    for value in &env_paths {
        text = replace_ci(&text, value, PATH_TOKEN);
    }
    for literal in ["%LOCALAPPDATA%", "%USERPROFILE%", "%APPDATA%", "%HOME%"] {
        text = replace_ci(&text, literal, PATH_TOKEN);
    }
    for literal in ["%USERNAME%", "%USER%"] {
        text = replace_ci(&text, literal, USER_TOKEN);
    }
    text = redact_user_paths(&text, USER_TOKEN);
    let mut env_users: Vec<String> = ["USERNAME", "USER"]
        .iter()
        .filter_map(|name| std::env::var(name).ok())
        .map(|value| value.trim().to_string())
        .filter(|value| value.chars().count() >= 2)
        .collect();
    env_users.sort_by_key(|value| std::cmp::Reverse(value.chars().count()));
    env_users.dedup();
    for value in &env_users {
        text = replace_ci_word_boundary(&text, value, USER_TOKEN);
    }
    text.replace(PATH_TOKEN, "[REDACTED_PATH]")
        .replace(USER_TOKEN, "[REDACTED_USER]")
}

fn replace_ci(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return haystack.to_string();
    }
    let lower_haystack = haystack.to_ascii_lowercase();
    let lower_needle = needle.to_ascii_lowercase();
    let mut out = String::with_capacity(haystack.len());
    let mut i = 0;
    let mut last = 0;
    while i + lower_needle.len() <= lower_haystack.len() {
        if lower_haystack[i..].starts_with(&lower_needle) {
            out.push_str(&haystack[last..i]);
            out.push_str(replacement);
            i += lower_needle.len();
            last = i;
        } else {
            let ch = haystack[i..].chars().next().unwrap_or('\u{FFFD}');
            i += ch.len_utf8();
        }
    }
    out.push_str(&haystack[last..]);
    out
}

fn replace_ci_word_boundary(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return haystack.to_string();
    }
    let lower_haystack = haystack.to_ascii_lowercase();
    let lower_needle = needle.to_ascii_lowercase();
    let mut out = String::with_capacity(haystack.len());
    let mut i = 0;
    let mut last = 0;
    while i + lower_needle.len() <= lower_haystack.len() {
        if lower_haystack[i..].starts_with(&lower_needle) {
            let end = i + lower_needle.len();
            let before_ok = i == 0 || {
                let b = haystack.as_bytes()[i - 1];
                !(b.is_ascii_alphanumeric() || b == b'_')
            };
            let after_ok = end == haystack.len() || {
                let b = haystack.as_bytes()[end];
                !(b.is_ascii_alphanumeric() || b == b'_')
            };
            if before_ok && after_ok {
                out.push_str(&haystack[last..i]);
                out.push_str(replacement);
                i = end;
                last = i;
                continue;
            }
        }
        let ch = haystack[i..].chars().next().unwrap_or('\u{FFFD}');
        i += ch.len_utf8();
    }
    out.push_str(&haystack[last..]);
    out
}

fn is_sep(byte: u8) -> bool {
    byte == b'\\' || byte == b'/'
}

fn is_name_boundary(byte: u8) -> bool {
    is_sep(byte)
        || byte.is_ascii_whitespace()
        || matches!(byte, b'"' | b'\'' | b'<' | b'>' | b'(' | b')' | b',' | b';')
}

fn ci_starts(value: &str, pattern: &str) -> bool {
    let bytes = value.as_bytes();
    let pat = pattern.as_bytes();
    bytes.len() >= pat.len()
        && bytes[..pat.len()]
            .iter()
            .zip(pat)
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
}

fn try_windows_user_path(s: &str, i: usize) -> Option<usize> {
    let b = s.as_bytes();
    let mut j = i;
    if b[j..].starts_with(b"\\\\?\\") {
        j += 4;
    }
    if j + 3 > b.len() {
        return None;
    }
    if !b[j].is_ascii_alphabetic() || b[j + 1] != b':' || !is_sep(b[j + 2]) {
        return None;
    }
    j += 3;
    if !ci_starts(&s[j..], "Users") {
        return None;
    }
    j += 5;
    if j >= b.len() || !is_sep(b[j]) {
        return None;
    }
    j += 1;
    let name_start = j;
    while j < b.len() && !is_name_boundary(b[j]) {
        j += 1;
    }
    if j == name_start {
        return None;
    }
    if j < b.len() && is_sep(b[j]) {
        j += 1;
    }
    Some(j)
}

fn try_unix_user_path(s: &str, i: usize) -> Option<usize> {
    let b = s.as_bytes();
    let rest = &b[i..];
    let prefix = if rest.len() >= 7 && rest[..7].eq_ignore_ascii_case(b"/users/") {
        7
    } else if rest.len() >= 6 && rest[..6].eq_ignore_ascii_case(b"/home/") {
        6
    } else {
        return None;
    };
    let mut j = i + prefix;
    let name_start = j;
    while j < b.len() && b[j] != b'/' && !is_name_boundary(b[j]) {
        j += 1;
    }
    if j == name_start || j >= b.len() || b[j] != b'/' {
        return None;
    }
    Some(j + 1)
}

fn redact_user_paths(input: &str, token: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if let Some(end) = try_windows_user_path(input, i) {
            out.push_str(token);
            let last = input.as_bytes()[end - 1];
            if is_sep(last) {
                out.push(last as char);
            }
            i = end;
            continue;
        }
        if let Some(end) = try_unix_user_path(input, i) {
            out.push_str(token);
            out.push('/');
            i = end;
            continue;
        }
        let ch = input[i..].chars().next().unwrap_or('\u{FFFD}');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn escape_html(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn clean_text(value: &str, redact_paths: bool) -> String {
    if redact_paths {
        escape_html(&sanitize_report_text(value))
    } else {
        escape_html(value)
    }
}

fn bytes_label(verdict: &BytesVerdict) -> &'static str {
    match verdict {
        BytesVerdict::Same => "相同",
        BytesVerdict::Different => "不同",
        BytesVerdict::Unknown => "未知",
    }
}

fn semantic_label(verdict: &SemanticVerdict) -> &'static str {
    match verdict {
        SemanticVerdict::Equivalent => "等价",
        SemanticVerdict::Different => "不同",
        SemanticVerdict::Unknown => "未知",
    }
}

fn coverage_label(state: &CoverageState) -> &'static str {
    match state {
        CoverageState::Complete => "完整",
        CoverageState::Partial => "部分",
        CoverageState::None => "无",
    }
}

fn change_kind_label(kind: &ChangeKind) -> &'static str {
    match kind {
        ChangeKind::Changed => "内容变更",
        ChangeKind::LeftOnly => "仅左侧存在",
        ChangeKind::RightOnly => "仅右侧存在",
    }
}

fn importance_label(importance: &Importance) -> &'static str {
    match importance {
        Importance::Major => "主要差异",
        Importance::Minor => "次要差异",
    }
}

fn compare_mode_label(mode: &CompareMode) -> &'static str {
    match mode {
        CompareMode::Quick => "快速预检",
        CompareMode::Exact => "逐字节精确比对",
        CompareMode::Semantic => "语义规则比对",
    }
}

fn side_label(side: Side) -> &'static str {
    match side {
        Side::Left => "左侧",
        Side::Right => "右侧",
    }
}

fn error_code_label(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::UnsupportedFormat => "不支持的格式",
        ErrorCode::DecodeError => "编码解码失败",
        ErrorCode::AmbiguousKey => "主键存在歧义",
        ErrorCode::LimitExceeded => "超出处理限制",
        ErrorCode::ReadError => "读取失败",
        ErrorCode::StaleRevision => "内容在比对期间发生变动",
        ErrorCode::InvalidCursor => "分页游标无效",
        ErrorCode::InvalidRule => "规则无效",
        ErrorCode::InvalidRequest => "请求参数无效",
    }
}

fn format_compare_error(error: &CompareError) -> String {
    let mut text = format!("{}：{}", error_code_label(error.code), error.message);
    let mut extras = Vec::new();
    if let Some(side) = error.side {
        extras.push(side_label(side).to_string());
    }
    if let Some(span) = error.span {
        extras.push(format!("字节范围 {}..{}", span.start, span.end));
    }
    if !extras.is_empty() {
        text.push_str(&format!("（{}）", extras.join("，")));
    }
    text
}

fn humanize_document_change_value(value: &str) -> String {
    match value {
        "text_differs" => "正文内容存在差异".to_string(),
        "text_and_structure_differs" => "正文与排版结构均存在差异".to_string(),
        "structure_or_style_differs" => "排版或样式存在差异".to_string(),
        "part_scope_differs" => "文档章节范围不同".to_string(),
        "undecodable" => "部分内容无法解析".to_string(),
        "identical" => "内容一致".to_string(),
        "text=true,struct=true" => "正文与排版样式均有变动".to_string(),
        "text=true,struct=false" => "仅正文内容变动，排版样式一致".to_string(),
        "text=false,struct=true" => "正文内容一致，仅排版或样式变动".to_string(),
        "text=false,struct=false" => "正文与排版样式均无变动".to_string(),
        other => other.to_string(),
    }
}

fn is_document_compare_result(result: &CompareResult) -> bool {
    const DOCUMENT_MARKERS: [&str; 5] = ["docx", "doc", "pdf", "pptx", "pptm"];
    const DOCUMENT_EXTENSIONS: [&str; 6] = [".docx", ".doc", ".pdf", ".pptx", ".pptm", ".ppt"];

    if let Some(adapter_version) = result.adapter_version.as_deref() {
        let lower = adapter_version.to_ascii_lowercase();
        if lower.contains("document")
            || DOCUMENT_MARKERS
                .into_iter()
                .any(|marker| lower.contains(marker))
        {
            return true;
        }
    }

    let candidates = [
        result.scope.trim().to_ascii_lowercase(),
        result.left.locator.trim().to_ascii_lowercase(),
        result.right.locator.trim().to_ascii_lowercase(),
    ];
    candidates.into_iter().any(|candidate| {
        DOCUMENT_EXTENSIONS
            .into_iter()
            .any(|extension| candidate.ends_with(extension))
    })
}

fn render_change(
    out: &mut String,
    change: &Change,
    redact_paths: bool,
    humanize_document_values: bool,
) {
    let kind = escape_html(change_kind_label(&change.kind));
    let importance = escape_html(importance_label(&change.importance));
    let mut location_parts = Vec::new();
    if let Some(pointer) = change.pointer.as_deref() {
        if !pointer.is_empty() {
            location_parts.push(format!("指针 {}", clean_text(pointer, redact_paths)));
        }
    }
    if let Some(row_key) = change.row_key.as_deref() {
        if !row_key.is_empty() {
            location_parts.push(format!("行键 {}", clean_text(row_key, redact_paths)));
        }
    }
    if let Some(column) = change.column.as_deref() {
        if !column.is_empty() {
            location_parts.push(format!("列 {}", clean_text(column, redact_paths)));
        }
    }
    let location = if location_parts.is_empty() {
        "—".to_string()
    } else {
        location_parts.join(" · ")
    };
    let format_value = |value: Option<&str>| {
        value
            .map(|value| {
                let rendered = if humanize_document_values {
                    humanize_document_change_value(value)
                } else {
                    value.to_string()
                };
                escape_html(&rendered)
            })
            .unwrap_or_else(|| "—".to_string())
    };
    let left = format_value(change.left_value.as_deref());
    let right = format_value(change.right_value.as_deref());
    let _ = write!(
        out,
        "<tr><td>{kind}</td><td>{importance}</td><td>{location}</td><td><code>{left}</code></td><td><code>{right}</code></td></tr>"
    );
}

fn render_pair(
    out: &mut String,
    result: &CompareResult,
    status: &ResponseStatus,
    redact_paths: bool,
) {
    let humanize_doc_values = is_document_compare_result(result);
    let _ = write!(
        out,
        "<section class=\"card\"><h2>比对对象</h2><div class=\"pair\"><div class=\"side\"><span class=\"tag\">左侧</span><code>{}</code></div><div class=\"side\"><span class=\"tag\">右侧</span><code>{}</code></div></div>",
        clean_text(&result.left.locator, redact_paths),
        clean_text(&result.right.locator, redact_paths)
    );
    let _ = write!(
        out,
        "<dl class=\"grid\"><div><dt>字节判定</dt><dd>{}</dd></div><div><dt>语义判定</dt><dd>{}</dd></div><div><dt>覆盖情况</dt><dd>{}</dd></div><div><dt>比对模式</dt><dd>{}</dd></div></dl>",
        bytes_label(&result.bytes.verdict),
        semantic_label(&result.semantic.verdict),
        coverage_label(&result.coverage.state),
        compare_mode_label(&result.mode)
    );
    if result.changes_truncated || result.has_more {
        out.push_str("<p class=\"notice warn\" role=\"note\">变更列表已截断或仍有更多内容，本报告未包含全部差异。</p>");
    }
    if !result.errors.is_empty() {
        out.push_str("<div class=\"errors\"><h3>错误</h3><ul>");
        for error in &result.errors {
            let _ = write!(
                out,
                "<li><code>{}</code></li>",
                clean_text(&format_compare_error(error), redact_paths)
            );
        }
        out.push_str("</ul></div>");
    }
    out.push_str("<h2>变更明细</h2>");
    if result.changes.is_empty() {
        let equivalent = *status == ResponseStatus::Completed
            && result.coverage.state == CoverageState::Complete
            && (result.semantic.verdict == SemanticVerdict::Equivalent
                || (result.mode == CompareMode::Exact
                    && result.bytes.verdict == BytesVerdict::Same));
        if equivalent {
            out.push_str("<p class=\"notice ok\">按规则等价</p>");
        } else {
            out.push_str("<p class=\"notice neutral\">无变更明细（未据此判定等价）</p>");
        }
    } else {
        out.push_str("<table class=\"changes\"><thead><tr><th>类型</th><th>重要性</th><th>位置</th><th>左侧</th><th>右侧</th></tr></thead><tbody>");
        for change in &result.changes {
            render_change(out, change, redact_paths, humanize_doc_values);
        }
        out.push_str("</tbody></table>");
    }
    out.push_str("</section>");
}

fn render_error(out: &mut String, error: &SdkError, redact_paths: bool) {
    out.push_str("<section class=\"card\"><h2>比对失败</h2><div class=\"banner fail\" role=\"alert\">本次比对未能完成</div><dl class=\"facts\">");
    let _ = write!(
        out,
        "<div><dt>错误码</dt><dd><code>{}</code></dd></div><div><dt>说明</dt><dd>{}</dd></div>",
        clean_text(error.code.as_str(), redact_paths),
        clean_text(&error.message, redact_paths)
    );
    if let Some(path) = &error.path {
        let _ = write!(
            out,
            "<div><dt>路径</dt><dd><code>{}</code></dd></div>",
            clean_text(path, redact_paths)
        );
    }
    if let Some(field) = &error.field {
        let _ = write!(
            out,
            "<div><dt>字段</dt><dd><code>{}</code></dd></div>",
            clean_text(field, redact_paths)
        );
    }
    if let Some(fmt_name) = &error.format {
        let _ = write!(
            out,
            "<div><dt>格式</dt><dd><code>{}</code></dd></div>",
            clean_text(fmt_name, redact_paths)
        );
    }
    out.push_str("</dl></section>");
}

#[cfg(feature = "directory")]
fn directory_state_label(state: &DirectoryState) -> &'static str {
    match state {
        DirectoryState::Complete => "已完成",
        DirectoryState::Partial => "部分完成",
        DirectoryState::Failed => "比对失败",
        DirectoryState::Cancelled => "已取消",
        DirectoryState::Stale => "目录在比对期间发生变动",
    }
}

#[cfg(feature = "directory")]
fn unknown_reason_label(reason: UnknownReason) -> &'static str {
    match reason {
        UnknownReason::IncompleteSubtree => "子目录未完整枚举",
        UnknownReason::ScanError => "扫描异常",
        UnknownReason::StaleRevision => "文件在比对期间发生变动",
        UnknownReason::Cancelled => "已取消",
    }
}

#[cfg(feature = "directory")]
fn pair_outcome_label(outcome: &PairOutcome) -> String {
    match outcome {
        PairOutcome::Compared {
            result,
            semantic_skip,
            ..
        } => match semantic_skip {
            Some(SemanticSkip::QuickMetadataMatch) => "快速预检匹配（未逐字节核对）".to_string(),
            Some(SemanticSkip::ThresholdExceeded { .. }) => {
                if result.bytes.verdict == BytesVerdict::Different {
                    "存在差异（仅字节核对）".to_string()
                } else if result.bytes.verdict == BytesVerdict::Same {
                    "字节一致（超出语义比对上限）".to_string()
                } else {
                    "未判定（超出语义比对上限）".to_string()
                }
            }
            None => {
                if result.coverage.state == CoverageState::Complete
                    && (result.semantic.verdict == SemanticVerdict::Equivalent
                        || (result.mode == CompareMode::Exact
                            && result.bytes.verdict == BytesVerdict::Same))
                {
                    "按规则等价".to_string()
                } else if result.semantic.verdict == SemanticVerdict::Different
                    || result.bytes.verdict == BytesVerdict::Different
                {
                    "存在差异".to_string()
                } else {
                    "未判定".to_string()
                }
            }
        },
        PairOutcome::TypeConflict {
            left_is_dir,
            right_is_dir,
            ..
        } => match (*left_is_dir, *right_is_dir) {
            (true, false) => "文件与目录类型冲突（左侧目录、右侧文件）".to_string(),
            (false, true) => "文件与目录类型冲突（左侧文件、右侧目录）".to_string(),
            _ => "文件与目录类型冲突".to_string(),
        },
        PairOutcome::LeftOnly { is_dir } => {
            if *is_dir {
                "仅左侧存在（目录）".to_string()
            } else {
                "仅左侧存在".to_string()
            }
        }
        PairOutcome::RightOnly { is_dir } => {
            if *is_dir {
                "仅右侧存在（目录）".to_string()
            } else {
                "仅右侧存在".to_string()
            }
        }
        PairOutcome::Unreadable { side, reason } => {
            if reason.is_empty() {
                format!("{}无法读取", side_label(*side))
            } else {
                format!("{}无法读取：{}", side_label(*side), reason)
            }
        }
        PairOutcome::Unknown { reason, detail } => {
            if detail.is_empty() {
                format!("未能判定（{}）", unknown_reason_label(*reason))
            } else {
                format!("未能判定（{}）：{}", unknown_reason_label(*reason), detail)
            }
        }
        PairOutcome::Stale { reason } => {
            if reason.is_empty() {
                "文件在比对期间发生变动".to_string()
            } else {
                format!("文件在比对期间发生变动：{}", reason)
            }
        }
    }
}

#[cfg(feature = "directory")]
fn move_status_label(status: &MoveStatus) -> &'static str {
    match status {
        MoveStatus::UniqueMove => "明确移动或改名",
        MoveStatus::CopyWithRetainedSource => "疑似复制（原位置仍保留）",
        MoveStatus::AmbiguousContent => "多份相同内容（去向待确认）",
        MoveStatus::CaseOnlyChange => "仅文件名大小写变化",
        MoveStatus::RenameAndModifyHint => "疑似改名并修改",
    }
}

#[cfg(feature = "directory")]
fn render_candidate(out: &mut String, candidate: &MoveCandidate, redact_paths: bool) {
    let note = if candidate.confidence_note.is_empty() {
        "—".to_string()
    } else {
        clean_text(&candidate.confidence_note, redact_paths)
    };
    let _ = write!(
        out,
        "<tr><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
        clean_text(&candidate.left_path, redact_paths),
        clean_text(&candidate.right_path, redact_paths),
        move_status_label(&candidate.status),
        note
    );
}

#[cfg(feature = "directory")]
fn render_directory(out: &mut String, report: &DirectoryReport, redact_paths: bool) {
    let _ = write!(
        out,
        "<section class=\"card\"><h2>目录比对</h2><dl class=\"facts\"><div><dt>状态</dt><dd>{}</dd></div><div><dt>左侧根</dt><dd><code>{}</code></dd></div><div><dt>右侧根</dt><dd><code>{}</code></dd></div><div><dt>条目数</dt><dd>{}</dd></div></dl>",
        directory_state_label(&report.state),
        clean_text(&report.left_root, redact_paths),
        clean_text(&report.right_root, redact_paths),
        report.entries.len()
    );
    if !report.entries.is_empty() {
        out.push_str("<table class=\"changes\"><thead><tr><th>相对路径</th><th>结果</th></tr></thead><tbody>");
        for entry in &report.entries {
            let _ = write!(
                out,
                "<tr><td><code>{}</code></td><td>{}</td></tr>",
                clean_text(&entry.rel, redact_paths),
                clean_text(&pair_outcome_label(&entry.outcome), redact_paths)
            );
        }
        out.push_str("</tbody></table>");
    }
    if let Some(moves) = &report.move_analysis {
        let moves: &MoveAnalysisReport = moves;
        if !moves.deterministic_moves.is_empty() || !moves.candidates.is_empty() {
            out.push_str("<h3>移动分析</h3>");
        }
        if !moves.deterministic_moves.is_empty() {
            out.push_str("<table class=\"changes\"><thead><tr><th>左侧路径</th><th>右侧路径</th><th>状态</th><th>说明</th></tr></thead><tbody>");
            for candidate in &moves.deterministic_moves {
                render_candidate(out, candidate, redact_paths);
            }
            out.push_str("</tbody></table>");
        }
        if !moves.candidates.is_empty() {
            out.push_str("<table class=\"changes\"><thead><tr><th>左侧路径</th><th>右侧路径</th><th>状态</th><th>说明</th></tr></thead><tbody>");
            for candidate in &moves.candidates {
                render_candidate(out, candidate, redact_paths);
            }
            out.push_str("</tbody></table>");
        }
    }
    if !report.request_errors.is_empty() {
        out.push_str("<div class=\"errors\"><h3>请求校验错误</h3><ul>");
        for error in &report.request_errors {
            let text = clean_text(&format_compare_error(error), redact_paths);
            let _ = write!(out, "<li>{}</li>", text);
        }
        out.push_str("</ul></div>");
    }
    if let Some(drift) = &report.drift {
        out.push_str("<div class=\"notice warn\" role=\"note\"><h3>比对期间检测到目录变动</h3>");
        if !drift.detail.is_empty() {
            let _ = write!(out, "<p>{}</p>", clean_text(&drift.detail, redact_paths));
        }
        if !drift.left_changed.is_empty() {
            let items: Vec<String> = drift
                .left_changed
                .iter()
                .map(|p| clean_text(p, redact_paths))
                .collect();
            let _ = write!(out, "<p>左侧变动：{}</p>", items.join("、"));
        }
        if !drift.right_changed.is_empty() {
            let items: Vec<String> = drift
                .right_changed
                .iter()
                .map(|p| clean_text(p, redact_paths))
                .collect();
            let _ = write!(out, "<p>右侧变动：{}</p>", items.join("、"));
        }
        out.push_str("</div>");
    }
    if !report.scan_issues.is_empty() {
        out.push_str("<div class=\"errors\"><h3>扫描提示</h3><ul>");
        for issue in &report.scan_issues {
            let path_label = if issue.rel.is_empty() {
                "根目录"
            } else {
                issue.rel.as_str()
            };
            let _ = write!(
                out,
                "<li>{} · <code>{}</code>：{}</li>",
                side_label(issue.side),
                clean_text(path_label, redact_paths),
                clean_text(&issue.message, redact_paths)
            );
        }
        out.push_str("</ul></div>");
    }
    out.push_str("</section>");
}

const STYLE: &str = r#"
:root{color-scheme:light dark;--bg:#f6f7f9;--card:#fff;--ink:#1c2430;--muted:#5b6675;--line:#d9dee6;--ok:#1f7a4d;--warn:#9a6400;--fail:#b3261e;--accent:#2456a6}
@media (prefers-color-scheme:dark){:root{--bg:#11151b;--card:#1a2029;--ink:#e8edf4;--muted:#a7b2c0;--line:#313b48;--ok:#6fd3a0;--warn:#e5b35c;--fail:#ff8a80;--accent:#8fb6ff}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.6 ui-sans-serif,system-ui,"Segoe UI",sans-serif}
main{max-width:1040px;margin:0 auto;padding:28px 20px 48px}
.hero,.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:20px 24px;margin-bottom:16px}
.brand{font-weight:700;letter-spacing:.08em;color:var(--accent);text-transform:uppercase;font-size:12px}
h1{font-size:22px;margin:4px 0 14px}
h2{font-size:16px;margin:0 0 12px}
h3{font-size:14px;margin:18px 0 8px}
.facts,.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px 18px;margin:0}
.facts div,.grid div{min-width:0}
dt{font-size:12px;color:var(--muted)}
dd{margin:0;overflow-wrap:anywhere}
.pair{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:14px}
.side{background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:10px 12px}
.tag{display:block;font-size:11px;color:var(--muted);margin-bottom:2px}
code{font:12px/1.5 ui-monospace,Consolas,monospace;overflow-wrap:anywhere}
.notice{border-left:4px solid var(--line);background:var(--bg);padding:8px 12px;border-radius:6px;margin:12px 0}
.notice.ok{border-color:var(--ok)}
.notice.warn{border-color:var(--warn)}
.notice.neutral{border-color:var(--accent)}
.banner.fail{background:var(--fail);color:#fff;border-radius:8px;padding:10px 14px;font-weight:600;margin-bottom:12px}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{border-bottom:1px solid var(--line);padding:8px 10px;text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{font-size:12px;color:var(--muted);font-weight:600}
.errors{margin-top:12px}
.errors ul{margin:6px 0 0;padding-left:20px}
@media print{body{background:#fff;color:#000}.card,.hero{break-inside:avoid;border-color:#bbb}main{max-width:none;padding:0}}
"#;

/// Render a comparison response as a self-contained offline HTML document.
pub fn render_compare_response_html(
    label: &str,
    response: &CompareResponse,
    redact_paths: bool,
) -> String {
    let label_html = clean_text(label, redact_paths);
    let format_name = response.format.as_deref().unwrap_or("unknown");
    let status_text = response.status.as_str();
    let mut body = String::new();
    let _ = write!(
        &mut body,
        "<header class=\"hero\"><div class=\"brand\">DiffSpan</div><h1>{label_html}</h1><dl class=\"facts\"><div><dt>格式</dt><dd>{}</dd></div><div><dt>状态</dt><dd>{}</dd></div>",
        clean_text(format_name, redact_paths),
        clean_text(status_text, redact_paths)
    );
    if let Some(request_id) = &response.request_id {
        let _ = write!(
            &mut body,
            "<div><dt>请求编号</dt><dd><code>{}</code></dd></div>",
            clean_text(request_id, redact_paths)
        );
    }
    body.push_str("</dl></header>");
    match &response.outcome {
        CompareOutcome::Pair { result } => {
            render_pair(&mut body, result, &response.status, redact_paths);
        }
        #[cfg(feature = "directory")]
        CompareOutcome::Directory { report } => {
            render_directory(&mut body, report, redact_paths);
        }
        CompareOutcome::Error { error } => {
            render_error(&mut body, error, redact_paths);
        }
    }
    format!("<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>DiffSpan · {label_html}</title><style>{STYLE}</style></head><body><main>{body}</main></body></html>")
}

/// Write a comparison response report to disk and return the byte length.
pub fn write_compare_response_html(
    path: &Path,
    label: &str,
    response: &CompareResponse,
    redact_paths: bool,
) -> Result<usize, std::io::Error> {
    write_compare_response_html_checked(path, label, response, redact_paths, true)
}

/// Write a comparison response report to disk, optionally refusing to replace
/// an existing file, and return the byte length.
pub fn write_compare_response_html_checked(
    path: &Path,
    label: &str,
    response: &CompareResponse,
    redact_paths: bool,
    overwrite: bool,
) -> Result<usize, std::io::Error> {
    let html = render_compare_response_html(label, response, redact_paths);
    if overwrite {
        std::fs::write(path, html.as_bytes())?;
    } else {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        use std::io::Write;
        file.write_all(html.as_bytes())?;
    }
    Ok(html.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::*;
    use diff_core::{CompareRequest, SourceInput};

    fn unique_suffix() -> String {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        format!("{}-{}", std::process::id(), nanos)
    }

    fn assert_no_rust_debug_labels(html: &str) {
        for forbidden in [
            "LeftOnly",
            "RightOnly",
            "Major",
            "Minor",
            "UniqueMove",
            "CopyWithRetainedSource",
            "AmbiguousContent",
            "CompareError {",
        ] {
            assert!(
                !html.contains(forbidden),
                "HTML unexpectedly contains Rust Debug label {:?}",
                forbidden
            );
        }
    }

    #[test]
    fn pair_equivalent_and_different_render_escaped_offline_html() {
        let identical = crate::compare(&SdkRequest {
            format: None,
            request: CompareRequest::new(
                "id",
                "demo.txt",
                CompareMode::Semantic,
                SourceInput::new("left/<script>.txt"),
                SourceInput::new("right/demo.txt"),
            ),
            input: CompareInput::Inline {
                left: ByteInput::utf8("alpha\nbeta\n"),
                right: ByteInput::utf8("alpha\nbeta\n"),
            },
        });
        let html = render_compare_response_html("报告", &identical, true);
        assert!(html.contains("default-src 'none'"));
        assert!(!html.contains("http://"));
        assert!(!html.contains("https://"));
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("按规则等价"));
        assert_no_rust_debug_labels(&html);

        let different = crate::compare(&SdkRequest {
            format: None,
            request: CompareRequest::new(
                "id",
                "demo.txt",
                CompareMode::Semantic,
                SourceInput::new("left/<script>.txt"),
                SourceInput::new("right/demo.txt"),
            ),
            input: CompareInput::Inline {
                left: ByteInput::utf8("alpha\nbeta\n"),
                right: ByteInput::utf8("alpha\ngamma\n"),
            },
        });
        let html = render_compare_response_html("报告", &different, true);
        assert!(html.contains("default-src 'none'"));
        assert!(!html.contains("http://"));
        assert!(!html.contains("https://"));
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("不同"));
        assert_no_rust_debug_labels(&html);
    }

    #[test]
    fn sanitize_report_text_masks_windows_unix_and_env_paths() {
        let windows = sanitize_report_text(r"C:\Users\alice\Documents\secret.txt");
        assert!(!windows.contains("alice"));
        assert!(windows.contains("[REDACTED_USER]"));

        let verbatim = sanitize_report_text(r"\\?\C:\Users\alice\AppData\a.txt");
        assert!(!verbatim.contains("alice"));
        assert!(verbatim.contains("[REDACTED_USER]"));

        let forward = sanitize_report_text("C:/Users/alice/Downloads/b.txt");
        assert!(!forward.contains("alice"));
        assert!(forward.contains("[REDACTED_USER]"));

        let unix = sanitize_report_text("/home/alice/doc.txt");
        assert!(!unix.contains("alice"));
        assert!(unix.contains("[REDACTED_USER]"));

        let profile = sanitize_report_text(r"%USERPROFILE%\x");
        assert!(!profile.contains("USERPROFILE"));

        let username = sanitize_report_text("%USERNAME%");
        assert!(!username.contains("USERNAME"));
    }

    #[cfg(feature = "directory")]
    #[test]
    fn directory_with_move_analysis_redacts_paths_and_escapes_xss() {
        let base = std::env::temp_dir().join(format!("diff-sdk-html-dir-{}", unique_suffix()));
        let left = base.join("left");
        let right = base.join("right");
        std::fs::create_dir_all(&left).unwrap();
        std::fs::create_dir_all(&right).unwrap();
        std::fs::write(left.join("old.txt"), b"moved content\n").unwrap();
        std::fs::write(right.join("new.txt"), b"moved content\n").unwrap();

        let response = crate::compare(&SdkRequest {
            format: None,
            request: CompareRequest::new(
                "id",
                "demo",
                CompareMode::Semantic,
                SourceInput::new("left"),
                SourceInput::new("right"),
            ),
            input: CompareInput::LocalDirectory {
                left_root: left.to_string_lossy().into_owned(),
                right_root: right.to_string_lossy().into_owned(),
                semantic_threshold_bytes: None,
                quick_skip_on_metadata_match: None,
            },
        });
        let html = render_compare_response_html(
            "报告 C:\\Users\\alice\\<script>alert(1)</script>",
            &response,
            true,
        );
        let _ = std::fs::remove_dir_all(&base);

        assert!(!html.contains("alice"));
        assert!(!html.contains("<script>"));
        assert!(html.contains("[REDACTED_USER]"));
        assert!(html.contains("old.txt"));
        assert!(html.contains("new.txt"));
        assert_no_rust_debug_labels(&html);
    }

    #[test]
    fn error_outcome_renders_code_and_never_claims_equivalent() {
        let response = crate::types::error_response(
            Some("err-1".into()),
            Some("document".into()),
            SdkError::new(SdkErrorCode::DecodeError, "bad <tag>"),
        );
        let html = render_compare_response_html("报告", &response, true);
        assert!(html.contains("decode_error"));
        assert!(html.contains("&lt;tag&gt;"));
        assert!(!html.contains("等价"));
        assert_no_rust_debug_labels(&html);
    }

    #[test]
    fn empty_changes_and_write_compare_response_html_roundtrip() {
        let response = crate::compare(&SdkRequest {
            format: None,
            request: CompareRequest::new(
                "id",
                "demo.txt",
                CompareMode::Quick,
                SourceInput::new("left/demo.txt"),
                SourceInput::new("right/demo.txt"),
            ),
            input: CompareInput::Inline {
                left: ByteInput::utf8("alpha\nbeta\n"),
                right: ByteInput::utf8("alpha\nbeta\n"),
            },
        });
        let html = render_compare_response_html("报告", &response, true);
        assert!(html.contains("无变更明细（未据此判定等价）"));
        assert!(!html.contains("按规则等价"));

        let path =
            std::env::temp_dir().join(format!("diff-sdk-html-report-{}.html", unique_suffix()));
        let written = write_compare_response_html(&path, "报告", &response, true).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(written, bytes.len());
        assert_eq!(String::from_utf8(bytes).unwrap(), html);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn write_compare_response_html_checked_guards_existing_files() {
        let response = crate::compare(&SdkRequest {
            format: None,
            request: CompareRequest::new(
                "id",
                "demo.txt",
                CompareMode::Quick,
                SourceInput::new("left/demo.txt"),
                SourceInput::new("right/demo.txt"),
            ),
            input: CompareInput::Inline {
                left: ByteInput::utf8("alpha\nbeta\n"),
                right: ByteInput::utf8("alpha\nbeta\n"),
            },
        });
        let path =
            std::env::temp_dir().join(format!("diff-sdk-html-checked-{}.html", unique_suffix()));
        let sentinel: &[u8] = b"existing-report-sentinel";
        std::fs::write(&path, sentinel).unwrap();

        let error = write_compare_response_html_checked(&path, "报告", &response, true, false)
            .expect_err("existing report must be rejected");
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&path).unwrap().as_slice(), sentinel);

        let html = render_compare_response_html("报告", &response, true);
        let written = write_compare_response_html_checked(&path, "报告", &response, true, true)
            .expect("overwrite must succeed");
        assert_eq!(written, html.len());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), html);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn replace_ci_word_boundary_preserves_longer_words_and_renders_safely() {
        let boundary = replace_ci_word_boundary(
            "Administrator admin C:\\Users\\admin",
            "admin",
            "[REDACTED_USER]",
        );
        assert!(boundary.contains("Administrator"));
        assert_eq!(boundary.matches("[REDACTED_USER]").count(), 2);
        assert!(!boundary.contains(" admin"));
        assert!(!boundary.contains("\\admin"));

        let mut response = crate::compare(&SdkRequest {
            format: None,
            request: CompareRequest::new(
                "id",
                "demo.txt",
                CompareMode::Semantic,
                SourceInput::new("left/demo.txt"),
                SourceInput::new("right/demo.txt"),
            ),
            input: CompareInput::Inline {
                left: ByteInput::utf8("alpha\n"),
                right: ByteInput::utf8("beta\n"),
            },
        });
        match &mut response.outcome {
            CompareOutcome::Pair { result } => {
                let change = result
                    .changes
                    .first_mut()
                    .expect("differing inline inputs must produce a change");
                change.left_value = Some("Administrator".into());
                change.right_value = Some("<script>alert(1)</script>".into());
                change.kind = ChangeKind::LeftOnly;
                change.importance = Importance::Major;
                result.left.locator = r"C:\Users\alice\file.txt".into();
                result.errors.push(diff_core::CompareError::new(
                    diff_core::ErrorCode::DecodeError,
                    r"invalid utf-8 at C:\Users\alice\bad.txt",
                ));
            }
            _ => panic!("expected a pair comparison"),
        }

        let html = render_compare_response_html("报告", &response, true);
        assert!(html.contains("Administrator"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(!html.contains("alice"));
        assert!(html.contains("仅左侧存在"));
        assert!(html.contains("主要差异"));
        assert!(html.contains("编码解码失败"));
        assert_no_rust_debug_labels(&html);
    }

    #[test]
    fn partial_coverage_never_claims_rule_equivalent() {
        let mut response = crate::compare(&SdkRequest {
            format: None,
            request: CompareRequest::new(
                "id",
                "demo.txt",
                CompareMode::Semantic,
                SourceInput::new("left/demo.txt"),
                SourceInput::new("right/demo.txt"),
            ),
            input: CompareInput::Inline {
                left: ByteInput::utf8("alpha\n"),
                right: ByteInput::utf8("alpha\n"),
            },
        });
        match &mut response.outcome {
            CompareOutcome::Pair { result } => {
                result.changes.clear();
                result.semantic.verdict = SemanticVerdict::Equivalent;
                result.coverage.state = CoverageState::Partial;
            }
            _ => panic!("expected a pair comparison"),
        }
        let html = render_compare_response_html("报告", &response, true);
        assert!(!html.contains("按规则等价"));
    }

    #[cfg(feature = "directory")]
    #[test]
    fn directory_report_renders_diagnostics_and_redacts_paths() {
        let base = std::env::temp_dir().join(format!("diff-sdk-html-diag-{}", unique_suffix()));
        let left = base.join("left");
        let right = base.join("right");
        std::fs::create_dir_all(&left).unwrap();
        std::fs::create_dir_all(&right).unwrap();
        std::fs::write(left.join("a.txt"), b"left\n").unwrap();
        std::fs::write(right.join("a.txt"), b"right\n").unwrap();

        let mut response = crate::compare(&SdkRequest {
            format: None,
            request: CompareRequest::new(
                "id",
                "demo",
                CompareMode::Semantic,
                SourceInput::new("left"),
                SourceInput::new("right"),
            ),
            input: CompareInput::LocalDirectory {
                left_root: left.to_string_lossy().into_owned(),
                right_root: right.to_string_lossy().into_owned(),
                semantic_threshold_bytes: None,
                quick_skip_on_metadata_match: None,
            },
        });
        match &mut response.outcome {
            CompareOutcome::Directory { report } => {
                report.request_errors.push(diff_core::CompareError::new(
                    diff_core::ErrorCode::InvalidRequest,
                    r"bad path C:\Users\alice\x",
                ));
                report.drift = Some(diff_local::scan::DriftReport {
                    left_changed: vec!["a.txt".into()],
                    right_changed: vec![],
                    detail: r"changed at C:\Users\alice\a.txt".into(),
                });
                report.scan_issues.push(diff_local::scan::ScanIssue {
                    side: diff_core::Side::Left,
                    rel: "sub".into(),
                    message: r"denied C:\Users\alice\sub".into(),
                });
            }
            _ => panic!("expected a directory comparison"),
        }

        let html = render_compare_response_html("报告", &response, true);
        let _ = std::fs::remove_dir_all(&base);

        assert!(html.contains("请求校验错误"));
        assert!(html.contains("比对期间检测到目录变动"));
        assert!(html.contains("扫描提示"));
        assert!(!html.contains("alice"));
        assert!(html.contains("[REDACTED_USER]"));
        assert_no_rust_debug_labels(&html);
    }

    #[test]
    fn document_changes_render_human_labels_without_internal_enum_jargon() {
        let make_change = |left: &str, right: &str| {
            let mut ch = Change::plain(ChangeKind::Changed, Importance::Major, None, None);
            ch.left_value = Some(left.to_string());
            ch.right_value = Some(right.to_string());
            ch
        };
        let mut response = crate::compare(&SdkRequest {
            format: None,
            request: CompareRequest::new(
                "doc-html-test",
                "contract.docx",
                CompareMode::Semantic,
                SourceInput::new("left/contract.docx"),
                SourceInput::new("right/contract.docx"),
            ),
            input: CompareInput::Inline {
                left: ByteInput::utf8("alpha\n"),
                right: ByteInput::utf8("beta\n"),
            },
        });
        match &mut response.outcome {
            CompareOutcome::Pair { result } => {
                result.changes = vec![
                    make_change("text_differs", "text=true,struct=false"),
                    make_change("structure_or_style_differs", "text=false,struct=true"),
                    make_change("part_scope_differs", "text=true,struct=true"),
                    make_change("undecodable", "text=false,struct=false"),
                ];
            }
            _ => panic!("expected a pair comparison"),
        }

        let html = render_compare_response_html("文档比对", &response, true);

        for expected in [
            "正文内容存在差异",
            "排版或样式存在差异",
            "文档章节范围不同",
            "部分内容无法解析",
            "仅正文内容变动，排版样式一致",
        ] {
            assert!(html.contains(expected), "missing human label: {expected}");
        }
        for forbidden in [
            "text_differs",
            "structure_or_style_differs",
            "part_scope_differs",
            "undecodable",
            "text=true,struct=",
            "text=false,struct=",
        ] {
            assert!(
                !html.contains(forbidden),
                "internal enum jargon leaked into HTML: {forbidden}"
            );
        }
    }

    #[test]
    fn json_literal_values_are_preserved_verbatim_in_html_report() {
        let left_json = r#"{"state":"identical","note":"text_differs"}"#;
        let right_json = r#"{"state":"changed","note":"undecodable"}"#;
        let response = crate::compare(&SdkRequest {
            format: Some("json".to_string()),
            request: CompareRequest::new(
                "json-html-test",
                "status.json",
                CompareMode::Semantic,
                SourceInput::new("left/status.json"),
                SourceInput::new("right/status.json"),
            ),
            input: CompareInput::Inline {
                left: ByteInput::utf8(left_json),
                right: ByteInput::utf8(right_json),
            },
        });
        let html = render_compare_response_html("JSON 比对", &response, true);
        for expected in ["identical", "changed", "text_differs", "undecodable"] {
            assert!(html.contains(expected), "missing literal: {expected}");
        }
        for forbidden in ["内容一致", "正文内容存在差异", "部分内容无法解析"] {
            assert!(
                !html.contains(forbidden),
                "document label leaked into JSON report: {forbidden}"
            );
        }

        // Adjust the status.json comparison result so left_value/right_value
        // hold the exact unquoted literals, not internal enum variant names.
        let make_change = |left: &str, right: &str| {
            let mut ch = Change::plain(ChangeKind::Changed, Importance::Major, None, None);
            ch.left_value = Some(left.to_string());
            ch.right_value = Some(right.to_string());
            ch
        };
        let mut status_response = response.clone();
        match &mut status_response.outcome {
            CompareOutcome::Pair { result } => {
                result.changes = vec![
                    make_change("identical", "changed"),
                    make_change("text_differs", "undecodable"),
                ];
            }
            _ => panic!("expected a pair comparison"),
        }
        let status_html = render_compare_response_html("status.json 比对", &status_response, true);
        assert!(
            status_html.contains("<code>identical</code>"),
            "missing verbatim literal: identical"
        );
        assert!(
            status_html.contains("<code>changed</code>"),
            "missing verbatim literal: changed"
        );
        assert!(
            status_html.contains("<code>text_differs</code>"),
            "missing verbatim literal: text_differs"
        );
        assert!(
            status_html.contains("<code>undecodable</code>"),
            "missing verbatim literal: undecodable"
        );
        for forbidden in ["内容一致", "正文内容存在差异", "部分内容无法解析"] {
            assert!(
                !status_html.contains(forbidden),
                "document label leaked into JSON literal report: {forbidden}"
            );
        }
    }
}
