//! `diffspan outbound` subcommand implementation.
//!
//! `outbound scan` performs a strictly read-only outbound leak scan over files.
//! `outbound sanitize` writes a sanitized OOXML export behind explicit
//! confirmation, refusing to exempt secrets or PII from hidden-content gating.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use diff_sdk::agent_context_guard::{
    verify_live_file_authorization_and_freshness, LiveFileGuardOptions, StaleRevisionPolicy,
};
use diff_sdk::outbound_leak_gate::{
    export_sanitized_ooxml_file_guarded_checked, is_sanitized_export_path, scan_outbound_path,
    HiddenContentOutboundPolicy, LeakCategory, OoxmlSanitizeOptions, OutboundGateOptions,
};
use diff_sdk::ContentRevision;
use serde_json::json;

use super::{
    emit_error, emit_json_value, emit_text, wants_help, wants_json, wants_redact_paths, EXIT_FAIL,
    EXIT_OK, EXIT_USAGE,
};

const OUTBOUND_USAGE: &str = "diffspan outbound scan <PATH...> [--state-dir <dir>] [--expected-revision <rev>] [--ocr-model-dir <dir>] [--json] [--redact-paths] [--help|-h]\n       diffspan outbound sanitize <INPUT> --out <OUTPUT> --confirm [--overwrite] [--state-dir <dir>] [--expected-revision <rev>] [--allow-hidden-content <cat> --reason <text>] [--json] [--redact-paths] [--help|-h]";

/// Parsed `outbound` command-line arguments.
struct OutboundArgs {
    action: String,
    positionals: Vec<PathBuf>,
    out: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    expected_revision: Option<String>,
    ocr_model_dir: Option<PathBuf>,
    allow_hidden: Vec<String>,
    reason: Option<String>,
    overwrite: bool,
    confirm: bool,
    json: bool,
    redact_paths: bool,
}

fn take_value(args: &[String], index: &mut usize, flag: &str) -> Result<String, String> {
    *index += 1;
    args.get(*index)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn parse_args(args: &[String]) -> Result<OutboundArgs, String> {
    if args.is_empty() {
        return Err("missing action (expected scan or sanitize)".to_string());
    }
    if args[0].starts_with('-') {
        return Err("missing action (expected scan or sanitize)".to_string());
    }
    let mut parsed = OutboundArgs {
        action: args[0].clone(),
        positionals: Vec::new(),
        out: None,
        state_dir: None,
        expected_revision: None,
        ocr_model_dir: None,
        allow_hidden: Vec::new(),
        reason: None,
        overwrite: false,
        confirm: false,
        json: false,
        redact_paths: false,
    };
    let mut index = 1;
    while index < args.len() {
        let arg = args[index].as_str();
        match arg {
            "--out" => {
                parsed.out = Some(PathBuf::from(take_value(args, &mut index, arg)?));
            }
            "--state-dir" => {
                parsed.state_dir = Some(PathBuf::from(take_value(args, &mut index, arg)?));
            }
            "--expected-revision" => {
                parsed.expected_revision = Some(take_value(args, &mut index, arg)?);
            }
            "--ocr-model-dir" => {
                parsed.ocr_model_dir = Some(PathBuf::from(take_value(args, &mut index, arg)?));
            }
            "--allow-hidden-content" => {
                parsed.allow_hidden.push(take_value(args, &mut index, arg)?);
            }
            "--reason" => {
                parsed.reason = Some(take_value(args, &mut index, arg)?);
            }
            "--overwrite" => parsed.overwrite = true,
            "--confirm" => parsed.confirm = true,
            "--json" => parsed.json = true,
            "--redact-paths" => parsed.redact_paths = true,
            "--help" | "-h" => {}
            other if other.starts_with('-') => {
                return Err(format!("unknown argument: {other}"));
            }
            other => parsed.positionals.push(PathBuf::from(other)),
        }
        index += 1;
    }
    Ok(parsed)
}

/// Run the `outbound` subcommand.
pub(super) fn run_outbound(args: &[String]) -> ExitCode {
    if wants_help(args) {
        return emit_text("outbound", OUTBOUND_USAGE, false, EXIT_OK);
    }
    let json_mode = wants_json(args);
    let parsed = match parse_args(args) {
        Ok(parsed) => parsed,
        Err(err) => {
            return emit_error(
                "outbound",
                EXIT_USAGE,
                "usage_error",
                &err,
                json_mode,
                wants_redact_paths(args),
            );
        }
    };
    match parsed.action.as_str() {
        "scan" => run_scan(&parsed),
        "sanitize" => run_sanitize(&parsed),
        other => {
            let err = format!("unknown outbound action: {other} (expected scan or sanitize)");
            emit_error(
                "outbound",
                EXIT_USAGE,
                "usage_error",
                &err,
                json_mode,
                parsed.redact_paths,
            )
        }
    }
}

fn guard_options<'a>(
    state_dir: Option<&'a Path>,
    expected_revision: Option<&'a ContentRevision>,
) -> LiveFileGuardOptions<'a> {
    LiveFileGuardOptions {
        state_dir,
        expected_revision,
        stale_policy: StaleRevisionPolicy::Reject,
        require_registered: false,
        max_bytes: 32 * 1024 * 1024,
    }
}

fn run_scan(parsed: &OutboundArgs) -> ExitCode {
    let json_mode = parsed.json;
    if parsed.positionals.is_empty() {
        return emit_error(
            "outbound",
            EXIT_USAGE,
            "usage_error",
            "`outbound scan` requires at least one <PATH>",
            json_mode,
            parsed.redact_paths,
        );
    }
    if parsed.expected_revision.is_some() && parsed.positionals.len() > 1 {
        return emit_error(
            "outbound",
            EXIT_USAGE,
            "usage_error",
            "--expected-revision binds a single file and cannot be used with multiple paths",
            json_mode,
            parsed.redact_paths,
        );
    }
    let mut gate_opts = OutboundGateOptions::default();
    if let Some(dir) = &parsed.ocr_model_dir {
        gate_opts.ocr_model_dir = Some(dir.clone());
    }
    let expected = parsed
        .expected_revision
        .as_ref()
        .map(|rev| ContentRevision(rev.clone()));
    let guard_opts = guard_options(parsed.state_dir.as_deref(), expected.as_ref());
    let mut reports = Vec::new();
    for path in &parsed.positionals {
        if path.is_file() || expected.is_some() {
            if let Err(err) = verify_live_file_authorization_and_freshness(path, &guard_opts) {
                return emit_error(
                    "outbound",
                    EXIT_FAIL,
                    err.code.as_str(),
                    &err.message,
                    json_mode,
                    parsed.redact_paths,
                );
            }
        }
        match scan_outbound_path(path, &gate_opts) {
            Ok(report) => reports.push(report),
            Err(err) => {
                return emit_error(
                    "outbound",
                    EXIT_FAIL,
                    "scan_failed",
                    &err,
                    json_mode,
                    parsed.redact_paths,
                );
            }
        }
    }
    let passed = reports.iter().all(|report| report.passed);
    let total_findings: usize = reports.iter().map(|report| report.findings.len()).sum();
    let exit_code = if passed { EXIT_OK } else { EXIT_FAIL };
    let mut payload = json!({
        "ok": passed,
        "passed": passed,
        "gate_passed": passed,
        "command": "outbound",
        "action": "scan",
        "read_only": true,
        "total_findings": total_findings,
        "reports": reports,
    });
    clean_verbatim_in_value(&mut payload);
    if parsed.redact_paths {
        let mut input_paths = parsed.positionals.clone();
        if let Some(state_dir) = &parsed.state_dir {
            input_paths.push(state_dir.clone());
        }
        if let Some(ocr_model_dir) = &parsed.ocr_model_dir {
            input_paths.push(ocr_model_dir.clone());
        }
        let mut needles = build_redact_needles(&input_paths);
        collect_path_needles_from_value(&payload, &mut needles);
        let needles = finalize_needles(needles);
        redact_input_paths_in_value(&mut payload, &needles);
    }
    emit_json_value("outbound", payload, parsed.redact_paths, false, exit_code)
}

fn clean_verbatim_in_value(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text) => {
            let cleaned = super::strip_verbatim_prefix_str(text.as_str());
            if cleaned != text.as_str() {
                *text = cleaned;
            }
        }
        serde_json::Value::Array(items) => {
            for item in items.iter_mut() {
                clean_verbatim_in_value(item);
            }
        }
        serde_json::Value::Object(map) => {
            for item in map.values_mut() {
                clean_verbatim_in_value(item);
            }
        }
        _ => {}
    }
}

fn redact_input_paths_in_value(value: &mut serde_json::Value, needles: &[String]) {
    match value {
        serde_json::Value::String(text) => {
            let mut replaced = super::strip_verbatim_prefix_str(text.as_str());
            for needle in needles {
                if !needle.is_empty() && replaced.contains(needle.as_str()) {
                    replaced = replaced.replace(needle.as_str(), "<redacted>");
                }
            }
            if replaced != text.as_str() {
                *text = replaced;
            }
        }
        serde_json::Value::Array(items) => {
            for item in items.iter_mut() {
                redact_input_paths_in_value(item, needles);
            }
        }
        serde_json::Value::Object(map) => {
            for item in map.values_mut() {
                redact_input_paths_in_value(item, needles);
            }
        }
        _ => {}
    }
}

fn push_needle_variants(needles: &mut Vec<String>, value: &str) {
    if value.is_empty() {
        return;
    }
    needles.push(value.to_string());
    let forward = value.replace('\\', "/");
    if forward != value {
        needles.push(forward);
    }
    let backward = value.replace('/', "\\");
    if backward != value {
        needles.push(backward);
    }
}

fn add_cli_input_path_needles(needles: &mut Vec<String>, raw_path: &str) {
    if raw_path.is_empty() {
        return;
    }
    let stripped = super::strip_verbatim_prefix_str(raw_path);
    let is_unc_or_unc_verbatim = raw_path.starts_with("\\\\")
        || raw_path.starts_with("//")
        || stripped.starts_with("\\\\")
        || stripped.starts_with("//");
    if is_unc_or_unc_verbatim {
        add_lexical_path_needles(needles, raw_path);
        return;
    }
    if let Ok(canonical) = Path::new(&stripped).canonicalize() {
        let canonical_raw = canonical.to_string_lossy().into_owned();
        add_lexical_path_needles(needles, &canonical_raw);
    }
    add_lexical_path_needles(needles, raw_path);
}

fn is_path_separator(byte: u8) -> bool {
    byte == b'/' || byte == b'\\'
}

/// Returns the path prefixes ending at component boundaries, treating both `/`
/// and `\\` as separators so Windows and UNC shapes work on every platform.
fn lexical_path_ancestors(path: &str) -> Vec<&str> {
    let bytes = path.as_bytes();
    if bytes.is_empty() {
        return Vec::new();
    }
    let mut i = 0usize;
    let mut unc = false;
    let mut rooted = false;
    let mut min_components = 2usize;

    if bytes.len() >= 2 && is_path_separator(bytes[0]) && is_path_separator(bytes[1]) {
        i = 2;
        let verbatim =
            bytes.get(i) == Some(&b'?') && bytes.get(i + 1).is_some_and(|b| is_path_separator(*b));
        if verbatim {
            i += 2;
        }
        let is_unc_keyword = verbatim
            && bytes.len() >= i + 4
            && bytes[i].eq_ignore_ascii_case(&b'u')
            && bytes[i + 1].eq_ignore_ascii_case(&b'n')
            && bytes[i + 2].eq_ignore_ascii_case(&b'c')
            && is_path_separator(bytes[i + 3]);
        if is_unc_keyword {
            i += 4;
            unc = true;
        } else if !verbatim {
            unc = true;
        }
        if unc {
            rooted = true;
            min_components = 1;
        }
    } else if is_path_separator(bytes[0]) {
        rooted = true;
        min_components = 1;
        while bytes.get(i).is_some_and(|b| is_path_separator(*b)) {
            i += 1;
        }
    }

    if !unc && !rooted {
        let has_drive =
            bytes.get(i).is_some_and(u8::is_ascii_alphabetic) && bytes.get(i + 1) == Some(&b':');
        if has_drive {
            i += 2;
            if bytes.get(i).is_some_and(|b| is_path_separator(*b)) {
                min_components = 1;
                while bytes.get(i).is_some_and(|b| is_path_separator(*b)) {
                    i += 1;
                }
            }
        }
    }

    let mut components: Vec<(usize, usize)> = Vec::new();
    let mut cursor = i;
    while cursor < bytes.len() {
        while cursor < bytes.len() && is_path_separator(bytes[cursor]) {
            cursor += 1;
        }
        let start = cursor;
        while cursor < bytes.len() && !is_path_separator(bytes[cursor]) {
            cursor += 1;
        }
        if start < cursor {
            components.push((start, cursor));
        }
    }
    if components.len() < min_components {
        return Vec::new();
    }
    (min_components..=components.len())
        .map(|count| &path[..components[count - 1].1])
        .collect()
}

fn push_path_needle(needles: &mut Vec<String>, ancestor: &str) {
    if ancestor.is_empty() || ancestor.bytes().all(is_path_separator) {
        return;
    }
    push_needle_variants(needles, ancestor);
    let host_redacted = diff_sdk::agent_context_guard::redact_host_paths(ancestor);
    if host_redacted != ancestor && (host_redacted.contains('/') || host_redacted.contains('\\')) {
        push_needle_variants(needles, &host_redacted);
    }
}

fn add_lexical_path_needles(needles: &mut Vec<String>, raw_path: &str) {
    if raw_path.is_empty() {
        return;
    }
    let stripped = super::strip_verbatim_prefix_str(raw_path);
    for base in [raw_path, stripped.as_str()] {
        let base_path = PathBuf::from(base);
        for ancestor in base_path.ancestors() {
            if ancestor.as_os_str().is_empty() {
                break;
            }
            if ancestor.parent().is_none() || ancestor.components().count() < 2 {
                break;
            }
            let ancestor_text = ancestor.to_string_lossy();
            push_path_needle(needles, &ancestor_text);
        }
        for ancestor in lexical_path_ancestors(base) {
            push_path_needle(needles, ancestor);
        }
    }
}

fn finalize_needles(mut needles: Vec<String>) -> Vec<String> {
    needles.sort();
    needles.dedup();
    needles.sort_by(|left, right| right.len().cmp(&left.len()).then_with(|| left.cmp(right)));
    needles
}

fn build_redact_needles(paths: &[PathBuf]) -> Vec<String> {
    let mut needles: Vec<String> = Vec::new();
    for path in paths {
        add_cli_input_path_needles(&mut needles, &path.to_string_lossy());
    }
    finalize_needles(needles)
}

fn collect_path_needles_from_value(value: &serde_json::Value, needles: &mut Vec<String>) {
    match value {
        serde_json::Value::String(text) => {
            let stripped = super::strip_verbatim_prefix_str(text.as_str());
            let bytes = stripped.as_bytes();
            let drive_letter =
                bytes.len() > 1 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
            let absolute_like =
                stripped.starts_with('/') || stripped.starts_with('\\') || drive_letter;
            let unc_like = stripped.starts_with("\\\\") || stripped.starts_with("//");
            let relative_like = stripped.contains('/') || stripped.contains('\\');
            if absolute_like || unc_like || relative_like {
                add_lexical_path_needles(needles, &stripped);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_path_needles_from_value(item, needles);
            }
        }
        serde_json::Value::Object(map) => {
            for item in map.values() {
                collect_path_needles_from_value(item, needles);
            }
        }
        _ => {}
    }
}

fn parse_allow_category(raw: &str) -> Result<LeakCategory, String> {
    match raw {
        "docx_uncleaned_comment" | "DocxUncleanedComment" => Ok(LeakCategory::DocxUncleanedComment),
        "docx_tracked_revision" | "DocxTrackedRevision" => Ok(LeakCategory::DocxTrackedRevision),
        "xlsx_hidden_sheet" | "XlsxHiddenSheet" => Ok(LeakCategory::XlsxHiddenSheet),
        "xlsx_uncleaned_comment" | "XlsxUncleanedComment" => Ok(LeakCategory::XlsxUncleanedComment),
        "pptx_speaker_notes" | "pptx_speaker_note" | "PptxSpeakerNotes" => {
            Ok(LeakCategory::PptxSpeakerNotes)
        }
        "pptx_uncleaned_comment" | "PptxUncleanedComment" => {
            Ok(LeakCategory::PptxUncleanedComment)
        }
        _ => Err(
            "category is not an exemptable hidden-content category; secrets and PII can never be exempted"
                .to_string(),
        ),
    }
}

fn same_path(input: &Path, out: &Path) -> bool {
    if matches!(
        (input.canonicalize(), out.canonicalize()),
        (Ok(left), Ok(right)) if left == right
    ) {
        return true;
    }
    fn resolve(path: &Path) -> PathBuf {
        if let Ok(canonical) = path.canonicalize() {
            return canonical;
        }
        let parent = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        let base = parent
            .canonicalize()
            .unwrap_or_else(|_| parent.to_path_buf());
        match path.file_name() {
            Some(name) => base.join(name),
            None => base,
        }
    }
    let resolved_same = resolve(input) == resolve(out);
    #[cfg(any(feature = "directory", unix))]
    if resolved_same {
        return true;
    }
    #[cfg(feature = "directory")]
    if let (Some(left), Some(right)) = (
        diff_sdk::space_dups::probe_physical_object_id(input),
        diff_sdk::space_dups::probe_physical_object_id(out),
    ) {
        return left == right;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(left), Ok(right)) = (std::fs::metadata(input), std::fs::metadata(out)) {
            return (left.dev(), left.ino()) == (right.dev(), right.ino());
        }
    }
    resolved_same
}

fn run_sanitize(parsed: &OutboundArgs) -> ExitCode {
    let json_mode = parsed.json;
    if parsed.positionals.len() != 1 {
        return emit_error(
            "outbound",
            EXIT_USAGE,
            "usage_error",
            "`outbound sanitize` requires exactly one <INPUT>",
            json_mode,
            parsed.redact_paths,
        );
    }
    let out = match &parsed.out {
        Some(out) => out.clone(),
        None => {
            return emit_error(
                "outbound",
                EXIT_USAGE,
                "usage_error",
                "`outbound sanitize` requires --out <OUTPUT>",
                json_mode,
                parsed.redact_paths,
            );
        }
    };
    if !parsed.confirm {
        return emit_error(
            "outbound",
            EXIT_USAGE,
            "confirmation_required",
            "`outbound sanitize` requires `--confirm`; no files were written",
            json_mode,
            parsed.redact_paths,
        );
    }
    let input = parsed.positionals[0].clone();
    if is_sanitized_export_path(&input) || is_sanitized_export_path(&out) {
        return emit_error(
            "outbound",
            EXIT_FAIL,
            "sanitized_export_recursion_denied",
            "sanitized export paths cannot be used as sanitize input or output",
            json_mode,
            parsed.redact_paths,
        );
    }
    if same_path(&input, &out) {
        return emit_error(
            "outbound",
            EXIT_USAGE,
            "same_path_denied",
            "input and output must not refer to the same path",
            json_mode,
            parsed.redact_paths,
        );
    }
    match std::fs::symlink_metadata(&out) {
        Ok(meta) if super::is_symlink_or_reparse(&meta) => {
            return emit_error(
                "outbound",
                EXIT_FAIL,
                "symlink_blocked",
                "refusing to write output through a symlink or reparse point",
                json_mode,
                parsed.redact_paths,
            );
        }
        _ => {}
    }
    let mut allowed_categories: Vec<LeakCategory> = Vec::new();
    for raw in &parsed.allow_hidden {
        match parse_allow_category(raw) {
            Ok(category) => allowed_categories.push(category),
            Err(err) => {
                return emit_error(
                    "outbound",
                    EXIT_USAGE,
                    "forbidden_allow_category",
                    &err,
                    json_mode,
                    parsed.redact_paths,
                );
            }
        }
    }
    let mut opts = OoxmlSanitizeOptions::default();
    if !parsed.allow_hidden.is_empty() {
        let reason = match &parsed.reason {
            Some(reason) if !reason.trim().is_empty() => reason.clone(),
            _ => {
                return emit_error(
                    "outbound",
                    EXIT_USAGE,
                    "usage_error",
                    "--allow-hidden-content requires a non-empty --reason <text>",
                    json_mode,
                    parsed.redact_paths,
                );
            }
        };
        for category in &allowed_categories {
            match category {
                LeakCategory::DocxUncleanedComment => opts.strip_comments = false,
                LeakCategory::DocxTrackedRevision => opts.accept_tracked_revisions = false,
                LeakCategory::XlsxHiddenSheet => opts.strip_hidden_sheets = false,
                LeakCategory::XlsxUncleanedComment => opts.strip_comments = false,
                LeakCategory::PptxSpeakerNotes => opts.strip_speaker_notes = false,
                LeakCategory::PptxUncleanedComment => opts.strip_comments = false,
                _ => {}
            }
        }
        opts.hidden_content_policy = HiddenContentOutboundPolicy::AllowWithExplicitConfirmation {
            confirmed_high_risk: true,
            reason,
            allowed_categories,
        };
    }
    let expected = parsed
        .expected_revision
        .as_ref()
        .map(|rev| ContentRevision(rev.clone()));
    let guard_opts = guard_options(parsed.state_dir.as_deref(), expected.as_ref());
    match export_sanitized_ooxml_file_guarded_checked(
        &input,
        &out,
        &opts,
        &guard_opts,
        parsed.overwrite,
        None,
    ) {
        Ok((receipt, verified)) => {
            let mut payload = json!({
                "ok": true,
                "command": "outbound",
                "action": "sanitize",
                "read_only": false,
                "is_clean_export": receipt.is_clean_export(),
                "source_revision": verified.revision.as_str(),
                "receipt": receipt,
            });
            clean_verbatim_in_value(&mut payload);
            if parsed.redact_paths {
                let mut needles = build_redact_needles(&[input.to_path_buf(), out.to_path_buf()]);
                collect_path_needles_from_value(&payload, &mut needles);
                let needles = finalize_needles(needles);
                redact_input_paths_in_value(&mut payload, &needles);
            }
            emit_json_value("outbound", payload, parsed.redact_paths, false, EXIT_OK)
        }
        Err(err) => emit_error(
            "outbound",
            EXIT_FAIL,
            err.code.as_str(),
            &err.message,
            json_mode,
            parsed.redact_paths,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reg4_collect_path_needles_is_purely_lexical_on_unc_and_relative_payload() {
        let mut payload = serde_json::json!({
            "verbatim_unc": "\\\\?\\UNC\\evil-host\\share\\secret.txt",
            "unc": "\\\\evil-host\\share\\secret.txt",
            "relative": "relative/dir/file.txt",
        });
        clean_verbatim_in_value(&mut payload);
        let mut needles: Vec<String> = Vec::new();
        collect_path_needles_from_value(&payload, &mut needles);
        let needles = finalize_needles(needles);
        redact_input_paths_in_value(&mut payload, &needles);
        let rendered = payload.to_string();
        if rendered.contains("evil-host") {
            panic!("payload leaked host path: {rendered}");
        }
        assert!(rendered.contains("<redacted>"));
    }

    #[test]
    fn reg4_unc_and_windows_style_path_needles_are_lexical_per_variant() {
        let variants = [
            r"\\evil-host\share\secret.txt",
            "//evil-host/share/secret.txt",
            r"\\?\UNC\evil-host\share\secret.txt",
            "//?/UNC/evil-host/share/secret.txt",
            r"\\evil-host/share\secret.txt",
            r"C:\Users\alice\secret.txt",
            r"relative\dir\file.txt",
        ];
        for variant in variants {
            let mut payload = serde_json::json!({ "path": variant });
            clean_verbatim_in_value(&mut payload);
            let mut needles: Vec<String> = Vec::new();
            collect_path_needles_from_value(&payload, &mut needles);
            let needles = finalize_needles(needles);
            redact_input_paths_in_value(&mut payload, &needles);
            let rendered = payload.to_string();
            assert!(
                !rendered.contains("evil-host")
                    && !rendered.contains("alice")
                    && !rendered.contains("relative"),
                "variant {variant} leaked after redaction: {rendered}"
            );
            assert!(
                rendered.contains("<redacted>"),
                "variant {variant} was not redacted: {rendered}"
            );
        }
    }

    #[test]
    fn reg4_unc_share_roots_and_host_only_variants_are_redacted() {
        let cases = [
            (
                r"\\evil-host\share\secret.txt",
                r"\\evil-host\share",
                r"\\evil-host",
            ),
            (
                "//evil-host/share/secret.txt",
                "//evil-host/share",
                "//evil-host",
            ),
            (
                r"\\?\UNC\evil-host\share\secret.txt",
                r"\\?\UNC\evil-host\share",
                r"\\?\UNC\evil-host",
            ),
            (
                "//?/UNC/evil-host/share/secret.txt",
                "//?/UNC/evil-host/share",
                "//?/UNC/evil-host",
            ),
        ];
        for (full, share, host) in cases {
            let mut needles = Vec::new();
            add_lexical_path_needles(&mut needles, full);
            let needles = finalize_needles(needles);
            assert!(
                needles
                    .iter()
                    .all(|needle| !needle.is_empty() && !needle.bytes().all(is_path_separator)),
                "variant {full} produced empty or bare-separator needles: {needles:?}"
            );
            let mut payload = serde_json::json!({ "share": share, "host": host });
            redact_input_paths_in_value(&mut payload, &needles);
            let rendered = payload.to_string();
            assert!(
                !rendered.contains("evil-host"),
                "variant {full} leaked share or host: {rendered}"
            );
            assert_eq!(
                rendered.matches("<redacted>").count(),
                2,
                "variant {full} did not redact both share and host: {rendered}"
            );
        }

        for variant in [
            r"\\evil-host\share",
            "//evil-host/share",
            r"\\?\UNC\evil-host\share",
            "//?/UNC/evil-host/share",
            r"\\evil-host",
            "//evil-host",
            r"\\?\UNC\evil-host",
            "//?/UNC/evil-host",
        ] {
            let mut payload = serde_json::json!({ "path": variant });
            clean_verbatim_in_value(&mut payload);
            let mut needles = Vec::new();
            collect_path_needles_from_value(&payload, &mut needles);
            let needles = finalize_needles(needles);
            assert!(
                needles
                    .iter()
                    .all(|needle| !needle.is_empty() && !needle.bytes().all(is_path_separator)),
                "variant {variant} produced empty or bare-separator needles: {needles:?}"
            );
            redact_input_paths_in_value(&mut payload, &needles);
            let rendered = payload.to_string();
            assert!(
                !rendered.contains("evil-host"),
                "variant {variant} leaked host: {rendered}"
            );
            assert!(
                rendered.contains("<redacted>"),
                "variant {variant} was not redacted: {rendered}"
            );
        }
    }

    #[test]
    fn obs2_outbound_cli_does_not_read_process_args() {
        let source = include_str!("outbound_cli.rs");
        let needle = concat!("std::env::", "args");
        if source.contains(needle) {
            panic!("outbound_cli must not inspect process arguments directly");
        }
    }
}
