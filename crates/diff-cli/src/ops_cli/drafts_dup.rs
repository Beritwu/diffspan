//! CLI handlers for the `drafts` and `dup` operations.
//!
//! `drafts` inspects draft-like files and reports grouping and removal
//! assessments. It is strictly read-only and works with or without the
//! `directory` feature. `dup` performs exact duplicate discovery over a
//! directory tree and is only available when the `directory` feature is
//! enabled.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use diff_sdk::agent_context_guard::{extract_redacted_agent_text, AgentRedactionOptions};
use diff_sdk::ai_draft_groups::{
    assess_removals, content_key, group_drafts, inspect_office_structural_coverage,
    verify_step2_delete_coverage, ContentDialect, CoverageGap, CoverageGapKind, DraftVariant,
    GroupMember, NormalizationRules, RemovalBlockReason, RemovalDecision,
};
use serde_json::json;

use super::{
    emit_error, emit_json_value, emit_text, is_sensitive_or_credential_rel_path,
    is_symlink_or_reparse, normalize_slash_path, wants_json, wants_redact_paths, EXIT_FAIL,
    EXIT_OK, EXIT_USAGE,
};

/// Maximum number of bytes read from a single draft file (16 MiB).
const MAX_DRAFT_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum total number of bytes read across all draft files (64 MiB).
const MAX_TOTAL_DRAFT_BYTES: u64 = 64 * 1024 * 1024;

/// Usage text for `diffspan drafts`.
const DRAFTS_USAGE: &str =
    "Usage: diffspan drafts <PATH...> [--root <dir>] [--json] [--redact-paths] [--help|-h]\n\n\
Inspect draft files, group equivalent drafts, and report removal safety.\n\
The command is read-only and never modifies the supplied files.\n\n\
Options:\n\
  --root <dir>     Resolve relative paths beneath <dir> and enforce containment\n\
  --json           Emit machine-readable JSON\n\
  --redact-paths   Suppress file paths in error and summary output\n\
  --help, -h       Print this help text\n";

/// Usage text for `diffspan dup`.
const DUP_USAGE: &str = "Usage: diffspan dup [PATH] [--min-bytes <n>] [--include-hidden] [--json] [--redact-paths] [--help|-h]\n\n\
Discover exact duplicate files beneath PATH.\n\
The scan is read-only and never modifies or deletes files.\n\n\
Options:\n\
  --min-bytes <n>  Ignore files smaller than <n> bytes (default 0)\n\
  --include-hidden Include dot-prefixed files and directories\n\
  --json           Emit machine-readable JSON\n\
  --redact-paths   Suppress file paths in error and summary output\n\
  --help, -h       Print this help text\n";

/// Emit an error and return the failure exit code.
fn fail(command: &str, code: &str, message: &str, json_mode: bool, redact_paths: bool) -> ExitCode {
    emit_error(command, EXIT_FAIL, code, message, json_mode, redact_paths)
}

/// Emit an error and return the usage exit code.
fn usage_fail(command: &str, message: &str, json_mode: bool, redact_paths: bool) -> ExitCode {
    emit_error(
        command,
        EXIT_USAGE,
        "usage",
        message,
        json_mode,
        redact_paths,
    )
}

/// Format a path for diagnostic output, optionally redacting it.
fn display_path(path: &Path, redact_paths: bool) -> String {
    if redact_paths {
        "<redacted>".to_string()
    } else {
        normalize_slash_path(path)
    }
}

/// Format a label for diagnostic output, optionally redacting it.
fn display_label(label: &str, redact_paths: bool) -> String {
    if redact_paths {
        "<redacted>".to_string()
    } else {
        label.to_string()
    }
}

/// Handle `diffspan drafts`.
pub(super) fn run_drafts(args: &[String]) -> ExitCode {
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        return emit_text("drafts", DRAFTS_USAGE, false, EXIT_OK);
    }

    let mut json_mode = wants_json(args);
    let mut paths: Vec<String> = Vec::new();
    let mut root_arg: Option<String> = None;
    let mut redact_paths = wants_redact_paths(args);

    let mut index = 0usize;
    while index < args.len() {
        let arg = args[index].as_str();
        if arg == "--json" {
            json_mode = true;
        } else if arg == "--redact-paths" {
            redact_paths = true;
        } else if arg == "--root" {
            if index + 1 >= args.len() {
                return usage_fail(
                    "drafts",
                    "--root requires a directory argument",
                    json_mode,
                    redact_paths,
                );
            }
            index += 1;
            root_arg = Some(args[index].clone());
        } else if arg.starts_with('-') && arg != "-" {
            return usage_fail(
                "drafts",
                &format!("unknown flag: {arg}"),
                json_mode,
                redact_paths,
            );
        } else {
            paths.push(arg.to_string());
        }
        index += 1;
    }

    if paths.is_empty() {
        return usage_fail(
            "drafts",
            "at least one <PATH> argument is required",
            json_mode,
            redact_paths,
        );
    }

    let canon_root: Option<PathBuf> = match root_arg.as_deref() {
        Some(root_str) => {
            let root_path = Path::new(root_str);
            let root_meta = match fs::metadata(root_path) {
                Ok(meta) => meta,
                Err(_) => {
                    return usage_fail(
                        "drafts",
                        "--root must be an existing directory",
                        json_mode,
                        redact_paths,
                    );
                }
            };
            if !root_meta.is_dir() {
                return usage_fail(
                    "drafts",
                    "--root must be a directory",
                    json_mode,
                    redact_paths,
                );
            }
            match fs::canonicalize(root_path) {
                Ok(canon) => Some(canon),
                Err(_) => {
                    return usage_fail(
                        "drafts",
                        "--root must be an existing directory",
                        json_mode,
                        redact_paths,
                    );
                }
            }
        }
        None => None,
    };

    let mut members = Vec::new();
    let mut labels: Vec<String> = Vec::new();
    let mut keys = Vec::new();
    let mut structural_flags = Vec::new();
    let mut resolved_paths: Vec<PathBuf> = Vec::new();
    let mut raw_office_bytes: Vec<Vec<u8>> = Vec::new();
    let mut total_bytes: u64 = 0;

    for raw_path in &paths {
        let input_path = Path::new(raw_path);
        let (resolved, label) = if let Some(root) = canon_root.as_deref() {
            let resolved = if input_path.is_absolute() {
                input_path.to_path_buf()
            } else {
                root.join(input_path)
            };
            let canon_file = match fs::canonicalize(&resolved) {
                Ok(canon) => canon,
                Err(_) => {
                    return fail(
                        "drafts",
                        "scope_denied",
                        &format!(
                            "path cannot be resolved within --root: {}",
                            display_path(&resolved, redact_paths)
                        ),
                        json_mode,
                        redact_paths,
                    );
                }
            };
            if !canon_file.starts_with(root) {
                return fail(
                    "drafts",
                    "scope_denied",
                    &format!(
                        "path resolves outside --root: {}",
                        display_path(&resolved, redact_paths)
                    ),
                    json_mode,
                    redact_paths,
                );
            }
            let relative = match canon_file.strip_prefix(root) {
                Ok(rel) => rel,
                Err(_) => {
                    return fail(
                        "drafts",
                        "scope_denied",
                        &format!(
                            "path resolves outside --root: {}",
                            display_path(&resolved, redact_paths)
                        ),
                        json_mode,
                        redact_paths,
                    );
                }
            };
            (resolved, normalize_slash_path(relative))
        } else {
            (input_path.to_path_buf(), normalize_slash_path(input_path))
        };

        let meta = match fs::symlink_metadata(&resolved) {
            Ok(meta) => meta,
            Err(_) => {
                return fail(
                    "drafts",
                    "not_found",
                    &format!(
                        "cannot access path: {}",
                        display_path(&resolved, redact_paths)
                    ),
                    json_mode,
                    redact_paths,
                );
            }
        };

        if is_symlink_or_reparse(&meta) {
            return fail(
                "drafts",
                "symlink_blocked",
                &format!(
                    "symlinks and reparse points are not allowed: {}",
                    display_path(&resolved, redact_paths)
                ),
                json_mode,
                redact_paths,
            );
        }

        if !meta.is_file() {
            return usage_fail(
                "drafts",
                &format!(
                    "path is not a regular file: {}",
                    display_path(&resolved, redact_paths)
                ),
                json_mode,
                redact_paths,
            );
        }

        if is_sensitive_or_credential_rel_path(&label) {
            return fail(
                "drafts",
                "sensitive_path_blocked",
                &format!(
                    "sensitive or credential path is not allowed: {}",
                    display_label(&label, redact_paths)
                ),
                json_mode,
                redact_paths,
            );
        }

        if meta.len() > MAX_DRAFT_BYTES {
            return fail(
                "drafts",
                "file_too_large",
                &format!(
                    "file exceeds the {} byte limit: {}",
                    MAX_DRAFT_BYTES,
                    display_path(&resolved, redact_paths)
                ),
                json_mode,
                redact_paths,
            );
        }

        if total_bytes.saturating_add(meta.len()) > MAX_TOTAL_DRAFT_BYTES {
            return fail(
                "drafts",
                "budget_exceeded",
                &format!(
                    "total draft bytes exceed the {} byte budget: {}",
                    MAX_TOTAL_DRAFT_BYTES,
                    display_path(&resolved, redact_paths)
                ),
                json_mode,
                redact_paths,
            );
        }

        let bytes = match fs::read(&resolved) {
            Ok(bytes) => bytes,
            Err(_) => {
                return fail(
                    "drafts",
                    "read_failed",
                    &format!(
                        "cannot read file: {}",
                        display_path(&resolved, redact_paths)
                    ),
                    json_mode,
                    redact_paths,
                );
            }
        };
        if bytes.len() as u64 > MAX_DRAFT_BYTES {
            return fail(
                "drafts",
                "file_too_large",
                &format!(
                    "file exceeds the {} byte limit: {}",
                    MAX_DRAFT_BYTES,
                    display_path(&resolved, redact_paths)
                ),
                json_mode,
                redact_paths,
            );
        }
        if total_bytes.saturating_add(bytes.len() as u64) > MAX_TOTAL_DRAFT_BYTES {
            return fail(
                "drafts",
                "budget_exceeded",
                &format!(
                    "total draft bytes exceed the {} byte budget: {}",
                    MAX_TOTAL_DRAFT_BYTES,
                    display_path(&resolved, redact_paths)
                ),
                json_mode,
                redact_paths,
            );
        }
        total_bytes = total_bytes.saturating_add(bytes.len() as u64);

        let raw_key = content_key(&bytes);
        let flags = inspect_office_structural_coverage(&resolved, &bytes);
        let redacted =
            extract_redacted_agent_text(&label, &bytes, &AgentRedactionOptions::default());

        let is_csv = Path::new(&label)
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("csv"));

        let dialect = if !redacted.sanitized_before_redaction && is_csv {
            ContentDialect::Csv
        } else {
            ContentDialect::Text
        };

        members.push(GroupMember::new(
            DraftVariant::new(label.clone(), redacted.text.into_bytes()),
            dialect,
        ));
        labels.push(label);
        keys.push(raw_key);
        resolved_paths.push(resolved);
        raw_office_bytes.push(if flags.doc_kind != "none" {
            bytes
        } else {
            Vec::new()
        });
        structural_flags.push(flags);
    }

    let rules = NormalizationRules::typography_defaults();
    let group_report = group_drafts(&members, 0, &rules);
    let mut removal_report = assess_removals(&members, 0, &rules);

    let mut new_gaps = Vec::new();
    for assessment in &mut removal_report.assessments {
        let removed_indices = assessment.removed_indices.clone();
        let survivor_indices: Vec<usize> = (0..members.len())
            .filter(|idx| !removed_indices.contains(idx))
            .collect();

        for &idx in &removed_indices {
            if structural_flags[idx].doc_kind == "none" {
                continue;
            }

            let exact_duplicate = survivor_indices
                .iter()
                .any(|&survivor| keys[survivor] == keys[idx]);
            if exact_duplicate {
                continue;
            }

            let mut covered = false;
            if !structural_flags[idx].requires_manual_review() {
                for &survivor in &survivor_indices {
                    if structural_flags[survivor].doc_kind == "none" {
                        continue;
                    }
                    if verify_step2_delete_coverage(
                        &resolved_paths[survivor],
                        &raw_office_bytes[survivor],
                        &resolved_paths[idx],
                        &raw_office_bytes[idx],
                        &rules,
                    )
                    .auto_delete_allowed
                    {
                        covered = true;
                        break;
                    }
                }
            }
            if covered {
                continue;
            }

            let gap = CoverageGap {
                draft_name: labels[idx].clone(),
                draft_index: idx,
                kind: CoverageGapKind::PartialCoverage,
                detail: format!(
                    "office structural content in '{}' is not covered by a surviving draft",
                    display_label(&labels[idx], redact_paths)
                ),
            };
            assessment.coverage_gaps.push(gap.clone());
            new_gaps.push(gap.clone());
            if assessment.decision.is_allowed() {
                assessment.decision = RemovalDecision::Blocked(RemovalBlockReason {
                    member_index: idx,
                    member_name: labels[idx].clone(),
                    second_index: None,
                    second_name: None,
                    unique_content_loss: false,
                    unreadable_or_truncated: false,
                    lost_units: Vec::new(),
                    coverage_gaps: vec![gap],
                    substantive_rewrite_or_order_loss: false,
                    block_reasons: vec!["office_structural_coverage_gap".to_string()],
                });
            }
        }
    }
    removal_report.coverage_gaps.extend(new_gaps);

    let mut blocked_from_removal: Vec<String> = Vec::new();
    let mut blocked_pairs: Vec<Vec<String>> = Vec::new();
    for assessment in &removal_report.assessments {
        if assessment.decision.is_allowed() {
            continue;
        }
        if assessment.pair {
            blocked_pairs.push(assessment.removed_names.clone());
        } else {
            for name in &assessment.removed_names {
                if !blocked_from_removal.contains(name) {
                    blocked_from_removal.push(name.clone());
                }
            }
        }
    }

    if json_mode {
        let payload = json!({
            "ok": true,
            "command": "drafts",
            "read_only": true,
            "baseline": removal_report.baseline_name,
            "draft_count": members.len(),
            "drafts": group_report.drafts,
            "content_groups": group_report.content_groups,
            "typography_groups": group_report.normalized_groups,
            "unique_units": removal_report.unique_units,
            "assessments": removal_report.assessments,
            "blocked_from_removal": blocked_from_removal,
            "blocked_pairs": blocked_pairs,
            "coverage_gaps": removal_report.coverage_gaps,
        });
        emit_json_value("drafts", payload, redact_paths, true, EXIT_OK)
    } else {
        let mut out = String::new();
        out.push_str(&format!("drafts: {}\n", members.len()));
        out.push_str(&format!(
            "assessments: {}\n",
            removal_report.assessments.len()
        ));
        out.push_str(&format!(
            "blocked_from_removal: {}\n",
            blocked_from_removal.len()
        ));
        out.push_str(&format!("blocked_pairs: {}\n", blocked_pairs.len()));
        out.push_str(&format!(
            "coverage_gaps: {}\n",
            removal_report.coverage_gaps.len()
        ));
        for name in &blocked_from_removal {
            out.push_str(&format!("blocked: {name}\n"));
        }
        for pair in &blocked_pairs {
            out.push_str(&format!("blocked_pair: {}\n", pair.join(", ")));
        }
        for assessment in &removal_report.assessments {
            if let RemovalDecision::Blocked(reason) = &assessment.decision {
                for block_reason in &reason.block_reasons {
                    out.push_str(&format!("block_reason: {block_reason}\n"));
                }
            }
        }
        emit_text("drafts", &out, redact_paths, EXIT_OK)
    }
}

#[cfg(feature = "directory")]
mod dup_imp {
    use std::fs;
    use std::path::Path;
    use std::process::ExitCode;

    use serde_json::json;

    use diff_sdk::space_dups::{
        discover_exact_duplicates_streaming, scan_real_directory_for_workspace,
        DuplicateDisposition, DEFAULT_STREAMING_DUP_READ_BUDGET_BYTES,
    };

    use super::{display_path, usage_fail, DUP_USAGE};
    use crate::ops_cli::{
        emit_json_value, emit_text, is_sensitive_or_credential_rel_path, strip_verbatim_prefix,
        wants_json, wants_redact_paths, EXIT_OK,
    };

    /// Return true when a slash- or backslash-separated path has a `.git` segment.
    fn has_git_segment(rel_path: &str) -> bool {
        rel_path
            .split(['/', '\\'])
            .any(|segment| segment.eq_ignore_ascii_case(".git"))
    }

    /// Return true when any slash- or backslash-separated path segment starts with `.`.
    fn has_hidden_segment(rel_path: &str) -> bool {
        rel_path
            .split(['/', '\\'])
            .any(|segment| segment.starts_with('.'))
    }

    /// Handle `diffspan dup` when the `directory` feature is enabled.
    pub(super) fn run_dup_enabled(args: &[String]) -> ExitCode {
        if args.iter().any(|arg| arg == "--help" || arg == "-h") {
            return emit_text("dup", DUP_USAGE, false, EXIT_OK);
        }

        let mut root_arg: Option<String> = None;
        let mut min_bytes: u64 = 0;
        let mut include_hidden = false;
        let mut json_mode = wants_json(args);
        let mut redact_paths = wants_redact_paths(args);

        let mut index = 0usize;
        while index < args.len() {
            let arg = args[index].as_str();
            if arg == "--json" {
                json_mode = true;
            } else if arg == "--redact-paths" {
                redact_paths = true;
            } else if arg == "--include-hidden" {
                include_hidden = true;
            } else if arg == "--min-bytes" {
                if index + 1 >= args.len() {
                    return usage_fail(
                        "dup",
                        "--min-bytes requires a value",
                        json_mode,
                        redact_paths,
                    );
                }
                index += 1;
                match args[index].parse::<u64>() {
                    Ok(value) => min_bytes = value,
                    Err(_) => {
                        return usage_fail(
                            "dup",
                            "--min-bytes must be a non-negative integer",
                            json_mode,
                            redact_paths,
                        );
                    }
                }
            } else if arg.starts_with('-') && arg != "-" {
                return usage_fail(
                    "dup",
                    &format!("unknown flag: {arg}"),
                    json_mode,
                    redact_paths,
                );
            } else if root_arg.is_none() {
                root_arg = Some(arg.to_string());
            } else {
                return usage_fail(
                    "dup",
                    "at most one PATH argument is accepted",
                    json_mode,
                    redact_paths,
                );
            }
            index += 1;
        }

        let root = root_arg.unwrap_or_else(|| ".".to_string());
        let root_path = Path::new(&root);
        match fs::metadata(root_path) {
            Ok(meta) => {
                if !meta.is_dir() {
                    return usage_fail(
                        "dup",
                        &format!(
                            "path is not a directory: {}",
                            display_path(root_path, redact_paths)
                        ),
                        json_mode,
                        redact_paths,
                    );
                }
            }
            Err(_) => {
                return usage_fail(
                    "dup",
                    &format!(
                        "directory does not exist: {}",
                        display_path(root_path, redact_paths)
                    ),
                    json_mode,
                    redact_paths,
                );
            }
        }

        let (records, walk_complete) = scan_real_directory_for_workspace(root_path);

        let mut skipped_protected = 0usize;
        let mut filtered = Vec::new();
        for record in records {
            if has_git_segment(&record.rel_path) {
                continue;
            }
            if is_sensitive_or_credential_rel_path(&record.rel_path) {
                skipped_protected += 1;
                continue;
            }
            if !include_hidden && has_hidden_segment(&record.rel_path) {
                continue;
            }
            if record.logical_bytes < min_bytes {
                continue;
            }
            filtered.push(record);
        }

        let report = discover_exact_duplicates_streaming(
            root_path,
            &filtered,
            DEFAULT_STREAMING_DUP_READ_BUDGET_BYTES,
        );

        let complete = walk_complete && report.complete;
        let reclaimable_min_bytes: u64 = report
            .groups
            .iter()
            .map(|group| group.reclaimable_min_bytes)
            .sum();
        let reclaimable_max_bytes: u64 = report
            .groups
            .iter()
            .map(|group| group.reclaimable_max_bytes)
            .sum();
        let mut hardlink_alias_count = 0usize;
        let mut reclaimable_copy_count = 0usize;
        for group in &report.groups {
            for (_, disposition) in &group.members {
                match disposition {
                    DuplicateDisposition::HardlinkAliasNoReclaim => hardlink_alias_count += 1,
                    DuplicateDisposition::ByteVerifiedDuplicateReclaimable => {
                        reclaimable_copy_count += 1;
                    }
                    _ => {}
                }
            }
        }

        let root_display = if redact_paths {
            "<redacted>".to_string()
        } else {
            strip_verbatim_prefix(root_path)
        };
        if json_mode {
            let payload = json!({
                "ok": true,
                "command": "dup",
                "read_only": true,
                "root": root_display,
                "min_bytes": min_bytes,
                "include_hidden": include_hidden,
                "complete": complete,
                "scanned_candidates": filtered.len(),
                "skipped_protected": skipped_protected,
                "group_count": report.groups.len(),
                "hardlink_alias_count": hardlink_alias_count,
                "reclaimable_copy_count": reclaimable_copy_count,
                "reclaimable_min_bytes": reclaimable_min_bytes,
                "reclaimable_max_bytes": reclaimable_max_bytes,
                "groups": report.groups,
                "unverified_or_drifted": report.unverified_or_drifted,
            });
            emit_json_value("dup", payload, redact_paths, true, EXIT_OK)
        } else {
            let mut out = String::new();
            out.push_str(&format!("root: {root_display}\n"));
            out.push_str(&format!("complete: {complete}\n"));
            out.push_str(&format!("scanned_candidates: {}\n", filtered.len()));
            out.push_str(&format!("group_count: {}\n", report.groups.len()));
            out.push_str(&format!("hardlink_alias_count: {hardlink_alias_count}\n"));
            out.push_str(&format!(
                "reclaimable_copy_count: {reclaimable_copy_count}\n"
            ));
            out.push_str(&format!("reclaimable_min_bytes: {reclaimable_min_bytes}\n"));
            out.push_str(&format!("reclaimable_max_bytes: {reclaimable_max_bytes}\n"));
            emit_text("dup", &out, redact_paths, EXIT_OK)
        }
    }
}

/// Handle `diffspan dup`.
pub(super) fn run_dup(args: &[String]) -> ExitCode {
    #[cfg(not(feature = "directory"))]
    {
        super::emit_directory_disabled("dup", args, DUP_USAGE)
    }
    #[cfg(feature = "directory")]
    {
        dup_imp::run_dup_enabled(args)
    }
}
