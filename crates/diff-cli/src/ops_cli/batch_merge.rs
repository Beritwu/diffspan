//! Batch execution and three-way merge command handlers.
//!
//! This module implements the `batch` and `merge` subcommands. Batch mode runs a
//! JSON request list through the SDK and renders the aggregate response. Merge
//! mode previews or applies a text or directory-tree three-way merge, with
//! explicit confirmation and atomic output handling for writes.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use diff_sdk::diff_plan::merge::{
    preview_merge3, ByteSpan, MergeKindPreview, MergePreviewResponse, MergeStrategy,
};
use diff_sdk::tree_three_way_merge::{
    build_merge_plan, compute_three_way_conflict_graph, execute_merge_plan_with_batch,
    MergeSourceRoots, Resolution, TreeNode, TreeSnapshot,
};
use diff_sdk::ContentRevision;
use serde_json::json;

use super::{
    emit_error, emit_json_value, emit_text, is_symlink_or_reparse, normalize_slash_path,
    wants_help, wants_json, wants_redact_paths, EXIT_FAIL, EXIT_OK, EXIT_USAGE,
};

const BATCH_USAGE: &str = "\
Usage: diffspan batch --input <requests.json|-> [--json] [--pretty] [--redact-paths] [--help|-h]

Run a batch of requests supplied as JSON from a file or standard input.

Options:
  --input <path|->   Path to the batch request JSON, or `-` to read from stdin
  --json             Emit the batch response as JSON
  --pretty           Pretty-print JSON output (implies JSON mode)
  --redact-paths     Redact filesystem paths from output
  -h, --help         Show this help message
";

const MERGE_USAGE: &str = "\
Usage: diffspan merge <base> <left> <right> [--mode text|tree] [--strategy conflict-markers|prefer-left|prefer-right] [--out <path>] [--journal <path>] [--apply] [--confirm] [--overwrite] [--json] [--redact-paths] [--help|-h]

Preview or apply a three-way merge between a base and two revisions.

Options:
  --mode <text|tree>                          Merge mode (defaults to tree when all inputs are directories)
  --strategy <conflict-markers|prefer-left|prefer-right>
                                              Resolution strategy for conflicting regions
  --out <path>                                Output file or directory (required with --apply)
  --journal <path>                            Journal file for tree merges (required with --apply in tree mode)
  --apply                                     Apply the merge instead of only previewing it
  --confirm                                   Confirm an --apply operation
  --overwrite                                 Allow replacing an existing text output file
  --json                                      Emit the result as JSON
  --redact-paths                              Redact filesystem paths from output
  -h, --help                                  Show this help message
";

const MAX_TREE_DEPTH: usize = 64;
const MAX_BATCH_INPUT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TREE_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_TREE_TOTAL_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum MergeMode {
    Text,
    Tree,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StrategyOption {
    ConflictMarkers,
    PreferLeft,
    PreferRight,
}

/// Dispatches a `batch` invocation.
pub(super) fn run_batch(args: &[String]) -> ExitCode {
    let json_mode = wants_json(args);
    if wants_help(args) {
        return emit_text("batch", BATCH_USAGE, false, EXIT_OK);
    }

    let mut input: Option<String> = None;
    let mut pretty = false;
    let mut redact_paths = wants_redact_paths(args);

    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        match arg {
            "--input" => {
                let Some(value) = args.get(index + 1) else {
                    return emit_error(
                        "batch",
                        EXIT_USAGE,
                        "usage",
                        "`--input` requires a path or `-`",
                        json_mode,
                        redact_paths,
                    );
                };
                input = Some(value.clone());
                index += 1;
            }
            "--json" => {}
            "--pretty" => pretty = true,
            "--redact-paths" => redact_paths = true,
            other if other.starts_with('-') => {
                let message = format!("unknown flag `{other}`");
                return emit_error(
                    "batch",
                    EXIT_USAGE,
                    "usage",
                    &message,
                    json_mode,
                    redact_paths,
                );
            }
            other => {
                let message = format!("unexpected argument `{other}`");
                return emit_error(
                    "batch",
                    EXIT_USAGE,
                    "usage",
                    &message,
                    json_mode,
                    redact_paths,
                );
            }
        }
        index += 1;
    }

    let input = match input {
        Some(value) if !value.trim().is_empty() => value,
        _ => {
            return emit_error(
                "batch",
                EXIT_USAGE,
                "usage",
                "`--input <path|->` is required",
                json_mode,
                redact_paths,
            );
        }
    };

    let raw = if input == "-" {
        let mut bytes = Vec::new();
        let mut handle = std::io::stdin().take(MAX_BATCH_INPUT_BYTES.saturating_add(1));
        if let Err(err) = handle.read_to_end(&mut bytes) {
            let message = format!("failed to read batch input from stdin: {err}");
            return emit_error(
                "batch",
                EXIT_FAIL,
                "read_failed",
                &message,
                json_mode,
                redact_paths,
            );
        }
        if bytes.len() as u64 > MAX_BATCH_INPUT_BYTES {
            return emit_error(
                "batch",
                EXIT_FAIL,
                "input_too_large",
                "batch input exceeds 64 MiB limit",
                json_mode,
                redact_paths,
            );
        }
        match String::from_utf8(bytes) {
            Ok(text) => text,
            Err(err) => {
                let message = format!("failed to read batch input from stdin: {err}");
                return emit_error(
                    "batch",
                    EXIT_FAIL,
                    "read_failed",
                    &message,
                    json_mode,
                    redact_paths,
                );
            }
        }
    } else {
        let display = normalize_slash_path(Path::new(input.as_str()));
        let file = match fs::File::open(input.as_str()) {
            Ok(file) => file,
            Err(err) => {
                let message = format!("failed to read batch input `{display}`: {err}");
                return emit_error(
                    "batch",
                    EXIT_FAIL,
                    "read_failed",
                    &message,
                    json_mode,
                    redact_paths,
                );
            }
        };
        let mut bytes = Vec::new();
        let mut handle = file.take(MAX_BATCH_INPUT_BYTES.saturating_add(1));
        if let Err(err) = handle.read_to_end(&mut bytes) {
            let message = format!("failed to read batch input `{display}`: {err}");
            return emit_error(
                "batch",
                EXIT_FAIL,
                "read_failed",
                &message,
                json_mode,
                redact_paths,
            );
        }
        if bytes.len() as u64 > MAX_BATCH_INPUT_BYTES {
            return emit_error(
                "batch",
                EXIT_FAIL,
                "input_too_large",
                "batch input exceeds 64 MiB limit",
                json_mode,
                redact_paths,
            );
        }
        match String::from_utf8(bytes) {
            Ok(text) => text,
            Err(err) => {
                let message = format!("failed to read batch input `{display}`: {err}");
                return emit_error(
                    "batch",
                    EXIT_FAIL,
                    "read_failed",
                    &message,
                    json_mode,
                    redact_paths,
                );
            }
        }
    };

    if raw.trim().is_empty() {
        return emit_error(
            "batch",
            EXIT_FAIL,
            "invalid_json",
            "batch input is empty",
            json_mode,
            redact_paths,
        );
    }

    let decoded = diff_sdk::wire::batch_json(&raw);
    let succeeded =
        decoded.framing_ok && decoded.value.errors.is_empty() && decoded.value.failed == 0;
    let exit_code = if succeeded { EXIT_OK } else { EXIT_FAIL };

    if json_mode || pretty {
        let value = match serde_json::to_value(&decoded.value) {
            Ok(value) => value,
            Err(err) => {
                let message = format!("failed to serialize batch output: {err}");
                return emit_error(
                    "batch",
                    EXIT_FAIL,
                    "serialize_failed",
                    &message,
                    json_mode,
                    redact_paths,
                );
            }
        };
        emit_json_value("batch", value, redact_paths, pretty, exit_code)
    } else {
        let summary = format!(
            "batch: total={} succeeded={} failed={} responses={} errors={} framing_ok={}",
            decoded.value.total,
            decoded.value.succeeded,
            decoded.value.failed,
            decoded.value.responses.len(),
            decoded.value.errors.len(),
            decoded.framing_ok
        );
        emit_text("batch", &summary, redact_paths, exit_code)
    }
}

/// Dispatches a `merge` invocation.
pub(super) fn run_merge(args: &[String]) -> ExitCode {
    let json_mode = wants_json(args);
    if wants_help(args) {
        return emit_text("merge", MERGE_USAGE, false, EXIT_OK);
    }

    let mut positionals: Vec<String> = Vec::new();
    let mut mode_arg: Option<String> = None;
    let mut strategy_arg: Option<String> = None;
    let mut out_arg: Option<String> = None;
    let mut journal_arg: Option<String> = None;
    let mut apply = false;
    let mut confirm = false;
    let mut overwrite = false;
    let mut redact_paths = wants_redact_paths(args);

    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        match arg {
            "--mode" | "--strategy" | "--out" | "--journal" => {
                let Some(value) = args.get(index + 1) else {
                    let message = format!("`{arg}` requires a value");
                    return emit_error(
                        "merge",
                        EXIT_USAGE,
                        "usage",
                        &message,
                        json_mode,
                        redact_paths,
                    );
                };
                match arg {
                    "--mode" => mode_arg = Some(value.clone()),
                    "--strategy" => strategy_arg = Some(value.clone()),
                    "--out" => out_arg = Some(value.clone()),
                    _ => journal_arg = Some(value.clone()),
                }
                index += 1;
            }
            "--apply" => apply = true,
            "--confirm" => confirm = true,
            "--overwrite" => overwrite = true,
            "--json" => {}
            "--redact-paths" => redact_paths = true,
            other if other.starts_with('-') && other != "-" => {
                let message = format!("unknown flag `{other}`");
                return emit_error(
                    "merge",
                    EXIT_USAGE,
                    "usage",
                    &message,
                    json_mode,
                    redact_paths,
                );
            }
            other => positionals.push(other.to_string()),
        }
        index += 1;
    }

    if positionals.len() != 3 {
        return emit_error(
            "merge",
            EXIT_USAGE,
            "usage",
            "merge requires exactly three positional paths: <base> <left> <right>",
            json_mode,
            redact_paths,
        );
    }

    let base = PathBuf::from(&positionals[0]);
    let left = PathBuf::from(&positionals[1]);
    let right = PathBuf::from(&positionals[2]);

    let explicit_mode = match mode_arg.as_deref() {
        None => None,
        Some("text") => Some(MergeMode::Text),
        Some("tree") => Some(MergeMode::Tree),
        Some(other) => {
            let message = format!("invalid `--mode` value `{other}`; expected `text` or `tree`");
            return emit_error(
                "merge",
                EXIT_USAGE,
                "usage",
                &message,
                json_mode,
                redact_paths,
            );
        }
    };
    let mode = explicit_mode.unwrap_or_else(|| {
        if base.is_dir() && left.is_dir() && right.is_dir() {
            MergeMode::Tree
        } else {
            MergeMode::Text
        }
    });

    let strategy_choice = match strategy_arg.as_deref() {
        None => None,
        Some("conflict-markers") => Some(StrategyOption::ConflictMarkers),
        Some("prefer-left") => Some(StrategyOption::PreferLeft),
        Some("prefer-right") => Some(StrategyOption::PreferRight),
        Some(other) => {
            let message = format!(
                "invalid `--strategy` value `{other}`; expected `conflict-markers`, `prefer-left`, or `prefer-right`"
            );
            return emit_error(
                "merge",
                EXIT_USAGE,
                "usage",
                &message,
                json_mode,
                redact_paths,
            );
        }
    };

    if apply && !confirm {
        return emit_error(
            "merge",
            EXIT_USAGE,
            "confirmation_required",
            "`--apply` requires `--confirm`; no files were modified",
            json_mode,
            redact_paths,
        );
    }

    let apply_out: &str = if apply {
        match out_arg.as_deref() {
            Some(value) if !value.trim().is_empty() => value,
            _ => {
                return emit_error(
                    "merge",
                    EXIT_USAGE,
                    "usage",
                    "`--apply` requires `--out <path>`; no files were modified",
                    json_mode,
                    redact_paths,
                );
            }
        }
    } else {
        ""
    };

    let apply_journal: &str = if apply && matches!(mode, MergeMode::Tree) {
        match journal_arg.as_deref() {
            Some(value) if !value.trim().is_empty() => value,
            _ => {
                return emit_error(
                    "merge",
                    EXIT_USAGE,
                    "usage",
                    "`--apply` in tree mode requires `--journal <path>`; no files were modified",
                    json_mode,
                    redact_paths,
                );
            }
        }
    } else {
        ""
    };

    match mode {
        MergeMode::Text => run_text_merge(
            &base,
            &left,
            &right,
            strategy_arg.as_deref(),
            strategy_choice,
            apply,
            apply_out,
            overwrite,
            json_mode,
            redact_paths,
        ),
        MergeMode::Tree => run_tree_merge(
            base,
            left,
            right,
            strategy_choice,
            apply,
            apply_out,
            apply_journal,
            overwrite,
            json_mode,
            redact_paths,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_text_merge(
    base: &Path,
    left: &Path,
    right: &Path,
    strategy_label: Option<&str>,
    strategy_choice: Option<StrategyOption>,
    apply: bool,
    apply_out: &str,
    overwrite: bool,
    json_mode: bool,
    redact_paths: bool,
) -> ExitCode {
    for (label, path) in [("base", base), ("left", left), ("right", right)] {
        if !path.exists() {
            let display = normalize_slash_path(path);
            let message = format!("{label} input `{display}` does not exist");
            return emit_error(
                "merge",
                EXIT_FAIL,
                "input_missing",
                &message,
                json_mode,
                redact_paths,
            );
        }
        if path.is_dir() {
            let display = normalize_slash_path(path);
            let message =
                format!("{label} input `{display}` is a directory; text mode requires files");
            return emit_error(
                "merge",
                EXIT_FAIL,
                "input_invalid",
                &message,
                json_mode,
                redact_paths,
            );
        }
    }

    let base_text = match read_utf8_file("base", base) {
        Ok(text) => text,
        Err(message) => {
            return emit_error(
                "merge",
                EXIT_FAIL,
                "read_failed",
                &message,
                json_mode,
                redact_paths,
            );
        }
    };
    let left_text = match read_utf8_file("left", left) {
        Ok(text) => text,
        Err(message) => {
            return emit_error(
                "merge",
                EXIT_FAIL,
                "read_failed",
                &message,
                json_mode,
                redact_paths,
            );
        }
    };
    let right_text = match read_utf8_file("right", right) {
        Ok(text) => text,
        Err(message) => {
            return emit_error(
                "merge",
                EXIT_FAIL,
                "read_failed",
                &message,
                json_mode,
                redact_paths,
            );
        }
    };

    let preview = preview_merge3(
        &base_text,
        &left_text,
        &right_text,
        MergeStrategy::DefaultSeparation,
    );

    let merged_text = match strategy_choice {
        None => preview.merged_text.clone(),
        Some(choice) => match rebuild_with_strategy(&preview, &left_text, &right_text, choice) {
            Ok(text) => text,
            Err(message) => {
                return emit_error(
                    "merge",
                    EXIT_FAIL,
                    "invalid_span",
                    &message,
                    json_mode,
                    redact_paths,
                );
            }
        },
    };

    let label = strategy_label.unwrap_or("default");

    if !apply {
        if json_mode {
            let value = json!({
                "ok": true,
                "command": "merge",
                "mode": "text",
                "read_only": true,
                "applied": false,
                "strategy": label,
                "is_clean": preview.is_clean,
                "can_auto_commit": preview.can_auto_commit,
                "conflicts": preview.conflicts,
                "conflict_regions": preview.conflict_regions,
                "merged_text": merged_text,
            });
            return emit_json_value("merge", value, redact_paths, false, EXIT_OK);
        }
        let conflicts = preview.conflicts;
        let is_clean = preview.is_clean;
        let can_auto_commit = preview.can_auto_commit;
        let summary = format!(
            "merge preview (text): conflicts={conflicts} is_clean={is_clean} can_auto_commit={can_auto_commit} strategy={label} applied=false"
        );
        return emit_text("merge", &summary, redact_paths, EXIT_OK);
    }

    let out_path = PathBuf::from(apply_out);
    if paths_overlap(&out_path, base)
        || paths_overlap(&out_path, left)
        || paths_overlap(&out_path, right)
    {
        let display = normalize_slash_path(Path::new(apply_out));
        let message = format!("output path `{display}` must not be one of the merge inputs");
        return emit_error(
            "merge",
            EXIT_USAGE,
            "usage",
            &message,
            json_mode,
            redact_paths,
        );
    }
    if out_path.is_dir() {
        let display = normalize_slash_path(Path::new(apply_out));
        let message = format!("output path `{display}` is a directory; expected a file path");
        return emit_error(
            "merge",
            EXIT_FAIL,
            "target_is_directory",
            &message,
            json_mode,
            redact_paths,
        );
    }
    if out_path.exists() && !overwrite {
        let display = normalize_slash_path(Path::new(apply_out));
        let message =
            format!("target `{display}` already exists; pass `--overwrite` to replace it");
        return emit_error(
            "merge",
            EXIT_FAIL,
            "target_exists",
            &message,
            json_mode,
            redact_paths,
        );
    }
    if preview.conflicts > 0 && strategy_choice.is_none() {
        return emit_error(
            "merge",
            EXIT_FAIL,
            "unresolved_conflicts",
            "merge preview contains unresolved conflicts; pass `--strategy` to resolve them",
            json_mode,
            redact_paths,
        );
    }

    if let Err(message) = write_atomic(&out_path, &merged_text) {
        return emit_error(
            "merge",
            EXIT_FAIL,
            "write_failed",
            &message,
            json_mode,
            redact_paths,
        );
    }

    let out_display = if redact_paths {
        "<redacted>".to_string()
    } else {
        normalize_slash_path(Path::new(apply_out))
    };
    let value = json!({
        "ok": true,
        "command": "merge",
        "mode": "text",
        "read_only": false,
        "applied": true,
        "out": out_display,
        "strategy": label,
        "is_clean": preview.is_clean,
        "can_auto_commit": preview.can_auto_commit,
        "conflicts": preview.conflicts,
        "conflict_regions": preview.conflict_regions,
        "merged_text": merged_text,
    });
    emit_json_value("merge", value, redact_paths, false, EXIT_OK)
}

#[allow(clippy::too_many_arguments)]
fn run_tree_merge(
    base: PathBuf,
    left: PathBuf,
    right: PathBuf,
    strategy_choice: Option<StrategyOption>,
    apply: bool,
    apply_out: &str,
    apply_journal: &str,
    overwrite: bool,
    json_mode: bool,
    redact_paths: bool,
) -> ExitCode {
    for (label, path) in [
        ("base", base.as_path()),
        ("left", left.as_path()),
        ("right", right.as_path()),
    ] {
        if !path.exists() {
            let display = normalize_slash_path(path);
            let message = format!("{label} input `{display}` does not exist");
            return emit_error(
                "merge",
                EXIT_FAIL,
                "input_missing",
                &message,
                json_mode,
                redact_paths,
            );
        }
        if !path.is_dir() {
            let display = normalize_slash_path(path);
            let message = format!(
                "{label} input `{display}` is not a directory; tree mode requires directories"
            );
            return emit_error(
                "merge",
                EXIT_FAIL,
                "input_invalid",
                &message,
                json_mode,
                redact_paths,
            );
        }
    }

    let (base_snapshot, base_skipped) = match snapshot_tree(&base) {
        Ok(snapshot) => snapshot,
        Err(message) => {
            return emit_error(
                "merge",
                EXIT_FAIL,
                "snapshot_failed",
                &message,
                json_mode,
                redact_paths,
            );
        }
    };
    let (left_snapshot, left_skipped) = match snapshot_tree(&left) {
        Ok(snapshot) => snapshot,
        Err(message) => {
            return emit_error(
                "merge",
                EXIT_FAIL,
                "snapshot_failed",
                &message,
                json_mode,
                redact_paths,
            );
        }
    };
    let (right_snapshot, right_skipped) = match snapshot_tree(&right) {
        Ok(snapshot) => snapshot,
        Err(message) => {
            return emit_error(
                "merge",
                EXIT_FAIL,
                "snapshot_failed",
                &message,
                json_mode,
                redact_paths,
            );
        }
    };
    let skipped_entries = base_skipped + left_skipped + right_skipped;

    let graph = compute_three_way_conflict_graph(&base_snapshot, &left_snapshot, &right_snapshot);

    let resolutions: BTreeMap<String, Resolution> = match strategy_choice {
        Some(StrategyOption::PreferLeft) => graph
            .conflicts
            .iter()
            .map(|conflict| (conflict.path.clone(), Resolution::TakeLeft))
            .collect(),
        Some(StrategyOption::PreferRight) => graph
            .conflicts
            .iter()
            .map(|conflict| (conflict.path.clone(), Resolution::TakeRight))
            .collect(),
        Some(StrategyOption::ConflictMarkers) => graph
            .conflicts
            .iter()
            .map(|conflict| (conflict.path.clone(), Resolution::KeepBoth))
            .collect(),
        None => BTreeMap::new(),
    };

    let plan = build_merge_plan(
        &base_snapshot,
        &left_snapshot,
        &right_snapshot,
        &graph,
        &resolutions,
    );

    if !apply {
        if json_mode {
            let value = json!({
                "ok": true,
                "command": "merge",
                "mode": "tree",
                "read_only": true,
                "applied": false,
                "conflicts": graph.conflicts,
                "unique_preserved": graph.unique_preserved,
                "metadata_differences": graph.metadata_differences,
                "unresolved_conflicts": plan.unresolved_conflicts,
                "steps": plan.steps,
                "skipped_entries": skipped_entries,
            });
            return emit_json_value("merge", value, redact_paths, false, EXIT_OK);
        }
        let conflicts = graph.conflicts.len();
        let unresolved = plan.unresolved_conflicts.len();
        let steps = plan.steps.len();
        let summary = format!(
            "merge preview (tree): conflicts={conflicts} unresolved_conflicts={unresolved} steps={steps} applied=false"
        );
        return emit_text("merge", &summary, redact_paths, EXIT_OK);
    }

    let out_path = PathBuf::from(apply_out);
    if paths_overlap(&out_path, &base)
        || paths_overlap(&out_path, &left)
        || paths_overlap(&out_path, &right)
    {
        let display = normalize_slash_path(Path::new(apply_out));
        let message = format!("output path `{display}` must not be one of the merge inputs");
        return emit_error(
            "merge",
            EXIT_USAGE,
            "usage",
            &message,
            json_mode,
            redact_paths,
        );
    }
    if !plan.unresolved_conflicts.is_empty() {
        return emit_error(
            "merge",
            EXIT_FAIL,
            "unresolved_conflicts",
            "merge plan contains unresolved conflicts; pass `--strategy` to resolve them",
            json_mode,
            redact_paths,
        );
    }

    let journal_path = PathBuf::from(apply_journal);
    if paths_overlap(&journal_path, &base)
        || paths_overlap(&journal_path, &left)
        || paths_overlap(&journal_path, &right)
        || paths_overlap(&journal_path, &out_path)
    {
        let display = normalize_slash_path(Path::new(apply_journal));
        let message =
            format!("journal path `{display}` must not overlap merge inputs or the output path");
        return emit_error(
            "merge",
            EXIT_USAGE,
            "usage",
            &message,
            json_mode,
            redact_paths,
        );
    }
    if matches!(
        fs::symlink_metadata(&journal_path),
        Ok(meta) if is_symlink_or_reparse(&meta)
    ) {
        let display = normalize_slash_path(Path::new(apply_journal));
        let message = format!("journal path `{display}` is a symlink or reparse point");
        return emit_error(
            "merge",
            EXIT_FAIL,
            "symlink_blocked",
            &message,
            json_mode,
            redact_paths,
        );
    }
    if let Ok(meta) = fs::symlink_metadata(&out_path) {
        if is_symlink_or_reparse(&meta) {
            let display = normalize_slash_path(Path::new(apply_out));
            let message = format!("output path `{display}` is a symlink or reparse point");
            return emit_error(
                "merge",
                EXIT_FAIL,
                "symlink_blocked",
                &message,
                json_mode,
                redact_paths,
            );
        }
        if meta.is_file() {
            let display = normalize_slash_path(Path::new(apply_out));
            let message = format!("output path `{display}` already exists as a file");
            return emit_error(
                "merge",
                EXIT_FAIL,
                "target_exists",
                &message,
                json_mode,
                redact_paths,
            );
        }
        if meta.is_dir() {
            let has_entries = match fs::read_dir(&out_path) {
                Ok(mut entries) => entries.next().is_some(),
                Err(_) => true,
            };
            if has_entries && !overwrite {
                return emit_error(
                    "merge",
                    EXIT_FAIL,
                    "target_exists",
                    "target directory already exists and is not empty; pass `--overwrite` to allow writing into it",
                    json_mode,
                    redact_paths,
                );
            }
        }
    }
    match execute_merge_plan_with_batch(
        &plan,
        &MergeSourceRoots { left, right },
        &out_path,
        &journal_path,
        None,
        None,
    ) {
        Ok(receipt) => {
            let out_display = if redact_paths {
                "<redacted>".to_string()
            } else {
                normalize_slash_path(Path::new(apply_out))
            };
            let value = json!({
                "ok": true,
                "command": "merge",
                "mode": "tree",
                "read_only": false,
                "applied": true,
                "out": out_display,
                "receipt": receipt,
                "plan": plan,
                "conflicts": graph.conflicts,
                "skipped_entries": skipped_entries,
            });
            emit_json_value("merge", value, redact_paths, false, EXIT_OK)
        }
        Err(err) => {
            let message = format!("failed to execute tree merge plan: {err:?}");
            emit_error(
                "merge",
                EXIT_FAIL,
                "apply_failed",
                &message,
                json_mode,
                redact_paths,
            )
        }
    }
}

fn read_utf8_file(label: &str, path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|err| {
        let display = normalize_slash_path(path);
        format!("failed to read {label} `{display}`: {err}")
    })
}

fn rebuild_with_strategy(
    preview: &MergePreviewResponse,
    left_text: &str,
    right_text: &str,
    strategy: StrategyOption,
) -> Result<String, String> {
    let mut output = String::new();
    let mut expected_offset: usize = 0;
    for region in &preview.regions {
        let start = usize::try_from(region.output_bytes.start).ok();
        let end = usize::try_from(region.output_bytes.end).ok();
        let (start, end) = match (start, end) {
            (Some(start), Some(end)) => (start, end),
            _ => {
                return Err(format!(
                    "region output byte range {}..{} is out of bounds or not on a UTF-8 boundary",
                    region.output_bytes.start, region.output_bytes.end
                ));
            }
        };
        if start != expected_offset || end < start || end > preview.merged_text.len() {
            return Err(format!(
                "region output byte range {}..{} does not contiguously cover merged output at offset {}",
                region.output_bytes.start, region.output_bytes.end, expected_offset
            ));
        }
        expected_offset = end;
        match region.kind {
            MergeKindPreview::Conflict => {
                let left_slice = slice_span(left_text, &region.left_bytes, "left conflict")?;
                let right_slice = slice_span(right_text, &region.right_bytes, "right conflict")?;
                match strategy {
                    StrategyOption::PreferLeft => output.push_str(left_slice),
                    StrategyOption::PreferRight => output.push_str(right_slice),
                    StrategyOption::ConflictMarkers => {
                        output.push_str("<<<<<<< left\n");
                        output.push_str(left_slice);
                        if !left_slice.ends_with('\n') {
                            output.push('\n');
                        }
                        output.push_str("=======\n");
                        output.push_str(right_slice);
                        if !right_slice.ends_with('\n') {
                            output.push('\n');
                        }
                        output.push_str(">>>>>>> right\n");
                    }
                }
            }
            MergeKindPreview::Unchanged
            | MergeKindPreview::LeftChange
            | MergeKindPreview::RightChange
            | MergeKindPreview::SameChange => {
                let output_slice =
                    slice_span(&preview.merged_text, &region.output_bytes, "output")?;
                output.push_str(output_slice);
            }
        }
    }
    if expected_offset != preview.merged_text.len() {
        return Err(format!(
            "regions cover {} bytes but merged output has {} bytes",
            expected_offset,
            preview.merged_text.len()
        ));
    }
    Ok(output)
}

fn slice_span<'a>(source: &'a str, span: &ByteSpan, label: &str) -> Result<&'a str, String> {
    let start = usize::try_from(span.start).ok();
    let end = usize::try_from(span.end).ok();
    let slice = match (start, end) {
        (Some(start), Some(end)) => source.get(start..end),
        _ => None,
    };
    slice.ok_or_else(|| {
        format!(
            "{label} byte range {}..{} is out of bounds or not on a UTF-8 boundary",
            span.start, span.end
        )
    })
}

fn paths_overlap(first: &Path, second: &Path) -> bool {
    let a = canonicalize_with_missing(first);
    let b = canonicalize_with_missing(second);
    a == b || a.starts_with(&b) || b.starts_with(&a)
}

fn canonicalize_with_missing(path: &Path) -> PathBuf {
    let components: Vec<_> = path.components().collect();
    for take in (0..=components.len()).rev() {
        let mut candidate = PathBuf::new();
        for component in &components[..take] {
            candidate.push(component.as_os_str());
        }
        let lookup = if candidate.as_os_str().is_empty() {
            Path::new(".")
        } else {
            candidate.as_path()
        };
        if let Ok(canonical) = fs::canonicalize(lookup) {
            let mut resolved = canonical;
            for component in &components[take..] {
                match component {
                    std::path::Component::CurDir => {}
                    std::path::Component::ParentDir => {
                        resolved.pop();
                    }
                    other => resolved.push(other.as_os_str()),
                }
            }
            return resolved;
        }
    }
    let mut resolved = PathBuf::new();
    for component in &components {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                resolved.pop();
            }
            other => resolved.push(other.as_os_str()),
        }
    }
    resolved
}

fn write_atomic(out: &Path, contents: &str) -> Result<(), String> {
    static ATOMIC_TEMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    let parent = match out.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let Some(file_name) = out.file_name() else {
        return Err("output path has no file name".to_string());
    };
    let out_display = normalize_slash_path(out);
    let target_exists = match fs::symlink_metadata(out) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(format!(
                    "refusing to replace symlink or reparse point at `{out_display}`"
                ));
            }
            true
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => {
            return Err(format!(
                "failed to inspect output path `{out_display}`: {err}"
            ));
        }
    };

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let mut staged: Option<(fs::File, std::path::PathBuf)> = None;
    for _ in 0..64 {
        let seq = ATOMIC_TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let candidate = parent.join(format!(
            ".{}.{}.{}.{}.tmp",
            file_name.to_string_lossy(),
            std::process::id(),
            nanos,
            seq
        ));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => {
                staged = Some((file, candidate));
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(format!(
                    "failed to stage temporary file `{}`: {err}",
                    normalize_slash_path(&candidate)
                ));
            }
        }
    }
    let Some((mut file, temp_path)) = staged else {
        return Err(format!(
            "failed to allocate unique temporary file in `{}`",
            normalize_slash_path(parent)
        ));
    };

    let temp_display = normalize_slash_path(&temp_path);
    if let Err(err) = std::io::Write::write_all(&mut file, contents.as_bytes()) {
        drop(file);
        let _ = fs::remove_file(&temp_path);
        return Err(format!(
            "failed to stage temporary file `{temp_display}`: {err}"
        ));
    }
    if let Err(err) = file.sync_all() {
        drop(file);
        let _ = fs::remove_file(&temp_path);
        return Err(format!(
            "failed to sync temporary file `{temp_display}`: {err}"
        ));
    }
    drop(file);

    if !target_exists {
        if let Err(err) = fs::rename(&temp_path, out) {
            let _ = fs::remove_file(&temp_path);
            return Err(format!(
                "failed to move staged file into place at `{out_display}`: {err}"
            ));
        }
        return Ok(());
    }

    let mut backup_path = None;
    for _ in 0..64 {
        let seq = ATOMIC_TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let candidate = parent.join(format!(
            ".{}.{}.{}.{}.bak",
            file_name.to_string_lossy(),
            std::process::id(),
            nanos,
            seq
        ));
        if fs::symlink_metadata(&candidate).is_err() {
            backup_path = Some(candidate);
            break;
        }
    }
    let Some(backup_path) = backup_path else {
        let _ = fs::remove_file(&temp_path);
        return Err(format!(
            "failed to allocate backup path in `{}`",
            normalize_slash_path(parent)
        ));
    };

    if let Err(err) = fs::rename(out, &backup_path) {
        let _ = fs::remove_file(&temp_path);
        return Err(format!(
            "failed to move existing target `{out_display}` aside: {err}"
        ));
    }
    if let Err(err) = fs::rename(&temp_path, out) {
        let rollback = fs::rename(&backup_path, out);
        let _ = fs::remove_file(&temp_path);
        if let Err(rb_err) = rollback {
            let backup_name = backup_path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| "<backup>".to_string());
            return Err(format!(
                "failed to move staged file into place at `{out_display}`: {err}; rollback failed (original preserved as `{backup_name}`): {rb_err}"
            ));
        }
        return Err(format!(
            "failed to move staged file into place at `{out_display}`: {err}"
        ));
    }
    let _ = fs::remove_file(&backup_path);
    Ok(())
}

fn snapshot_tree(root: &Path) -> Result<(TreeSnapshot, usize), String> {
    let mut snapshot: TreeSnapshot = BTreeMap::new();
    let mut skipped_entries = 0usize;
    let mut total_bytes = 0u64;
    collect_tree(
        root,
        "",
        0,
        &mut snapshot,
        &mut skipped_entries,
        &mut total_bytes,
    )?;
    Ok((snapshot, skipped_entries))
}

fn collect_tree(
    dir: &Path,
    relative_prefix: &str,
    depth: usize,
    snapshot: &mut TreeSnapshot,
    skipped_entries: &mut usize,
    total_bytes: &mut u64,
) -> Result<(), String> {
    if depth >= MAX_TREE_DEPTH {
        let display = normalize_slash_path(dir);
        return Err(format!(
            "directory tree exceeds maximum depth {MAX_TREE_DEPTH} at `{display}`"
        ));
    }

    let dir_display = normalize_slash_path(dir);
    let entries = fs::read_dir(dir)
        .map_err(|err| format!("failed to read directory `{dir_display}`: {err}"))?;

    for entry in entries {
        let entry = entry
            .map_err(|err| format!("failed to read directory entry in `{dir_display}`: {err}"))?;
        let path = entry.path();
        let file_type = entry.file_type().map_err(|err| {
            let display = normalize_slash_path(&path);
            format!("failed to inspect `{display}`: {err}")
        })?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if file_type.is_symlink() {
            *skipped_entries += 1;
            continue;
        }
        #[cfg(windows)]
        {
            if is_reparse_point(&path)? {
                *skipped_entries += 1;
                continue;
            }
        }
        if file_type.is_dir() && name.eq_ignore_ascii_case(".git") {
            *skipped_entries += 1;
            continue;
        }
        let relative = if relative_prefix.is_empty() {
            name.into_owned()
        } else {
            format!("{relative_prefix}/{name}")
        };
        if file_type.is_dir() {
            snapshot.insert(relative.clone(), TreeNode::directory());
            collect_tree(
                &path,
                &relative,
                depth + 1,
                snapshot,
                skipped_entries,
                total_bytes,
            )?;
        } else if file_type.is_file() {
            let metadata = fs::metadata(&path).map_err(|err| {
                let display = normalize_slash_path(&path);
                format!("failed to inspect `{display}`: {err}")
            })?;
            if metadata.len() > MAX_TREE_FILE_BYTES {
                let display = normalize_slash_path(&path);
                return Err(format!(
                    "file `{display}` exceeds maximum size {MAX_TREE_FILE_BYTES} bytes"
                ));
            }
            if (*total_bytes).saturating_add(metadata.len()) > MAX_TREE_TOTAL_BYTES {
                let display = normalize_slash_path(&path);
                return Err(format!(
                    "directory tree exceeds maximum total size {MAX_TREE_TOTAL_BYTES} bytes at `{display}`"
                ));
            }
            *total_bytes = (*total_bytes).saturating_add(metadata.len());
            let bytes = fs::read(&path).map_err(|err| {
                let display = normalize_slash_path(&path);
                format!("failed to read `{display}`: {err}")
            })?;
            snapshot.insert(
                relative,
                TreeNode::file(ContentRevision::of_bytes(&bytes), BTreeMap::new()),
            );
        }
    }
    Ok(())
}

#[cfg(windows)]
fn is_reparse_point(path: &Path) -> Result<bool, String> {
    use std::os::windows::fs::MetadataExt;
    let metadata = fs::symlink_metadata(path).map_err(|err| {
        let display = normalize_slash_path(path);
        format!("failed to inspect `{display}`: {err}")
    })?;
    Ok(metadata.file_attributes() & 0x0400 != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("diff-cli-{label}-{}-{nanos}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn write_atomic_does_not_clobber_predictable_tmp_or_symlink_target() {
        let dir = temp_dir("atomic-unique");
        let target = dir.join("result.txt");
        let predictable_tmp = dir.join("result.txt.tmp");
        std::fs::write(&predictable_tmp, b"sentinel").unwrap();

        write_atomic(&target, "fresh").unwrap();
        assert_eq!(std::fs::read(&predictable_tmp).unwrap(), b"sentinel");
        assert_eq!(std::fs::read(&target).unwrap(), b"fresh");

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let victim = dir.join("victim.txt");
            std::fs::write(&victim, b"victim").unwrap();
            std::fs::remove_file(&predictable_tmp).unwrap();
            symlink(&victim, &predictable_tmp).unwrap();

            write_atomic(&target, "second").unwrap();
            assert_eq!(std::fs::read(&victim).unwrap(), b"victim");
            assert_eq!(std::fs::read(&target).unwrap(), b"second");
        }

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn write_atomic_replaces_existing_file_cleanly() {
        let dir = temp_dir("atomic-replace");
        let target = dir.join("existing.txt");
        std::fs::write(&target, b"before").unwrap();

        write_atomic(&target, "after").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"after");

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rebuild_with_strategy_rejects_gapped_regions() {
        // Gapped regions must be rejected rather than silently bridged.
        let mut preview = preview_merge3(
            "a\nb\n",
            "a\nb\n",
            "a\nb\n",
            MergeStrategy::DefaultSeparation,
        );
        assert!(!preview.merged_text.is_empty());
        preview.regions.clear();
        assert!(
            rebuild_with_strategy(&preview, "a\nb\n", "a\nb\n", StrategyOption::PreferLeft)
                .is_err()
        );
    }
}
