//! CLI handlers for inspecting and operating the quarantine journal.

use std::process::ExitCode;

/// Usage text for the quarantine command family.
const QUARANTINE_USAGE: &str = "\
Usage: diffspan quarantine <list|stage|restore|purge> --root <dir> --state-dir <dir> \
[--path <rel>...] [--id <entry_id>...] [--preview] [--token <confirmation_token>] \
[--authorize <rel=rev>...] [--confirm] [--json] [--redact-paths] [--help|-h]
";

/// Runs one quarantine CLI invocation.
pub(super) fn run_quarantine(args: &[String]) -> ExitCode {
    #[cfg(not(feature = "directory"))]
    {
        super::emit_directory_disabled("quarantine", args, QUARANTINE_USAGE)
    }
    #[cfg(feature = "directory")]
    {
        imp::run_quarantine(args)
    }
}

#[cfg(feature = "directory")]
mod imp {
    //! Directory-backed quarantine command implementation.

    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use diff_sdk::desktop_organizer_flows::{
        DesktopSpaceConfig, DesktopSpaceError, DesktopSpaceFlow, QuarantineJournalRecord,
    };
    use serde_json::{json, Value};

    use super::QUARANTINE_USAGE;
    use crate::ops_cli::{
        emit_error, emit_json_value, emit_text, ensure_no_symlink_in_rel_path,
        is_symlink_or_reparse, now_unix_seconds, redact_json_value, redact_text,
        validate_safe_rel_path, wants_help, wants_json, wants_redact_paths, EXIT_FAIL, EXIT_OK,
        EXIT_USAGE,
    };

    #[derive(Debug, Default)]
    struct Options {
        action: String,
        root: Option<String>,
        state_dir: Option<String>,
        paths: Vec<String>,
        ids: Vec<String>,
        preview: bool,
        token: Option<String>,
        authorize: Vec<String>,
        confirm: bool,
        json: bool,
        redact_paths: bool,
    }

    pub(super) fn run_quarantine(args: &[String]) -> ExitCode {
        if wants_help(args) {
            return emit_text("quarantine", QUARANTINE_USAGE, false, EXIT_OK);
        }
        if args.is_empty() {
            return emit_error(
                "quarantine",
                EXIT_USAGE,
                "invalid_arguments",
                "missing quarantine action (expected list, stage, restore, or purge)",
                wants_json(args),
                wants_redact_paths(args),
            );
        }

        let options = match parse_options(args) {
            Ok(options) => options,
            Err(message) => {
                return emit_error(
                    "quarantine",
                    EXIT_USAGE,
                    "invalid_arguments",
                    &message,
                    wants_json(args),
                    wants_redact_paths(args),
                );
            }
        };

        let json_mode = options.json;
        if options.preview && options.action != "purge" {
            return emit_error(
                "quarantine",
                EXIT_USAGE,
                "invalid_arguments",
                "`--preview` is only valid with `purge`",
                json_mode,
                options.redact_paths,
            );
        }
        if !options.authorize.is_empty() && options.action != "restore" {
            return emit_error(
                "quarantine",
                EXIT_USAGE,
                "invalid_arguments",
                "`--authorize` is only valid with `restore`",
                json_mode,
                options.redact_paths,
            );
        }

        let Some(root_arg) = options.root.as_ref() else {
            return emit_error(
                "quarantine",
                EXIT_USAGE,
                "missing_root",
                "`--root` is required",
                json_mode,
                options.redact_paths,
            );
        };
        let root_path = PathBuf::from(root_arg);
        if !root_path.is_dir() {
            return emit_error(
                "quarantine",
                EXIT_USAGE,
                "root_not_directory",
                "`--root` must be an existing directory",
                json_mode,
                options.redact_paths,
            );
        }
        let canon_root = match std::fs::canonicalize(&root_path) {
            Ok(path) => path,
            Err(error) => {
                return emit_error(
                    "quarantine",
                    EXIT_USAGE,
                    "root_not_directory",
                    &format!("`--root` could not be canonicalized: {error}"),
                    json_mode,
                    options.redact_paths,
                );
            }
        };
        let Some(state_arg) = options.state_dir.as_ref() else {
            return emit_error(
                "quarantine",
                EXIT_USAGE,
                "missing_state_dir",
                "`--state-dir` is required",
                json_mode,
                options.redact_paths,
            );
        };
        let state_path = PathBuf::from(state_arg);

        match options.action.as_str() {
            "list" => run_list(&options, &canon_root, &state_path),
            "stage" => run_stage(&options, &canon_root, &state_path),
            "restore" => run_restore(&options, &canon_root, &state_path),
            "purge" => run_purge(&options, &canon_root, &state_path),
            other => emit_error(
                "quarantine",
                EXIT_USAGE,
                "invalid_action",
                &format!("unknown quarantine action `{other}`"),
                json_mode,
                options.redact_paths,
            ),
        }
    }

    fn parse_options(args: &[String]) -> Result<Options, String> {
        let mut options = Options {
            action: args.first().cloned().unwrap_or_default(),
            ..Options::default()
        };
        match options.action.as_str() {
            "list" | "stage" | "restore" | "purge" => {}
            other => return Err(format!("unknown quarantine action `{other}`")),
        }

        let mut index = 1usize;
        while index < args.len() {
            let arg = args[index].as_str();
            match arg {
                "--root" => {
                    options.root = Some(take_value(args, index + 1, "--root")?);
                    index += 1;
                }
                "--state-dir" => {
                    options.state_dir = Some(take_value(args, index + 1, "--state-dir")?);
                    index += 1;
                }
                "--path" => {
                    options.paths.push(take_value(args, index + 1, "--path")?);
                    index += 1;
                }
                "--id" => {
                    options.ids.push(take_value(args, index + 1, "--id")?);
                    index += 1;
                }
                "--token" => {
                    options.token = Some(take_value(args, index + 1, "--token")?);
                    index += 1;
                }
                "--authorize" => {
                    options
                        .authorize
                        .push(take_value(args, index + 1, "--authorize")?);
                    index += 1;
                }
                "--preview" => options.preview = true,
                "--confirm" => options.confirm = true,
                "--json" => options.json = true,
                "--redact-paths" => options.redact_paths = true,
                other if other.starts_with('-') => {
                    return Err(format!("unknown option `{other}`"));
                }
                other => return Err(format!("unexpected argument `{other}`")),
            }
            index += 1;
        }

        Ok(options)
    }

    fn take_value(args: &[String], index: usize, flag: &str) -> Result<String, String> {
        let value = args
            .get(index)
            .ok_or_else(|| format!("`{flag}` requires a value"))?;
        if value.is_empty() || value.starts_with("--") {
            return Err(format!("`{flag}` requires a value"));
        }
        Ok(value.clone())
    }

    fn build_config(root: PathBuf, state_dir: &Path) -> DesktopSpaceConfig {
        let mut config =
            DesktopSpaceConfig::new(root, state_dir.join("quarantine"), now_unix_seconds());
        config.savings_ledger_path = Some(state_dir.join("savings_ledger.json"));
        config
    }

    fn open_flow(root: &Path, state_dir: &Path) -> Result<DesktopSpaceFlow, DesktopSpaceError> {
        DesktopSpaceFlow::open(build_config(root.to_path_buf(), state_dir))
    }

    fn run_list(options: &Options, root_path: &Path, state_path: &Path) -> ExitCode {
        if !state_path.exists() {
            return emit_empty_list(options.json);
        }

        let flow = match open_flow(root_path, state_path) {
            Ok(flow) => flow,
            Err(err) => {
                return emit_error(
                    "quarantine",
                    EXIT_FAIL,
                    "open_failed",
                    &format!("failed to open quarantine flow: {err}"),
                    options.json,
                    options.redact_paths,
                );
            }
        };
        let records = flow.journal_records();
        let all_record_count = records.len();
        let active: Vec<&QuarantineJournalRecord> = records
            .iter()
            .filter(|record| !record.undone && !record.purged)
            .collect();
        let active_count = active.len();
        let total_bytes = active
            .iter()
            .fold(0u64, |sum, record| sum.saturating_add(record.bytes));

        if options.json {
            let entries: Vec<Value> = active
                .iter()
                .map(|record| {
                    let id = if record.quarantine_rel.is_empty() {
                        record.rel_path.as_str()
                    } else {
                        record.quarantine_rel.as_str()
                    };
                    json!({
                        "id": id,
                        "rel_path": &record.rel_path,
                        "quarantine_rel": &record.quarantine_rel,
                        "bytes": record.bytes,
                        "original_revision": &record.original_revision,
                        "tree_manifest": &record.tree_manifest,
                        "restored_to": &record.restored_to,
                    })
                })
                .collect();
            let value = json!({
                "ok": true,
                "command": "quarantine",
                "action": "list",
                "read_only": true,
                "active_count": active_count,
                "total_bytes": total_bytes,
                "entries": entries,
                "all_record_count": all_record_count,
                "legacy_unscoped_records": flow.legacy_unscoped_record_count(),
            });
            return emit_json_value("quarantine", value, options.redact_paths, false, EXIT_OK);
        }
        if active.is_empty() {
            return emit_text(
                "quarantine",
                "No active quarantined entries.",
                options.redact_paths,
                EXIT_OK,
            );
        }
        let entry_word = if active_count == 1 {
            "entry"
        } else {
            "entries"
        };
        let mut lines = vec![format!(
            "{active_count} active quarantined {entry_word} ({total_bytes} bytes)"
        )];
        for record in &active {
            let id = if record.quarantine_rel.is_empty() {
                record.rel_path.as_str()
            } else {
                record.quarantine_rel.as_str()
            };
            let display_id = if options.redact_paths {
                "<redacted>"
            } else {
                id
            };
            let rel_path = if options.redact_paths {
                "<redacted>"
            } else {
                record.rel_path.as_str()
            };
            let bytes = record.bytes;
            lines.push(format!("{display_id}\t{bytes} bytes\t{rel_path}"));
        }
        emit_text(
            "quarantine",
            &lines.join("\n"),
            options.redact_paths,
            EXIT_OK,
        )
    }

    fn emit_empty_list(json_mode: bool) -> ExitCode {
        if json_mode {
            let value = json!({
                "ok": true,
                "command": "quarantine",
                "action": "list",
                "read_only": true,
                "active_count": 0,
                "total_bytes": 0,
                "entries": [],
                "all_record_count": 0,
            });
            return emit_json_value("quarantine", value, false, false, EXIT_OK);
        }
        emit_text(
            "quarantine",
            "No active quarantined entries.",
            false,
            EXIT_OK,
        )
    }

    fn run_stage(options: &Options, root_path: &Path, state_path: &Path) -> ExitCode {
        if !options.confirm {
            return emit_error(
                "quarantine",
                EXIT_USAGE,
                "confirmation_required",
                "`quarantine stage` requires `--confirm`; no files were moved",
                options.json,
                options.redact_paths,
            );
        }
        if options.paths.is_empty() {
            return emit_error(
                "quarantine",
                EXIT_USAGE,
                "missing_path",
                "`quarantine stage` requires at least one `--path`",
                options.json,
                options.redact_paths,
            );
        }

        let mut flow = match open_flow(root_path, state_path) {
            Ok(flow) => flow,
            Err(err) => {
                return emit_error(
                    "quarantine",
                    EXIT_FAIL,
                    "open_failed",
                    &format!("failed to open quarantine flow: {err}"),
                    options.json,
                    options.redact_paths,
                );
            }
        };
        if let Err(err) = flow.analyze(None) {
            return emit_error(
                "quarantine",
                EXIT_FAIL,
                "analyze_failed",
                &format!("failed to analyze root: {err}"),
                options.json,
                options.redact_paths,
            );
        }

        for rel in &options.paths {
            let clean_rel = match validate_safe_rel_path(rel.as_str()) {
                Ok(clean) => clean,
                Err(err) => {
                    return emit_error(
                        "quarantine",
                        EXIT_FAIL,
                        "path_escapes_root",
                        &format!("invalid path `{rel}`: {err}"),
                        options.json,
                        options.redact_paths,
                    );
                }
            };
            let full_path = match ensure_no_symlink_in_rel_path(root_path, &clean_rel) {
                Ok(path) => path,
                Err(err) => {
                    return emit_error(
                        "quarantine",
                        EXIT_FAIL,
                        "symlink_blocked",
                        &format!("refusing to traverse symlink for `{clean_rel}`: {err}"),
                        options.json,
                        options.redact_paths,
                    );
                }
            };
            let is_directory = match std::fs::symlink_metadata(&full_path) {
                Ok(meta) => {
                    if is_symlink_or_reparse(&meta) {
                        return emit_error(
                            "quarantine",
                            EXIT_FAIL,
                            "symlink_blocked",
                            &format!("refusing to stage symlink `{clean_rel}`"),
                            options.json,
                            options.redact_paths,
                        );
                    }
                    meta.is_dir()
                }
                Err(err) => {
                    return emit_error(
                        "quarantine",
                        EXIT_FAIL,
                        "inspect_failed",
                        &format!("failed to inspect `{clean_rel}`: {err}"),
                        options.json,
                        options.redact_paths,
                    );
                }
            };
            let selection = if is_directory {
                flow.select_audited_directory(clean_rel.as_str())
                    .map(|_| ())
            } else {
                flow.select(clean_rel.as_str())
            };
            if let Err(err) = selection {
                let code = selection_error_code(&err);
                return emit_error(
                    "quarantine",
                    EXIT_FAIL,
                    code,
                    &format!("failed to select `{clean_rel}`: {err}"),
                    options.json,
                    options.redact_paths,
                );
            }
        }

        let plan = match flow.prepare_quarantine() {
            Ok(plan) => plan,
            Err(err) => {
                return emit_error(
                    "quarantine",
                    EXIT_FAIL,
                    "stage_failed",
                    &format!("failed to prepare quarantine: {err}"),
                    options.json,
                    options.redact_paths,
                );
            }
        };
        let report = match flow.confirm_quarantine(plan.manifest_digest.as_str()) {
            Ok(report) => report,
            Err(err) => {
                return emit_error(
                    "quarantine",
                    EXIT_FAIL,
                    "stage_failed",
                    &format!("failed to confirm quarantine: {err}"),
                    options.json,
                    options.redact_paths,
                );
            }
        };

        if options.json {
            let value = json!({
                "ok": true,
                "command": "quarantine",
                "action": "stage",
                "read_only": false,
                "report": &report,
            });
            emit_json_value("quarantine", value, options.redact_paths, false, EXIT_OK)
        } else {
            emit_text(
                "quarantine",
                "quarantine stage completed.",
                options.redact_paths,
                EXIT_OK,
            )
        }
    }

    fn run_restore(options: &Options, root_path: &Path, state_path: &Path) -> ExitCode {
        fn parse_authorize_map(
            entries: &[String],
            root_path: &Path,
        ) -> Result<std::collections::BTreeMap<String, String>, String> {
            let mut map = std::collections::BTreeMap::new();
            for entry in entries {
                let (rel, rev) = entry
                    .split_once('=')
                    .ok_or_else(|| format!("invalid authorize entry `{entry}`"))?;
                if rel.is_empty() || rev.is_empty() {
                    return Err(format!("invalid authorize entry `{entry}`"));
                }
                let clean_rel = validate_safe_rel_path(rel)?;
                ensure_no_symlink_in_rel_path(root_path, &clean_rel)?;
                map.insert(clean_rel, rev.to_string());
            }
            Ok(map)
        }

        if !options.confirm {
            return emit_error(
                "quarantine",
                EXIT_USAGE,
                "confirmation_required",
                "`quarantine restore` requires `--confirm`; no files were restored",
                options.json,
                options.redact_paths,
            );
        }

        let mut flow = match open_flow(root_path, state_path) {
            Ok(flow) => flow,
            Err(err) => {
                return emit_error(
                    "quarantine",
                    EXIT_FAIL,
                    "open_failed",
                    &format!("failed to open quarantine flow: {err}"),
                    options.json,
                    options.redact_paths,
                );
            }
        };

        let auth_map = match parse_authorize_map(&options.authorize, root_path) {
            Ok(map) => map,
            Err(err) => {
                return emit_error(
                    "quarantine",
                    EXIT_USAGE,
                    "invalid_arguments",
                    &format!("invalid `--authorize` value: {err}"),
                    options.json,
                    options.redact_paths,
                );
            }
        };
        let auth_opt = if auth_map.is_empty() {
            None
        } else {
            Some(&auth_map)
        };

        let requested = requested_targets(options);
        let report = if requested.is_empty() {
            match flow.undo_last_quarantine_with_authorization(auth_opt) {
                Ok(report) => report,
                Err(err) => {
                    return emit_error(
                        "quarantine",
                        EXIT_FAIL,
                        map_space_error_code(&err),
                        &format!("failed to restore quarantine: {err}"),
                        options.json,
                        options.redact_paths,
                    );
                }
            }
        } else {
            let mut clean_requested: Vec<String> = Vec::with_capacity(requested.len());
            for target in &requested {
                let clean_rel = match validate_safe_rel_path(target) {
                    Ok(clean) => clean,
                    Err(err) => {
                        return emit_error(
                            "quarantine",
                            EXIT_FAIL,
                            "path_escapes_root",
                            &format!("invalid restore target `{target}`: {err}"),
                            options.json,
                            options.redact_paths,
                        );
                    }
                };
                if let Err(err) = ensure_no_symlink_in_rel_path(root_path, &clean_rel) {
                    return emit_error(
                        "quarantine",
                        EXIT_FAIL,
                        "path_escapes_root",
                        &format!("invalid restore target `{clean_rel}`: {err}"),
                        options.json,
                        options.redact_paths,
                    );
                }
                clean_requested.push(clean_rel);
            }
            let resolved = {
                let records = flow.journal_records();
                resolve_restore_targets(records, &clean_requested)
            };
            if resolved.is_empty() {
                return emit_error(
                    "quarantine",
                    EXIT_FAIL,
                    "not_found",
                    "no active quarantined entries matched the requested targets",
                    options.json,
                    options.redact_paths,
                );
            }
            match flow.undo_quarantine_items_with_authorization(&resolved, None, auth_opt) {
                Ok(report) => report,
                Err(err) => {
                    return emit_error(
                        "quarantine",
                        EXIT_FAIL,
                        map_space_error_code(&err),
                        &format!("failed to restore quarantine entries: {err}"),
                        options.json,
                        options.redact_paths,
                    );
                }
            }
        };

        if options.json {
            let value = json!({
                "ok": true,
                "command": "quarantine",
                "action": "restore",
                "read_only": false,
                "report": &report,
            });
            emit_json_value("quarantine", value, options.redact_paths, false, EXIT_OK)
        } else {
            emit_text(
                "quarantine",
                "quarantine restore completed.",
                options.redact_paths,
                EXIT_OK,
            )
        }
    }

    fn run_purge(options: &Options, root_path: &Path, state_path: &Path) -> ExitCode {
        if !options.preview {
            if !options.confirm {
                return emit_error(
                    "quarantine",
                    EXIT_USAGE,
                    "confirmation_required",
                    "`quarantine purge` requires `--confirm`; no files were deleted",
                    options.json,
                    options.redact_paths,
                );
            }
            if options.token.as_deref().is_none_or(str::is_empty) {
                return emit_error(
                    "quarantine",
                    EXIT_USAGE,
                    "token_required",
                    "`quarantine purge` requires `--token`; no files were deleted",
                    options.json,
                    options.redact_paths,
                );
            }
        }

        let mut flow = match open_flow(root_path, state_path) {
            Ok(flow) => flow,
            Err(err) => {
                return emit_error(
                    "quarantine",
                    EXIT_FAIL,
                    "open_failed",
                    &format!("failed to open quarantine flow: {err}"),
                    options.json,
                    options.redact_paths,
                );
            }
        };
        let requested = requested_targets(options);
        let targets = {
            let records = flow.journal_records();
            match resolve_purge_targets(records, &requested, root_path) {
                Ok(targets) => targets,
                Err((code, message)) => {
                    return emit_error(
                        "quarantine",
                        EXIT_FAIL,
                        code,
                        &message,
                        options.json,
                        options.redact_paths,
                    );
                }
            }
        };
        let plan = match flow.prepare_purge_quarantine(targets.as_deref()) {
            Ok(plan) => plan,
            Err(err) => {
                return emit_error(
                    "quarantine",
                    EXIT_FAIL,
                    map_space_error_code(&err),
                    &format!("failed to prepare quarantine purge: {err}"),
                    options.json,
                    options.redact_paths,
                );
            }
        };

        if options.preview {
            if options.json {
                let value = json!({
                    "ok": true,
                    "command": "quarantine",
                    "action": "purge",
                    "preview": true,
                    "read_only": true,
                    "confirmation_token": &plan.confirmation_token,
                    "total_bytes": plan.total_bytes,
                    "plan": &plan,
                });
                return emit_json_value("quarantine", value, options.redact_paths, false, EXIT_OK);
            }
            let text = format!(
                "purge preview: {} bytes, confirmation token {}",
                plan.total_bytes, plan.confirmation_token
            );
            return emit_text("quarantine", &text, options.redact_paths, EXIT_OK);
        }

        let token = options.token.as_deref().unwrap_or_default();
        match flow.confirm_purge_quarantine(&plan, token, true) {
            Ok(receipt) => {
                if options.json {
                    let value = json!({
                        "ok": true,
                        "command": "quarantine",
                        "action": "purge",
                        "preview": false,
                        "read_only": false,
                        "receipt": &receipt,
                    });
                    emit_json_value("quarantine", value, options.redact_paths, false, EXIT_OK)
                } else {
                    emit_text(
                        "quarantine",
                        "quarantine purge completed.",
                        options.redact_paths,
                        EXIT_OK,
                    )
                }
            }
            Err(DesktopSpaceError::LedgerWriteFailed { receipt, error }) => {
                let receipt = *receipt;
                let redacted_error = redact_text(&error);
                let mut receipt_value = json!(&receipt);
                if options.redact_paths {
                    redact_json_value(&mut receipt_value);
                }
                eprintln!("diffspan quarantine: {redacted_error}");
                if options.json {
                    let value = json!({
                        "ok": false,
                        "command": "quarantine",
                        "action": "purge",
                        "error_code": "ledger_write_failed",
                        "error": redacted_error,
                        "receipt": receipt_value,
                    });
                    emit_json_value("quarantine", value, options.redact_paths, false, EXIT_FAIL)
                } else {
                    let text = format!("purge receipt: {receipt_value}");
                    emit_text("quarantine", &text, options.redact_paths, EXIT_FAIL)
                }
            }
            Err(err) => emit_error(
                "quarantine",
                EXIT_FAIL,
                map_space_error_code(&err),
                &format!("failed to confirm quarantine purge: {err}"),
                options.json,
                options.redact_paths,
            ),
        }
    }

    fn requested_targets(options: &Options) -> Vec<String> {
        options
            .ids
            .iter()
            .chain(options.paths.iter())
            .cloned()
            .collect()
    }

    fn resolve_restore_targets(
        records: &[QuarantineJournalRecord],
        requested: &[String],
    ) -> Vec<String> {
        let mut targets = Vec::new();
        for request in requested {
            let needle = normalize_target(request);
            for record in records
                .iter()
                .filter(|record| !record.undone && !record.purged)
            {
                if normalize_target(&record.rel_path) == needle
                    || normalize_target(&record.quarantine_rel) == needle
                {
                    push_unique(&mut targets, &record.rel_path);
                }
            }
        }
        targets
    }

    fn resolve_purge_targets(
        records: &[QuarantineJournalRecord],
        requested: &[String],
        root_path: &Path,
    ) -> Result<Option<Vec<String>>, (&'static str, String)> {
        if requested.is_empty() {
            return Ok(None);
        }
        let mut targets = Vec::new();
        for request in requested {
            let clean_rel = match validate_safe_rel_path(request) {
                Ok(clean_rel) => clean_rel,
                Err(message) => return Err(("path_escapes_root", message)),
            };
            if let Err(message) = ensure_no_symlink_in_rel_path(root_path, &clean_rel) {
                return Err(("symlink_blocked", message));
            }
            let needle = normalize_target(&clean_rel);
            let mut matched = false;
            for record in records
                .iter()
                .filter(|record| !record.undone && !record.purged)
            {
                if normalize_target(&record.rel_path) == needle
                    || normalize_target(&record.quarantine_rel) == needle
                {
                    matched = true;
                    push_unique(&mut targets, &record.rel_path);
                }
            }
            if !matched {
                return Err((
                    "quarantine_entry_not_found",
                    format!("quarantine entry not found: {clean_rel}"),
                ));
            }
        }
        Ok(Some(targets))
    }

    fn push_unique(targets: &mut Vec<String>, value: &str) {
        if !targets.iter().any(|existing| existing == value) {
            targets.push(value.to_string());
        }
    }

    fn normalize_target(value: &str) -> String {
        value.replace('\\', "/")
    }

    fn map_space_error_code(err: &DesktopSpaceError) -> &'static str {
        match err {
            DesktopSpaceError::Io(_) => "io_failed",
            DesktopSpaceError::NotAnalyzed => "not_analyzed",
            DesktopSpaceError::NotCandidate(_) => "not_candidate",
            DesktopSpaceError::Blocked { .. } => "blocked",
            DesktopSpaceError::AlreadyQuarantined(_) => "already_quarantined",
            DesktopSpaceError::Cancelled => "cancelled",
            DesktopSpaceError::NoSelection => "no_selection",
            DesktopSpaceError::NoPlanPrepared => "no_plan_prepared",
            DesktopSpaceError::ManifestMismatch => "token_mismatch",
            DesktopSpaceError::StaleCandidate(_) => "stale_candidate",
            DesktopSpaceError::DestinationOccupied(_) => "destination_occupied",
            DesktopSpaceError::NothingToUndo => "nothing_to_undo",
            DesktopSpaceError::RestoreTargetOccupied(_) => "restore_target_occupied",
            DesktopSpaceError::PathEscapesRoot(_) => "path_escapes_root",
            DesktopSpaceError::VerificationFailed(_) => "verification_failed",
            DesktopSpaceError::LedgerWriteFailed { .. } => "ledger_write_failed",
        }
    }

    fn selection_error_code(err: &DesktopSpaceError) -> &'static str {
        map_space_error_code(err)
    }
}
