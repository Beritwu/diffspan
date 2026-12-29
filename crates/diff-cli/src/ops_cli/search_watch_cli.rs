//! Search and watch subcommand implementations for the DiffSpan CLI.
//!
//! Read-only query/status paths avoid creating state directories, while every
//! mutating project-management action requires explicit `--confirm`.

use std::process::ExitCode;

#[cfg(feature = "directory")]
mod imp {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use diff_sdk::fts5_search::FtsSyncMode;
    use diff_sdk::watch_monitor::WatchVerifyMode;
    use diff_sdk::workspace_lifecycle::WorkspaceRegistry;
    use diff_sdk::workspace_search_hub::fts5_db_path_for_root;
    use diff_sdk::workspace_search_hub::WorkspaceSearchHub;
    use diff_sdk::workspace_search_hub::PENDING_REMOVALS_FILE_NAME;
    use diff_sdk::workspace_search_hub::WORKSPACE_REGISTRY_FILE_NAME;
    use serde_json::{json, Value};

    use super::super::{
        emit_error, emit_json_value, emit_text, strip_verbatim_prefix, strip_verbatim_prefix_str,
        wants_json, wants_redact_paths, EXIT_FAIL, EXIT_OK, EXIT_USAGE,
    };
    use super::{SEARCH_USAGE, WATCH_USAGE};

    /// Default number of search hits returned when `--limit` is omitted.
    const DEFAULT_SEARCH_LIMIT: usize = 50;
    /// Placeholder emitted for filesystem paths when `--redact-paths` is active.
    const REDACTED_PATH: &str = "<redacted>";

    /// A structured CLI failure with a stable machine-readable code.
    struct CliError {
        code: &'static str,
        message: String,
    }

    impl CliError {
        fn new(code: &'static str, message: impl Into<String>) -> Self {
            Self {
                code,
                message: message.into(),
            }
        }
    }

    /// Parsed outcome for the `search` subcommand.
    enum SearchParsed {
        Help,
        Run(SearchOptions),
    }

    /// A mutating project-management action for the `search` subcommand.
    enum SearchAction {
        Register {
            id: String,
            name: String,
            root: String,
        },
        Sync {
            id: String,
        },
        Remove {
            id: String,
        },
    }

    /// Fully validated options for the `search` subcommand.
    struct SearchOptions {
        state_dir: PathBuf,
        project: Option<String>,
        include_deleted: bool,
        include_old_values: bool,
        limit: usize,
        json: bool,
        redact_paths: bool,
        action: Option<SearchAction>,
        confirm: bool,
        query: Option<String>,
    }

    /// Parsed outcome for the `watch` subcommand.
    enum WatchParsed {
        Help,
        Run(WatchOptions),
    }

    /// Supported `watch` actions.
    enum WatchAction {
        Status,
        Poll,
        Reverify,
    }

    /// Fully validated options for the `watch` subcommand.
    struct WatchOptions {
        action: WatchAction,
        state_dir: PathBuf,
        project_id: String,
        json: bool,
        redact_paths: bool,
    }

    /// Runs the `search` subcommand with the `directory` feature enabled.
    pub(super) fn run_search(args: &[String]) -> ExitCode {
        let options = match parse_search(args) {
            Ok(SearchParsed::Help) => {
                return emit_text("search", SEARCH_USAGE, false, EXIT_OK);
            }
            Ok(SearchParsed::Run(options)) => options,
            Err(error) => {
                return emit_error(
                    "search",
                    EXIT_USAGE,
                    error.code,
                    &error.message,
                    wants_json(args),
                    wants_redact_paths(args),
                );
            }
        };

        if let Some(action) = options.action.as_ref() {
            if options.query.is_some() {
                return emit_error(
                    "search",
                    EXIT_USAGE,
                    "conflicting_actions",
                    "project actions cannot be combined with a QUERY",
                    options.json,
                    options.redact_paths,
                );
            }
            if !options.confirm {
                return emit_error(
                    "search",
                    EXIT_USAGE,
                    "confirmation_required",
                    "this action requires --confirm",
                    options.json,
                    options.redact_paths,
                );
            }
            return run_search_action(&options, action);
        }

        let query = match options.query.as_deref() {
            Some(query) if !query.trim().is_empty() => query,
            _ => {
                return emit_error(
                    "search",
                    EXIT_USAGE,
                    "missing_query",
                    "a non-empty QUERY is required",
                    options.json,
                    options.redact_paths,
                );
            }
        };

        run_search_query(&options, query)
    }

    /// Runs the `watch` subcommand with the `directory` feature enabled.
    pub(super) fn run_watch(args: &[String]) -> ExitCode {
        let options = match parse_watch(args) {
            Ok(WatchParsed::Help) => {
                return emit_text("watch", WATCH_USAGE, false, EXIT_OK);
            }
            Ok(WatchParsed::Run(options)) => options,
            Err(error) => {
                return emit_error(
                    "watch",
                    EXIT_USAGE,
                    error.code,
                    &error.message,
                    wants_json(args),
                    wants_redact_paths(args),
                );
            }
        };

        match options.action {
            WatchAction::Status => run_watch_status(&options),
            WatchAction::Poll => run_watch_poll(&options),
            WatchAction::Reverify => run_watch_reverify(&options),
        }
    }

    /// Parses arguments for the `search` subcommand.
    fn parse_search(args: &[String]) -> Result<SearchParsed, CliError> {
        if args.iter().any(|arg| arg == "--help" || arg == "-h") {
            return Ok(SearchParsed::Help);
        }

        let mut state_dir: Option<PathBuf> = None;
        let mut project: Option<String> = None;
        let mut include_deleted = false;
        let mut include_old_values = false;
        let mut limit: Option<usize> = None;
        let mut json = false;
        let mut redact_paths = false;
        let mut action: Option<SearchAction> = None;
        let mut confirm = false;
        let mut query: Option<String> = None;
        let mut end_of_options = false;

        let mut index = 0;
        while index < args.len() {
            let arg = args[index].as_str();
            if end_of_options {
                set_query(&mut query, arg)?;
                index += 1;
                continue;
            }
            match arg {
                "--json" => {
                    json = true;
                    index += 1;
                }
                "--redact-paths" => {
                    redact_paths = true;
                    index += 1;
                }
                "--include-deleted" => {
                    include_deleted = true;
                    index += 1;
                }
                "--include-old-values" => {
                    include_old_values = true;
                    index += 1;
                }
                "--confirm" => {
                    confirm = true;
                    index += 1;
                }
                "--" => {
                    end_of_options = true;
                    index += 1;
                }
                "--state-dir" => {
                    let value = take_value(args, &mut index, "--state-dir")?;
                    state_dir = Some(PathBuf::from(value));
                }
                "--project" => {
                    let value = take_value(args, &mut index, "--project")?;
                    project = Some(value);
                }
                "--limit" => {
                    let raw = take_value(args, &mut index, "--limit")?;
                    let parsed: usize = raw.parse().map_err(|_| {
                        CliError::new("invalid_limit", format!("invalid --limit value: {raw}"))
                    })?;
                    if parsed == 0 {
                        return Err(CliError::new(
                            "invalid_limit",
                            "--limit must be greater than zero",
                        ));
                    }
                    limit = Some(parsed);
                }
                "--register" => {
                    if action.is_some() {
                        return Err(conflict_error());
                    }
                    let id = args.get(index + 1).cloned().ok_or_else(|| {
                        CliError::new("invalid_arguments", "missing value for --register")
                    })?;
                    let name = args.get(index + 2).cloned().ok_or_else(|| {
                        CliError::new("invalid_arguments", "missing value for --register")
                    })?;
                    let root = args.get(index + 3).cloned().ok_or_else(|| {
                        CliError::new("invalid_arguments", "missing value for --register")
                    })?;
                    let root = strip_verbatim_prefix_str(root.as_str()).to_owned();
                    if id.is_empty()
                        || name.is_empty()
                        || root.is_empty()
                        || id.starts_with('-')
                        || name.starts_with('-')
                        || root.starts_with('-')
                    {
                        return Err(CliError::new(
                            "invalid_arguments",
                            "--register requires a non-empty id, name, and root that do not start with '-'",
                        ));
                    }
                    index += 4;
                    action = Some(SearchAction::Register { id, name, root });
                }
                "--sync" => {
                    if action.is_some() {
                        return Err(conflict_error());
                    }
                    let id = take_value(args, &mut index, "--sync")?;
                    action = Some(SearchAction::Sync { id });
                }
                "--remove" => {
                    if action.is_some() {
                        return Err(conflict_error());
                    }
                    let id = take_value(args, &mut index, "--remove")?;
                    action = Some(SearchAction::Remove { id });
                }
                _ if arg.starts_with('-') && arg.len() > 1 => {
                    return Err(CliError::new(
                        "invalid_arguments",
                        format!("unknown option: {arg}"),
                    ));
                }
                _ => {
                    set_query(&mut query, arg)?;
                    index += 1;
                }
            }
        }

        let Some(state_dir) = state_dir else {
            return Err(CliError::new(
                "missing_state_dir",
                "missing required --state-dir",
            ));
        };

        Ok(SearchParsed::Run(SearchOptions {
            state_dir,
            project,
            include_deleted,
            include_old_values,
            limit: limit.unwrap_or(DEFAULT_SEARCH_LIMIT),
            json,
            redact_paths,
            action,
            confirm,
            query,
        }))
    }

    /// Parses arguments for the `watch` subcommand.
    fn parse_watch(args: &[String]) -> Result<WatchParsed, CliError> {
        if args.iter().any(|arg| arg == "--help" || arg == "-h") {
            return Ok(WatchParsed::Help);
        }

        let mut state_dir: Option<PathBuf> = None;
        let mut project_id: Option<String> = None;
        let mut json = false;
        let mut redact_paths = false;
        let mut raw_action: Option<String> = None;

        let mut index = 0;
        while index < args.len() {
            let arg = args[index].as_str();
            match arg {
                "--json" => {
                    json = true;
                    index += 1;
                }
                "--redact-paths" => {
                    redact_paths = true;
                    index += 1;
                }
                "--state-dir" => {
                    let value = take_value(args, &mut index, "--state-dir")?;
                    state_dir = Some(PathBuf::from(value));
                }
                "--project" => {
                    let value = take_value(args, &mut index, "--project")?;
                    project_id = Some(value);
                }
                _ if arg.starts_with('-') && arg.len() > 1 => {
                    return Err(CliError::new(
                        "invalid_arguments",
                        format!("unknown option: {arg}"),
                    ));
                }
                _ => {
                    if raw_action.is_some() {
                        return Err(CliError::new(
                            "invalid_arguments",
                            format!("unexpected extra argument: {arg}"),
                        ));
                    }
                    raw_action = Some(arg.to_string());
                    index += 1;
                }
            }
        }

        let Some(raw_action) = raw_action else {
            return Err(CliError::new(
                "invalid_arguments",
                "missing watch action (status, poll, or reverify)",
            ));
        };
        let action = match raw_action.as_str() {
            "status" => WatchAction::Status,
            "poll" => WatchAction::Poll,
            "reverify" => WatchAction::Reverify,
            other => {
                return Err(CliError::new(
                    "invalid_arguments",
                    format!("unknown watch action: {other}"),
                ));
            }
        };
        let Some(state_dir) = state_dir else {
            return Err(CliError::new(
                "missing_state_dir",
                "missing required --state-dir",
            ));
        };
        let Some(project_id) = project_id else {
            return Err(CliError::new(
                "missing_project",
                "missing required --project",
            ));
        };

        Ok(WatchParsed::Run(WatchOptions {
            action,
            state_dir,
            project_id,
            json,
            redact_paths,
        }))
    }

    /// Extracts the value following `flag`, advancing `index` past it.
    fn take_value(args: &[String], index: &mut usize, flag: &str) -> Result<String, CliError> {
        let value_index = *index + 1;
        let Some(value) = args.get(value_index) else {
            return Err(CliError::new(
                "invalid_arguments",
                format!("missing value for {flag}"),
            ));
        };
        if value.starts_with("--") {
            return Err(CliError::new(
                "invalid_arguments",
                format!("missing value for {flag}"),
            ));
        }
        *index = value_index + 1;
        Ok(value.clone())
    }

    /// Stores the single positional query, rejecting duplicates.
    fn set_query(query: &mut Option<String>, value: &str) -> Result<(), CliError> {
        if query.is_some() {
            return Err(CliError::new(
                "invalid_arguments",
                "unexpected extra positional argument",
            ));
        }
        *query = Some(value.to_string());
        Ok(())
    }

    /// Builds the error returned when multiple project actions are requested.
    fn conflict_error() -> CliError {
        CliError::new(
            "conflicting_actions",
            "specify at most one of --register, --sync, --remove",
        )
    }

    /// Executes a read-only query against the search hub.
    fn run_search_query(options: &SearchOptions, query: &str) -> ExitCode {
        if !options.state_dir.exists() {
            let payload = json!({
                "ok": true,
                "command": "search",
                "action": "query",
                "read_only": true,
                "query": query,
                "hit_count": 0,
                "hits": [],
                "result": {
                    "query": query,
                    "hits": [],
                    "searched_projects": [],
                },
            });
            let summary =
                format!("No results for query \"{query}\" (state directory not initialized).");
            return emit_result(
                "search",
                options.json,
                options.redact_paths,
                payload,
                &summary,
            );
        }

        if let Err(error) = verify_pending_removals_readable(&options.state_dir) {
            return emit_error(
                "search",
                EXIT_FAIL,
                "pending_removals_unreadable",
                &error,
                options.json,
                options.redact_paths,
            );
        }

        let hub = match WorkspaceSearchHub::open(options.state_dir.clone()) {
            Ok(hub) => hub,
            Err(error) => {
                return emit_error(
                    "search",
                    EXIT_FAIL,
                    "state_error",
                    &error,
                    options.json,
                    options.redact_paths,
                );
            }
        };
        let result = match hub.search_authorized(
            query,
            options.project.as_deref(),
            options.include_deleted,
            options.include_old_values,
            options.limit,
        ) {
            Ok(result) => result,
            Err(error) => {
                return emit_error(
                    "search",
                    EXIT_FAIL,
                    "search_failed",
                    &error,
                    options.json,
                    options.redact_paths,
                );
            }
        };

        let hit_count = result.hits.len();
        let payload = json!({
            "ok": true,
            "command": "search",
            "action": "query",
            "read_only": true,
            "query": query,
            "hit_count": hit_count,
            "hits": &result.hits,
            "result": &result,
        });
        let summary = format!("Found {hit_count} hit(s) for query \"{query}\".");
        emit_result(
            "search",
            options.json,
            options.redact_paths,
            payload,
            &summary,
        )
    }

    /// Executes a mutating project-management action against the search hub.
    fn run_search_action(options: &SearchOptions, action: &SearchAction) -> ExitCode {
        let mut hub = match WorkspaceSearchHub::open(options.state_dir.clone()) {
            Ok(hub) => hub,
            Err(error) => {
                return emit_error(
                    "search",
                    EXIT_FAIL,
                    "state_error",
                    &error,
                    options.json,
                    options.redact_paths,
                );
            }
        };

        match action {
            SearchAction::Register { id, name, root } => {
                let root_path = strip_verbatim_prefix(Path::new(root));
                if !Path::new(&root_path).is_dir() {
                    return emit_error(
                        "search",
                        EXIT_USAGE,
                        "invalid_arguments",
                        "--register <root> must be an existing directory",
                        options.json,
                        options.redact_paths,
                    );
                }
                match hub.register_project(id, name, Path::new(root)) {
                    Ok(project) => {
                        let payload = json!({
                            "ok": true,
                            "command": "search",
                            "action": "register",
                            "read_only": false,
                            "project": &project,
                        });
                        let summary = format!("Registered project {id} ({name}).");
                        emit_result(
                            "search",
                            options.json,
                            options.redact_paths,
                            payload,
                            &summary,
                        )
                    }
                    Err(error) => emit_error(
                        "search",
                        EXIT_FAIL,
                        "register_failed",
                        &error,
                        options.json,
                        options.redact_paths,
                    ),
                }
            }
            SearchAction::Sync { id } => {
                match hub.sync_project(id, FtsSyncMode::IncrementalStamp) {
                    Ok(stats) => {
                        let payload = json!({
                            "ok": true,
                            "command": "search",
                            "action": "sync",
                            "read_only": false,
                            "project_id": id,
                            "stats": &stats,
                        });
                        let summary = format!("Synced project {id}.");
                        emit_result(
                            "search",
                            options.json,
                            options.redact_paths,
                            payload,
                            &summary,
                        )
                    }
                    Err(error) => emit_error(
                        "search",
                        EXIT_FAIL,
                        "sync_failed",
                        &error,
                        options.json,
                        options.redact_paths,
                    ),
                }
            }
            SearchAction::Remove { id } => match hub.remove_project_cascade(id) {
                Ok(receipt) => {
                    let payload = json!({
                        "ok": true,
                        "command": "search",
                        "action": "remove",
                        "read_only": false,
                        "project_id": id,
                        "receipt": &receipt,
                    });
                    let summary = format!("Removed project {id}.");
                    emit_result(
                        "search",
                        options.json,
                        options.redact_paths,
                        payload,
                        &summary,
                    )
                }
                Err(error) => emit_error(
                    "search",
                    EXIT_FAIL,
                    "remove_failed",
                    &error,
                    options.json,
                    options.redact_paths,
                ),
            },
        }
    }

    /// Reports the read-only watch status for a registered project.
    fn run_watch_status(options: &WatchOptions) -> ExitCode {
        let registry_path = options.state_dir.join(WORKSPACE_REGISTRY_FILE_NAME);
        let registry = match WorkspaceRegistry::load_or_default(&registry_path) {
            Ok(registry) => registry,
            Err(error) => {
                return emit_error(
                    "watch",
                    EXIT_FAIL,
                    "registry_error",
                    &error,
                    options.json,
                    options.redact_paths,
                );
            }
        };
        let Some(project) = registry
            .projects
            .iter()
            .find(|project| project.id == options.project_id)
        else {
            return emit_error(
                "watch",
                EXIT_FAIL,
                "project_not_found",
                "project is not registered in this state directory",
                options.json,
                options.redact_paths,
            );
        };

        let db_path = fts5_db_path_for_root(&options.state_dir, &project.root_path);
        let index_exists = db_path.is_file();
        let root_exists = project.root_path.is_dir();
        let pending_removal = match pending_removal_for(&options.state_dir, &options.project_id) {
            Ok(pending_removal) => pending_removal,
            Err(error) => {
                return emit_error(
                    "watch",
                    EXIT_FAIL,
                    "pending_removals_unreadable",
                    &error,
                    options.json,
                    options.redact_paths,
                );
            }
        };
        let root_path = strip_verbatim_prefix(&project.root_path);

        let payload = json!({
            "ok": true,
            "command": "watch",
            "action": "status",
            "read_only": true,
            "project_id": &project.id,
            "name": &project.name,
            "root_path": &root_path,
            "root_exists": root_exists,
            "paused": project.paused,
            "mount_state": &project.mount_state,
            "index_exists": index_exists,
            "pending_removal": pending_removal,
            "rule_count": project.rules.len(),
        });

        if options.json {
            let mut payload = apply_redaction(payload, options.redact_paths);
            clean_verbatim_in_value(&mut payload);
            emit_json_value("watch", payload, options.redact_paths, false, EXIT_OK)
        } else {
            let displayed_root = if options.redact_paths {
                REDACTED_PATH.to_string()
            } else {
                root_path.to_string()
            };
            let summary = format!(
                "project: {}\nname: {}\nroot: {}\nroot_exists: {}\npaused: {}\nmount_state: {}\nindex_exists: {}\npending_removal: {}\nrules: {}",
                project.id,
                project.name,
                displayed_root,
                root_exists,
                project.paused,
                mount_state_label(&project.mount_state),
                index_exists,
                pending_removal,
                project.rules.len(),
            );
            emit_text("watch", &summary, options.redact_paths, EXIT_OK)
        }
    }

    /// Polls the watch state for a registered project using incremental stamps.
    fn run_watch_poll(options: &WatchOptions) -> ExitCode {
        let mut hub = match WorkspaceSearchHub::open(options.state_dir.clone()) {
            Ok(hub) => hub,
            Err(error) => {
                return emit_error(
                    "watch",
                    EXIT_FAIL,
                    "state_error",
                    &error,
                    options.json,
                    options.redact_paths,
                );
            }
        };
        match hub.poll_project_watch(&options.project_id, WatchVerifyMode::IncrementalStamp) {
            Ok(_watch_stats) => {
                match hub.sync_project(&options.project_id, FtsSyncMode::IncrementalStamp) {
                    Ok(stats) => {
                        let payload = json!({
                            "ok": true,
                            "command": "watch",
                            "action": "poll",
                            "read_only": false,
                            "project_id": &options.project_id,
                            "verify_mode": "incremental_stamp",
                            "stats": &stats,
                        });
                        let summary = format!(
                            "Polled project {} (mode: incremental_stamp).",
                            options.project_id
                        );
                        emit_result(
                            "watch",
                            options.json,
                            options.redact_paths,
                            payload,
                            &summary,
                        )
                    }
                    Err(error) => emit_error(
                        "watch",
                        EXIT_FAIL,
                        "sync_failed",
                        &error,
                        options.json,
                        options.redact_paths,
                    ),
                }
            }
            Err(error) => emit_error(
                "watch",
                EXIT_FAIL,
                "poll_failed",
                &error,
                options.json,
                options.redact_paths,
            ),
        }
    }

    /// Re-verifies a registered project using force hash verification.
    fn run_watch_reverify(options: &WatchOptions) -> ExitCode {
        let mut hub = match WorkspaceSearchHub::open(options.state_dir.clone()) {
            Ok(hub) => hub,
            Err(error) => {
                return emit_error(
                    "watch",
                    EXIT_FAIL,
                    "state_error",
                    &error,
                    options.json,
                    options.redact_paths,
                );
            }
        };
        match hub.reverify_project(&options.project_id) {
            Ok(stats) => {
                let payload = json!({
                    "ok": true,
                    "command": "watch",
                    "action": "reverify",
                    "read_only": false,
                    "project_id": &options.project_id,
                    "verify_mode": "force_hash_verify",
                    "stats": &stats,
                });
                let summary = format!(
                    "Reverified project {} (mode: force_hash_verify).",
                    options.project_id
                );
                emit_result(
                    "watch",
                    options.json,
                    options.redact_paths,
                    payload,
                    &summary,
                )
            }
            Err(error) => emit_error(
                "watch",
                EXIT_FAIL,
                "reverify_failed",
                &error,
                options.json,
                options.redact_paths,
            ),
        }
    }

    /// Emits a structured payload as JSON or a concise text summary.
    fn emit_result(
        command: &str,
        json_mode: bool,
        redact_paths: bool,
        payload: Value,
        summary: &str,
    ) -> ExitCode {
        if json_mode {
            let mut payload = apply_redaction(payload, redact_paths);
            clean_verbatim_in_value(&mut payload);
            emit_json_value(command, payload, redact_paths, false, EXIT_OK)
        } else {
            emit_text(command, summary, redact_paths, EXIT_OK)
        }
    }

    /// Recursively strips verbatim path prefixes from all JSON string values.
    fn clean_verbatim_in_value(value: &mut Value) {
        match value {
            Value::String(text) => {
                *text = strip_verbatim_prefix_str(text.as_str());
            }
            Value::Array(items) => {
                for item in items {
                    clean_verbatim_in_value(item);
                }
            }
            Value::Object(map) => {
                for item in map.values_mut() {
                    clean_verbatim_in_value(item);
                }
            }
            _ => {}
        }
    }

    /// Applies optional path redaction to a JSON payload.
    fn apply_redaction(mut payload: Value, redact_paths: bool) -> Value {
        if redact_paths {
            redact_paths_in_value(&mut payload);
        }
        payload
    }

    /// Recursively replaces path-valued fields with a redaction marker.
    fn redact_paths_in_value(value: &mut Value) {
        match value {
            Value::Object(map) => {
                for (key, child) in map.iter_mut() {
                    if is_path_key(key) && matches!(child, Value::String(_)) {
                        *child = Value::String(REDACTED_PATH.to_string());
                    } else {
                        redact_paths_in_value(child);
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    redact_paths_in_value(item);
                }
            }
            _ => {}
        }
    }

    /// Returns whether a JSON object key denotes a filesystem path.
    fn is_path_key(key: &str) -> bool {
        key == "path" || key == "root" || key.ends_with("_path")
    }

    /// Checks `pending_removals.json` (read-only) for a project id.
    fn pending_removal_for(state_dir: &Path, project_id: &str) -> Result<bool, String> {
        let path = state_dir.join(PENDING_REMOVALS_FILE_NAME);
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => {
                return Err(format!(
                    "failed to inspect {PENDING_REMOVALS_FILE_NAME}: {error}"
                ));
            }
        }
        let contents = fs::read_to_string(&path)
            .map_err(|error| format!("failed to read {PENDING_REMOVALS_FILE_NAME}: {error}"))?;
        let value = serde_json::from_str::<Value>(&contents)
            .map_err(|error| format!("failed to parse {PENDING_REMOVALS_FILE_NAME}: {error}"))?;
        Ok(value_references_id(&value, project_id))
    }

    /// Verifies `pending_removals.json` is readable and valid JSON when present.
    fn verify_pending_removals_readable(state_dir: &Path) -> Result<(), String> {
        let path = state_dir.join(PENDING_REMOVALS_FILE_NAME);
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(format!(
                    "failed to inspect {PENDING_REMOVALS_FILE_NAME}: {error}"
                ));
            }
        }
        let contents = fs::read_to_string(&path)
            .map_err(|error| format!("failed to read {PENDING_REMOVALS_FILE_NAME}: {error}"))?;
        let value = serde_json::from_str::<Value>(&contents)
            .map_err(|error| format!("failed to parse {PENDING_REMOVALS_FILE_NAME}: {error}"))?;
        if value.is_object() || value.is_array() {
            Ok(())
        } else {
            Err(format!(
                "{PENDING_REMOVALS_FILE_NAME} must contain a JSON object or array"
            ))
        }
    }

    /// Returns whether a JSON value references the given project id anywhere.
    fn value_references_id(value: &Value, project_id: &str) -> bool {
        match value {
            Value::String(text) => text == project_id,
            Value::Array(items) => items
                .iter()
                .any(|item| value_references_id(item, project_id)),
            Value::Object(map) => map
                .iter()
                .any(|(key, child)| key == project_id || value_references_id(child, project_id)),
            _ => false,
        }
    }

    /// Renders a serializable enum value for human-readable output.
    fn mount_state_label<T: serde::Serialize>(value: &T) -> String {
        match serde_json::to_value(value) {
            Ok(Value::String(text)) => text,
            Ok(other) => other.to_string(),
            Err(_) => "unknown".to_string(),
        }
    }
}

/// Usage text for the `search` subcommand.
const SEARCH_USAGE: &str = "\
Usage:
  diffspan search <QUERY> --state-dir <dir> [--project <id>] [--include-deleted] [--include-old-values] [--limit <n>] [--json] [--redact-paths]
  diffspan search --register <id> <name> <root> --state-dir <dir> --confirm [--json] [--redact-paths]
  diffspan search --sync <id> --state-dir <dir> --confirm [--json] [--redact-paths]
  diffspan search --remove <id> --state-dir <dir> --confirm [--json] [--redact-paths]
";

/// Usage text for the `watch` subcommand.
const WATCH_USAGE: &str = "\
Usage:
  diffspan watch <status|poll|reverify> --state-dir <dir> --project <id> [--json] [--redact-paths]
";

/// Runs the `search` subcommand.
pub(super) fn run_search(args: &[String]) -> ExitCode {
    #[cfg(not(feature = "directory"))]
    {
        super::emit_directory_disabled("search", args, SEARCH_USAGE)
    }

    #[cfg(feature = "directory")]
    {
        imp::run_search(args)
    }
}

/// Runs the `watch` subcommand.
pub(super) fn run_watch(args: &[String]) -> ExitCode {
    #[cfg(not(feature = "directory"))]
    {
        super::emit_directory_disabled("watch", args, WATCH_USAGE)
    }

    #[cfg(feature = "directory")]
    {
        imp::run_watch(args)
    }
}
