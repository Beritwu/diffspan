//! `diffspan backup` and `diffspan restore` subcommand implementations.
//!
//! `backup` manages manual anchors and history-vault pruning with explicit
//! confirmation for every mutating action. `restore` previews or applies a
//! scoped checkpoint restore, requiring explicit per-path authorization for
//! overwriting newer edits.

const BACKUP_USAGE: &str = "diffspan backup <create|list|verify|prune> --state-dir <dir> [--root <dir>] [--anchor-id <id>] [--project <id>] [--label <text>] [--quota-mb <n>] [--confirm] [--json] [--redact-paths] [--help|-h]";
const RESTORE_USAGE: &str = "diffspan restore <preview|apply> --state-dir <dir> --anchor-id <id> --dest <dir> [--scope full|subtree|selected] [--prefix <rel>] [--path <rel>...] [--authorize <rel=rev>...] [--confirm] [--json] [--redact-paths] [--help|-h]";

#[cfg(not(feature = "directory"))]
pub(super) fn run_backup(args: &[String]) -> std::process::ExitCode {
    super::emit_directory_disabled("backup", args, BACKUP_USAGE)
}

#[cfg(not(feature = "directory"))]
pub(super) fn run_restore(args: &[String]) -> std::process::ExitCode {
    super::emit_directory_disabled("restore", args, RESTORE_USAGE)
}

#[cfg(feature = "directory")]
mod enabled {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use diff_sdk::history_store::{HistoryVault, RetentionPolicy, CHUNK_SIZE_DEFAULT};
    use diff_sdk::tree_restore_engine::{RestoreAuthorization, RestoreScope};
    use diff_sdk::workbench_hub::{TimelineKind, UnifiedTimeMachine, UnifiedTimelineEntry};
    use diff_sdk::ContentRevision;
    use serde_json::{json, Value};

    use super::{BACKUP_USAGE, RESTORE_USAGE};
    use crate::ops_cli::{
        emit_error, emit_json_value, emit_text, now_unix_seconds, redact_text,
        strip_verbatim_prefix_str, validate_safe_rel_path, wants_help, wants_json,
        wants_redact_paths, EXIT_FAIL, EXIT_OK, EXIT_USAGE,
    };

    /// Parsed `backup` command-line arguments.
    struct BackupArgs {
        action: String,
        state_dir: Option<PathBuf>,
        root: Option<PathBuf>,
        anchor_id: Option<String>,
        project: Option<String>,
        label: Option<String>,
        quota_mb: u64,
        confirm: bool,
        json: bool,
        redact_paths: bool,
        help: bool,
    }

    /// Parsed `restore` command-line arguments.
    struct RestoreArgs {
        action: String,
        state_dir: Option<PathBuf>,
        anchor_id: Option<String>,
        dest: Option<PathBuf>,
        scope: Option<String>,
        prefix: Option<String>,
        paths: Vec<String>,
        authorize: Vec<String>,
        confirm: bool,
        json: bool,
        redact_paths: bool,
        help: bool,
    }

    fn take_value(args: &[String], index: &mut usize, flag: &str) -> Result<String, String> {
        *index += 1;
        args.get(*index)
            .cloned()
            .ok_or_else(|| format!("missing value for {flag}"))
    }

    fn parse_backup_args(args: &[String]) -> Result<BackupArgs, String> {
        if args.is_empty() {
            return Err("missing action (expected create, list, verify, or prune)".to_string());
        }
        if args[0].starts_with('-') {
            return Err("missing action (expected create, list, verify, or prune)".to_string());
        }
        let mut parsed = BackupArgs {
            action: args[0].clone(),
            state_dir: None,
            root: None,
            anchor_id: None,
            project: None,
            label: None,
            quota_mb: 1024,
            confirm: false,
            json: false,
            redact_paths: false,
            help: false,
        };
        let mut index = 1;
        while index < args.len() {
            let arg = args[index].as_str();
            match arg {
                "--state-dir" => {
                    parsed.state_dir = Some(PathBuf::from(take_value(args, &mut index, arg)?));
                }
                "--root" => {
                    parsed.root = Some(PathBuf::from(take_value(args, &mut index, arg)?));
                }
                "--anchor-id" => {
                    parsed.anchor_id = Some(take_value(args, &mut index, arg)?);
                }
                "--project" => {
                    parsed.project = Some(take_value(args, &mut index, arg)?);
                }
                "--label" => {
                    parsed.label = Some(take_value(args, &mut index, arg)?);
                }
                "--quota-mb" => {
                    let raw = take_value(args, &mut index, arg)?;
                    parsed.quota_mb = raw
                        .parse::<u64>()
                        .map_err(|_| format!("invalid --quota-mb value: {raw}"))?;
                }
                "--confirm" => parsed.confirm = true,
                "--json" => parsed.json = true,
                "--redact-paths" => parsed.redact_paths = true,
                "--help" | "-h" => parsed.help = true,
                other => return Err(format!("unknown argument: {other}")),
            }
            index += 1;
        }
        Ok(parsed)
    }

    fn parse_restore_args(args: &[String]) -> Result<RestoreArgs, String> {
        if args.is_empty() {
            return Err("missing action (expected preview or apply)".to_string());
        }
        if args[0].starts_with('-') {
            return Err("missing action (expected preview or apply)".to_string());
        }
        let mut parsed = RestoreArgs {
            action: args[0].clone(),
            state_dir: None,
            anchor_id: None,
            dest: None,
            scope: None,
            prefix: None,
            paths: Vec::new(),
            authorize: Vec::new(),
            confirm: false,
            json: false,
            redact_paths: false,
            help: false,
        };
        let mut index = 1;
        while index < args.len() {
            let arg = args[index].as_str();
            match arg {
                "--state-dir" => {
                    parsed.state_dir = Some(PathBuf::from(take_value(args, &mut index, arg)?));
                }
                "--anchor-id" => {
                    parsed.anchor_id = Some(take_value(args, &mut index, arg)?);
                }
                "--dest" => {
                    parsed.dest = Some(PathBuf::from(take_value(args, &mut index, arg)?));
                }
                "--scope" => {
                    parsed.scope = Some(take_value(args, &mut index, arg)?);
                }
                "--prefix" => {
                    parsed.prefix = Some(take_value(args, &mut index, arg)?);
                }
                "--path" => {
                    parsed.paths.push(take_value(args, &mut index, arg)?);
                }
                "--authorize" => {
                    parsed.authorize.push(take_value(args, &mut index, arg)?);
                }
                "--confirm" => parsed.confirm = true,
                "--json" => parsed.json = true,
                "--redact-paths" => parsed.redact_paths = true,
                "--help" | "-h" => parsed.help = true,
                other => return Err(format!("unknown argument: {other}")),
            }
            index += 1;
        }
        Ok(parsed)
    }

    fn fnv1a_hex(input: &str) -> String {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for byte in input.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        format!("{hash:016x}")
    }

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

    fn redact_project_id_for_output(project_id: &str, redact_paths: bool) -> String {
        if !redact_paths {
            return project_id.to_string();
        }
        if let Some(rest) = project_id.strip_prefix("proj-") {
            let bytes = rest.as_bytes();
            if bytes.len() > 17 {
                let split = bytes.len() - 16;
                if bytes[split - 1] == b'-' && bytes[split..].iter().all(u8::is_ascii_hexdigit) {
                    return format!("proj-redacted-{}", &rest[split..]);
                }
            }
        }
        redact_text(project_id)
    }

    fn sanitize_segment(name: &str) -> String {
        let cleaned: String = name
            .chars()
            .map(|ch| {
                if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                    ch
                } else {
                    '-'
                }
            })
            .collect();
        let trimmed = cleaned.trim_matches('-');
        if trimmed.is_empty() {
            "root".to_string()
        } else {
            trimmed.to_string()
        }
    }

    fn mcp_style_project_id(name: &str) -> String {
        let mut out = String::new();
        let mut pending_dash = false;
        for ch in name.chars() {
            if ch.is_alphanumeric() {
                if pending_dash && !out.is_empty() {
                    out.push('-');
                }
                pending_dash = false;
                out.extend(ch.to_lowercase());
            } else {
                pending_dash = true;
            }
        }
        if out.is_empty() {
            "workspace".to_string()
        } else {
            out
        }
    }

    fn derive_project(root: &Option<PathBuf>, project: &Option<String>) -> (String, String) {
        if let Some(explicit) = project {
            return (explicit.clone(), explicit.clone());
        }
        if let Some(root_path) = root {
            let canonical = root_path
                .canonicalize()
                .unwrap_or_else(|_| root_path.clone());
            let name = canonical
                .file_name()
                .map(|value| value.to_string_lossy().into_owned())
                .unwrap_or_else(|| "root".to_string());
            let normalized = strip_verbatim_prefix_str(&canonical.to_string_lossy());
            let suffix = fnv1a_hex(&normalized);
            let id = format!("proj-{}-{}", sanitize_segment(&name), suffix);
            let display_name = if name.is_empty() {
                "root".to_string()
            } else {
                name
            };
            return (id, display_name);
        }
        ("default".to_string(), "default".to_string())
    }

    fn derive_project_aliases(root: &Option<PathBuf>, project: &Option<String>) -> Vec<String> {
        if let Some(explicit) = project {
            return vec![explicit.clone()];
        }
        if let Some(root_path) = root {
            let canonical = root_path
                .canonicalize()
                .unwrap_or_else(|_| root_path.clone());
            let name = canonical
                .file_name()
                .map(|value| value.to_string_lossy().into_owned())
                .unwrap_or_else(|| "root".to_string());
            let segment = sanitize_segment(&name);
            let normalized = strip_verbatim_prefix_str(&canonical.to_string_lossy());
            let primary = format!("proj-{}-{}", segment, fnv1a_hex(&normalized));
            let legacy_verbatim = format!(
                "proj-{}-{}",
                segment,
                fnv1a_hex(&canonical.to_string_lossy())
            );
            let legacy_opaque = format!("proj-{}", fnv1a_hex(&normalized));
            let mcp_alias = mcp_style_project_id(&name);
            let mut aliases = Vec::new();
            for alias in [primary, legacy_verbatim, legacy_opaque, mcp_alias] {
                if !aliases.contains(&alias) {
                    aliases.push(alias);
                }
            }
            return aliases;
        }
        vec!["default".to_string()]
    }

    fn is_active_anchor(entry: &UnifiedTimelineEntry) -> bool {
        !matches!(&entry.kind, TimelineKind::QuarantineReceipt)
    }

    fn anchor_usable(vault: &HistoryVault, anchor_id: &str) -> bool {
        match vault.is_restorable(anchor_id) {
            Ok(true) => match vault.load_restore_point(anchor_id) {
                Ok(point) => point.complete && !point.revoked && !point.pinned,
                Err(_) => false,
            },
            _ => false,
        }
    }

    fn anchor_restorable(vault: Option<&HistoryVault>, anchor_id: &str) -> bool {
        match vault {
            Some(v) => v.is_restorable(anchor_id).unwrap_or(false),
            None => false,
        }
    }

    /// Run the `backup` subcommand.
    pub fn run_backup(args: &[String]) -> ExitCode {
        if wants_help(args) {
            return emit_text("backup", BACKUP_USAGE, false, EXIT_OK);
        }
        let json_mode = wants_json(args);
        let parsed = match parse_backup_args(args) {
            Ok(parsed) => parsed,
            Err(err) => {
                return emit_error(
                    "backup",
                    EXIT_USAGE,
                    "usage_error",
                    &err,
                    json_mode,
                    wants_redact_paths(args),
                );
            }
        };
        match parsed.action.as_str() {
            "create" | "list" | "verify" | "prune" => {}
            other => {
                let err = format!(
                    "unknown backup action: {other} (expected create, list, verify, or prune)"
                );
                return emit_error(
                    "backup",
                    EXIT_USAGE,
                    "usage_error",
                    &err,
                    json_mode,
                    wants_redact_paths(args),
                );
            }
        }
        let state_dir = match &parsed.state_dir {
            Some(dir) => dir.clone(),
            None => {
                return emit_error(
                    "backup",
                    EXIT_USAGE,
                    "usage_error",
                    "--state-dir <dir> is required",
                    json_mode,
                    wants_redact_paths(args),
                );
            }
        };
        match parsed.action.as_str() {
            "create" => run_create(&parsed, &state_dir),
            "list" => run_list(&parsed, &state_dir),
            "verify" => run_verify(&parsed, &state_dir),
            "prune" => run_prune(&parsed, &state_dir),
            _ => unreachable!(),
        }
    }

    fn run_create(parsed: &BackupArgs, state_dir: &Path) -> ExitCode {
        if !parsed.confirm {
            return emit_error(
                "backup",
                EXIT_USAGE,
                "confirmation_required",
                "`backup create` requires `--confirm`; no anchors were created",
                parsed.json,
                parsed.redact_paths,
            );
        }
        let root = match &parsed.root {
            Some(root) if root.is_dir() => root.clone(),
            Some(root) => {
                let display = if parsed.redact_paths {
                    "<redacted>".to_string()
                } else {
                    strip_verbatim_prefix_str(&root.display().to_string())
                };
                let err = format!("--root must point to an existing directory: {display}");
                return emit_error(
                    "backup",
                    EXIT_USAGE,
                    "usage_error",
                    &err,
                    parsed.json,
                    parsed.redact_paths,
                );
            }
            None => {
                return emit_error(
                    "backup",
                    EXIT_USAGE,
                    "usage_error",
                    "--root <dir> is required for `backup create`",
                    parsed.json,
                    parsed.redact_paths,
                );
            }
        };
        if let Err(err) = std::fs::create_dir_all(state_dir) {
            return emit_error(
                "backup",
                EXIT_FAIL,
                "state_dir_failed",
                &err.to_string(),
                parsed.json,
                parsed.redact_paths,
            );
        }
        let (mut project_id, project_name) = derive_project(&Some(root.clone()), &parsed.project);
        let label = parsed
            .label
            .clone()
            .unwrap_or_else(|| "manual-anchor".to_string());
        let now_unix_ms = (now_unix_seconds().max(0) as u64).saturating_mul(1000);
        let mut tm = UnifiedTimeMachine::load_or_default(state_dir);
        if parsed.project.is_none() {
            let aliases = derive_project_aliases(&Some(root.clone()), &None);
            for entry in tm.entries() {
                if is_active_anchor(entry) && aliases.contains(&entry.project_id) {
                    project_id = entry.project_id.clone();
                    break;
                }
            }
        }
        let entry =
            match tm.create_manual_anchor(&project_id, &project_name, &label, &root, now_unix_ms) {
                Ok(entry) => entry,
                Err(err) => {
                    return emit_error(
                        "backup",
                        EXIT_FAIL,
                        "anchor_failed",
                        &err,
                        parsed.json,
                        parsed.redact_paths,
                    )
                }
            };
        let mut payload = json!({
            "ok": true,
            "command": "backup",
            "action": "create",
            "read_only": false,
            "anchor_id": entry.id,
            "project_id": redact_project_id_for_output(&entry.project_id, parsed.redact_paths),
            "label": entry.label,
            "file_count": entry.verified_object_count,
            "total_bytes": entry.total_bytes,
            "created_unix_ms": entry.created_unix_ms,
        });
        clean_verbatim_in_value(&mut payload);
        emit_json_value("backup", payload, parsed.redact_paths, true, EXIT_OK)
    }

    fn run_list(parsed: &BackupArgs, state_dir: &Path) -> ExitCode {
        let vault = if state_dir.join("history_vault").is_dir() {
            match HistoryVault::open(state_dir.join("history_vault"), CHUNK_SIZE_DEFAULT) {
                Ok(vault) => Some(vault),
                Err(err) => {
                    return emit_error(
                        "backup",
                        EXIT_FAIL,
                        "vault_open_failed",
                        &err,
                        parsed.json,
                        parsed.redact_paths,
                    );
                }
            }
        } else {
            None
        };
        let filter_projects: Option<Vec<String>> =
            if parsed.project.is_some() || parsed.root.is_some() {
                Some(derive_project_aliases(&parsed.root, &parsed.project))
            } else {
                None
            };
        let tm = UnifiedTimeMachine::load_or_default(state_dir);
        let mut items: Vec<Value> = Vec::new();
        for entry in tm.entries() {
            if !is_active_anchor(entry) {
                continue;
            }
            if let Some(filter) = &filter_projects {
                if !filter
                    .iter()
                    .any(|candidate| candidate == &entry.project_id)
                {
                    continue;
                }
            }
            let restorable = anchor_restorable(vault.as_ref(), &entry.id);
            let project_id = redact_project_id_for_output(&entry.project_id, parsed.redact_paths);
            let project_name = if parsed.redact_paths {
                "<redacted>".to_string()
            } else {
                entry.project_name.clone()
            };
            let label = if parsed.redact_paths {
                redact_text(&entry.label)
            } else {
                entry.label.clone()
            };
            items.push(json!({
                "anchor_id": entry.id,
                "project_id": project_id,
                "project_name": project_name,
                "label": label,
                "created_unix_ms": entry.created_unix_ms,
                "file_count": entry.verified_object_count,
                "total_bytes": entry.total_bytes,
                "restorable": restorable,
            }));
        }
        let count = items.len();
        let mut payload = json!({
            "ok": true,
            "command": "backup",
            "action": "list",
            "read_only": true,
            "count": count,
            "anchors": items,
        });
        clean_verbatim_in_value(&mut payload);
        emit_json_value("backup", payload, parsed.redact_paths, true, EXIT_OK)
    }

    fn run_verify(parsed: &BackupArgs, state_dir: &Path) -> ExitCode {
        let anchor_id = match &parsed.anchor_id {
            Some(id) if !id.is_empty() => id.clone(),
            _ => {
                return emit_error(
                    "backup",
                    EXIT_USAGE,
                    "usage_error",
                    "--anchor-id <id> is required for `backup verify`",
                    parsed.json,
                    parsed.redact_paths,
                );
            }
        };
        let tm = UnifiedTimeMachine::load_or_default(state_dir);
        let files = match tm.checkpoint_files(&anchor_id) {
            Ok(files) => files,
            Err(err) => {
                return emit_error(
                    "backup",
                    EXIT_FAIL,
                    "verification_failed",
                    &err,
                    parsed.json,
                    parsed.redact_paths,
                );
            }
        };
        let vault_dir = state_dir.join("history_vault");
        if !vault_dir.is_dir() {
            return emit_error(
                "backup",
                EXIT_FAIL,
                "verification_failed",
                "history vault is missing; snapshot cannot be verified",
                parsed.json,
                parsed.redact_paths,
            );
        }
        let vault = match HistoryVault::open(&vault_dir, CHUNK_SIZE_DEFAULT) {
            Ok(vault) => vault,
            Err(err) => {
                return emit_error(
                    "backup",
                    EXIT_FAIL,
                    "verification_failed",
                    &err,
                    parsed.json,
                    parsed.redact_paths,
                );
            }
        };
        match vault.is_restorable(&anchor_id) {
            Ok(true) => {}
            Ok(false) => {
                return emit_error(
                    "backup",
                    EXIT_FAIL,
                    "verification_failed",
                    "anchor is not restorable from the history vault",
                    parsed.json,
                    parsed.redact_paths,
                );
            }
            Err(err) => {
                return emit_error(
                    "backup",
                    EXIT_FAIL,
                    "verification_failed",
                    &err,
                    parsed.json,
                    parsed.redact_paths,
                );
            }
        }
        let point = match vault.load_restore_point(&anchor_id) {
            Ok(point) => point,
            Err(err) => {
                return emit_error(
                    "backup",
                    EXIT_FAIL,
                    "verification_failed",
                    &err,
                    parsed.json,
                    parsed.redact_paths,
                );
            }
        };
        if point.revoked {
            return emit_error(
                "backup",
                EXIT_FAIL,
                "verification_failed",
                "anchor restore point has been revoked",
                parsed.json,
                parsed.redact_paths,
            );
        }
        if !point.complete {
            return emit_error(
                "backup",
                EXIT_FAIL,
                "verification_failed",
                "anchor restore point is incomplete",
                parsed.json,
                parsed.redact_paths,
            );
        }
        let mut verified_entries: usize = 0;
        let mut verified_chunks: usize = 0;
        for entry in &point.entries {
            let mut sink = std::io::sink();
            if let Err(err) = vault.stream_entry_chunks_to_writer(entry, &mut sink) {
                return emit_error(
                    "backup",
                    EXIT_FAIL,
                    "verification_failed",
                    &err,
                    parsed.json,
                    parsed.redact_paths,
                );
            }
            verified_entries = verified_entries.saturating_add(1);
            verified_chunks = verified_chunks.saturating_add(entry.chunk_ids.len());
        }
        let file_count = files.len();
        let mut payload = json!({
            "ok": true,
            "command": "backup",
            "action": "verify",
            "read_only": true,
            "anchor_id": anchor_id,
            "verified": true,
            "restorable": true,
            "file_count": file_count,
            "verified_entries": verified_entries,
            "verified_chunks": verified_chunks,
            "files": files,
        });
        clean_verbatim_in_value(&mut payload);
        emit_json_value("backup", payload, parsed.redact_paths, true, EXIT_OK)
    }

    fn run_prune(parsed: &BackupArgs, state_dir: &Path) -> ExitCode {
        const RETENTION_NO_AGE_EXPIRY_SECS: u64 = u64::MAX / 4;
        const GC_PLAN_AUTHORIZED: bool = true;
        const GC_EXECUTE_ORPHAN_CHUNK_DELETE: bool = true;
        if !parsed.confirm {
            return emit_error(
                "backup",
                EXIT_USAGE,
                "confirmation_required",
                "`backup prune` requires `--confirm`; no anchors were revoked",
                parsed.json,
                parsed.redact_paths,
            );
        }
        let quota_mb = parsed.quota_mb;
        let quota_bytes = quota_mb.saturating_mul(1024 * 1024);
        let vault = match HistoryVault::open(state_dir.join("history_vault"), CHUNK_SIZE_DEFAULT) {
            Ok(vault) => vault,
            Err(err) => {
                return emit_error(
                    "backup",
                    EXIT_FAIL,
                    "vault_open_failed",
                    &err,
                    parsed.json,
                    parsed.redact_paths,
                );
            }
        };
        let mut tm = UnifiedTimeMachine::load_or_default(state_dir);
        let filter_projects: Option<Vec<String>> =
            if parsed.project.is_some() || parsed.root.is_some() {
                Some(derive_project_aliases(&parsed.root, &parsed.project))
            } else {
                None
            };
        let in_scope = |pid: &str| match &filter_projects {
            Some(filter) => filter.iter().any(|candidate| candidate.as_str() == pid),
            None => true,
        };
        let mut all_groups: BTreeMap<String, Vec<(u64, String, u64)>> = BTreeMap::new();
        for entry in tm.entries() {
            if !is_active_anchor(entry) {
                continue;
            }
            if !anchor_usable(&vault, &entry.id) {
                continue;
            }
            all_groups
                .entry(entry.project_id.clone())
                .or_default()
                .push((entry.created_unix_ms, entry.id.clone(), entry.total_bytes));
        }
        for anchors in all_groups.values_mut() {
            anchors.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        }
        let mut total_bytes: u64 = 0;
        for (pid, anchors) in &all_groups {
            if !in_scope(pid.as_str()) {
                continue;
            }
            for (_, _, bytes) in anchors {
                total_bytes = total_bytes.saturating_add(*bytes);
            }
        }
        let mut revoked: Vec<String> = Vec::new();
        for (pid, anchors) in all_groups.iter_mut() {
            if !in_scope(pid.as_str()) {
                continue;
            }
            let mut project_bytes: u64 = anchors.iter().map(|(_, _, bytes)| *bytes).sum();
            while anchors.len() > 1
                && (project_bytes > quota_bytes
                    || (filter_projects.is_none() && total_bytes > quota_bytes))
            {
                let (id, bytes) = {
                    let (_, id, bytes) = &anchors[0];
                    (id.clone(), *bytes)
                };
                match tm.revoke_checkpoint(&id) {
                    Ok(true) => {
                        anchors.remove(0);
                        project_bytes = project_bytes.saturating_sub(bytes);
                        total_bytes = total_bytes.saturating_sub(bytes);
                        revoked.push(id);
                    }
                    Ok(false) => break,
                    Err(err) => {
                        return emit_error(
                            "backup",
                            EXIT_FAIL,
                            "revoke_failed",
                            &err,
                            parsed.json,
                            parsed.redact_paths,
                        );
                    }
                }
            }
        }
        let revoked_set: std::collections::BTreeSet<&str> =
            revoked.iter().map(String::as_str).collect();
        let mut retained: Vec<String> = Vec::new();
        let mut preserved_sole: Vec<String> = Vec::new();
        for anchors in all_groups.values() {
            let mut remaining = Vec::new();
            for (_, id, _) in anchors {
                if !revoked_set.contains(id.as_str()) {
                    remaining.push(id.clone());
                }
            }
            if remaining.len() == 1 {
                preserved_sole.push(remaining[0].clone());
            }
            retained.extend(remaining);
        }
        let mut in_scope_preserved_sole: Vec<String> = Vec::new();
        for (pid, anchors) in &all_groups {
            if !in_scope(pid.as_str()) {
                continue;
            }
            let mut remaining_count = 0usize;
            let mut remaining_bytes: u64 = 0;
            let mut remaining_id: Option<String> = None;
            for (_, id, bytes) in anchors {
                if !revoked_set.contains(id.as_str()) {
                    remaining_count += 1;
                    remaining_bytes = remaining_bytes.saturating_add(*bytes);
                    remaining_id = Some(id.clone());
                }
            }
            if remaining_count == 1 && (remaining_bytes > quota_bytes || quota_bytes == 0) {
                in_scope_preserved_sole.extend(remaining_id);
            }
        }
        let sole_refused_reason = if in_scope_preserved_sole.is_empty() {
            None
        } else {
            Some(format!(
                "preserved {} sole usable anchor(s) in scope despite quota limit ({} bytes)",
                in_scope_preserved_sole.len(),
                quota_bytes
            ))
        };
        let now_secs = now_unix_seconds().max(0) as u64;
        let policy = RetentionPolicy {
            max_age_secs: RETENTION_NO_AGE_EXPIRY_SECS,
            quota_bytes,
            dry_run_authorized: GC_PLAN_AUTHORIZED,
        };
        let sole_anchor_ids: std::collections::BTreeSet<String> =
            preserved_sole.iter().cloned().collect();
        let gc_result = vault.plan_or_run_gc_with_protected_snapshots(
            now_secs,
            &policy,
            GC_EXECUTE_ORPHAN_CHUNK_DELETE,
            &sole_anchor_ids,
        );
        let gc_report = match gc_result {
            Ok(report) => report,
            Err(err) => {
                return emit_error(
                    "backup",
                    EXIT_FAIL,
                    "gc_failed",
                    &err,
                    parsed.json,
                    parsed.redact_paths,
                );
            }
        };
        let refused_reason = sole_refused_reason.or_else(|| gc_report.refused_reason.clone());
        let mut payload = json!({
            "ok": true,
            "command": "backup",
            "action": "prune",
            "read_only": false,
            "quota_mb": quota_mb,
            "revoked_anchors": revoked,
            "retained_anchors": retained,
            "preserved_sole_anchors": preserved_sole,
            "vault_preserved_sole_anchors": preserved_sole,
            "in_scope_preserved_sole_anchors": in_scope_preserved_sole,
            "refused_reason": refused_reason,
            "gc_report": gc_report,
        });
        clean_verbatim_in_value(&mut payload);
        emit_json_value("backup", payload, parsed.redact_paths, true, EXIT_OK)
    }

    /// Run the `restore` subcommand.
    pub fn run_restore(args: &[String]) -> ExitCode {
        if wants_help(args) {
            return emit_text("restore", RESTORE_USAGE, false, EXIT_OK);
        }
        let json_mode = wants_json(args);
        let parsed = match parse_restore_args(args) {
            Ok(parsed) => parsed,
            Err(err) => {
                return emit_error(
                    "restore",
                    EXIT_USAGE,
                    "usage_error",
                    &err,
                    json_mode,
                    wants_redact_paths(args),
                );
            }
        };
        match parsed.action.as_str() {
            "preview" | "apply" => {}
            other => {
                let err = format!("unknown restore action: {other} (expected preview or apply)");
                return emit_error(
                    "restore",
                    EXIT_USAGE,
                    "usage_error",
                    &err,
                    json_mode,
                    parsed.redact_paths,
                );
            }
        }
        let state_dir = match &parsed.state_dir {
            Some(dir) => dir.clone(),
            None => {
                return emit_error(
                    "restore",
                    EXIT_USAGE,
                    "usage_error",
                    "--state-dir <dir> is required",
                    json_mode,
                    parsed.redact_paths,
                );
            }
        };
        let anchor_id = match &parsed.anchor_id {
            Some(id) if !id.is_empty() => id.clone(),
            _ => {
                return emit_error(
                    "restore",
                    EXIT_USAGE,
                    "usage_error",
                    "--anchor-id <id> is required",
                    json_mode,
                    parsed.redact_paths,
                );
            }
        };
        let dest = match &parsed.dest {
            Some(dest) => dest.clone(),
            None => {
                return emit_error(
                    "restore",
                    EXIT_USAGE,
                    "usage_error",
                    "--dest <dir> is required",
                    json_mode,
                    parsed.redact_paths,
                );
            }
        };
        let scope = match build_scope(&parsed) {
            Ok(scope) => scope,
            Err(err) => {
                return emit_error(
                    "restore",
                    EXIT_USAGE,
                    "usage_error",
                    &err,
                    json_mode,
                    parsed.redact_paths,
                );
            }
        };
        let authorization = match build_authorization(&parsed.authorize) {
            Ok(auth) => auth,
            Err(err) => {
                return emit_error(
                    "restore",
                    EXIT_USAGE,
                    "usage_error",
                    &err,
                    json_mode,
                    parsed.redact_paths,
                );
            }
        };
        let auth_opt = if authorization.authorized_overwrites.is_empty() {
            None
        } else {
            Some(&authorization)
        };
        let tm = UnifiedTimeMachine::load_or_default(&state_dir);
        match parsed.action.as_str() {
            "preview" => {
                let mut preview = match tm.preview_checkpoint_restore_with_scope(
                    &anchor_id, &dest, &scope, auth_opt, None,
                ) {
                    Ok(preview) => preview,
                    Err(err) => {
                        return emit_error(
                            "restore",
                            EXIT_FAIL,
                            "preview_failed",
                            &err,
                            json_mode,
                            parsed.redact_paths,
                        );
                    }
                };
                if parsed.redact_paths {
                    preview.blocking_reasons = preview
                        .blocking_reasons
                        .iter()
                        .map(|reason| redact_text(reason))
                        .collect();
                }
                let mut payload = json!({
                    "ok": true,
                    "command": "restore",
                    "action": "preview",
                    "read_only": true,
                    "anchor_id": anchor_id,
                    "blocked": preview.blocked,
                    "preview": preview,
                });
                clean_verbatim_in_value(&mut payload);
                emit_json_value("restore", payload, parsed.redact_paths, true, EXIT_OK)
            }
            "apply" => {
                if !parsed.confirm {
                    return emit_error(
                        "restore",
                        EXIT_USAGE,
                        "confirmation_required",
                        "`restore apply` requires `--confirm`; no files were written",
                        json_mode,
                        parsed.redact_paths,
                    );
                }
                match tm.restore_checkpoint_with_scope(&anchor_id, &dest, &scope, auth_opt) {
                    Ok(outcome) => {
                        let mut payload = json!({
                            "ok": true,
                            "command": "restore",
                            "action": "apply",
                            "read_only": false,
                            "anchor_id": anchor_id,
                            "outcome": outcome,
                        });
                        clean_verbatim_in_value(&mut payload);
                        emit_json_value("restore", payload, parsed.redact_paths, true, EXIT_OK)
                    }
                    Err(err) => emit_error(
                        "restore",
                        EXIT_FAIL,
                        "restore_blocked_or_failed",
                        &err,
                        json_mode,
                        parsed.redact_paths,
                    ),
                }
            }
            _ => unreachable!(),
        }
    }

    fn normalize_rel(raw: &str) -> Result<String, String> {
        validate_safe_rel_path(raw)
    }

    fn build_scope(parsed: &RestoreArgs) -> Result<RestoreScope, String> {
        let prefix = match &parsed.prefix {
            Some(raw) => Some(normalize_rel(raw)?),
            None => None,
        };
        let mut paths: Vec<String> = Vec::new();
        for raw in &parsed.paths {
            paths.push(normalize_rel(raw)?);
        }
        match parsed.scope.as_deref() {
            Some("full") => {
                if prefix.is_some() || !paths.is_empty() {
                    return Err(
                        "--scope full cannot be combined with --prefix or --path".to_string()
                    );
                }
                Ok(RestoreScope::FullTree)
            }
            Some("subtree") => {
                let prefix =
                    prefix.ok_or_else(|| "--scope subtree requires --prefix <rel>".to_string())?;
                if !paths.is_empty() {
                    return Err("--scope subtree cannot be combined with --path".to_string());
                }
                Ok(RestoreScope::Subtree { prefix })
            }
            Some("selected") => {
                if prefix.is_some() {
                    return Err("--scope selected cannot be combined with --prefix".to_string());
                }
                if paths.is_empty() {
                    return Err("--scope selected requires at least one --path <rel>".to_string());
                }
                Ok(RestoreScope::SelectedPaths { paths })
            }
            Some(other) => Err(format!(
                "unknown restore scope: {other} (expected full, subtree, or selected)"
            )),
            None => match (prefix, paths.is_empty()) {
                (Some(_), false) => Err(
                    "--prefix and --path cannot be combined without an explicit --scope"
                        .to_string(),
                ),
                (Some(prefix), true) => Ok(RestoreScope::Subtree { prefix }),
                (None, false) => Ok(RestoreScope::SelectedPaths { paths }),
                (None, true) => Ok(RestoreScope::FullTree),
            },
        }
    }

    fn build_authorization(entries: &[String]) -> Result<RestoreAuthorization, String> {
        let mut authorization = RestoreAuthorization {
            overwrite_newer_edits: false,
            authorized_overwrites: Default::default(),
        };
        for raw in entries {
            let (rel_raw, rev_raw) = raw
                .split_once('=')
                .ok_or_else(|| format!("invalid --authorize entry (expected rel=rev): {raw}"))?;
            let rev_trimmed = rev_raw.trim();
            if rel_raw.trim().is_empty() || rev_trimmed.is_empty() {
                return Err(format!(
                    "invalid --authorize entry (expected non-empty rel=rev): {raw}"
                ));
            }
            let rel = normalize_rel(rel_raw)?;
            authorization
                .authorized_overwrites
                .insert(rel, ContentRevision(rev_trimmed.to_string()));
        }
        Ok(authorization)
    }
}

#[cfg(feature = "directory")]
pub(super) use enabled::{run_backup, run_restore};
