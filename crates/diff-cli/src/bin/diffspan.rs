//! Single-binary entrypoint for diffspan.
//!
//! When invoked as `diffspan mcp ...` the binary runs the read-only MCP stdio
//! server with optional cross-process bridge state. Subcommands such as
//! `compare`, `storage`, `clean`, `vault`, `run`, and the ops commands
//! (`batch`, `merge`, `drafts`, `dup`, `quarantine`, `search`, `watch`,
//! `backup`, `restore`, `outbound`) are routed to their dedicated handlers;
//! every other invocation is delegated unchanged to
//! [`diff_cli::quick::run_from_env`].

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use diff_mcp::stdio_tools::{StdioToolServer, ToolProfile};
use serde_json::Value;

const USAGE: &str = "diffspan mcp --root <dir> [--root <dir> ...] [--state-dir <dir>] [--max-response-bytes <n>] [--sensitive-col <col>] [--tool-profile <high-leverage-5|high-leverage|legacy|full|ds-gateway>] [--profile <same>]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    if let Some(first) = args.first().map(String::as_str) {
        if first == "run" || first == "vault" {
            return diff_cli::vault_cli::run_subcommand(first, &args[1..]);
        }
        if first == "--open" {
            return diff_cli::vault_cli::run_subcommand("open", &args[1..]);
        }
    }
    if let Some(first) = args.first().map(String::as_str) {
        if first == "ui" || first == "serve" {
            return diff_cli::gateway::run_subcommand(first, &args[1..]);
        }
    }
    if let Some(first) = args.first().map(String::as_str) {
        if first == "storage" || first == "clean" {
            return diff_cli::storage_cli::run_subcommand(first, &args[1..]);
        }
    }
    if args.first().map(String::as_str) == Some("compare") {
        return diff_cli::quick::run_args(&args[1..]);
    }
    if let Some(first) = args.first().map(String::as_str) {
        if diff_cli::ops_cli::is_ops_subcommand(first) {
            return diff_cli::ops_cli::run_subcommand(first, &args[1..]);
        }
    }
    if args.first().map(String::as_str) == Some("mcp") {
        return run_mcp_command(&args[1..]);
    }
    diff_cli::quick::run_from_env()
}

/// Normalize a canonical directory path into a deduplication key.
fn root_dedup_key(canon: &Path) -> String {
    let raw = canon.to_string_lossy();
    let stripped = if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!("//{unc}")
    } else if let Some(win) = raw.strip_prefix(r"\\?\") {
        win.to_string()
    } else {
        raw.into_owned()
    };
    let normalized = stripped.replace('\\', "/");
    let trimmed = normalized.trim_end_matches('/');
    let key = if trimmed.is_empty() { "/" } else { trimmed };
    if cfg!(windows) {
        key.to_ascii_lowercase()
    } else {
        key.to_string()
    }
}

/// Return true when a `workspace_registry.json` project entry carries an
/// enabled whole-root `NoScan` exclusion rule or flag.
fn project_has_root_noscan(project: &Value) -> bool {
    if project.get("no_scan").and_then(Value::as_bool) == Some(true) {
        return true;
    }
    if project.get("exclusion_kind").and_then(Value::as_str) == Some("NoScan") {
        return true;
    }
    let Some(rules) = project.get("rules").and_then(Value::as_array) else {
        return false;
    };
    rules.iter().any(|rule| {
        let is_noscan = rule.get("kind").and_then(Value::as_str) == Some("NoScan");
        let enabled = rule.get("enabled").and_then(Value::as_bool).unwrap_or(true);
        let pattern = rule
            .get("pattern")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let matches_root = matches!(pattern, "." | "*" | "**" | "/" | "./");
        is_noscan && enabled && matches_root
    })
}

/// Load active, existing, non-paused, non-`NoScan` project roots from
/// `<state_dir>/workspace_registry.json`. Missing, malformed, or partial
/// files are ignored gracefully.
fn load_registry_active_roots(state_dir: &Path) -> Vec<PathBuf> {
    let registry_path = state_dir.join("workspace_registry.json");
    let Ok(raw) = fs::read_to_string(&registry_path) else {
        return Vec::new();
    };
    let Ok(doc) = serde_json::from_str::<Value>(&raw) else {
        return Vec::new();
    };
    let Some(projects) = doc.get("projects").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for project in projects {
        if project.get("paused").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        if matches!(
            project.get("mount_state").and_then(Value::as_str),
            Some("Archived" | "Offline")
        ) {
            continue;
        }
        if project_has_root_noscan(project) {
            continue;
        }
        let Some(root_str) = project
            .get("root_path")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let path = PathBuf::from(root_str);
        if !path.is_dir() {
            continue;
        }
        if let Ok(canon) = path.canonicalize() {
            out.push(canon);
        }
    }
    out
}

/// Merge CLI `--root` directories (validated strictly, kept first) with active
/// registered project roots from `<state_dir>/workspace_registry.json`,
/// deduplicating canonicalized directory paths.
fn merge_allowed_roots(
    cli_roots: Vec<PathBuf>,
    state_dir: Option<&Path>,
) -> Result<Vec<PathBuf>, String> {
    let mut merged = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for root in cli_roots {
        if !root.exists() {
            return Err("allowed_root must exist".to_string());
        }
        if !root.is_dir() {
            return Err("allowed_root must be a directory".to_string());
        }
        let canon = root
            .canonicalize()
            .map_err(|e| format!("failed to canonicalize allowed_root: {e}"))?;
        if seen.insert(root_dedup_key(&canon)) {
            merged.push(canon);
        }
    }
    if let Some(dir) = state_dir {
        for canon in load_registry_active_roots(dir) {
            if seen.insert(root_dedup_key(&canon)) {
                merged.push(canon);
            }
        }
    }
    Ok(merged)
}

/// Parsed CLI options for `diffspan mcp`.
#[derive(Debug, PartialEq, Eq)]
struct McpCliArgs {
    roots: Vec<PathBuf>,
    state_dir: Option<PathBuf>,
    max_response_bytes: usize,
    sensitive_columns: Vec<String>,
    explicit_profile: Option<ToolProfile>,
    show_help: bool,
}

fn parse_mcp_args(args: &[String]) -> Result<McpCliArgs, String> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut state_dir: Option<PathBuf> = None;
    let mut max_response_bytes: usize = 1_048_576;
    let mut sensitive_columns: Vec<String> = Vec::new();
    let mut explicit_profile: Option<ToolProfile> = None;
    let mut seen_profile_flag: Option<&str> = None;
    let mut index = 0;

    while index < args.len() {
        let arg = args[index].as_str();
        match arg {
            "--help" | "-h" => {
                return Ok(McpCliArgs {
                    roots,
                    state_dir,
                    max_response_bytes,
                    sensitive_columns,
                    explicit_profile,
                    show_help: true,
                });
            }
            "--root" => {
                index += 1;
                let Some(value) = args.get(index) else {
                    return Err("diffspan mcp: missing value for `--root`".to_string());
                };
                if value.trim().is_empty() {
                    return Err("diffspan mcp: `--root` must not be empty".to_string());
                }
                roots.push(PathBuf::from(value));
            }
            "--state-dir" => {
                index += 1;
                let Some(value) = args.get(index) else {
                    return Err("diffspan mcp: missing value for `--state-dir`".to_string());
                };
                if value.trim().is_empty() {
                    return Err("diffspan mcp: `--state-dir` must not be empty".to_string());
                }
                state_dir = Some(PathBuf::from(value));
            }
            "--max-response-bytes" => {
                index += 1;
                let Some(value) = args.get(index) else {
                    return Err(
                        "diffspan mcp: missing value for `--max-response-bytes`".to_string()
                    );
                };
                match value.parse::<usize>() {
                    Ok(bytes) if bytes > 0 => max_response_bytes = bytes,
                    _ => {
                        return Err(format!(
                            "diffspan mcp: invalid --max-response-bytes value `{value}`"
                        ));
                    }
                }
            }
            "--sensitive-col" | "--redact-column" => {
                index += 1;
                let Some(value) = args.get(index) else {
                    return Err(format!("diffspan mcp: missing value for `{arg}`"));
                };
                if value.trim().is_empty() {
                    return Err(format!("diffspan mcp: `{arg}` must not be empty"));
                }
                sensitive_columns.push(value.clone());
            }
            "--tool-profile" | "--profile" => {
                if explicit_profile.is_some() || seen_profile_flag.is_some() {
                    return Err(
                        "diffspan mcp: `--profile` and `--tool-profile` cannot be used together"
                            .to_string(),
                    );
                }
                seen_profile_flag = Some(arg);
                index += 1;
                let Some(value) = args.get(index) else {
                    return Err(format!("diffspan mcp: missing value for `{arg}`"));
                };
                explicit_profile = Some(match value.as_str() {
                    "high-leverage-5" => ToolProfile::HighLeverage5,
                    "high-leverage" => ToolProfile::HighLeverage3,
                    "legacy" => ToolProfile::Legacy11,
                    "full" => ToolProfile::FullCompatible14,
                    "ds-gateway" => ToolProfile::DsGateway,
                    other => {
                        return Err(format!(
                            "diffspan mcp: invalid --tool-profile/--profile `{other}` (expected high-leverage-5, high-leverage, legacy, full, or ds-gateway)"
                        ));
                    }
                });
            }
            other => {
                return Err(format!("diffspan mcp: unknown option `{other}`"));
            }
        }
        index += 1;
    }

    Ok(McpCliArgs {
        roots,
        state_dir,
        max_response_bytes,
        sensitive_columns,
        explicit_profile,
        show_help: false,
    })
}

fn run_mcp_command(args: &[String]) -> ExitCode {
    let parsed = match parse_mcp_args(args) {
        Ok(parsed) => parsed,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };
    if parsed.show_help {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }

    let effective_roots = match merge_allowed_roots(parsed.roots, parsed.state_dir.as_deref()) {
        Ok(roots) => roots,
        Err(error) => {
            eprintln!("diffspan mcp: {error}");
            return ExitCode::from(2);
        }
    };
    if effective_roots.is_empty() {
        eprintln!("diffspan mcp: `--root <dir>` is required");
        return ExitCode::from(2);
    }

    let profile = parsed
        .explicit_profile
        .unwrap_or(if parsed.state_dir.is_some() {
            ToolProfile::HighLeverage5
        } else {
            ToolProfile::Legacy11
        });

    let mut server = match StdioToolServer::with_bridge_roots(
        effective_roots,
        parsed.max_response_bytes,
        parsed.sensitive_columns,
        profile,
        parsed.state_dir,
    ) {
        Ok(server) => server,
        Err(error) => {
            eprintln!("diffspan mcp: {error}");
            return ExitCode::from(2);
        }
    };

    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    match server.run_stdio_loop(stdin.lock(), &mut out) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("diffspan mcp: stdio error: {error}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "diffspan_cli_bin_{tag}_{}_{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn parse_mcp_args_collects_multiple_roots_and_profile() {
        let raw = vec![
            "--root".to_string(),
            "alpha".to_string(),
            "--root".to_string(),
            "beta".to_string(),
            "--tool-profile".to_string(),
            "high-leverage-5".to_string(),
        ];
        let parsed = parse_mcp_args(&raw).expect("parse args");
        assert_eq!(
            parsed.roots,
            vec![PathBuf::from("alpha"), PathBuf::from("beta")]
        );
        assert_eq!(parsed.explicit_profile, Some(ToolProfile::HighLeverage5));
    }

    #[test]
    fn merge_allowed_roots_reads_registry_and_skips_paused_noscan_offline_and_dupes() {
        let temp = TempDir::new("registry");
        let state_dir = temp.path().join("state");
        let cli_a = temp.path().join("cli_a");
        let reg_active = temp.path().join("reg_active");
        let reg_paused = temp.path().join("reg_paused");
        let reg_noscan = temp.path().join("reg_noscan");
        let reg_offline = temp.path().join("reg_offline");
        let reg_missing = temp.path().join("reg_missing");
        for dir in [
            &state_dir,
            &cli_a,
            &reg_active,
            &reg_paused,
            &reg_noscan,
            &reg_offline,
        ] {
            fs::create_dir_all(dir).expect("create dir");
        }

        let registry = json!({
            "schema_version": "diff-sdk/workspace-lifecycle/1",
            "projects": [
                {
                    "id": "project-1",
                    "name": "Duplicate CLI",
                    "root_path": cli_a.display().to_string(),
                    "paused": false,
                    "mount_state": "Online",
                    "rules": []
                },
                {
                    "id": "project-2",
                    "name": "Active Reg",
                    "root_path": reg_active.display().to_string(),
                    "paused": false,
                    "mount_state": "Online",
                    "rules": [
                        { "id": "r1", "kind": "NoScan", "pattern": "node_modules", "enabled": true }
                    ]
                },
                {
                    "id": "project-3",
                    "name": "Paused",
                    "root_path": reg_paused.display().to_string(),
                    "paused": true,
                    "mount_state": "Online",
                    "rules": []
                },
                {
                    "id": "project-4",
                    "name": "Root NoScan",
                    "root_path": reg_noscan.display().to_string(),
                    "paused": false,
                    "mount_state": "Online",
                    "rules": [
                        { "id": "r2", "kind": "NoScan", "pattern": ".", "enabled": true }
                    ]
                },
                {
                    "id": "project-5",
                    "name": "Offline",
                    "root_path": reg_offline.display().to_string(),
                    "paused": false,
                    "mount_state": "Offline",
                    "rules": []
                },
                {
                    "id": "project-6",
                    "name": "Missing",
                    "root_path": reg_missing.display().to_string(),
                    "paused": false,
                    "mount_state": "Online",
                    "rules": []
                },
                {
                    "name": "Partial entry missing root_path"
                }
            ]
        });
        fs::write(
            state_dir.join("workspace_registry.json"),
            registry.to_string(),
        )
        .expect("write registry");

        let merged =
            merge_allowed_roots(vec![cli_a.clone()], Some(&state_dir)).expect("merge roots");
        let canon_cli = cli_a.canonicalize().expect("canon cli");
        let canon_reg = reg_active.canonicalize().expect("canon reg");
        assert_eq!(merged, vec![canon_cli, canon_reg]);
    }

    #[test]
    fn merge_allowed_roots_tolerates_missing_or_malformed_registry() {
        let temp = TempDir::new("malformed");
        let state_dir = temp.path().join("state");
        let cli_a = temp.path().join("cli_a");
        fs::create_dir_all(&state_dir).expect("create state");
        fs::create_dir_all(&cli_a).expect("create cli_a");
        let canon_cli = cli_a.canonicalize().expect("canon cli");

        let missing = merge_allowed_roots(vec![cli_a.clone()], Some(&state_dir))
            .expect("missing registry ok");
        assert_eq!(missing, vec![canon_cli.clone()]);

        fs::write(state_dir.join("workspace_registry.json"), "{not valid json")
            .expect("write malformed");
        let malformed =
            merge_allowed_roots(vec![cli_a], Some(&state_dir)).expect("malformed registry ok");
        assert_eq!(malformed, vec![canon_cli]);
    }
}
