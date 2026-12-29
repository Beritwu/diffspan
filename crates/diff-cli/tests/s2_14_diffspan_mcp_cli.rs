//! Real-binary stdio MCP tests for `diffspan mcp` (Stage 2 Items 14–16).
//!
//! Spawns the compiled `diffspan` binary, drives a real MCP JSON-RPC 2.0
//! session over stdin/stdout pipes, and verifies the replies, exit code and
//! the body-free telemetry events persisted under `--state-dir`.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

const MCP_PROTOCOL_VERSION: &str = "2025-06-18";

static UNIQUE: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = UNIQUE.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "diffspan_s2_14_cli_{tag}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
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

struct McpChild {
    child: Child,
    stdin: std::process::ChildStdin,
    reader: BufReader<std::process::ChildStdout>,
}

impl McpChild {
    fn start(root: &Path, state_dir: &Path) -> Self {
        Self::start_with_extra(root, state_dir, &[])
    }

    fn start_with_extra(root: &Path, state_dir: &Path, extra_args: &[&str]) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_diffspan"))
            .arg("mcp")
            .arg("--root")
            .arg(root)
            .arg("--state-dir")
            .arg(state_dir)
            .args(extra_args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn diffspan mcp");
        let stdin = child.stdin.take().expect("stdin pipe");
        let stdout = child.stdout.take().expect("stdout pipe");
        Self {
            child,
            stdin,
            reader: BufReader::new(stdout),
        }
    }

    fn write_line(&mut self, value: Value) {
        let line = value.to_string();
        self.stdin
            .write_all(line.as_bytes())
            .expect("write stdin line");
        self.stdin.write_all(b"\n").expect("write newline");
        self.stdin.flush().expect("flush stdin");
    }

    fn request(&mut self, id: i64, method: &str, params: Value) -> Value {
        self.write_line(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }));
        self.read_reply()
    }

    fn notify(&mut self, method: &str, params: Value) {
        self.write_line(json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        }));
    }

    fn read_reply(&mut self) -> Value {
        let mut line = String::new();
        let read = self.reader.read_line(&mut line).expect("read stdout line");
        assert!(read > 0, "child closed stdout early");
        let trimmed = line.trim_end_matches(['\n', '\r']);
        let value: Value = serde_json::from_str(trimmed)
            .unwrap_or_else(|error| panic!("stdout must be pure JSON-RPC ({error}): {trimmed}"));
        assert_eq!(value["jsonrpc"], json!("2.0"), "reply: {value}");
        value
    }

    fn finish(mut self) -> std::process::ExitStatus {
        drop(self.stdin);
        self.child.wait().expect("wait diffspan mcp")
    }
}

fn read_state_events(state_dir: &Path) -> Vec<Value> {
    let path = state_dir.join("mcp-events.jsonl");
    let text = fs::read_to_string(&path).expect("read mcp-events.jsonl");
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<Value>(line).expect("event line is JSON"))
        .collect()
}

#[test]
fn mcp_rejects_conflicting_profile_and_tool_profile_flags() {
    let temp = TempDir::new("mcp_rejects_conflicting_profile_and_tool_profile_flags");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_diffspan"))
        .arg("mcp")
        .arg("--root")
        .arg(temp.path())
        .arg("--profile")
        .arg("high-leverage")
        .arg("--tool-profile")
        .arg("legacy")
        .output()
        .expect("run diffspan mcp");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "stderr: {stderr}");
    assert!(
        stderr.contains("cannot be used together"),
        "expected profile conflict error, stderr: {stderr}"
    );
}

#[test]
fn diffspan_mcp_high_leverage_stdio_session_and_telemetry() {
    let temp = TempDir::new("session");
    let root = temp.path().join("root");
    let state_dir = temp.path().join("state");
    fs::create_dir_all(&root).expect("create root");
    let body_secret = "BODY_SECRET_VALUE_4242";
    fs::write(
        root.join("notes.txt"),
        format!("first line\nneedle_token {body_secret}\nthird line\n"),
    )
    .expect("write fixture");

    let mut child = McpChild::start(&root, &state_dir);

    let init = child.request(
        1,
        "initialize",
        json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "s2-14-cli-test", "version": "0.1.0"},
        }),
    );
    assert_eq!(
        init["result"]["protocolVersion"],
        json!(MCP_PROTOCOL_VERSION)
    );
    assert_eq!(init["result"]["toolProfile"], json!("high-leverage-5"));
    child.notify("notifications/initialized", json!({}));

    let list = child.request(2, "tools/list", json!({}));
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|tool| tool["name"].as_str().expect("name"))
        .collect();
    let expected_tools = [
        "diffspan_diff",
        "diffspan_investigate",
        "diffspan_drafts",
        "diffspan_storage",
        "diffspan_cleanup",
        "diffspan_dup",
        "diffspan_search",
        "diffspan_outbound_check",
        "diffspan_canvas_render",
        "diffspan_canvas_read_annotations",
    ];
    assert_eq!(
        names.len(),
        expected_tools.len(),
        "default --state-dir profile must advertise 8+2 tools: {names:?}"
    );
    for (name, expected) in names.iter().zip(expected_tools.iter()) {
        assert_eq!(name, expected);
    }

    let investigate = child.request(
        3,
        "tools/call",
        json!({
            "name": "diffspan_investigate",
            "arguments": {"change_or_query": "needle_token"},
        }),
    );
    assert!(
        investigate.get("error").is_none(),
        "investigate must succeed: {investigate}"
    );
    let text = investigate["result"]["content"][0]["text"]
        .as_str()
        .expect("content text");
    let first_line = text.lines().next().unwrap_or("");
    assert!(
        first_line.starts_with("== diffspan_investigate: "),
        "unexpected verdict line: {first_line}"
    );
    assert!(
        text.contains("notes.txt:2:"),
        "excerpt line expected: {text}"
    );
    assert_eq!(
        investigate["result"]["structuredContent"]["scanned_files"],
        json!(1)
    );
    assert_eq!(
        investigate["result"]["structuredContent"]["read_only"],
        json!(true)
    );

    let shutdown = child.request(4, "shutdown", json!({}));
    assert!(shutdown["result"].is_object(), "shutdown reply: {shutdown}");

    let status = child.finish();
    assert!(
        status.success(),
        "diffspan mcp must exit 0 on clean EOF: {status}"
    );

    let events = read_state_events(&state_dir);
    assert!(!events.is_empty(), "expected telemetry events");
    let investigate_event = events
        .iter()
        .find(|event| event["tool_name"] == json!("diffspan_investigate"))
        .expect("diffspan_investigate event");
    assert_eq!(investigate_event["ok"], json!(true));
    assert_eq!(
        investigate_event["redaction_mode"],
        json!("structured_columns_only")
    );
    assert!(
        investigate_event["full_response_bytes"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );
    let serialized = serde_json::to_string(&events).expect("serialize events");
    for forbidden in ["needle_token", body_secret, "notes.txt"] {
        assert!(
            !serialized.contains(forbidden),
            "telemetry must stay body-free, found `{forbidden}`: {serialized}"
        );
    }
}

#[test]
fn diffspan_mcp_rejects_invalid_cli_arguments_with_exit_code_two() {
    let temp = TempDir::new("args");
    let nonexistent_root = temp.path().join("missing-root");

    let missing_root = Command::new(env!("CARGO_BIN_EXE_diffspan"))
        .arg("mcp")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run diffspan mcp without root");
    assert_eq!(missing_root.status.code(), Some(2));

    let invalid_root = Command::new(env!("CARGO_BIN_EXE_diffspan"))
        .args(["mcp", "--root"])
        .arg(&nonexistent_root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run diffspan mcp with missing root");
    assert_eq!(invalid_root.status.code(), Some(2));

    let unknown_flag = Command::new(env!("CARGO_BIN_EXE_diffspan"))
        .args(["mcp", "--root"])
        .arg(temp.path())
        .arg("--definitely-unknown")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run diffspan mcp with unknown flag");
    assert_eq!(unknown_flag.status.code(), Some(2));
}

#[test]
fn diffspan_mcp_profile_and_tool_profile_are_equivalent_and_reject_duplicate_flags() {
    fn send_request(
        stdin: &mut std::process::ChildStdin,
        reader: &mut BufReader<std::process::ChildStdout>,
        id: u64,
        method: &str,
        params: serde_json::Value,
    ) -> serde_json::Value {
        use std::io::{BufRead as _, Write as _};
        let request = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        writeln!(stdin, "{request}").expect("write JSON-RPC request");
        stdin.flush().expect("flush JSON-RPC request");
        loop {
            let mut line = String::new();
            let read = reader.read_line(&mut line).expect("read JSON-RPC response");
            assert!(
                read > 0,
                "MCP server closed stdout before answering {method}"
            );
            let response: serde_json::Value =
                serde_json::from_str(&line).expect("parse JSON-RPC response");
            if response.get("id").and_then(serde_json::Value::as_u64) == Some(id) {
                return response;
            }
        }
    }

    fn notify_initialized(mcp: &mut McpChild) {
        use std::io::Write as _;
        writeln!(
            mcp.stdin,
            "{}",
            serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
        )
        .expect("write initialized notification");
        mcp.stdin.flush().expect("flush initialized notification");
    }

    fn initialize_and_tool_names(mcp: &mut McpChild) -> (serde_json::Value, Vec<String>) {
        let initialize = send_request(
            &mut mcp.stdin,
            &mut mcp.reader,
            1,
            "initialize",
            serde_json::json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "s2-14-diffspan-cli-test", "version": "0.1.0"},
            }),
        );
        notify_initialized(mcp);
        let tools = send_request(
            &mut mcp.stdin,
            &mut mcp.reader,
            2,
            "tools/list",
            serde_json::json!({}),
        );
        let names = tools["result"]["tools"]
            .as_array()
            .expect("tools/list result.tools should be an array")
            .iter()
            .map(|tool| {
                tool["name"]
                    .as_str()
                    .expect("tool entry should have a string name")
                    .to_string()
            })
            .collect();
        (initialize, names)
    }

    fn reported_tool_profile(initialize: &serde_json::Value) -> &str {
        initialize["result"]["toolProfile"]
            .as_str()
            .or_else(|| initialize["result"]["serverInfo"]["toolProfile"].as_str())
            .unwrap_or_else(|| {
                panic!("initialize response should report toolProfile: {initialize}")
            })
    }

    fn close_stdin_and_wait(mcp: McpChild) -> Option<i32> {
        let McpChild {
            mut child,
            stdin,
            reader,
        } = mcp;
        drop(stdin);
        drop(reader);
        child.wait().expect("wait for diffspan mcp").code()
    }

    let temp = TempDir::new("profile_alias");
    let root = temp.path();
    let state_dir = root.join("state");
    std::fs::create_dir_all(&state_dir).expect("create state dir");

    let mut profile_flag = McpChild::start_with_extra(root, &state_dir, &["--profile", "full"]);
    let (profile_initialize, profile_tools) = initialize_and_tool_names(&mut profile_flag);

    let mut tool_profile_flag =
        McpChild::start_with_extra(root, &state_dir, &["--tool-profile", "full"]);
    let (tool_profile_initialize, tool_profile_tools) =
        initialize_and_tool_names(&mut tool_profile_flag);

    assert_eq!(reported_tool_profile(&profile_initialize), "full");
    assert_eq!(reported_tool_profile(&tool_profile_initialize), "full");
    assert_eq!(
        profile_tools, tool_profile_tools,
        "--profile full and --tool-profile full should advertise identical tools"
    );
    assert_eq!(
        profile_tools.len(),
        23,
        "full profile should advertise 23 tools: {profile_tools:?}"
    );
    for required in [
        "diffspan_dup",
        "diffspan_search",
        "diffspan_outbound_check",
        "diffspan_quarantine",
        "diffspan_restore",
    ] {
        assert!(
            profile_tools.iter().any(|name| name == required),
            "full profile missing {required}: {profile_tools:?}"
        );
    }

    assert_eq!(close_stdin_and_wait(profile_flag), Some(0));
    assert_eq!(close_stdin_and_wait(tool_profile_flag), Some(0));

    let duplicate_flags = Command::new(env!("CARGO_BIN_EXE_diffspan"))
        .arg("mcp")
        .arg("--root")
        .arg(root)
        .arg("--state-dir")
        .arg(&state_dir)
        .arg("--profile")
        .arg("full")
        .arg("--tool-profile")
        .arg("full")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run diffspan mcp with duplicate profile flags");
    assert_eq!(
        duplicate_flags.status.code(),
        Some(2),
        "--profile and --tool-profile must be mutually exclusive even with equal values; stderr: {}",
        String::from_utf8_lossy(&duplicate_flags.stderr)
    );
}
