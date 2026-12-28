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
        let mut child = Command::new(env!("CARGO_BIN_EXE_diffspan"))
            .arg("mcp")
            .arg("--root")
            .arg(root)
            .arg("--state-dir")
            .arg(state_dir)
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
    assert_eq!(
        names.len(),
        7,
        "default --state-dir profile must advertise 5+2 tools: {names:?}"
    );
    for (name, expected) in names.iter().zip(
        [
            "diffspan_diff",
            "diffspan_investigate",
            "diffspan_drafts",
            "diffspan_storage",
            "diffspan_cleanup",
            "diffspan_canvas_render",
            "diffspan_canvas_read_annotations",
        ]
        .iter(),
    ) {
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
