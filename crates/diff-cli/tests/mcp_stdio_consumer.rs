#![forbid(unsafe_code)]

//! Real-binary stdio JSON-RPC 2.0 consumer integration tests for
//! `diffspan mcp` (spawned as a child process over piped stdin/stdout).
//!
//! Every test talks to the actual compiled `diffspan` binary exactly the way
//! an MCP host would: one JSON-RPC 2.0 request line per call, one compact
//! JSON reply line per request, and nothing but JSON on stdout. Verdict
//! parity is checked against `diff_sdk::compare` run on the exact same temp
//! files, confinement and size limits against structured denials, and the
//! paginated session lifecycle end to end across multiple stdio messages.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

/// MCP protocol version the stdio server negotiates.
const MCP_PROTOCOL_VERSION: &str = "2025-06-18";
/// Marker the stdio server substitutes for redacted sensitive cell values.
const REDACTED: &str = "[REDACTED]";
/// Tools the stdio server must always advertise (public core + private context/search tools).
const REQUIRED_TOOLS: [&str; 11] = [
    "capabilities",
    "cancel",
    "compare_csv",
    "compare_directories",
    "compare_files",
    "context_pack",
    "context_pack_continue",
    "impact_trace",
    "next_page",
    "release",
    "search_candidates",
];

// ---------------------------------------------------------------------------
// Child process harness
// ---------------------------------------------------------------------------

/// One spawned `diffspan mcp` child with line-oriented stdio plumbing.
struct McpChild {
    child: Child,
    stdin: std::process::ChildStdin,
    reader: BufReader<std::process::ChildStdout>,
}

impl McpChild {
    /// Spawn `diffspan mcp --root <root>` with extra arguments and complete
    /// the `initialize` handshake plus the `notifications/initialized`
    /// notification, asserting the handshake replies are clean JSON.
    fn start(root: &Path, extra: &[&str]) -> Self {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_diffspan"));
        cmd.arg("mcp")
            .arg("--root")
            .arg(root)
            .args(extra)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn diffspan mcp");
        let stdin = child.stdin.take().expect("stdin pipe");
        let stdout = child.stdout.take().expect("stdout pipe");
        let mut me = Self {
            child,
            stdin,
            reader: BufReader::new(stdout),
        };
        let init = me.request(
            1,
            "initialize",
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "mcp-stdio-consumer-tests", "version": "0.0.0"},
            }),
        );
        assert_eq!(
            init["result"]["protocolVersion"].as_str(),
            Some(MCP_PROTOCOL_VERSION),
            "initialize must negotiate {MCP_PROTOCOL_VERSION}: {init}"
        );
        assert!(
            init["result"]["capabilities"]["tools"].is_object(),
            "initialize must advertise tool capabilities: {init}"
        );
        me.notify("notifications/initialized", json!({}));
        me
    }

    /// Write one request line and read exactly one reply line.
    fn request(&mut self, id: i64, method: &str, params: Value) -> Value {
        self.write_line(
            json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}).to_string(),
        );
        self.read_reply()
    }

    /// Write one notification (no `id`); the server must not reply.
    fn notify(&mut self, method: &str, params: Value) {
        self.write_line(json!({"jsonrpc": "2.0", "method": method, "params": params}).to_string());
    }

    /// Invoke one tool through a `tools/call` envelope.
    fn call_tool(&mut self, id: i64, name: &str, arguments: Value) -> Value {
        self.request(
            id,
            "tools/call",
            json!({"name": name, "arguments": arguments}),
        )
    }

    fn write_line(&mut self, line: String) {
        self.stdin
            .write_all(line.as_bytes())
            .expect("write request to stdin");
        self.stdin.write_all(b"\n").expect("write newline to stdin");
        self.stdin.flush().expect("flush request stdin");
    }

    /// Read the next stdout line; assert it is one complete JSON-RPC object
    /// and nothing else (no human log text mixed into the transport).
    fn read_reply(&mut self) -> Value {
        let mut line = String::new();
        let read = self.reader.read_line(&mut line).expect("read reply line");
        assert!(read > 0, "child closed stdout before replying");
        let trimmed = line.trim_end_matches(['\n', '\r']);
        let value: Value = serde_json::from_str(trimmed).unwrap_or_else(|error| {
            panic!("stdout line must be pure JSON-RPC ({error}): {trimmed}")
        });
        assert!(
            value.get("jsonrpc").and_then(Value::as_str) == Some("2.0"),
            "reply must be a JSON-RPC 2.0 object: {value}"
        );
        value
    }

    /// After `stdin` is dropped and replies are drained, the child must
    /// exit cleanly with status 0.
    fn finish(mut self) {
        drop(self.stdin);
        let status = self.child.wait().expect("wait diffspan mcp");
        assert!(
            status.success(),
            "diffspan mcp must exit 0 after stdin EOF: {status}"
        );
    }
}

// ---------------------------------------------------------------------------
// Temp workspace helpers
// ---------------------------------------------------------------------------

static UNIQUE: AtomicU64 = AtomicU64::new(0);

/// Unique-per-test temp directory removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        let seq = UNIQUE.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!("diffspan_mcp_consumer_{tag}_{nanos}_{seq}"));
        fs::create_dir_all(&path).expect("create temp root");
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

/// Write one fixture file inside the temp root and return its absolute path.
fn write_fixture(root: &Path, name: &str, contents: impl AsRef<[u8]>) -> PathBuf {
    let path = root.join(name);
    fs::write(&path, contents.as_ref()).expect("write fixture");
    path
}

/// Write one uniquely named fixture OUTSIDE any temp root and return its
/// absolute path; removed on drop by the caller's temp dir is not relied on.
fn write_outside_fixture() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_nanos();
    let seq = UNIQUE.fetch_add(1, Ordering::SeqCst);
    let path = std::env::temp_dir().join(format!("diffspan_mcp_outside_{nanos}_{seq}.txt"));
    fs::write(&path, b"TOP-SECRET\n").expect("write outside fixture");
    path
}

/// Remove one outside fixture on best-effort basis.
fn remove_outside_fixture(path: &Path) {
    let _ = fs::remove_file(path);
}

/// Canonicalize for cross-side parity comparisons.
fn canon(path: &Path) -> PathBuf {
    path.canonicalize().expect("canonicalize fixture path")
}

/// The `structuredContent` of a successful `tools/call` reply, or a panic
/// carrying the full reply.
fn structured(reply: &Value) -> &Value {
    assert!(
        reply.get("error").is_none(),
        "tools/call must not fail: {reply}"
    );
    let content = &reply["result"]["structuredContent"];
    assert!(
        !content.is_null(),
        "tools/call result must carry structuredContent: {reply}"
    );
    content
}

/// The `content[0].text` payload of a successful `tools/call` reply.
fn tool_text(reply: &Value) -> String {
    let blocks = reply["result"]["content"]
        .as_array()
        .unwrap_or_else(|| panic!("tools/call result must carry content blocks: {reply}"));
    blocks
        .iter()
        .filter_map(|block| block["text"].as_str())
        .next()
        .unwrap_or_else(|| panic!("tools/call content must carry a text block: {reply}"))
        .to_string()
}

/// Verdict fields of an embedded `CompareResponse` for cross-side parity.
///
/// Deliberately excludes resolved-side timestamps: the MCP child canonicalizes
/// and re-reads the inputs a moment after the in-process SDK call, so mtime
/// precision may differ across platforms. Verdicts, coverage and located
/// changes (with their byte spans) are the parity contract.
fn verdict_fields(response: &Value) -> Value {
    json!({
        "status": response["status"],
        "state": response["outcome"]["result"]["state"],
        "bytes_verdict": response["outcome"]["result"]["bytes"]["verdict"],
        "semantic_verdict": response["outcome"]["result"]["semantic"]["verdict"],
        "coverage_state": response["outcome"]["result"]["coverage"]["state"],
        "changes": response["outcome"]["result"]["changes"],
    })
}

// ---------------------------------------------------------------------------
// 1. Lifecycle + tool discovery
// ---------------------------------------------------------------------------

#[test]
fn diffspan_mcp_stdio_lifecycle_and_tool_discovery() {
    let temp = TempDir::new("lifecycle");
    let left = write_fixture(temp.path(), "left.txt", b"alpha\nbeta\n");
    let right = write_fixture(temp.path(), "right.txt", b"alpha\ngamma\n");

    let mut mcp = McpChild::start(temp.path(), &[]);

    // tools/list advertises the full read-only tool set with input schemas.
    let list = mcp.request(2, "tools/list", json!({}));
    assert!(
        list.get("error").is_none(),
        "tools/list must succeed: {list}"
    );
    let tools = list["result"]["tools"]
        .as_array()
        .expect("tools/list must return a tools array");
    let mut names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["name"].as_str().expect("tool name"))
        .collect();
    let mut required = REQUIRED_TOOLS.to_vec();
    names.sort_unstable();
    required.sort_unstable();
    assert_eq!(
        names, required,
        "tools/list must expose exactly the stdio tool set"
    );
    for tool in tools {
        assert!(
            tool["inputSchema"].is_object(),
            "every tool must carry an inputSchema: {tool}"
        );
    }

    // capabilities tool reports the read-only posture and session bounds.
    let caps = mcp.call_tool(3, "capabilities", json!({}));
    let cap = structured(&caps);
    assert_eq!(cap["read_only"], json!(true));
    assert_eq!(cap["write_back"], json!(false));
    assert_eq!(
        cap["allowed_root"],
        json!(canon(temp.path()).display().to_string())
    );

    // Direct-method compare_files works and embeds a completed read-only
    // response; stdout stays pure JSON for every exchange above.
    let direct = mcp.request(
        4,
        "compare_files",
        json!({"left": left.to_str().unwrap(), "right": right.to_str().unwrap()}),
    );
    assert!(
        direct.get("error").is_none(),
        "direct compare_files: {direct}"
    );
    assert_eq!(direct["result"]["status"], json!("completed"));
    assert_eq!(direct["result"]["read_only"], json!(true));
    assert_eq!(direct["result"]["applicable"], json!(false));

    // Unknown tools and unknown methods are rejected structurally, never
    // executed and never silently ignored.
    let unknown_tool = mcp.call_tool(5, "write_file", json!({}));
    assert_eq!(unknown_tool["error"]["code"].as_i64(), Some(-32601));
    let unknown_method = mcp.request(6, "nonexistent/method", json!({}));
    assert_eq!(unknown_method["error"]["code"].as_i64(), Some(-32601));

    // shutdown replies once, then further tool calls are refused.
    let shut = mcp.request(7, "shutdown", json!({}));
    assert!(shut["result"].is_object(), "shutdown must reply: {shut}");
    let after = mcp.request(8, "compare_files", json!({"left": "a", "right": "b"}));
    assert!(
        after.get("error").is_some(),
        "calls after shutdown must fail: {after}"
    );

    // Dropping stdin EOFs the child, which must exit with status 0.
    mcp.finish();
}

// ---------------------------------------------------------------------------
// 2. SDK verdict parity + sensitive column redaction
// ---------------------------------------------------------------------------

#[test]
fn mcp_tools_agree_with_sdk_and_redact_sensitive_columns() {
    let temp = TempDir::new("parity");
    let left = write_fixture(temp.path(), "left.txt", b"alpha\nbeta\n");
    let right = write_fixture(temp.path(), "right.txt", b"alpha\ngamma\n");
    let csv_left = write_fixture(
        temp.path(),
        "left.csv",
        b"id,name,secret,note\n1,alice,abc123,one\n2,bob,def456,two\n",
    );
    let csv_right = write_fixture(
        temp.path(),
        "right.csv",
        b"id,name,secret,note\n1,alice,xyz789,ONE\n2,bob,def456,two\n",
    );

    // SDK ground truth on the exact same files: compare_files (exact mode,
    // no rules) and compare_csv with the same key/column rules the MCP tool
    // builds internally. Both sides use canonical paths so the echoed
    // locators match between the child and the in-process SDK.
    let sdk_files = diff_sdk::compare(&diff_sdk::SdkRequest {
        format: None,
        request: diff_sdk::CompareRequest::new(
            "parity-files",
            "files",
            diff_sdk::CompareMode::Exact,
            diff_sdk::SourceInput::new(canon(&left).to_string_lossy().into_owned()),
            diff_sdk::SourceInput::new(canon(&right).to_string_lossy().into_owned()),
        ),
        input: diff_sdk::CompareInput::Files {
            left_path: canon(&left).to_string_lossy().into_owned(),
            right_path: canon(&right).to_string_lossy().into_owned(),
        },
    });
    let sdk_csv = {
        let mut request = diff_sdk::CompareRequest::new(
            "parity-csv",
            "csv",
            diff_sdk::CompareMode::Semantic,
            diff_sdk::SourceInput::new(canon(&csv_left).to_string_lossy().into_owned()),
            diff_sdk::SourceInput::new(canon(&csv_right).to_string_lossy().into_owned()),
        );
        request.profile = diff_sdk::ProfileRef::new("mcp-csv", "1");
        request.rules.csv = Some(diff_sdk::CsvRules {
            key: "id".to_string(),
            key_type: diff_sdk::CsvKeyType::Text,
            order: diff_sdk::CsvRowOrder::Unordered,
            column: "secret".to_string(),
            value_type: diff_sdk::CsvColumnType::Text,
            absolute_tolerance: None,
            duplicate_keys: diff_sdk::DuplicateKeyPolicy::Ambiguous,
            delimiter: None,
        });
        diff_sdk::compare(&diff_sdk::SdkRequest {
            format: Some("csv".to_string()),
            request,
            input: diff_sdk::CompareInput::Files {
                left_path: canon(&csv_left).to_string_lossy().into_owned(),
                right_path: canon(&csv_right).to_string_lossy().into_owned(),
            },
        })
    };
    let sdk_csv_pair = match &sdk_csv.outcome {
        diff_sdk::CompareOutcome::Pair { result } => result,
        other => panic!("CSV parity fixture must yield a pair outcome: {other:?}"),
    };

    // Unredacted child: verdict parity for both comparison tools.
    let mut plain = McpChild::start(temp.path(), &[]);
    let files_reply = plain.call_tool(
        2,
        "compare_files",
        json!({"left": left.to_str().unwrap(), "right": right.to_str().unwrap()}),
    );
    let files_response = structured(&files_reply);
    assert_eq!(files_response["read_only"], json!(true));
    assert_eq!(files_response["applicable"], json!(false));
    assert_eq!(
        verdict_fields(files_response),
        verdict_fields(&serde_json::to_value(&sdk_files).expect("serialize sdk response")),
        "compare_files verdicts/changes must match diff_sdk::compare"
    );

    let csv_reply = plain.call_tool(
        3,
        "compare_csv",
        json!({"left": csv_left.to_str().unwrap(), "right": csv_right.to_str().unwrap(),
               "key": "id", "column": "secret"}),
    );
    let csv_response = structured(&csv_reply);
    assert_eq!(
        verdict_fields(csv_response),
        verdict_fields(&serde_json::to_value(&sdk_csv).expect("serialize sdk response")),
        "compare_csv verdicts/changes must match diff_sdk::compare"
    );
    assert!(
        !sdk_csv_pair.changes.is_empty(),
        "CSV fixture must locate changes"
    );
    plain.finish();

    // Redacting child: `--redact-column secret` masks the secret column's
    // cell values in the serialized payload while verdicts stay intact.
    let mut redacted = McpChild::start(temp.path(), &["--redact-column", "secret"]);
    let redacted_reply = redacted.call_tool(
        2,
        "compare_csv",
        json!({"left": csv_left.to_str().unwrap(), "right": csv_right.to_str().unwrap(),
               "key": "id", "column": "secret"}),
    );
    let serialized = redacted_reply.to_string();
    let text = tool_text(&redacted_reply);
    assert!(
        !serialized.contains("abc123") && !serialized.contains("xyz789"),
        "redacted output must not leak secret cell values: {serialized}"
    );
    assert!(
        text.contains(REDACTED),
        "redacted content text must carry {REDACTED} markers: {text}"
    );
    let redacted_changes = structured(&redacted_reply)["outcome"]["result"]["changes"]
        .as_array()
        .expect("redacted result must carry changes");
    let secret_changes: Vec<&Value> = redacted_changes
        .iter()
        .filter(|change| change["column"].as_str() == Some("secret"))
        .collect();
    assert!(
        !secret_changes.is_empty(),
        "fixture must produce located changes in the secret column: {redacted_changes:?}"
    );
    for change in secret_changes {
        assert_eq!(
            change["left_value"].as_str(),
            Some(REDACTED),
            "secret left_value must be masked: {change}"
        );
        assert_eq!(
            change["right_value"].as_str(),
            Some(REDACTED),
            "secret right_value must be masked: {change}"
        );
    }
    redacted.finish();
}

// ---------------------------------------------------------------------------
// 3. Confinement and response-size failure boundaries
// ---------------------------------------------------------------------------

#[test]
fn mcp_rejects_outside_root_traversal_and_oversized_response() {
    let temp = TempDir::new("boundary");
    let left = write_fixture(temp.path(), "left.txt", b"alpha\nbeta\n");
    // Outside the allowed root: a uniquely named file in the temp parent
    // directory, written once and never read by the server.
    let outside = write_outside_fixture();
    // Interleaved changed/unchanged lines produce 600 non-adjacent hunks,
    // inflating the serialized response well past the 64 KiB budget.
    let big_left_text: String = (0..600).map(|i| format!("keep-{i}\na-{i}\n")).collect();
    let big_right_text: String = (0..600).map(|i| format!("keep-{i}\nb-{i}\n")).collect();
    let big_left = write_fixture(temp.path(), "big_left.txt", big_left_text);
    let big_right = write_fixture(temp.path(), "big_right.txt", big_right_text);

    // 64 KiB response budget: oversized payloads are refused structurally
    // while the session keeps serving small ones.
    let mut small = McpChild::start(temp.path(), &["--max-response-bytes", "65536"]);
    let oversized = small.call_tool(
        2,
        "compare_files",
        json!({"left": big_left.to_str().unwrap(), "right": big_right.to_str().unwrap(),
               "mode": "semantic"}),
    );
    assert!(
        oversized.get("error").is_some(),
        "oversized response must be rejected: {oversized}"
    );
    assert_eq!(oversized["error"]["code"].as_i64(), Some(-32603));
    assert!(
        oversized["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("exceeds maximum size")),
        "oversized error must say why: {oversized}"
    );
    // The same child still serves a tiny response, proving the denial is
    // specifically about size and the session stays healthy.
    let tiny = small.call_tool(
        3,
        "compare_files",
        json!({"left": "left.txt", "right": "left.txt"}),
    );
    assert!(
        tiny.get("error").is_none(),
        "tiny response must pass: {tiny}"
    );
    small.finish();

    // Full budget child: out-of-root paths are denied before any read.
    let mut mcp = McpChild::start(temp.path(), &[]);

    let traversal = mcp.call_tool(
        4,
        "compare_files",
        json!({"left": "../outside.txt", "right": "left.txt"}),
    );
    assert!(
        traversal.get("error").is_some(),
        "`..` traversal must be denied: {traversal}"
    );
    assert_eq!(traversal["error"]["code"].as_i64(), Some(-32603));
    assert!(
        traversal["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("Scope violation")),
        "traversal denial must report a scope violation: {traversal}"
    );

    // Absolute path outside the root is denied as well.
    let absolute = mcp.call_tool(
        5,
        "compare_files",
        json!({"left": outside.to_str().unwrap(), "right": left.to_str().unwrap()}),
    );
    assert!(
        absolute.get("error").is_some(),
        "absolute out-of-root path must be denied: {absolute}"
    );
    assert_eq!(absolute["error"]["code"].as_i64(), Some(-32603));

    // No denial may leak the outside file's bytes anywhere on the transport.
    let serialized = format!("{traversal}{absolute}");
    assert!(
        !serialized.contains("TOP-SECRET"),
        "denials must not leak out-of-root content: {serialized}"
    );

    // Unknown and missing files inside the root fail as structured denials
    // or a completed failed-status response, never as a crash or a verdict.
    let missing = mcp.call_tool(
        6,
        "compare_files",
        json!({"left": "left.txt", "right": "ghost.txt"}),
    );
    if let Some(error) = missing.get("error") {
        assert!(
            error["code"].as_i64().is_some()
                && error["message"].as_str().is_some_and(|m| !m.is_empty()),
            "missing-file denial must be structured: {missing}"
        );
    } else {
        let failed = &missing["result"];
        assert_eq!(
            failed["status"].as_str(),
            Some("failed"),
            "missing file must not produce a verdict: {missing}"
        );
    }

    // A completed comparison must NEVER be wrapped as a tool-level error:
    // identical inputs still produce a result envelope with the bytes verdict.
    let identical = mcp.call_tool(
        7,
        "compare_files",
        json!({"left": "left.txt", "right": "left.txt"}),
    );
    let identical_response = structured(&identical);
    assert_eq!(
        identical_response["outcome"]["result"]["bytes"]["verdict"],
        json!("same"),
        "identical inputs must verify as byte-same: {identical}"
    );

    mcp.finish();
    remove_outside_fixture(&outside);
}

// ---------------------------------------------------------------------------
// 4. Paginated session lifecycle over stdio
// ---------------------------------------------------------------------------

#[test]
fn mcp_session_paging_and_cancel_envelopes_roundtrip() {
    let temp = TempDir::new("paging");
    let left = write_fixture(temp.path(), "page_left.txt", b"a\nkeep\nb\nkeep\nc\n");
    let right = write_fixture(temp.path(), "page_right.txt", b"x\nkeep\ny\nkeep\nz\n");

    let mut mcp = McpChild::start(temp.path(), &[]);

    // Create a paginated job through compare_files. Semantic mode guarantees
    // the three changed lines become located, pageable changes.
    let created = mcp.call_tool(
        2,
        "compare_files",
        json!({"left": left.to_str().unwrap(), "right": right.to_str().unwrap(),
               "mode": "semantic", "paginate": true}),
    );
    let job = structured(&created);
    let job_id = job["job_id"]
        .as_str()
        .expect("job_create must report a job_id");

    // Page 1 with a small item budget, then walk cursors to the end.
    let page_one = mcp.call_tool(
        3,
        "next_page",
        json!({"job_id": job_id, "wait_ms": 5000, "limit": {"max_items": 2, "max_bytes": 0}}),
    );
    let first = structured(&page_one)["page"]
        .as_object()
        .unwrap_or_else(|| panic!("next_page must carry a page: {page_one}"));
    assert_eq!(first["items"].as_array().map(Vec::len), Some(2));
    assert_eq!(
        first["has_more"].as_bool(),
        Some(true),
        "three changes with max_items=2 must leave more: {page_one}"
    );
    let cursor = first["next_cursor"]
        .as_str()
        .expect("has_more must come with next_cursor");

    let page_two = mcp.call_tool(
        4,
        "next_page",
        json!({"job_id": job_id, "wait_ms": 5000, "cursor": cursor,
               "limit": {"max_items": 2, "max_bytes": 0}}),
    );
    let second = structured(&page_two)["page"].as_object().expect("page");
    assert_eq!(second["items"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        second["has_more"].as_bool(),
        Some(false),
        "final page must close the walk: {page_two}"
    );

    // Cancel and release receipts round-trip as structured envelopes.
    let cancelled = mcp.call_tool(5, "cancel", json!({"job_id": job_id, "wait_ms": 1000}));
    let receipt = structured(&cancelled);
    assert_eq!(receipt["job_id"].as_str(), Some(job_id));
    assert!(
        receipt["outcome"].is_object(),
        "cancel receipt must carry an outcome: {cancelled}"
    );

    let released = mcp.call_tool(6, "release", json!({"job_id": job_id}));
    let receipt = structured(&released);
    assert_eq!(receipt["job_id"].as_str(), Some(job_id));
    assert_eq!(receipt["released"], json!(true));

    // Reading the released job is refused with a structured error, and a
    // foreign job id is refused too; neither kills the session.
    let stale = mcp.call_tool(7, "next_page", json!({"job_id": job_id}));
    assert!(
        stale.get("error").is_some(),
        "released job must be refused: {stale}"
    );
    let foreign = mcp.call_tool(8, "next_page", json!({"job_id": "job-404"}));
    assert!(
        foreign.get("error").is_some(),
        "foreign job must be refused: {foreign}"
    );
    let alive = mcp.call_tool(9, "capabilities", json!({}));
    assert!(
        alive.get("error").is_none(),
        "session must stay alive: {alive}"
    );

    mcp.finish();
}

// ---------------------------------------------------------------------------
// 5. Feature-gated compare_directories behaviour
// ---------------------------------------------------------------------------

#[cfg(feature = "directory")]
#[test]
fn compare_directories_tool_reports_directory_verdicts() {
    let temp = TempDir::new("dir");
    let left_dir = temp.path().join("dir_left");
    let right_dir = temp.path().join("dir_right");
    fs::create_dir_all(&left_dir).unwrap();
    fs::create_dir_all(&right_dir).unwrap();
    write_fixture(&left_dir, "same.txt", b"shared\n");
    write_fixture(&left_dir, "changed.txt", b"before\n");
    write_fixture(&right_dir, "same.txt", b"shared\n");
    write_fixture(&right_dir, "changed.txt", b"after\n");

    let mut mcp = McpChild::start(temp.path(), &[]);
    let reply = mcp.call_tool(
        2,
        "compare_directories",
        json!({"left": "dir_left", "right": "dir_right"}),
    );
    let report = structured(&reply);
    assert_eq!(report["status"], json!("completed"));
    assert_eq!(report["read_only"], json!(true));
    assert_eq!(report["applicable"], json!(false));
    let outcome = &report["outcome"];
    assert_eq!(
        outcome["kind"].as_str(),
        Some("directory"),
        "directory feature must yield a directory outcome: {outcome}"
    );
    mcp.finish();
}

#[cfg(not(feature = "directory"))]
#[test]
fn compare_directories_tool_reports_feature_unavailability_cleanly() {
    let temp = TempDir::new("nodir");
    let left_dir = temp.path().join("dir_left");
    fs::create_dir_all(&left_dir).unwrap();

    let mut mcp = McpChild::start(temp.path(), &[]);

    // capabilities still advertises the tool, but the directory format must
    // be reported unavailable with an explicit reason.
    let caps = mcp.call_tool(2, "capabilities", json!({}));
    let cap = structured(&caps);
    assert_eq!(cap["features"]["directory_inputs"], json!(false));
    let dir_format = cap["formats"]
        .as_array()
        .expect("formats array")
        .iter()
        .find(|format| format["id"].as_str() == Some("local_directory"))
        .expect("local_directory must appear in formats");
    assert_eq!(dir_format["available"], json!(false));
    assert!(
        dir_format["unavailable_reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("directory")),
        "unavailable format must carry a reason: {dir_format}"
    );

    // The tool call itself fails with a clean structured error and the
    // session stays healthy afterwards.
    let reply = mcp.call_tool(
        3,
        "compare_directories",
        json!({"left": "dir_left", "right": "dir_left"}),
    );
    assert!(
        reply.get("error").is_some(),
        "no-directory build must refuse: {reply}"
    );
    assert_eq!(reply["error"]["code"].as_i64(), Some(-32603));
    let alive = mcp.call_tool(4, "capabilities", json!({}));
    assert!(
        alive.get("error").is_none(),
        "session must stay alive: {alive}"
    );
    mcp.finish();
}
