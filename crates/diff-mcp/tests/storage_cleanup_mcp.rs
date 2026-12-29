//! MCP profile discovery and read-only `diffspan_storage` / `diffspan_cleanup`
//! tests using synthetic temporary fixtures only.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use diff_mcp::stdio_tools::{
    StdioToolServer, ToolProfile, HIGH_LEVERAGE_5_TOOL_NAMES, HIGH_LEVERAGE_TOOL_NAMES,
    MCP_PROTOCOL_VERSION, P8A_WRITE_TOOL_NAMES, STDIO_TOOL_NAMES,
};
use serde_json::{json, Value};

static UNIQUE: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = UNIQUE.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "diff_mcp_storage_cleanup_{tag}_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, rel: &str, bytes: impl AsRef<[u8]>) {
        let path = self.0.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(path, bytes).expect("write fixture");
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn send(server: &mut StdioToolServer, id: i64, method: &str, params: Value) -> Value {
    let line = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    })
    .to_string();
    let reply = server
        .handle_line(&line)
        .unwrap_or_else(|| panic!("request `{method}` must produce a reply"));
    serde_json::from_str(&reply).unwrap_or_else(|error| panic!("invalid reply: {error}: {reply}"))
}

fn initialize(server: &mut StdioToolServer) {
    let reply = send(
        server,
        1,
        "initialize",
        json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "storage-cleanup-mcp-tests", "version": "0.1.0"},
        }),
    );
    assert!(reply.get("error").is_none(), "{reply}");
}

fn call_tool(server: &mut StdioToolServer, id: i64, name: &str, args: Value) -> Value {
    send(
        server,
        id,
        "tools/call",
        json!({"name": name, "arguments": args}),
    )
}

#[cfg(feature = "directory")]
fn tool_text(reply: &Value) -> String {
    reply["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("missing content text: {reply}"))
        .to_string()
}

#[test]
fn profiles_advertise_storage_and_cleanup_and_keep_legacy_backward_compatible() {
    let temp = TempDir::new("profiles");
    temp.write("note.txt", b"hello\n");

    let cases = [
        (ToolProfile::Legacy11, "legacy"),
        (ToolProfile::HighLeverage3, "high-leverage"),
        (ToolProfile::HighLeverage5, "high-leverage-5"),
        (ToolProfile::FullCompatible14, "full"),
        (ToolProfile::DsGateway, "ds-gateway"),
    ];
    for (profile, expected_name) in cases {
        let mut server = StdioToolServer::with_bridge(
            temp.path().to_path_buf(),
            1_048_576,
            vec![],
            profile,
            None,
        )
        .expect("server");
        let init = send(
            &mut server,
            1,
            "initialize",
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "profile-test", "version": "0.1.0"},
            }),
        );
        assert_eq!(init["result"]["toolProfile"], json!(expected_name));
        let list = send(&mut server, 2, "tools/list", json!({}));
        let names: Vec<&str> = list["result"]["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .map(|tool| tool["name"].as_str().expect("tool name"))
            .collect();
        match profile {
            ToolProfile::Legacy11 => {
                assert_eq!(names, STDIO_TOOL_NAMES);
                assert!(!names.contains(&"diffspan_storage"));
                assert!(!names.contains(&"diffspan_cleanup"));
                let denied = call_tool(&mut server, 3, "diffspan_storage", json!({}));
                assert_eq!(denied["error"]["code"], json!(-32601));
                assert_eq!(
                    denied["error"]["data"]["abort_reason"],
                    json!("tool_profile_denied")
                );
            }
            ToolProfile::HighLeverage3 => {
                assert_eq!(names, HIGH_LEVERAGE_TOOL_NAMES);
                assert!(names.contains(&"diffspan_storage"));
                assert!(names.contains(&"diffspan_cleanup"));
            }
            ToolProfile::HighLeverage5 => {
                assert_eq!(names, HIGH_LEVERAGE_5_TOOL_NAMES);
                assert_eq!(names.len(), HIGH_LEVERAGE_5_TOOL_NAMES.len());
                assert_eq!(names.len(), 10);
                assert!(!names.contains(&"diffspan_quarantine"));
                assert!(!names.contains(&"diffspan_restore"));
            }
            ToolProfile::FullCompatible14 => {
                for required in STDIO_TOOL_NAMES {
                    assert!(names.contains(&required), "full missing {required}");
                }
                for required in HIGH_LEVERAGE_TOOL_NAMES {
                    assert!(names.contains(&required), "full missing {required}");
                }
                for required in ["diffspan_canvas_render", "diffspan_canvas_read_annotations"] {
                    assert!(names.contains(&required), "full missing {required}");
                }
                for required in P8A_WRITE_TOOL_NAMES {
                    assert!(names.contains(&required), "full missing {required}");
                }
                assert_eq!(
                    names.len(),
                    STDIO_TOOL_NAMES.len()
                        + HIGH_LEVERAGE_TOOL_NAMES.len()
                        + 2
                        + P8A_WRITE_TOOL_NAMES.len()
                );
                assert_eq!(names.len(), 23);
            }
            ToolProfile::DsGateway => {
                for required in HIGH_LEVERAGE_TOOL_NAMES {
                    assert!(names.contains(&required), "ds-gateway missing {required}");
                }
                for required in [
                    "ds_redact_context",
                    "write_rehydrated",
                    "undo_rehydrated_hunks",
                    "diffspan_canvas_render",
                    "diffspan_canvas_read_annotations",
                ] {
                    assert!(names.contains(&required), "ds-gateway missing {required}");
                }
                for required in P8A_WRITE_TOOL_NAMES {
                    assert!(names.contains(&required), "ds-gateway missing {required}");
                }
                assert_eq!(
                    names.len(),
                    HIGH_LEVERAGE_TOOL_NAMES.len() + 3 + 2 + P8A_WRITE_TOOL_NAMES.len()
                );
                assert_eq!(names.len(), 15);
                assert!(!names.contains(&"compare_files"));
            }
        }
    }
}

#[test]
fn storage_and_cleanup_are_read_only_enforce_root_boundary_and_refuse_destructive_mode() {
    let temp = TempDir::new("calls");
    let root = temp.path().join("root");
    let outside = temp.path().join("outside");
    fs::create_dir_all(&root).expect("root");
    fs::create_dir_all(&outside).expect("outside");
    fs::write(outside.join("outside.txt"), b"outside-secret-content").expect("outside file");

    let write = |rel: &str, bytes: &[u8]| {
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("parent");
        }
        fs::write(path, bytes).expect("write");
    };
    write(".codex/auth.json", b"{\"token\":\"top-secret-token\"}");
    write(".codex/cache/blob.bin", b"cache-bytes");
    write(".codex/sessions/2025/session.jsonl", b"session-history");
    write(".claude/settings.json", b"{\"theme\":\"dark\"}");
    write(".claude/projects/p1/chat.jsonl", b"chat-history");
    write("docs/readme.md", b"project docs");
    write("docs/readme-copy.md", b"project docs");
    write("node_modules/pkg/index.js", b"module.exports = 1;");
    write(".cache/OldApp/pack.tmp", b"residual-cache");

    let auth_before = fs::read(root.join(".codex/auth.json")).expect("auth before");
    let cache_before = fs::read(root.join(".codex/cache/blob.bin")).expect("cache before");

    let mut server =
        StdioToolServer::new_high_leverage(root.clone(), 1_048_576, vec![], None).expect("server");
    initialize(&mut server);

    let storage_reply = call_tool(
        &mut server,
        2,
        "diffspan_storage",
        json!({"format": "json", "include_residuals": true}),
    );
    #[cfg(feature = "directory")]
    {
        assert!(storage_reply.get("error").is_none(), "{storage_reply}");
        let raw = tool_text(&storage_reply);
        assert!(!raw.contains("top-secret-token"), "{raw}");
        let payload: Value = serde_json::from_str(&raw).expect("storage json");
        assert_eq!(payload["read_only"], json!(true));
        assert_eq!(payload["preview_only"], json!(true));
        assert_eq!(payload["no_files_modified"], json!(true));
        assert!(
            payload["buckets"]["clearable"]["bytes"]
                .as_u64()
                .unwrap_or(0)
                > 0
        );
        assert!(payload["buckets"]["keep"]["bytes"].as_u64().unwrap_or(0) > 0);
        assert!(payload["buckets"]["history"]["bytes"].as_u64().unwrap_or(0) > 0);
        assert!(payload["buckets"]["work"]["bytes"].as_u64().unwrap_or(0) > 0);
        assert!(payload["estimated_reclaimable_bytes"].as_u64().unwrap_or(0) > 0);
        assert!(payload["worktrees"].is_array());
        assert!(!payload["concise_next_step"]
            .as_str()
            .unwrap_or("")
            .is_empty());
        assert!(payload.get("residual_preview").is_some());

        let markdown_reply = call_tool(&mut server, 3, "diffspan_storage", json!({}));
        assert!(markdown_reply.get("error").is_none(), "{markdown_reply}");
        let markdown = tool_text(&markdown_reply);
        for expected in [
            "clearable",
            "keep/protected",
            "history",
            "work",
            "unknown/needs_review",
            "estimated_reclaimable_bytes",
            "concise_next_step",
        ] {
            assert!(
                markdown.contains(expected),
                "missing `{expected}` in {markdown}"
            );
        }
        let sc = &markdown_reply["result"]["structuredContent"];
        assert_eq!(sc["read_only"], json!(true));
        assert!(sc["buckets"]["clearable"]["bytes"].as_u64().is_some());

        let cleanup_reply = call_tool(&mut server, 4, "diffspan_cleanup", json!({}));
        assert!(cleanup_reply.get("error").is_none(), "{cleanup_reply}");
        assert!(tool_text(&cleanup_reply).contains("read-only preview"));
        let cleanup_sc = &cleanup_reply["result"]["structuredContent"];
        assert_eq!(cleanup_sc["mode"], json!("preview"));
        assert_eq!(cleanup_sc["read_only"], json!(true));
        assert_eq!(cleanup_sc["no_files_modified"], json!(true));

        let cleanup_json = call_tool(
            &mut server,
            5,
            "diffspan_cleanup",
            json!({"mode": "preview", "format": "json"}),
        );
        assert!(cleanup_json.get("error").is_none(), "{cleanup_json}");
        let cleanup_json_payload: Value =
            serde_json::from_str(&tool_text(&cleanup_json)).expect("cleanup json");
        assert_eq!(cleanup_json_payload["mode"], json!("preview"));
        assert_eq!(cleanup_json_payload["read_only"], json!(true));

        // Redaction is forced on even when callers explicitly request false.
        let root_text = root.to_string_lossy().into_owned();
        let temp_text = std::env::temp_dir().to_string_lossy().into_owned();
        let temp_name = temp
            .path()
            .file_name()
            .and_then(|part| part.to_str())
            .unwrap_or_default()
            .to_owned();

        for tool in ["diffspan_storage", "diffspan_cleanup"] {
            for args in [
                json!({"redact_paths": false, "format": "json"}),
                json!({"redact_paths": false}),
            ] {
                let wants_json = args.get("format").and_then(Value::as_str) == Some("json");
                let reply = call_tool(&mut server, 6, tool, args);
                assert!(reply.get("error").is_none(), "{reply}");
                let payload: Value = if wants_json {
                    serde_json::from_str(&tool_text(&reply)).expect("redaction json")
                } else {
                    reply["result"]["structuredContent"].clone()
                };
                assert_eq!(payload["redact_paths"], json!(true), "{reply}");
                assert_eq!(payload["redact_paths_enforced"], json!(true), "{reply}");
                let serialized = reply.to_string();
                for forbidden in [root_text.as_str(), r"\\?\", "//?/"] {
                    assert!(
                        !serialized.contains(forbidden),
                        "reply leaked `{forbidden}`: {serialized}"
                    );
                }
                if !temp_text.is_empty() && temp_text != "/" {
                    assert!(
                        !serialized.contains(temp_text.as_str()),
                        "reply leaked temp dir `{temp_text}`: {serialized}"
                    );
                }
                if !temp_name.is_empty() {
                    assert!(
                        !serialized.contains(temp_name.as_str()),
                        "reply leaked temp dir name `{temp_name}`: {serialized}"
                    );
                }
            }
        }

        // Non-directory paths must be rejected without leaking the root path.
        let non_directory = call_tool(
            &mut server,
            40,
            "diffspan_storage",
            json!({"path": "docs/readme.md", "redact_paths": false}),
        );
        assert_eq!(
            non_directory["error"]["code"],
            json!(-32602),
            "{non_directory}"
        );
        let non_directory_serialized = non_directory.to_string();
        for forbidden in [root_text.as_str(), r"\\?\", "//?/"] {
            assert!(
                !non_directory_serialized.contains(forbidden),
                "non-directory error leaked `{forbidden}`: {non_directory_serialized}"
            );
        }
        if !temp_text.is_empty() && temp_text != "/" {
            assert!(
                !non_directory_serialized.contains(temp_text.as_str()),
                "non-directory error leaked temp dir `{temp_text}`: {non_directory_serialized}"
            );
        }
        if !temp_name.is_empty() {
            assert!(
                !non_directory_serialized.contains(temp_name.as_str()),
                "non-directory error leaked temp dir name `{temp_name}`: {non_directory_serialized}"
            );
        }
    }
    #[cfg(not(feature = "directory"))]
    {
        assert_eq!(storage_reply["error"]["code"], json!(-32603));
        let message = storage_reply["error"]["message"].as_str().unwrap_or("");
        assert!(message.contains("directory"), "{message}");
        assert!(message.contains("no files were modified"), "{message}");
        let cleanup_reply = call_tool(
            &mut server,
            4,
            "diffspan_cleanup",
            json!({"mode": "preview"}),
        );
        assert_eq!(cleanup_reply["error"]["code"], json!(-32603));
        assert!(cleanup_reply["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("directory"));

        // Forced redaction must not leak root paths even when the directory
        // feature is unavailable and the call fails.
        let root_text = root.to_string_lossy().into_owned();
        let temp_text = std::env::temp_dir().to_string_lossy().into_owned();
        let temp_name = temp
            .path()
            .file_name()
            .and_then(|part| part.to_str())
            .unwrap_or_default()
            .to_owned();
        for tool in ["diffspan_storage", "diffspan_cleanup"] {
            for args in [
                json!({"redact_paths": false, "format": "json"}),
                json!({"redact_paths": false}),
            ] {
                let reply = call_tool(&mut server, 30, tool, args);
                assert_eq!(reply["error"]["code"], json!(-32603), "{reply}");
                let serialized = reply.to_string();
                for forbidden in [root_text.as_str(), r"\\?\", "//?/"] {
                    assert!(
                        !serialized.contains(forbidden),
                        "error leaked `{forbidden}`: {serialized}"
                    );
                }
                if !temp_text.is_empty() && temp_text != "/" {
                    assert!(
                        !serialized.contains(temp_text.as_str()),
                        "error leaked temp dir `{temp_text}`: {serialized}"
                    );
                }
                if !temp_name.is_empty() {
                    assert!(
                        !serialized.contains(temp_name.as_str()),
                        "error leaked temp dir name `{temp_name}`: {serialized}"
                    );
                }
            }
        }
    }

    // Non-preview/destructive cleanup modes are refused before any scan or write.
    for destructive in ["delete", "apply", "purge"] {
        let refused = call_tool(
            &mut server,
            10,
            "diffspan_cleanup",
            json!({"mode": destructive}),
        );
        let message = refused["error"]["message"].as_str().unwrap_or("");
        assert!(message.contains("read-only"), "{refused}");
        assert!(message.contains("no files were modified"), "{refused}");
        assert_eq!(refused["error"]["data"]["no_files_modified"], json!(true));
    }

    // Root-boundary enforcement on relative traversal and absolute outside paths.
    let outside_abs = outside.to_string_lossy().into_owned();
    for bad_path in ["..", "../outside", outside_abs.as_str()] {
        let storage_out = call_tool(
            &mut server,
            20,
            "diffspan_storage",
            json!({"path": bad_path}),
        );
        let cleanup_out = call_tool(
            &mut server,
            21,
            "diffspan_cleanup",
            json!({"path": bad_path}),
        );
        for reply in [storage_out, cleanup_out] {
            assert_eq!(reply["error"]["code"], json!(-32603), "{reply}");
            assert!(reply["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("Scope violation"));
        }
    }

    assert_eq!(
        fs::read(root.join(".codex/auth.json")).expect("auth after"),
        auth_before
    );
    assert_eq!(
        fs::read(root.join(".codex/cache/blob.bin")).expect("cache after"),
        cache_before
    );
    assert!(root.join("node_modules/pkg/index.js").is_file());
    assert!(outside.join("outside.txt").is_file());
}
