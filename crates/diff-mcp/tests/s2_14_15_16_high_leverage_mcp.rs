//! Stage 2 Items 14–16 integration tests: high-leverage MCP profiles,
//! lean Markdown + JSON outputs, sampling caps, cross-process revocation and
//! body-free telemetry, plus client discovery / skill / hook management.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use diff_mcp::agent_bridge::{
    apply_mcp_config, apply_opt_in_hooks, build_trigger_skill_markdown, default_claude_hooks_path,
    discover_clients_in_home, install_trigger_skill, preview_client_hooks_diff,
    preview_mcp_config_diff, read_bridge_revoke_status, read_revoke_state, read_telemetry_events,
    remove_mcp_config, remove_opt_in_hooks, remove_trigger_skill, rollback_mcp_config, set_revoked,
    AgentClientKind, BridgeRevokeStatus, MAX_SAMPLE_FILES,
};
use diff_mcp::stdio_tools::{
    StdioToolServer, ToolProfile, HIGH_LEVERAGE_5_TOOL_NAMES, HIGH_LEVERAGE_TOOL_NAMES,
    MCP_PROTOCOL_VERSION,
};
use serde_json::{json, Value};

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
            "diff_mcp_s2_14_15_16_{tag}_{}_{nanos}_{seq}",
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

fn write_file(root: &Path, rel: &str, contents: impl AsRef<[u8]>) -> PathBuf {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    fs::write(&path, contents.as_ref()).expect("write fixture");
    path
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
    serde_json::from_str(&reply)
        .unwrap_or_else(|error| panic!("invalid reply JSON: {error}: {reply}"))
}

fn initialize(server: &mut StdioToolServer) -> Value {
    send(
        server,
        1,
        "initialize",
        json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "s2-14-15-16-tests", "version": "0.1.0"},
        }),
    )
}

fn call_tool(server: &mut StdioToolServer, id: i64, name: &str, arguments: Value) -> Value {
    send(
        server,
        id,
        "tools/call",
        json!({"name": name, "arguments": arguments}),
    )
}

fn tool_text(reply: &Value) -> String {
    reply["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("missing content[0].text: {reply}"))
        .to_string()
}

fn structured(reply: &Value) -> &Value {
    &reply["result"]["structuredContent"]
}

#[test]
fn high_leverage_profile_lists_three_tools_and_legacy_calls_still_work() {
    let temp = TempDir::new("profile");
    write_file(temp.path(), "left.txt", b"alpha\nbeta\n");
    write_file(temp.path(), "right.txt", b"alpha\ngamma\n");

    let mut server =
        StdioToolServer::new_high_leverage(temp.path().to_path_buf(), 1_048_576, vec![], None)
            .expect("server");
    let init = initialize(&mut server);
    assert_eq!(init["result"]["toolProfile"], json!("high-leverage"));

    let list = send(&mut server, 2, "tools/list", json!({}));
    let tools = list["result"]["tools"].as_array().expect("tools array");
    let names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["name"].as_str().expect("tool name"))
        .collect();
    assert_eq!(names.len(), HIGH_LEVERAGE_TOOL_NAMES.len());
    for (name, expected) in names.iter().zip(HIGH_LEVERAGE_TOOL_NAMES.iter()) {
        assert_eq!(name, expected);
    }

    let diff_tool = &tools[0];
    let mut diff_props: Vec<&str> = diff_tool["inputSchema"]["properties"]
        .as_object()
        .expect("diff properties")
        .keys()
        .map(String::as_str)
        .collect();
    diff_props.sort_unstable();
    assert_eq!(
        diff_props.join(","),
        "cursor,format,key,left,mode,page_size,right,tolerance"
    );
    let mut investigate_props: Vec<&str> = tools[1]["inputSchema"]["properties"]
        .as_object()
        .expect("investigate properties")
        .keys()
        .map(String::as_str)
        .collect();
    investigate_props.sort_unstable();
    assert_eq!(
        investigate_props.join(","),
        "budget_bytes,change_or_query,format"
    );
    let mut drafts_props: Vec<&str> = tools[2]["inputSchema"]["properties"]
        .as_object()
        .expect("drafts properties")
        .keys()
        .map(String::as_str)
        .collect();
    drafts_props.sort_unstable();
    assert_eq!(drafts_props.join(","), "format,paths");

    for tool in &tools[..3] {
        let name = tool["name"].as_str().unwrap_or("?");
        let description = tool["description"].as_str().unwrap_or("");
        assert!(
            !description.trim().is_empty(),
            "tool `{name}` must advertise a non-empty description"
        );
        assert_eq!(
            tool["annotations"]["readOnlyHint"],
            json!(true),
            "tool `{name}` readOnlyHint"
        );
        assert_eq!(
            tool["annotations"]["destructiveHint"],
            json!(false),
            "tool `{name}` destructiveHint"
        );
        assert_eq!(
            tool["annotations"]["idempotentHint"],
            json!(true),
            "tool `{name}` idempotentHint"
        );
        assert_eq!(
            tool["annotations"]["openWorldHint"],
            json!(false),
            "tool `{name}` openWorldHint"
        );
        let properties = tool["inputSchema"]["properties"]
            .as_object()
            .unwrap_or_else(|| panic!("tool `{name}` must expose inputSchema.properties"));
        for (prop_name, schema) in properties {
            let prop_description = schema["description"].as_str().unwrap_or("");
            assert!(
                !prop_description.trim().is_empty(),
                "tool `{name}` property `{prop_name}` must include a non-empty description"
            );
        }
    }

    // HighLeverage3 strictly rejects legacy tools outside its advertised allowlist.
    let denied = call_tool(
        &mut server,
        3,
        "compare_files",
        json!({"left": "left.txt", "right": "right.txt"}),
    );
    assert_eq!(denied["error"]["code"], json!(-32601), "denied: {denied}");
    assert_eq!(
        denied["error"]["data"]["abort_reason"],
        json!("tool_profile_denied"),
        "denied: {denied}"
    );

    // Legacy11 and FullCompatible14 accept compare_files.
    for profile in [ToolProfile::Legacy11, ToolProfile::FullCompatible14] {
        let mut compat = StdioToolServer::with_bridge(
            temp.path().to_path_buf(),
            1_048_576,
            vec![],
            profile,
            None,
        )
        .expect("compat server");
        initialize(&mut compat);
        let legacy = call_tool(
            &mut compat,
            3,
            "compare_files",
            json!({"left": "left.txt", "right": "right.txt"}),
        );
        assert!(
            legacy.get("error").is_none(),
            "legacy call under {profile:?}: {legacy}"
        );
        assert_eq!(structured(&legacy)["status"], json!("completed"));
        assert_eq!(structured(&legacy)["read_only"], json!(true));
    }
}

#[test]
fn high_leverage_tools_emit_lean_markdown_and_full_json() {
    let temp = TempDir::new("markdown");
    write_file(temp.path(), "left.txt", b"alpha\nbeta\n");
    write_file(temp.path(), "right.txt", b"alpha\ngamma\n");
    write_file(
        temp.path(),
        "notes.txt",
        b"header line\nneedle_token appears here\nfooter\n",
    );
    write_file(temp.path(), "draft1.md", b"alpha\ncommon\nunique-one\n");
    write_file(temp.path(), "draft2.md", b"alpha\ncommon\n");
    write_file(temp.path(), "draft3.md", b"alpha\ncommon\nunique-three\n");

    let mut server =
        StdioToolServer::new_high_leverage(temp.path().to_path_buf(), 1_048_576, vec![], None)
            .expect("server");
    initialize(&mut server);

    // diffspan_diff: lean Markdown by default, full JSON when requested.
    let diff_reply = call_tool(
        &mut server,
        2,
        "diffspan_diff",
        json!({"left": "left.txt", "right": "right.txt"}),
    );
    assert!(
        diff_reply.get("error").is_none(),
        "diff reply: {diff_reply}"
    );
    let diff_md = tool_text(&diff_reply);
    let first_line = diff_md.lines().next().unwrap_or("");
    assert!(
        first_line.starts_with("== diffspan_diff: different ("),
        "line 1 must be a concise verdict: {first_line}"
    );
    assert!(
        first_line.ends_with("changes) =="),
        "verdict line: {first_line}"
    );
    assert!(
        diff_md.contains("left.txt:") || diff_md.contains("right.txt:"),
        "markdown must carry rel_path:line excerpts: {diff_md}"
    );
    let diff_sc = structured(&diff_reply);
    assert_eq!(diff_sc["format"], json!("markdown"));
    assert_eq!(diff_sc["read_only"], json!(true));
    assert!(
        diff_sc.get("outcome").is_none(),
        "markdown summary must omit outcome: {diff_sc}"
    );
    assert!(
        serde_json::to_string(diff_sc).unwrap().len() < 1024,
        "markdown structuredContent must stay compact: {diff_sc}"
    );
    assert_eq!(diff_sc["redaction_mode"], json!("structured_columns_only"));
    assert_eq!(diff_sc["pre_pack_candidates"], json!(2));
    assert!(diff_sc["pre_pack_total_bytes"].as_u64().unwrap_or(0) > 0);
    assert_eq!(diff_sc["body_output_bytes"], json!(diff_md.len()));
    assert!(diff_sc["elapsed_ms"].is_u64());
    assert!(diff_sc["metrics"]["coverage_partial"].is_boolean());

    let diff_json_reply = call_tool(
        &mut server,
        3,
        "diffspan_diff",
        json!({"left": "left.txt", "right": "right.txt", "format": "json"}),
    );
    let diff_json_text = tool_text(&diff_json_reply);
    let diff_json: Value = serde_json::from_str(&diff_json_text).expect("json output parses");
    assert!(diff_json["outcome"]["result"]["changes"].is_array());
    assert!(
        structured(&diff_json_reply)["outcome"]["result"]["changes"].is_array(),
        "json mode structuredContent must carry the full changes array"
    );
    assert_eq!(diff_json["read_only"], json!(true));
    assert_eq!(
        diff_json["redaction_mode"],
        json!("structured_columns_only")
    );
    assert!(!diff_json_text.starts_with("== diffspan_diff"));

    // diffspan_investigate: lean line-anchored hits.
    let investigate_reply = call_tool(
        &mut server,
        4,
        "diffspan_investigate",
        json!({"change_or_query": "needle_token"}),
    );
    assert!(
        investigate_reply.get("error").is_none(),
        "investigate reply: {investigate_reply}"
    );
    let investigate_md = tool_text(&investigate_reply);
    let investigate_line = investigate_md.lines().next().unwrap_or("");
    assert!(
        investigate_line.starts_with("== diffspan_investigate: ")
            && investigate_line.contains("hits")
            && investigate_line.contains("missed edits =="),
        "investigate line 1: {investigate_line}"
    );
    assert!(
        investigate_md.contains("notes.txt:2:"),
        "investigate markdown must carry rel_path:line: {investigate_md}"
    );
    let investigate_sc = structured(&investigate_reply);
    assert_eq!(investigate_sc["format"], json!("markdown"));
    assert_eq!(investigate_sc["read_only"], json!(true));
    assert_eq!(investigate_sc["scanned_files"], json!(6));
    assert_eq!(investigate_sc["skipped_files"], json!(0));
    assert_eq!(investigate_sc["coverage_partial"], json!(false));
    assert!(
        investigate_sc.get("hits").is_none(),
        "default markdown investigate must omit hits: {investigate_sc}"
    );
    assert!(
        serde_json::to_string(investigate_sc).unwrap().len() < 1024,
        "markdown structuredContent must stay compact: {investigate_sc}"
    );

    let investigate_json_reply = call_tool(
        &mut server,
        5,
        "diffspan_investigate",
        json!({"change_or_query": "needle_token", "format": "json"}),
    );
    let investigate_json: Value =
        serde_json::from_str(&tool_text(&investigate_json_reply)).expect("json output parses");
    assert!(investigate_json["hits"].is_array());
    assert_eq!(investigate_json["hits"][0]["rel_path"], json!("notes.txt"));
    assert_eq!(
        structured(&investigate_json_reply)["hits"][0]["rel_path"],
        json!("notes.txt")
    );
    assert_eq!(
        investigate_json["redaction_mode"],
        json!("structured_columns_only")
    );

    // diffspan_drafts: grouped drafts with unique paragraphs and blocked removals.
    let drafts_reply = call_tool(
        &mut server,
        6,
        "diffspan_drafts",
        json!({"paths": ["draft1.md", "draft2.md", "draft3.md"]}),
    );
    assert!(
        drafts_reply.get("error").is_none(),
        "drafts reply: {drafts_reply}"
    );
    let drafts_md = tool_text(&drafts_reply);
    let drafts_line = drafts_md.lines().next().unwrap_or("");
    assert_eq!(
        drafts_line,
        "== diffspan_drafts: 3 drafts, 2 blocked from removal =="
    );
    assert!(
        drafts_md.contains("draft1.md:3") && drafts_md.contains("draft3.md:3"),
        "draft markdown must carry rel_path:line locations: {drafts_md}"
    );
    assert!(
        drafts_md.contains("blocked (unique_content_loss=true"),
        "draft markdown must carry blocked removal reasons: {drafts_md}"
    );
    let drafts_sc = structured(&drafts_reply);
    assert_eq!(drafts_sc["draft_count"], json!(3));
    assert_eq!(drafts_sc["blocked_from_removal"], json!(2));
    assert_eq!(drafts_sc["format"], json!("markdown"));
    assert_eq!(drafts_sc["unique_units_count"], json!(2));
    assert!(
        drafts_sc.get("unique_units").is_none(),
        "default markdown drafts must omit unique_units: {drafts_sc}"
    );
    assert!(
        drafts_sc.get("group_report").is_none(),
        "default markdown drafts must omit group_report: {drafts_sc}"
    );
    assert!(
        serde_json::to_string(drafts_sc).unwrap().len() < 1024,
        "markdown structuredContent must stay compact: {drafts_sc}"
    );
    assert_eq!(drafts_sc["pre_pack_candidates"], json!(3));

    let drafts_json_reply = call_tool(
        &mut server,
        7,
        "diffspan_drafts",
        json!({"paths": ["draft1.md", "draft2.md", "draft3.md"], "format": "json"}),
    );
    let drafts_json: Value =
        serde_json::from_str(&tool_text(&drafts_json_reply)).expect("json output parses");
    assert_eq!(
        drafts_json["unique_units"].as_array().map(Vec::len),
        Some(2)
    );
    assert_eq!(
        structured(&drafts_json_reply)["unique_units"]
            .as_array()
            .map(Vec::len),
        Some(2)
    );
    assert!(drafts_json["group_report"]["drafts"].is_array());
    assert!(drafts_json["removal_report"]["assessments"].is_array());
}

#[test]
fn investigate_sampling_cap_reports_exact_honest_metrics() {
    let temp = TempDir::new("cap");
    let duplicate_body = "needle duplicate body\n";
    let mut expected_pre_bytes = 0usize;
    let mut expected_dedup = 0usize;
    for index in 0..270 {
        let name = format!("f{index:03}.txt");
        let content = if index < 10 {
            duplicate_body.to_string()
        } else {
            format!("needle unique file {index:03}\n")
        };
        if index < MAX_SAMPLE_FILES {
            expected_pre_bytes += content.len();
            if (1..10).contains(&index) {
                expected_dedup += content.len();
            }
        }
        write_file(temp.path(), &name, content.as_bytes());
    }

    let mut server = StdioToolServer::new_high_leverage(
        temp.path().to_path_buf(),
        4 * 1024 * 1024,
        vec![],
        None,
    )
    .expect("server");
    initialize(&mut server);
    let reply = call_tool(
        &mut server,
        2,
        "diffspan_investigate",
        json!({"change_or_query": "needle", "budget_bytes": 1_000_000}),
    );
    assert!(reply.get("error").is_none(), "investigate reply: {reply}");
    let sc = structured(&reply);
    assert_eq!(sc["scanned_files"], json!(256));
    assert_eq!(sc["skipped_files"], json!(14));
    assert_eq!(sc["coverage_partial"], json!(true));
    assert_eq!(sc["pre_pack_candidates"], json!(256));
    assert_eq!(sc["pre_pack_total_bytes"], json!(expected_pre_bytes));
    assert_eq!(sc["dedup_saved_bytes"], json!(expected_dedup));
    assert_eq!(
        sc["metrics"]["pre_pack_total_bytes"],
        json!(expected_pre_bytes)
    );
    let text = tool_text(&reply);
    assert!(
        text.contains("coverage partial"),
        "warning line expected: {text}"
    );
}

#[test]
fn cross_process_revocation_halts_continue_and_telemetry_is_body_free() {
    let temp = TempDir::new("revoke");
    let root = temp.path().join("root");
    let state_dir = temp.path().join("state");
    fs::create_dir_all(&root).expect("create root");
    let secret_body = "FILE_BODY_SECRET_VALUE_98765";
    let query_token = "QUERY_SECRET_TOKEN_ABC";
    write_file(
        &root,
        "a.txt",
        format!("line one {secret_body} {query_token}\n"),
    );
    write_file(
        &root,
        "b.txt",
        format!("line two {query_token} secondary evidence\n"),
    );

    let mut server = StdioToolServer::with_bridge(
        root.clone(),
        1_048_576,
        vec![],
        ToolProfile::FullCompatible14,
        Some(state_dir.clone()),
    )
    .expect("server");
    initialize(&mut server);
    let pack_reply = call_tool(
        &mut server,
        2,
        "context_pack",
        json!({
            "query": query_token,
            "seed_paths": ["a.txt"],
            "candidate_roots": ["."],
            "max_bytes": 4096,
            "budget_fragments": 1,
            "session_id": "sess-revoke"
        }),
    );
    assert!(
        pack_reply.get("error").is_none(),
        "context_pack: {pack_reply}"
    );
    let cursor = structured(&pack_reply)["continuation"]["token"]
        .as_str()
        .expect("continuation cursor token")
        .to_string();
    assert!(!cursor.is_empty());

    // Simulate a separate desktop process writing the emergency-stop state.
    let revoke_state = set_revoked(&state_dir, true, "emergency").expect("set revoked");
    assert_eq!(revoke_state.generation, 1);
    assert_eq!(
        read_bridge_revoke_status(&state_dir),
        BridgeRevokeStatus::WaitingConfirmation(1)
    );

    let cont_reply = call_tool(
        &mut server,
        3,
        "context_pack_continue",
        json!({"cursor": cursor, "session_id": "sess-revoke"}),
    );
    assert_eq!(cont_reply["error"]["code"], json!(-32603));
    assert_eq!(
        cont_reply["error"]["message"],
        json!("Scope revoked by desktop emergency stop")
    );
    assert_eq!(
        cont_reply["error"]["data"]["abort_reason"],
        json!("scope_revoked")
    );
    let after_state = read_revoke_state(&state_dir).expect("revocation state");
    assert_eq!(
        read_bridge_revoke_status(&state_dir),
        BridgeRevokeStatus::RevokedConfirmed(after_state.generation)
    );

    // next_page also halts immediately on the same cross-process revocation.
    let next_reply = call_tool(&mut server, 4, "next_page", json!({"job_id": "job-any"}));
    assert_eq!(next_reply["error"]["code"], json!(-32603));
    assert_eq!(
        next_reply["error"]["data"]["abort_reason"],
        json!("scope_revoked")
    );

    let events = read_telemetry_events(&state_dir).expect("read telemetry events");
    assert!(events.len() >= 3, "expected events for calls: {events:?}");
    let revoked_event = events
        .iter()
        .rev()
        .find(|event| event.tool_name == "context_pack_continue")
        .expect("context_pack_continue event");
    assert!(!revoked_event.ok);
    assert_eq!(revoked_event.redaction_mode, "structured_columns_only");
    assert!(revoked_event.full_response_bytes > 0);
    let serialized = serde_json::to_string(&events).expect("serialize events");
    for forbidden in [secret_body, query_token, cursor.as_str(), "a.txt", "b.txt"] {
        assert!(
            !serialized.contains(forbidden),
            "telemetry must not contain `{forbidden}`: {serialized}"
        );
    }
}

#[test]
fn client_discovery_config_preview_skill_and_opt_in_hooks() {
    let temp = TempDir::new("clients");
    let home = temp.path().join("home");
    let root = temp.path().join("root");
    let state = temp.path().join("state");
    let exe = temp.path().join("bin").join("diffspan");
    fs::create_dir_all(&home).expect("home");
    fs::create_dir_all(&root).expect("root");

    let original_claude = json!({
        "theme": "dark",
        "mcpServers": {"other": {"command": "other-exe"}}
    });
    let claude_path = write_file(
        &home,
        ".claude.json",
        serde_json::to_string_pretty(&original_claude).expect("json"),
    );
    write_file(&home, ".codex/config.toml", "[profile]\nname = \"dev\"\n");
    let cursor_path = write_file(
        &home,
        ".cursor/mcp.json",
        "{\n  \"mcpServers\": {\n    \"cursor-other\": {\n      \"command\": \"cursor-exe\"\n    }\n  }\n}\n",
    );

    let clients = discover_clients_in_home(&home);
    assert_eq!(clients.len(), 3);
    assert_eq!(
        clients.iter().map(|client| client.kind).collect::<Vec<_>>(),
        vec![
            AgentClientKind::ClaudeCode,
            AgentClientKind::Codex,
            AgentClientKind::Cursor
        ]
    );
    for client in &clients {
        assert!(client.exists_on_disk);
        assert!(!client.installed);
    }

    // Preview must not touch disk.
    let claude = clients[0].clone();
    let before_bytes = fs::read(&claude.config_path).expect("read claude");
    let preview = preview_mcp_config_diff(&claude, &exe, &root, &state).expect("preview claude");
    assert_eq!(preview.target_path, claude_path);
    assert!(!preview.unified_diff.is_empty());
    assert!(preview.after_text.contains("\"diffspan\""));
    assert_eq!(
        fs::read(&claude.config_path).expect("read claude"),
        before_bytes
    );

    // Apply preserves other entries and rollback restores the exact original.
    apply_mcp_config(&claude, &exe, &root, &state).expect("apply claude");
    let applied: Value =
        serde_json::from_str(&fs::read_to_string(&claude.config_path).expect("read"))
            .expect("parse applied");
    assert_eq!(applied["theme"], json!("dark"));
    assert_eq!(
        applied["mcpServers"]["other"]["command"],
        json!("other-exe")
    );
    let args = applied["mcpServers"]["diffspan"]["args"]
        .as_array()
        .expect("diffspan args");
    assert_eq!(args[0], json!("mcp"));
    assert!(args.iter().any(|arg| arg == &json!("--root")));
    assert!(args.iter().any(|arg| arg == &json!("--state-dir")));
    assert!(discover_clients_in_home(&home)[0].installed);
    let restored = rollback_mcp_config(&claude).expect("rollback");
    assert!(restored);
    assert_eq!(
        fs::read_to_string(&claude.config_path).expect("read restored"),
        serde_json::to_string_pretty(&original_claude).expect("json")
    );

    // Apply then remove cleans only the diffspan entry.
    apply_mcp_config(&claude, &exe, &root, &state).expect("apply again");
    let removal = remove_mcp_config(&claude).expect("remove claude");
    assert!(!removal.unified_diff.is_empty());
    let after_remove: Value =
        serde_json::from_str(&fs::read_to_string(&claude.config_path).expect("read"))
            .expect("parse removed");
    assert!(after_remove["mcpServers"].get("diffspan").is_none());
    assert_eq!(
        after_remove["mcpServers"]["other"]["command"],
        json!("other-exe")
    );

    // Codex TOML apply/remove preserves unrelated sections.
    let codex = clients[1].clone();
    let codex_preview =
        preview_mcp_config_diff(&codex, &exe, &root, &state).expect("preview codex");
    assert!(codex_preview.after_text.contains("[mcp_servers.diffspan]"));
    assert!(codex_preview.after_text.contains("[profile]"));
    apply_mcp_config(&codex, &exe, &root, &state).expect("apply codex");
    let codex_text = fs::read_to_string(&codex.config_path).expect("read codex");
    assert!(codex_text.contains("[mcp_servers.diffspan]"));
    assert!(codex_text.contains("name = \"dev\""));
    assert!(discover_clients_in_home(&home)[1].installed);
    remove_mcp_config(&codex).expect("remove codex");
    let codex_removed = fs::read_to_string(&codex.config_path).expect("read codex removed");
    assert!(!codex_removed.contains("[mcp_servers.diffspan]"));
    assert!(codex_removed.contains("[profile]"));
    assert!(codex_removed.contains("name = \"dev\""));

    // Cursor JSON apply/remove.
    let cursor = clients[2].clone();
    apply_mcp_config(&cursor, &exe, &root, &state).expect("apply cursor");
    let cursor_applied: Value =
        serde_json::from_str(&fs::read_to_string(&cursor_path).expect("read cursor applied"))
            .expect("parse cursor");
    assert!(cursor_applied["mcpServers"].get("diffspan").is_some());
    assert_eq!(
        cursor_applied["mcpServers"]["cursor-other"]["command"],
        json!("cursor-exe")
    );
    remove_mcp_config(&cursor).expect("remove cursor");
    let cursor_removed: Value =
        serde_json::from_str(&fs::read_to_string(&cursor_path).expect("read cursor removed"))
            .expect("parse cursor removed");
    assert!(cursor_removed["mcpServers"].get("diffspan").is_none());
    assert!(cursor_removed["mcpServers"].get("cursor-other").is_some());

    // Trigger skill: concise ~20 lines and installable/removable.
    let skill_md = build_trigger_skill_markdown();
    let line_count = skill_md.lines().count();
    assert!(
        (15..=22).contains(&line_count),
        "trigger skill must stay ~20 lines, got {line_count}"
    );
    for tool in HIGH_LEVERAGE_TOOL_NAMES {
        assert!(skill_md.contains(tool), "skill must mention {tool}");
    }
    for required in [
        "diffspan_canvas_render",
        "diffspan_canvas_read_annotations",
        "session_id",
        "project-bound",
    ] {
        assert!(skill_md.contains(required), "skill must mention {required}");
    }
    assert!(skill_md.contains("huge files or binaries"));
    let skill_dir = temp.path().join("skills").join("diffspan");
    let skill_path = install_trigger_skill(&skill_dir).expect("install skill");
    assert_eq!(skill_path, skill_dir.join("SKILL.md"));
    assert_eq!(
        fs::read_to_string(&skill_path).expect("read skill"),
        skill_md
    );
    remove_trigger_skill(&skill_dir).expect("remove skill");
    assert!(!skill_path.exists());

    // Opt-in hooks: preview does not write; apply adds; remove restores.
    let hooks_path = default_claude_hooks_path(&home);
    let hooks_preview = preview_client_hooks_diff(&hooks_path).expect("preview hooks");
    assert!(!hooks_path.exists(), "preview must not create file");
    assert!(!hooks_preview.unified_diff.is_empty());
    assert!(hooks_preview.after_text.contains("diffspan_investigate"));
    assert!(hooks_preview.after_text.contains("PostToolUse"));
    apply_opt_in_hooks(&hooks_path).expect("apply hooks");
    let hooks_value: Value =
        serde_json::from_str(&fs::read_to_string(&hooks_path).expect("read hooks"))
            .expect("parse hooks");
    assert!(hooks_value["hooks"]["PreToolUse"].is_array());
    assert!(hooks_value["hooks"]["PostToolUse"].is_array());
    remove_opt_in_hooks(&hooks_path).expect("remove hooks");
    let hooks_removed: Value =
        serde_json::from_str(&fs::read_to_string(&hooks_path).expect("read hooks removed"))
            .expect("parse hooks removed");
    assert!(hooks_removed.get("hooks").is_none());

    // Hooks on an existing settings file preserve unrelated settings.
    let settings_path = temp.path().join("settings.json");
    let original_settings = json!({"permissions": {"allow": ["Read"]}});
    write_file(
        temp.path(),
        "settings.json",
        serde_json::to_string_pretty(&original_settings).expect("json"),
    );
    apply_opt_in_hooks(&settings_path).expect("apply settings hooks");
    let with_hooks = fs::read_to_string(&settings_path).expect("read settings");
    assert!(with_hooks.contains("diffspan_investigate"));
    assert!(with_hooks.contains("\"permissions\""));
    remove_opt_in_hooks(&settings_path).expect("remove settings hooks");
    let after_hooks: Value =
        serde_json::from_str(&fs::read_to_string(&settings_path).expect("read"))
            .expect("parse settings");
    assert_eq!(after_hooks, original_settings);
    assert!(!fs::read_to_string(&settings_path)
        .expect("read")
        .contains("[diffspan]"));
}

#[test]
fn diffspan_diff_redacts_sensitive_csv_columns_and_adds_error_hints() {
    let temp = TempDir::new("csv");
    write_file(
        temp.path(),
        "left.csv",
        b"id,secret-token,name\n1,abc123,alice\n2,def456,bob\n",
    );
    write_file(
        temp.path(),
        "right.csv",
        b"id,secret-token,name\n1,xyz789,alice\n2,def456,bob\n",
    );
    let mut server = StdioToolServer::new_high_leverage(
        temp.path().to_path_buf(),
        1_048_576,
        vec!["secret-token".to_string()],
        None,
    )
    .expect("server");
    initialize(&mut server);

    let reply = call_tool(
        &mut server,
        2,
        "diffspan_diff",
        json!({"left": "left.csv", "right": "right.csv", "key": "id"}),
    );
    assert!(reply.get("error").is_none(), "csv diff reply: {reply}");
    let markdown_serialized = reply.to_string();
    assert!(
        !markdown_serialized.contains("abc123") && !markdown_serialized.contains("xyz789"),
        "sensitive CSV values must be redacted from markdown replies: {markdown_serialized}"
    );
    let markdown = tool_text(&reply);
    assert!(
        markdown.contains("[REDACTED]"),
        "markdown must mark redacted values: {markdown}"
    );
    assert!(
        markdown.contains("row=1"),
        "markdown must preserve the non-sensitive CSV row key: {markdown}"
    );
    let markdown_sc = structured(&reply);
    assert_eq!(markdown_sc["format"], json!("markdown"));
    assert!(
        markdown_sc.get("outcome").is_none(),
        "default markdown structuredContent must omit outcome: {markdown_sc}"
    );
    assert!(
        serde_json::to_string(markdown_sc).unwrap().len() < 1024,
        "markdown structuredContent must stay compact: {markdown_sc}"
    );

    let json_reply = call_tool(
        &mut server,
        21,
        "diffspan_diff",
        json!({
            "left": "left.csv",
            "right": "right.csv",
            "key": "id",
            "format": "json"
        }),
    );
    assert!(
        json_reply.get("error").is_none(),
        "csv json diff reply: {json_reply}"
    );
    let serialized = json_reply.to_string();
    assert!(
        !serialized.contains("abc123") && !serialized.contains("xyz789"),
        "sensitive CSV values must be redacted: {serialized}"
    );
    let sc = structured(&json_reply);
    let changes = sc["outcome"]["result"]["changes"]
        .as_array()
        .expect("csv changes");
    assert!(!changes.is_empty(), "fixture must produce CSV changes");
    for change in changes {
        if change["column"].as_str() == Some("secret-token") {
            assert_eq!(change["left_value"], json!("[REDACTED]"));
            assert_eq!(change["right_value"], json!("[REDACTED]"));
        }
    }

    let missing = call_tool(
        &mut server,
        3,
        "diffspan_diff",
        json!({"left": "missing.txt", "right": "right.csv"}),
    );
    assert!(
        missing.get("error").is_some(),
        "missing file must error: {missing}"
    );
    assert_eq!(
        missing["error"]["code"],
        json!(-32602),
        "missing file must be reported as invalid params: {missing}"
    );
    let message = missing["error"]["message"].as_str().unwrap_or("");
    assert!(
        message.contains("Hint:"),
        "error must be actionable with a fix hint: {missing}"
    );
}

#[test]
fn secret_files_blocked_and_json_secrets_redacted_across_mcp_tools() {
    let temp = TempDir::new("secrets");
    let dir = temp.path();

    write_file(
        dir,
        ".env",
        "API_KEY=env_file_secret_111\nTOKEN=local_env_secret_222\n",
    );
    write_file(dir, ".env.local", "SECRET=local_env_secret_333\n");
    write_file(
        dir,
        "cert.pem",
        "-----BEGIN CERTIFICATE-----\npem_secret_444\n",
    );
    write_file(dir, "priv.key", "key_secret_555\n");
    write_file(dir, "id_rsa", "rsa_secret_666\n");
    write_file(dir, "dir_left/.env", "API_KEY=dir_env_secret_777\n");
    write_file(dir, "dir_right/.env", "API_KEY=dir_env_secret_888\n");
    write_file(
        dir,
        "config.json",
        r#"{"api_key": "sk_live_secret999", "password": "pw_secret_888", "label": "ok"}"#,
    );
    write_file(
        dir,
        "dir_left/config.json",
        r#"{"api_key": "sk_live_secret999", "password": "pw_secret_888", "label": "ok"}"#,
    );
    write_file(
        dir,
        "config_right.json",
        r#"{"api_key": "sk_live_secret999", "password": "pw_secret_888", "label": "still-ok"}"#,
    );
    write_file(
        dir,
        "dir_right/config.json",
        r#"{"api_key": "sk_live_secret999", "password": "pw_secret_888", "label": "still-ok"}"#,
    );

    let assert_no_secret = |reply: &Value, label: &str| {
        let s = reply.to_string();
        for secret in [
            "sk_live_secret999",
            "pw_secret_888",
            "env_file_secret_111",
            "local_env_secret_222",
            "local_env_secret_333",
            "pem_secret_444",
            "key_secret_555",
            "rsa_secret_666",
            "dir_env_secret_777",
            "dir_env_secret_888",
        ] {
            assert!(
                !s.contains(secret),
                "{label}: response leaked secret {secret}: {s}"
            );
        }
    };

    let mut server = StdioToolServer::with_bridge(
        dir.to_path_buf(),
        256 * 1024,
        vec![],
        ToolProfile::FullCompatible14,
        None,
    )
    .expect("server");

    let reply = call_tool(
        &mut server,
        1,
        "context_pack",
        json!({
            "query": "label",
            "seed_paths": ["config.json"],
            "candidate_roots": ["."],
            "max_bytes": 16384,
            "budget_fragments": 8
        }),
    );
    assert!(reply.get("error").is_none(), "context_pack: {reply}");
    assert_no_secret(&reply, "context_pack");

    let reply = call_tool(
        &mut server,
        2,
        "search_candidates",
        json!({"query": "label", "top_k": 5}),
    );
    assert!(reply.get("error").is_none(), "search_candidates: {reply}");
    assert_no_secret(&reply, "search_candidates");

    let reply = call_tool(
        &mut server,
        3,
        "impact_trace",
        json!({"changed_path": "config.json", "max_hops": 2}),
    );
    assert!(reply.get("error").is_none(), "impact_trace: {reply}");
    assert_no_secret(&reply, "impact_trace");

    let reply = call_tool(
        &mut server,
        4,
        "diffspan_investigate",
        json!({"change_or_query": "label", "budget_bytes": 32768}),
    );
    assert!(
        reply.get("error").is_none(),
        "diffspan_investigate: {reply}"
    );
    assert_no_secret(&reply, "diffspan_investigate");
    let investigate_text = tool_text(&reply);
    assert!(
        investigate_text.contains("config.json:"),
        "default markdown investigate must carry path:line hits: {investigate_text}"
    );
    assert!(
        structured(&reply).get("hits").is_none(),
        "default markdown investigate must omit hits from structuredContent: {reply}"
    );
    assert!(
        serde_json::to_string(structured(&reply)).unwrap().len() < 1024,
        "markdown structuredContent must stay compact: {reply}"
    );

    let json_reply = call_tool(
        &mut server,
        41,
        "diffspan_investigate",
        json!({
            "change_or_query": "label",
            "budget_bytes": 32768,
            "format": "json"
        }),
    );
    assert!(
        json_reply.get("error").is_none(),
        "diffspan_investigate json: {json_reply}"
    );
    assert_no_secret(&json_reply, "diffspan_investigate json");
    assert!(
        !structured(&json_reply)["hits"]
            .as_array()
            .unwrap()
            .is_empty(),
        "json investigate should return hits: {json_reply}"
    );

    let reply = call_tool(
        &mut server,
        5,
        "diffspan_drafts",
        json!({
            "paths": [
                "config.json",
                "config_right.json",
                ".env",
                ".env.local",
                "cert.pem",
                "priv.key",
                "id_rsa"
            ],
            "format": "json"
        }),
    );
    assert!(reply.get("error").is_none(), "diffspan_drafts: {reply}");
    assert_no_secret(&reply, "diffspan_drafts");
    assert_eq!(structured(&reply)["coverage_partial"], json!(true));
    assert!(
        structured(&reply)["skipped_files"].as_u64().unwrap_or(0) >= 5,
        "expected at least 5 skipped secret files: {reply}"
    );

    let reply = call_tool(
        &mut server,
        6,
        "diffspan_diff",
        json!({"left": "config.json", "right": "config_right.json", "mode": "exact"}),
    );
    assert!(reply.get("error").is_none(), "diffspan_diff exact: {reply}");
    assert_no_secret(&reply, "diffspan_diff exact");
    assert!(!reply.to_string().contains(".env"));

    let reply = call_tool(
        &mut server,
        7,
        "diffspan_diff",
        json!({"left": "config.json", "right": "config_right.json", "mode": "semantic"}),
    );
    assert!(
        reply.get("error").is_none(),
        "diffspan_diff semantic: {reply}"
    );
    assert_no_secret(&reply, "diffspan_diff semantic");
    assert!(!reply.to_string().contains(".env"));

    #[cfg(feature = "directory")]
    {
        let reply = call_tool(
            &mut server,
            8,
            "diffspan_diff",
            json!({"left": "dir_left", "right": "dir_right"}),
        );
        assert!(reply.get("error").is_none(), "diffspan_diff dir: {reply}");
        assert_no_secret(&reply, "diffspan_diff dir");
        assert!(!reply.to_string().contains(".env"));
    }
    #[cfg(not(feature = "directory"))]
    {
        let reply = call_tool(
            &mut server,
            8,
            "diffspan_diff",
            json!({"left": "dir_left", "right": "dir_right"}),
        );
        assert_no_secret(&reply, "diffspan_diff dir disabled");
        assert!(!reply.to_string().contains(".env"));
        let serialized = reply.to_string();
        let lowered = serialized.to_ascii_lowercase();
        assert!(
            reply.get("error").is_some()
                || lowered.contains("unsupported_format")
                || lowered.contains("failed"),
            "directory diff must fail explicitly without the directory feature: {reply}"
        );
        assert!(
            lowered.contains("directory") || lowered.contains("unsupported_format"),
            "directory diff error must mention directory support: {reply}"
        );
    }

    for (id, (left, right)) in [
        (9, (".env", "config.json")),
        (10, ("config.json", "cert.pem")),
        (11, ("priv.key", "config.json")),
    ] {
        let reply = call_tool(
            &mut server,
            id,
            "diffspan_diff",
            json!({"left": left, "right": right}),
        );
        assert_eq!(reply["error"]["code"], json!(-32603));
        assert_no_secret(&reply, "blocked diffspan_diff");
        assert!(
            reply["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("sensitive secret files"),
            "expected sensitive file error: {reply}"
        );
    }

    let reply = call_tool(
        &mut server,
        12,
        "context_pack",
        json!({"query": "label", "seed_paths": [".env"]}),
    );
    assert_eq!(reply["error"]["code"], json!(-32603));
    assert_no_secret(&reply, "blocked context_pack");

    let reply = call_tool(
        &mut server,
        13,
        "search_candidates",
        json!({"query": "label", "candidate_roots": [".env"]}),
    );
    assert_eq!(reply["error"]["code"], json!(-32603));
    assert_no_secret(&reply, "blocked search_candidates");

    let reply = call_tool(
        &mut server,
        14,
        "impact_trace",
        json!({"changed_path": ".env"}),
    );
    assert_eq!(reply["error"]["code"], json!(-32603));
    assert_no_secret(&reply, "blocked impact_trace");
}

#[test]
fn high_leverage_5_profile_lists_exact_five_tools_and_supports_multi_root() {
    let temp = TempDir::new("hl5_multi");
    let root_a = temp.path().join("project_a");
    let root_b = temp.path().join("project_b");
    let outside = temp.path().join("outside");
    let state_dir = temp.path().join("state");
    fs::create_dir_all(&root_a).expect("root_a");
    fs::create_dir_all(&root_b).expect("root_b");
    fs::create_dir_all(&outside).expect("outside");
    fs::create_dir_all(&state_dir).expect("state_dir");

    let file_a = write_file(&root_a, "a.txt", b"alpha\nbeta\n");
    let file_b = write_file(&root_b, "b.txt", b"alpha\ngamma\n");
    let file_out = write_file(&outside, "secret.txt", b"nope\n");
    write_file(&root_b, ".aws/credentials", b"AKIAFAKEKEY123456789\n");

    let mut server = StdioToolServer::with_bridge_roots(
        vec![root_a.clone(), root_b.clone(), root_a.clone()],
        1_048_576,
        vec![],
        ToolProfile::HighLeverage5,
        Some(state_dir),
    )
    .expect("create multi-root 3+2 server");
    assert_eq!(server.canon_allowed_roots().len(), 2);

    let init = initialize(&mut server);
    assert_eq!(init["result"]["toolProfile"], json!("high-leverage-5"));
    assert_eq!(
        init["result"]["allowedRoots"].as_array().map(Vec::len),
        Some(2)
    );

    let list = send(&mut server, 2, "tools/list", json!({}));
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|tool| tool["name"].as_str().expect("tool name"))
        .collect();
    assert_eq!(names, HIGH_LEVERAGE_5_TOOL_NAMES);

    // Cross-root comparison works when both files sit inside authorized roots.
    let diff_ok = call_tool(
        &mut server,
        3,
        "diffspan_diff",
        json!({
            "left": file_a.display().to_string(),
            "right": file_b.display().to_string(),
        }),
    );
    assert!(diff_ok.get("error").is_none(), "multi-root diff: {diff_ok}");

    // Outside-all-roots path is rejected with -32603.
    let diff_out = call_tool(
        &mut server,
        4,
        "diffspan_diff",
        json!({
            "left": file_a.display().to_string(),
            "right": file_out.display().to_string(),
        }),
    );
    assert_eq!(diff_out["error"]["code"], json!(-32603));

    // Sensitive path inside secondary root is still rejected with -32603.
    let aws_creds = root_b.join(".aws").join("credentials");
    let diff_sens = call_tool(
        &mut server,
        5,
        "diffspan_diff",
        json!({
            "left": file_a.display().to_string(),
            "right": aws_creds.display().to_string(),
        }),
    );
    assert_eq!(diff_sens["error"]["code"], json!(-32603));
}
