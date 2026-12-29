//! Offline replay integration tests for `diffspan_investigate` match-centered
//! excerpts and `diffspan_drafts` directory expansion, missing-extension
//! candidates, fail-closed path security, and compact structuredContent.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use diff_mcp::stdio_tools::{StdioToolServer, HIGH_LEVERAGE_TOOL_NAMES, MCP_PROTOCOL_VERSION};
use serde_json::{json, Value};

static UNIQUE: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = UNIQUE.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "diff_mcp_gpt_replay_p0_sd_{tag}_{}_{seq}",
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

fn send_raw(server: &mut StdioToolServer, id: i64, method: &str, params: Value) -> String {
    let line = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    })
    .to_string();
    server
        .handle_line(&line)
        .unwrap_or_else(|| panic!("request `{method}` must produce a reply"))
}

fn send(server: &mut StdioToolServer, id: i64, method: &str, params: Value) -> Value {
    let reply = send_raw(server, id, method, params);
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
            "clientInfo": {"name": "gpt-replay-p0-search-drafts-tests", "version": "0.1.0"},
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
fn replay_3_investigate_long_line_match_centered_around_offset_200() {
    let temp = TempDir::new("investigate");
    let log_line = format!(
        "{}critical_timeout_token_alpha{}",
        "prefix_padding_".repeat(14),
        "_suffix_padding".repeat(6)
    );
    assert!(log_line.len() > 260);
    write_file(temp.path(), "logs/app.log", log_line.as_bytes());
    let cjk_line = format!("{}中文关键目标{}", "甲".repeat(190), "乙".repeat(80));
    assert!(cjk_line.chars().count() > 260);
    write_file(temp.path(), "docs/cjk.txt", cjk_line.as_bytes());
    let mut server =
        StdioToolServer::new_high_leverage(temp.path().to_path_buf(), 1_048_576, vec![], None)
            .expect("server");
    initialize(&mut server);

    for (index, (keyword, rel)) in [
        ("critical_timeout_token_alpha", "logs/app.log"),
        ("中文关键目标", "docs/cjk.txt"),
    ]
    .into_iter()
    .enumerate()
    {
        let id = 2 + index as i64 * 2;
        let markdown_reply = call_tool(
            &mut server,
            id,
            "diffspan_investigate",
            json!({"change_or_query": keyword}),
        );
        assert!(markdown_reply.get("error").is_none(), "{markdown_reply}");
        let markdown = tool_text(&markdown_reply);
        assert!(markdown.contains(&format!("{rel}:1:")), "{markdown}");
        assert!(markdown.contains(keyword), "{markdown}");
        assert!(markdown.contains("..."), "{markdown}");

        let json_reply = call_tool(
            &mut server,
            id + 1,
            "diffspan_investigate",
            json!({"change_or_query": keyword, "format": "json"}),
        );
        assert!(json_reply.get("error").is_none(), "{json_reply}");
        let payload: Value =
            serde_json::from_str(&tool_text(&json_reply)).expect("json investigate");
        assert_eq!(payload["hits"][0]["rel_path"], json!(rel));
        let excerpt = payload["hits"][0]["excerpt"].as_str().expect("excerpt");
        assert!(excerpt.contains(keyword), "{excerpt}");
        assert!(excerpt.contains("..."), "{excerpt}");
    }
}

#[test]
fn replay_4_drafts_dir_expansion_missing_ext_candidates_and_no_structured_bloat() {
    let temp = TempDir::new("replay4");
    let root = temp.path();
    let mut server =
        StdioToolServer::new_high_leverage(root.to_path_buf(), 1_048_576, vec![], None)
            .expect("server");
    initialize(&mut server);

    let list = send(&mut server, 2, "tools/list", json!({}));
    let tools = list["result"]["tools"].as_array().expect("tools");
    assert_eq!(tools.len(), HIGH_LEVERAGE_TOOL_NAMES.len(), "{list}");
    for tool in tools {
        let name = tool["name"].as_str().expect("tool name");
        let description = tool["description"].as_str().unwrap_or("");
        assert!(
            !description.trim().is_empty(),
            "tool `{name}` needs description"
        );
        for (key, expected) in [
            ("readOnlyHint", true),
            ("destructiveHint", false),
            ("idempotentHint", true),
            ("openWorldHint", false),
        ] {
            assert_eq!(tool["annotations"][key], json!(expected), "`{name}`.{key}");
        }
        let properties = tool["inputSchema"]["properties"]
            .as_object()
            .unwrap_or_else(|| panic!("tool `{name}` needs properties"));
        assert!(!properties.is_empty(), "tool `{name}` has no properties");
        for (property, schema) in properties {
            let described = !schema["description"]
                .as_str()
                .unwrap_or("")
                .trim()
                .is_empty();
            assert!(described, "tool `{name}` `{property}` needs description");
        }
    }

    // 4a: drafts directory expansion with a skipped sensitive file.
    write_file(
        root,
        "supply/01_base.md",
        b"alpha\nunique head paragraph\ncommon middle\n",
    );
    write_file(
        root,
        "supply/02_mid.md",
        b"alpha\ncommon middle\nunique middle paragraph\n",
    );
    write_file(
        root,
        "supply/03_tail.md",
        b"alpha\ncommon middle\nunique tail paragraph\n",
    );
    write_file(root, "supply/.env", b"SECRET_TOKEN=top_secret_999");
    let paragraphs = [
        "unique head paragraph",
        "unique middle paragraph",
        "unique tail paragraph",
    ];
    for (offset, format) in [None, Some("json")].into_iter().enumerate() {
        let args = match format {
            Some(format) => json!({"paths": ["supply"], "format": format}),
            None => json!({"paths": ["supply"]}),
        };
        let reply = call_tool(&mut server, 3 + offset as i64, "diffspan_drafts", args);
        assert!(reply.get("error").is_none(), "drafts {format:?}: {reply}");
        let text = tool_text(&reply);
        for paragraph in paragraphs {
            assert!(text.contains(paragraph), "missing `{paragraph}`: {text}");
        }
        let serialized = reply.to_string();
        for secret in [".env", "top_secret_999"] {
            assert!(
                !serialized.contains(secret),
                "leaked {secret}: {serialized}"
            );
        }
        let summary = structured(&reply);
        if format.is_none() {
            assert_eq!(summary["format"], json!("markdown"));
        }
        assert_eq!(summary["coverage_partial"], json!(true));
        assert_eq!(summary["metrics"]["coverage_partial"], json!(true));
        assert!(summary["skipped_files"].as_u64().unwrap_or(0) >= 1);
        assert!(summary["metrics"]["skipped_files"].as_u64().unwrap_or(0) >= 1);
    }

    // 4b: missing-extension candidates and fail-closed security errors.
    write_file(root, "sheets/before.xlsx", b"before");
    write_file(root, "sheets/after.xlsx", b"after");
    write_file(root, "docs/spec.csv", b"id,name\n1,a\n");
    write_file(root, "docs/spec.xlsx", b"spec");
    write_file(root, "docs/priv.key", b"private-key");
    write_file(root, ".env", b"API_KEY=root_secret");
    write_file(root, "secret/hidden.txt", b"hidden");
    let external = TempDir::new("external");
    let external_file = write_file(external.path(), "outside.xlsx", b"external");
    let external_raw = external_file.to_string_lossy().into_owned();

    let missing = call_tool(
        &mut server,
        5,
        "diffspan_diff",
        json!({"left": "sheets/before", "right": "sheets/after.xlsx"}),
    );
    assert_eq!(missing["error"]["code"], json!(-32602), "{missing}");
    let message = missing["error"]["message"].as_str().unwrap_or("");
    assert!(message.contains("sheets/before.xlsx"), "{message}");
    assert!(message.contains("Hint:"), "{message}");
    assert_eq!(
        missing["error"]["data"]["candidates"],
        json!(["sheets/before.xlsx"])
    );

    let ambiguous = call_tool(
        &mut server,
        6,
        "diffspan_diff",
        json!({"left": "docs/spec", "right": "sheets/after.xlsx"}),
    );
    assert_eq!(ambiguous["error"]["code"], json!(-32602), "{ambiguous}");
    assert_eq!(
        ambiguous["error"]["data"]["candidates"],
        json!(["docs/spec.csv", "docs/spec.xlsx"])
    );

    let draft_missing = call_tool(
        &mut server,
        7,
        "diffspan_drafts",
        json!({"paths": ["sheets/before"]}),
    );
    assert_eq!(
        draft_missing["error"]["code"],
        json!(-32602),
        "{draft_missing}"
    );
    assert_eq!(
        draft_missing["error"]["data"]["candidates"],
        json!(["sheets/before.xlsx"])
    );

    for (id, raw, expected_code) in [
        (8, "../outside.xlsx", -32603),
        (9, external_raw.as_str(), -32603),
        (10, "docs/priv", -32602),
        (11, "secret/hidden", -32603),
    ] {
        let reply = call_tool(
            &mut server,
            id,
            "diffspan_diff",
            json!({"left": raw, "right": "sheets/after.xlsx"}),
        );
        assert_eq!(
            reply["error"]["code"],
            json!(expected_code),
            "{raw}: {reply}"
        );
        let serialized = reply.to_string();
        assert!(!serialized.contains("priv.key"), "{raw}: {serialized}");
        if raw == "docs/priv" {
            assert_eq!(reply["error"]["data"]["candidates"], json!([]), "{reply}");
        } else {
            let candidates = reply["error"]["data"].get("candidates");
            assert!(candidates.is_none(), "raw={raw}: {reply}");
        }
    }

    // 4c: 180 differing long lines must keep markdown structuredContent tiny.
    let mut big_left = String::new();
    let mut big_right = String::new();
    for index in 0..180 {
        let anchor = format!("anchor-{index:03}-{}\n", "shared_padding_".repeat(4));
        big_left.push_str(&anchor);
        big_right.push_str(&anchor);
        big_left.push_str(&format!(
            "left-{index:03}-{}\n",
            "left_payload_".repeat(150)
        ));
        big_right.push_str(&format!(
            "right-{index:03}-{}\n",
            "right_payload_".repeat(150)
        ));
    }
    write_file(root, "big_left.txt", big_left.as_bytes());
    write_file(root, "big_right.txt", big_right.as_bytes());

    let markdown_args = json!({
        "left": "big_left.txt",
        "right": "big_right.txt",
        "mode": "semantic"
    });
    let direct_raw = send_raw(&mut server, 20, "diffspan_diff", markdown_args.clone());
    let tool_call_raw = send_raw(
        &mut server,
        21,
        "tools/call",
        json!({"name": "diffspan_diff", "arguments": markdown_args}),
    );
    let direct: Value = serde_json::from_str(&direct_raw).expect("direct reply JSON");
    let tool_call: Value = serde_json::from_str(&tool_call_raw).expect("tools/call reply JSON");
    for (label, raw, reply) in [
        ("direct", direct_raw.as_str(), &direct),
        ("tools/call", tool_call_raw.as_str(), &tool_call),
    ] {
        assert!(raw.len() < 3500, "{label} raw reply: {} bytes", raw.len());
        let summary = structured(reply);
        assert_eq!(summary["format"], json!("markdown"), "{label}: {summary}");
        assert!(summary.get("outcome").is_none(), "{label}: {summary}");
        let encoded = serde_json::to_string(summary).expect("encode summary");
        assert!(
            encoded.len() < 1024,
            "{label} summary: {} bytes",
            encoded.len()
        );
    }

    let json_reply = call_tool(
        &mut server,
        22,
        "diffspan_diff",
        json!({
            "left": "big_left.txt",
            "right": "big_right.txt",
            "mode": "semantic",
            "format": "json"
        }),
    );
    assert!(json_reply.get("error").is_none(), "{json_reply}");
    let json_text = tool_text(&json_reply);
    assert!(
        json_text.len() > 20_000,
        "json text: {} bytes",
        json_text.len()
    );
    assert!(
        json_text.len() > 40 * 1024,
        "raw JSON: {} bytes",
        json_text.len()
    );
    let parsed: Value = serde_json::from_str(&json_text).expect("json payload");
    let changes = parsed["outcome"]["result"]["changes"]
        .as_array()
        .unwrap_or_else(|| panic!("missing changes: {parsed}"));
    assert_eq!(changes.len(), 180);
    let structured_changes = structured(&json_reply)["outcome"]["result"]["changes"]
        .as_array()
        .map(Vec::len);
    assert_eq!(structured_changes, Some(180));
}

#[test]
fn r2_security_investigate_redacts_all_eleven_key_secret_variants() {
    let temp = TempDir::new("r2_investigate_secrets");
    let probes = [
        "audit_probe_r2 key=sk-live-SUPERSECRET123",
        "audit_probe_r2 KEY=MYSECRET456",
        "audit_probe_r2 db_key=DBSECRET789",
        "audit_probe_r2 stripe_key=sk_live_STRIPESECRET",
        "audit_probe_r2 api_key=APISECRET111",
        "audit_probe_r2 private_key=PRIVSECRET222",
        "audit_probe_r2 access_key=ACCSECRET333",
        "audit_probe_r2 signing_key=SIGNSECRET444",
        "audit_probe_r2 secret-key=SECKEYSECRET555",
        r#"audit_probe_r2 "key": "QUOTEDSECRET666""#,
        "audit_probe_r2 jwt_key=JWTSECRET777",
    ];
    assert_eq!(probes.len(), 11);
    write_file(temp.path(), "probes.txt", probes.join("\n").as_bytes());
    let secrets = [
        "sk-live-SUPERSECRET123",
        "MYSECRET456",
        "DBSECRET789",
        "sk_live_STRIPESECRET",
        "APISECRET111",
        "PRIVSECRET222",
        "ACCSECRET333",
        "SIGNSECRET444",
        "SECKEYSECRET555",
        "QUOTEDSECRET666",
        "JWTSECRET777",
    ];

    let mut server =
        StdioToolServer::new_high_leverage(temp.path().to_path_buf(), 1_048_576, vec![], None)
            .expect("server");
    initialize(&mut server);

    for (index, format) in [None, Some("json")].into_iter().enumerate() {
        let id = 2 + index as i64 * 2;
        let args = match format {
            Some(format) => json!({
                "change_or_query": "audit_probe_r2",
                "budget_bytes": 16384,
                "format": format
            }),
            None => json!({
                "change_or_query": "audit_probe_r2",
                "budget_bytes": 16384
            }),
        };
        let reply = call_tool(&mut server, id, "diffspan_investigate", args);
        assert!(
            reply.get("error").is_none(),
            "investigate {format:?}: {reply}"
        );

        let serialized = reply.to_string();
        for secret in secrets {
            assert!(
                !serialized.contains(secret),
                "format={format:?} leaked `{secret}`: {serialized}"
            );
        }

        let text = tool_text(&reply);
        assert!(
            text.contains("[REDACTED]"),
            "format={format:?} must mark redaction: {text}"
        );
        match format {
            None => {
                assert!(text.contains("probes.txt:"), "{text}");
                assert_eq!(
                    text.lines()
                        .filter(|line| line.contains("probes.txt:"))
                        .count(),
                    11,
                    "all eleven probe lines must be returned: {text}"
                );
                assert!(
                    structured(&reply).get("hits").is_none(),
                    "markdown structuredContent must omit hits: {reply}"
                );
            }
            Some(_) => {
                let payload: Value = serde_json::from_str(&text).expect("json investigate");
                assert_eq!(payload["hits"].as_array().map(Vec::len), Some(11), "{text}");
                let hits = structured(&reply)["hits"]
                    .as_array()
                    .unwrap_or_else(|| panic!("missing structured hits: {reply}"));
                assert_eq!(hits.len(), 11, "{reply}");
                for hit in hits {
                    assert_eq!(hit["rel_path"], json!("probes.txt"), "{hit}");
                    let excerpt = hit["excerpt"].as_str().expect("excerpt");
                    assert!(excerpt.contains("[REDACTED]"), "{excerpt}");
                }
            }
        }
    }
}

#[test]
fn r2_security_dsvault_and_secret_paths_blocked_across_drafts_diff_and_candidates() {
    let temp = TempDir::new("r2_secret_paths");
    let root = temp.path();
    write_file(root, "supply/vault.dsvault", b"DSVAULT_RAW_MARKER_999");
    write_file(
        root,
        "supply/notes_a.txt",
        b"Shared alpha paragraph.\n\nUnique note A.",
    );
    write_file(
        root,
        "supply/notes_b.txt",
        b"Shared alpha paragraph.\n\nUnique note B.",
    );
    write_file(root, "reference.txt", b"baseline");
    write_file(root, "secrets/prod.txt", b"SECRETS_DIR_MARKER_111");
    write_file(root, ".aws/credentials", b"AWS_CRED_MARKER_222");
    write_file(root, "store.kdbx", b"KDBX_MARKER_333");
    write_file(root, "cert.jks", b"JKS_MARKER_444");
    write_file(root, "app.keystore", b"KEYSTORE_MARKER_555");
    write_file(root, ".git-credentials", b"GITCRED_MARKER_666");

    let mut server =
        StdioToolServer::new_high_leverage(root.to_path_buf(), 1_048_576, vec![], None)
            .expect("server");
    initialize(&mut server);

    // 1. Directory drafts expansion skips the .dsvault file and reports it honestly.
    let drafts = call_tool(
        &mut server,
        2,
        "diffspan_drafts",
        json!({"paths": ["supply"], "format": "json"}),
    );
    assert!(drafts.get("error").is_none(), "drafts: {drafts}");
    let drafts_sc = structured(&drafts);
    assert!(
        drafts_sc["skipped_files"].as_u64().unwrap_or(0) >= 1,
        "skipped_files: {drafts}"
    );
    assert_eq!(drafts_sc["coverage_partial"], json!(true), "{drafts}");
    let drafts_serialized = drafts.to_string();
    for forbidden in ["DSVAULT_RAW_MARKER_999", "vault.dsvault"] {
        assert!(
            !drafts_serialized.contains(forbidden),
            "drafts leaked `{forbidden}`: {drafts_serialized}"
        );
    }

    // 2. Direct diffs against each newly blocked path fail closed.
    let blocked = [
        ("supply/vault.dsvault", "DSVAULT_RAW_MARKER_999"),
        ("secrets/prod.txt", "SECRETS_DIR_MARKER_111"),
        (".aws/credentials", "AWS_CRED_MARKER_222"),
        ("store.kdbx", "KDBX_MARKER_333"),
        ("cert.jks", "JKS_MARKER_444"),
        ("app.keystore", "KEYSTORE_MARKER_555"),
        (".git-credentials", "GITCRED_MARKER_666"),
    ];
    for (offset, (path, marker)) in blocked.into_iter().enumerate() {
        let reply = call_tool(
            &mut server,
            10 + offset as i64,
            "diffspan_diff",
            json!({"left": path, "right": "reference.txt"}),
        );
        assert_eq!(reply["error"]["code"], json!(-32603), "{path}: {reply}");
        assert_eq!(
            reply["error"]["data"]["abort_reason"],
            json!("sensitive_file_blocked"),
            "{path}: {reply}"
        );
        let serialized = reply.to_string();
        assert!(
            !serialized.contains(marker),
            "{path} leaked `{marker}`: {serialized}"
        );
    }

    // 3. Missing-extension lookup never surfaces a sensitive candidate.
    let missing = call_tool(
        &mut server,
        20,
        "diffspan_diff",
        json!({"left": "supply/vault", "right": "reference.txt"}),
    );
    assert_eq!(missing["error"]["code"], json!(-32602), "{missing}");
    assert_eq!(
        missing["error"]["data"]["candidates"],
        json!([]),
        "{missing}"
    );
    let missing_serialized = missing.to_string();
    for forbidden in ["vault.dsvault", "DSVAULT_RAW_MARKER_999"] {
        assert!(
            !missing_serialized.contains(forbidden),
            "missing-extension reply leaked `{forbidden}`: {missing_serialized}"
        );
    }
}

#[test]
fn r3_security_legacy_tools_and_diff_block_sensitive_files_and_dirs() {
    let temp = TempDir::new("r3_legacy_security");
    let root = temp.path();
    write_file(
        root,
        "secrets/creds.csv",
        b"id,secret\n1,CREDS_CSV_SECRET_777\n",
    );
    write_file(root, "secrets/prod.txt", b"SECRETS_PROD_MARKER_888");
    write_file(root, "secrets/id_rsa", b"RSA_MARKER_999");
    write_file(root, "clean.csv", b"id,secret\n1,public\n");
    write_file(root, "clean/notes.txt", b"clean notes");
    write_file(root, "supply/vault.dsvault", b"DSVAULT_LEGACY_MARKER_555");
    write_file(root, "reference.txt", b"baseline");
    write_file(root, "parent_left/ok.txt", b"left");
    write_file(root, "parent_left/secrets/prod.txt", b"NESTED_SECRET_111");
    write_file(root, "parent_left/.env", b"ENV_SECRET_222");
    write_file(root, "parent_right/ok.txt", b"right");

    let mut legacy =
        StdioToolServer::new(root.to_path_buf(), 1_048_576, vec![]).expect("legacy server");
    initialize(&mut legacy);

    let csv_reply = call_tool(
        &mut legacy,
        2,
        "compare_csv",
        json!({
            "left": "secrets/creds.csv",
            "right": "clean.csv",
            "key": "id",
            "column": "secret"
        }),
    );
    assert_eq!(csv_reply["error"]["code"], json!(-32603), "{csv_reply}");
    assert_eq!(
        csv_reply["error"]["data"]["abort_reason"],
        json!("sensitive_file_blocked"),
        "{csv_reply}"
    );
    let csv_serialized = csv_reply.to_string();
    assert!(
        !csv_serialized.contains("CREDS_CSV_SECRET_777"),
        "compare_csv leaked marker: {csv_serialized}"
    );

    let files_reply = call_tool(
        &mut legacy,
        3,
        "compare_files",
        json!({"left": "supply/vault.dsvault", "right": "reference.txt"}),
    );
    assert_eq!(files_reply["error"]["code"], json!(-32603), "{files_reply}");
    assert_eq!(
        files_reply["error"]["data"]["abort_reason"],
        json!("sensitive_file_blocked"),
        "{files_reply}"
    );
    let files_serialized = files_reply.to_string();
    assert!(
        !files_serialized.contains("DSVAULT_LEGACY_MARKER_555"),
        "compare_files leaked marker: {files_serialized}"
    );

    #[cfg(feature = "directory")]
    {
        let dir_blocked = call_tool(
            &mut legacy,
            4,
            "compare_directories",
            json!({"left": "secrets", "right": "clean"}),
        );
        assert_eq!(dir_blocked["error"]["code"], json!(-32603), "{dir_blocked}");
        assert_eq!(
            dir_blocked["error"]["data"]["abort_reason"],
            json!("sensitive_file_blocked"),
            "{dir_blocked}"
        );
        let dir_blocked_serialized = dir_blocked.to_string();
        for forbidden in [
            "prod.txt",
            "id_rsa",
            "creds.csv",
            "SECRETS_PROD_MARKER_888",
            "RSA_MARKER_999",
            "CREDS_CSV_SECRET_777",
        ] {
            assert!(
                !dir_blocked_serialized.contains(forbidden),
                "compare_directories leaked `{forbidden}`: {dir_blocked_serialized}"
            );
        }

        let dir_filtered = call_tool(
            &mut legacy,
            5,
            "compare_directories",
            json!({"left": "parent_left", "right": "parent_right"}),
        );
        assert!(dir_filtered.get("error").is_none(), "{dir_filtered}");
        let dir_filtered_serialized = dir_filtered.to_string();
        assert!(
            dir_filtered_serialized.contains("ok.txt"),
            "{dir_filtered_serialized}"
        );
        for forbidden in [
            "secrets/prod.txt",
            "prod.txt",
            ".env",
            "NESTED_SECRET_111",
            "ENV_SECRET_222",
        ] {
            assert!(
                !dir_filtered_serialized.contains(forbidden),
                "compare_directories leaked `{forbidden}`: {dir_filtered_serialized}"
            );
        }
    }

    #[cfg(not(feature = "directory"))]
    {
        let reply = call_tool(
            &mut legacy,
            5,
            "compare_directories",
            json!({"left": "parent_left", "right": "parent_right"}),
        );
        assert_eq!(
            reply["error"]["code"],
            json!(-32603),
            "compare_directories must report directory support disabled: {reply}"
        );
        let message = reply["error"]["message"].as_str().expect("error message");
        assert!(
            message.to_ascii_lowercase().contains("directory"),
            "compare_directories error must mention directory support: {reply}"
        );
    }

    let mut hl = StdioToolServer::new_high_leverage(root.to_path_buf(), 1_048_576, vec![], None)
        .expect("hl server");
    initialize(&mut hl);
    for (id, args) in [
        (2, json!({"left": "secrets", "right": "clean"})),
        (
            3,
            json!({"left": "secrets", "right": "clean", "format": "json"}),
        ),
    ] {
        let reply = call_tool(&mut hl, id, "diffspan_diff", args);
        assert_eq!(reply["error"]["code"], json!(-32603), "{reply}");
        assert_eq!(
            reply["error"]["data"]["abort_reason"],
            json!("sensitive_file_blocked"),
            "{reply}"
        );
        let serialized = reply.to_string();
        for forbidden in [
            "prod.txt",
            "creds.csv",
            "id_rsa",
            "SECRETS_PROD_MARKER_888",
            "RSA_MARKER_999",
            "CREDS_CSV_SECRET_777",
        ] {
            assert!(
                !serialized.contains(forbidden),
                "diffspan_diff leaked `{forbidden}`: {serialized}"
            );
        }
    }
}
