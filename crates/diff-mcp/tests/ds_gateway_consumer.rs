//! Consumer-level end-to-end tests for the `@ds` MCP Gateway profile.
//!
//! Drives the real `StdioToolServer::new_ds_gateway` JSON-RPC surface against
//! real workspace files under a temporary root: deterministic session-anchor
//! redaction (`ds_redact_context` with `multi_hop_impact` + `context_pack`),
//! the non-silent and unknown-anchor approval guards on `write_rehydrated`,
//! an approved rehydration commit, selective hunk-level partial undo, durable
//! receipt reload, full undo back to the original bytes, and path traversal
//! rejection.
//!
//! # B-20 Root Cause Analysis (L154 `assert_no_rpc_error` Ubuntu CI flake)
//!
//! The intermittent Ubuntu CI failure at L154 had two independent root causes:
//!
//! 1. **Luhn false positive on the legacy `approval_id`.** The old default
//!    `approval_id = format!("ds_appr_{label}_{millis}")` embedded a 13-digit
//!    Unix millisecond timestamp and was not whitelisted in
//!    `is_opaque_integrity_field` / `is_valid_opaque_integrity_value`. Roughly
//!    10% of 13-digit timestamps pass the Luhn checksum, so
//!    `ensure_zero_raw_leak_value` misclassified the `approval_id` as a payment
//!    card / credential leak (`"Raw secret leak blocked by @ds gateway"`),
//!    failing the `assert_no_rpc_error` call at L154 intermittently.
//! 2. **Approval-ID collision risk.** The old generator lacked both the process
//!    PID and a monotonic `AtomicU64` sequence counter, so rapid
//!    same-millisecond or multi-process invocations could collide.
//!
//! **Fix:** `approval_params` now emits
//! `ds_appr_{label}_{millis}_{pid}_{seq}` (a monotonic `APPROVAL_SEQ` plus
//! `std::process::id()`), both commit handlers return `"approval_id"` in their
//! structured output, and
//! `ds_gateway_redact::is_valid_opaque_integrity_value` strictly validates the
//! `ds_appr_[a-z0-9_]+` shape.

#![cfg(feature = "directory")]
#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use diff_mcp::stdio_tools::{StdioToolServer, MCP_PROTOCOL_VERSION};
use serde_json::{json, Value};

static UNIQUE: AtomicU64 = AtomicU64::new(0);

const SECRET_ALPHA: &str = "sk_live_alpha_998877";
const SECRET_ROTATED: &str = "sk_live_rotated_445566";
const ENTITY_NAME: &str = "AcmeInternalProject";

const ORIGINAL_CONFIG: &str = concat!(
    "API_KEY=\"sk_live_alpha_998877\"\n",
    "SERVICE_NAME=payments-api\n",
    "RETENTION_DAYS=30\n",
    "LOG_LEVEL=info\n",
    "owner=AcmeInternalProject\n",
    "mode=staging\n"
);

const ORIGINAL_SERVICE: &str = concat!("service=payments-api\n", "owner=AcmeInternalProject\n");

const UPDATED_ANCHORED_CONTENT: &str = concat!(
    "API_KEY=\"<<DS:SECRET_001>>\" ROTATED_API_KEY=\"<<DS:SECRET_002>>\"\n",
    "SERVICE_NAME=payments-api\n",
    "RETENTION_DAYS=30\n",
    "LOG_LEVEL=info\n",
    "owner=<<DS:ENTITY_001>>\n",
    "mode=production\n",
    "approved_by=<<DS:ENTITY_001>>\n"
);

const EXPECTED_AFTER_WRITE: &str = concat!(
    "API_KEY=\"sk_live_alpha_998877\" ROTATED_API_KEY=\"sk_live_rotated_445566\"\n",
    "SERVICE_NAME=payments-api\n",
    "RETENTION_DAYS=30\n",
    "LOG_LEVEL=info\n",
    "owner=AcmeInternalProject\n",
    "mode=production\n",
    "approved_by=AcmeInternalProject\n"
);

const EXPECTED_AFTER_PARTIAL_UNDO: &str = concat!(
    "API_KEY=\"sk_live_alpha_998877\"\n",
    "SERVICE_NAME=payments-api\n",
    "RETENTION_DAYS=30\n",
    "LOG_LEVEL=info\n",
    "owner=AcmeInternalProject\n",
    "mode=production\n",
    "approved_by=AcmeInternalProject\n"
);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = UNIQUE.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "diff_mcp_ds_gateway_consumer_{tag}_{}_{nanos}_{seq}",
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

struct Reply {
    raw: String,
    json: Value,
}

fn request(server: &mut StdioToolServer, id: i64, method: &str, params: Value) -> Reply {
    let line = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    })
    .to_string();
    let raw = server
        .handle_line(&line)
        .unwrap_or_else(|| panic!("request `{method}` must produce a reply"));
    let json = serde_json::from_str(&raw)
        .unwrap_or_else(|error| panic!("invalid reply JSON: {error}: {raw}"));
    Reply { raw, json }
}

fn initialize(server: &mut StdioToolServer) -> Reply {
    request(
        server,
        1,
        "initialize",
        json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "ds-gateway-consumer-tests", "version": "0.1.0"},
        }),
    )
}

fn call_tool(server: &mut StdioToolServer, id: i64, name: &str, arguments: Value) -> Reply {
    request(
        server,
        id,
        "tools/call",
        json!({"name": name, "arguments": arguments}),
    )
}

fn structured(reply: &Reply) -> &Value {
    &reply.json["result"]["structuredContent"]
}

fn assert_no_rpc_error(reply: &Reply, label: &str) {
    assert!(
        matches!(reply.json.get("error"), None | Some(Value::Null)),
        "{label} returned a JSON-RPC error: {}",
        reply.raw
    );
}

fn assert_rpc_error_code(reply: &Reply, expected_code: i64, label: &str) {
    let code = reply.json["error"]["code"].as_i64();
    assert_eq!(
        code,
        Some(expected_code),
        "{label} must return JSON-RPC {expected_code}: {}",
        reply.raw
    );
}

fn assert_no_raw_needles(raw: &str, label: &str) {
    for needle in [SECRET_ALPHA, SECRET_ROTATED, ENTITY_NAME] {
        assert!(
            !raw.contains(needle),
            "{label} leaked raw value `{needle}`: {raw}"
        );
    }
}

#[test]
fn ds_gateway_redact_write_rehydrated_and_partial_hunk_undo_lifecycle() {
    let temp = TempDir::new("lifecycle");
    let root = temp.path().join("root");
    let state_dir = temp.path().join("state");
    fs::create_dir_all(&root).expect("create workspace root");
    fs::create_dir_all(&state_dir).expect("create state dir");

    let config_path = write_file(&root, "config.env.txt", ORIGINAL_CONFIG);
    let _service_path = write_file(&root, "service.conf", ORIGINAL_SERVICE);
    // Existing file outside the allowed root proves traversal is rejected by
    // containment checks, not merely by a missing target.
    let outside_path = write_file(temp.path(), "outside.txt", b"outside-original\n");

    let mut server =
        StdioToolServer::new_ds_gateway(root.clone(), 1_048_576, vec![], Some(state_dir.clone()))
            .expect("ds gateway server");

    let init = initialize(&mut server);
    assert_no_rpc_error(&init, "initialize");
    assert_eq!(init.json["result"]["toolProfile"], json!("ds-gateway"));

    let list = request(&mut server, 2, "tools/list", json!({}));
    assert_no_rpc_error(&list, "tools/list");
    let tool_names: Vec<&str> = list.json["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    for required in [
        "ds_redact_context",
        "write_rehydrated",
        "undo_rehydrated_hunks",
    ] {
        assert!(
            tool_names.contains(&required),
            "tools/list must advertise `{required}`: {tool_names:?}"
        );
    }
    let tools = list.json["result"]["tools"]
        .as_array()
        .expect("tools array");
    let find_tool = |name: &str| {
        tools
            .iter()
            .find(|tool| tool["name"] == json!(name))
            .unwrap_or_else(|| panic!("tool `{name}` missing from tools/list"))
    };
    assert_eq!(
        find_tool("ds_redact_context")["annotations"],
        json!({
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        }),
        "ds_redact_context annotations"
    );
    for write_tool in ["write_rehydrated", "undo_rehydrated_hunks"] {
        let tool = find_tool(write_tool);
        assert_eq!(
            tool["annotations"],
            json!({
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            }),
            "{write_tool} annotations"
        );
        let properties = tool["inputSchema"]["properties"]
            .as_object()
            .unwrap_or_else(|| panic!("{write_tool} inputSchema.properties missing"));
        assert!(
            properties.get("host_approval_token").is_some(),
            "{write_tool} schema must allow optional host_approval_token"
        );
        assert!(
            properties.get("approved").is_some(),
            "{write_tool} schema must keep approved so self-signed attempts reach the handler"
        );
    }

    // --- Deterministic session-anchor redaction + multi-hop impact + context pack ---
    let context = call_tool(
        &mut server,
        3,
        "ds_redact_context",
        json!({
            "seed_path": "config.env.txt",
            "sensitive_entities": [ENTITY_NAME],
            "sensitive_secrets": [SECRET_ROTATED],
        }),
    );
    assert_no_rpc_error(&context, "ds_redact_context");
    assert_no_raw_needles(&context.raw, "ds_redact_context");
    for anchor in [
        "<<DS:SECRET_001>>",
        "<<DS:SECRET_002>>",
        "<<DS:ENTITY_001>>",
    ] {
        assert!(
            context.raw.contains(anchor),
            "raw ds_redact_context reply must contain anchor `{anchor}`: {}",
            context.raw
        );
    }
    let context_sc = structured(&context);
    assert_eq!(context_sc["zero_raw_leak_verified"], json!(true));

    let anchors = &context_sc["anchors"];
    let kinds = anchors["kinds"].as_object().expect("anchor kinds object");
    assert_eq!(
        kinds.get("<<DS:SECRET_001>>").and_then(Value::as_str),
        Some("secret")
    );
    assert_eq!(
        kinds.get("<<DS:SECRET_002>>").and_then(Value::as_str),
        Some("secret")
    );
    assert_eq!(
        kinds.get("<<DS:ENTITY_001>>").and_then(Value::as_str),
        Some("entity")
    );

    let pack = &context_sc["context_pack"];
    assert!(pack.is_object(), "context_pack must be an object: {pack}");
    assert_eq!(pack["seed_id"], json!("config.env.txt"));
    assert_eq!(pack["executed_instructions"], json!(false));
    let fragments = pack["fragments"].as_array().expect("pack fragments");
    assert!(!fragments.is_empty(), "context_pack must include fragments");
    let used_bytes = pack["used_bytes"].as_u64().expect("used_bytes");
    let max_bytes = pack["budget"]["max_bytes"]
        .as_u64()
        .expect("budget.max_bytes");
    assert!(used_bytes <= max_bytes, "pack budget exceeded");
    let seed_fragment = fragments
        .iter()
        .find(|fragment| fragment["ref_id"] == json!("ds://config.env.txt"))
        .expect("seed fragment");
    let seed_fragment_text = seed_fragment["text"].as_str().expect("seed fragment text");
    assert!(
        seed_fragment_text.contains("owner=<<DS:ENTITY_001>>"),
        "seed fragment must carry entity anchor: {seed_fragment_text}"
    );
    assert!(
        seed_fragment_text.contains("mode=staging"),
        "seed fragment must carry footer: {seed_fragment_text}"
    );
    let service_fragment = fragments
        .iter()
        .find(|fragment| fragment["ref_id"] == json!("ds://service.conf"))
        .expect("linked service fragment");
    let service_fragment_text = service_fragment["text"]
        .as_str()
        .expect("service fragment text");
    assert!(
        service_fragment_text.contains("owner=<<DS:ENTITY_001>>"),
        "service.conf must be redacted through the same session anchor: {service_fragment_text}"
    );

    let impact = &context_sc["impact_report"];
    assert_eq!(impact["seed"], json!("config.env.txt"));
    assert_eq!(
        impact["schema_version"],
        json!("diff-sdk/multi-hop-impact/1")
    );
    let hits = impact["hits"].as_array().expect("impact hits");
    let service_hit = hits
        .iter()
        .find(|hit| hit["object_id"] == json!("service.conf"))
        .expect("impact hit referencing service.conf");
    assert_eq!(service_hit["status"], json!("verified_hit"));
    assert!(
        service_hit["locations"]
            .as_array()
            .is_some_and(|locations| !locations.is_empty()),
        "verified hit must carry a bridge path: {service_hit}"
    );
    assert_eq!(impact["verified_count"], json!(1));
    assert_eq!(impact["no_impact_asserted"], json!(false));

    // --- Non-silent guard: approved=false must not touch the workspace ---
    let preview = call_tool(
        &mut server,
        4,
        "write_rehydrated",
        json!({
            "path": "config.env.txt",
            "content": UPDATED_ANCHORED_CONTENT,
            "approved": false,
        }),
    );
    assert_no_rpc_error(&preview, "write_rehydrated preview");
    assert_no_raw_needles(&preview.raw, "write_rehydrated preview");
    let preview_sc = structured(&preview);
    assert_eq!(preview_sc["committed"], json!(false));
    assert_eq!(preview_sc["requires_approval"], json!(true));
    assert_eq!(preview_sc["hunks_count"], json!(2));
    assert_eq!(preview_sc["hunk_ids"], json!(["hunk_001", "hunk_002"]));
    assert_eq!(
        fs::read(&config_path)
            .expect("read config after preview")
            .as_slice(),
        ORIGINAL_CONFIG.as_bytes(),
        "unapproved write_rehydrated must leave the file byte-for-byte unchanged"
    );
    let write_plan_digest = preview_sc["plan_digest"]
        .as_str()
        .expect("preview plan_digest")
        .to_string();
    assert!(
        write_plan_digest.starts_with("blake3:"),
        "plan_digest must be a content revision: {write_plan_digest}"
    );

    // --- Dry-run with approved=true must still preview without touching disk ---
    let dry_run = call_tool(
        &mut server,
        40,
        "write_rehydrated",
        json!({
            "path": "config.env.txt",
            "content": UPDATED_ANCHORED_CONTENT,
            "approved": true,
            "dry_run": true,
        }),
    );
    assert_no_rpc_error(&dry_run, "write_rehydrated dry_run");
    assert_eq!(structured(&dry_run)["committed"], json!(false));
    assert_eq!(structured(&dry_run)["requires_approval"], json!(true));
    assert_eq!(
        fs::read(&config_path)
            .expect("read config after dry_run")
            .as_slice(),
        ORIGINAL_CONFIG.as_bytes(),
        "dry_run must not modify the file even when approved=true"
    );

    // --- Self-signed approval guard: approved=true without host token fails closed ---
    let self_signed_write = call_tool(
        &mut server,
        41,
        "write_rehydrated",
        json!({
            "path": "config.env.txt",
            "content": UPDATED_ANCHORED_CONTENT,
            "approved": true,
        }),
    );
    assert_rpc_error_code(&self_signed_write, -32603, "self-signed write_rehydrated");
    assert!(
        self_signed_write.json["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("Host-signed approval token required")),
        "self-signed write must explain the missing host token: {}",
        self_signed_write.raw
    );
    assert_no_raw_needles(&self_signed_write.raw, "self-signed write_rehydrated");
    assert_eq!(
        fs::read(&config_path)
            .expect("read config after self-signed rejection")
            .as_slice(),
        ORIGINAL_CONFIG.as_bytes(),
        "self-signed approval must leave the file byte-for-byte unchanged"
    );

    // --- Invalid / mismatched host token is rejected and consumed on first use ---
    let mismatched_token = server.issue_ds_host_approval("blake3:not-the-plan-digest", "test-host");
    let invalid_token_write = call_tool(
        &mut server,
        42,
        "write_rehydrated",
        json!({
            "path": "config.env.txt",
            "content": UPDATED_ANCHORED_CONTENT,
            "approved": true,
            "host_approval_token": mismatched_token,
        }),
    );
    assert_rpc_error_code(&invalid_token_write, -32603, "mismatched token write");
    assert_no_raw_needles(&invalid_token_write.raw, "mismatched token write");
    assert_eq!(
        fs::read(&config_path)
            .expect("read config after mismatched token")
            .as_slice(),
        ORIGINAL_CONFIG.as_bytes(),
        "mismatched host token must leave the file byte-for-byte unchanged"
    );

    // --- Unknown anchor guard: fail closed with -32602 and no write ---
    let unknown_anchor = call_tool(
        &mut server,
        5,
        "write_rehydrated",
        json!({
            "path": "config.env.txt",
            "content": "patched <<DS:SECRET_999>>",
            "approved": true,
        }),
    );
    assert_rpc_error_code(&unknown_anchor, -32602, "unknown anchor write");
    assert_no_raw_needles(&unknown_anchor.raw, "unknown anchor write");
    assert_eq!(
        fs::read(&config_path)
            .expect("read config after unknown anchor")
            .as_slice(),
        ORIGINAL_CONFIG.as_bytes(),
        "unknown anchor rejection must not modify the file"
    );

    // --- Real approved write: host token bound to plan_digest, 2 hunks rehydrated ---
    let write_token = server.issue_ds_host_approval(&write_plan_digest, "test-host");
    assert_eq!(
        write_token.len(),
        64,
        "host approval token must be 64 lowercase hex chars"
    );
    assert!(
        write_token
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "host approval token must be lowercase hex"
    );
    let write = call_tool(
        &mut server,
        6,
        "write_rehydrated",
        json!({
            "path": "config.env.txt",
            "content": UPDATED_ANCHORED_CONTENT,
            "approved": true,
            "host_approval_token": write_token.as_str(),
        }),
    );
    assert_no_rpc_error(&write, "approved write_rehydrated");
    assert_no_raw_needles(&write.raw, "approved write_rehydrated");
    let write_sc = structured(&write);
    assert_eq!(write_sc["committed"], json!(true));
    assert_eq!(write_sc["path"], json!("config.env.txt"));
    assert_eq!(write_sc["hunk_ids"], json!(["hunk_001", "hunk_002"]));
    let receipt_id = write_sc["receipt_id"]
        .as_str()
        .expect("receipt_id")
        .to_string();
    assert!(
        receipt_id.starts_with("ds_rcpt_"),
        "receipt id must be issued by the gateway: {receipt_id}"
    );
    let receipt_path = state_dir.join("ds_hunk_receipts.json");
    assert!(
        receipt_path.is_file(),
        "durable receipt file must be persisted"
    );
    let written = fs::read_to_string(&config_path).expect("read written config");
    assert_eq!(written, EXPECTED_AFTER_WRITE);
    assert!(written.contains(SECRET_ALPHA));
    assert!(written.contains(SECRET_ROTATED));
    assert!(written.contains(ENTITY_NAME));
    assert!(written.contains("mode=production"));

    // --- Replayed host token is rejected and leaves committed bytes untouched ---
    let replayed_write = call_tool(
        &mut server,
        43,
        "write_rehydrated",
        json!({
            "path": "config.env.txt",
            "content": UPDATED_ANCHORED_CONTENT,
            "approved": true,
            "host_approval_token": write_token.as_str(),
        }),
    );
    assert_rpc_error_code(&replayed_write, -32603, "replayed write host token");
    assert_eq!(
        fs::read(&config_path)
            .expect("read config after replayed token")
            .as_slice(),
        EXPECTED_AFTER_WRITE.as_bytes(),
        "replayed host token must not modify the committed file"
    );

    // --- Receipt file is zero-plaintext, anchored, hashed, and vault-backed ---
    let receipt_bytes = fs::read(&receipt_path).expect("read raw receipt bytes");
    let receipt_text = String::from_utf8(receipt_bytes.clone()).expect("receipt is UTF-8");
    for needle in [SECRET_ALPHA, SECRET_ROTATED, ENTITY_NAME] {
        assert!(
            !receipt_text.contains(needle),
            "ds_hunk_receipts.json leaked raw value `{needle}`: {receipt_text}"
        );
        assert!(
            !receipt_bytes
                .windows(needle.len())
                .any(|window| window == needle.as_bytes()),
            "ds_hunk_receipts.json raw bytes leaked `{needle}`"
        );
    }
    for anchor in [
        "<<DS:SECRET_001>>",
        "<<DS:SECRET_002>>",
        "<<DS:ENTITY_001>>",
    ] {
        assert!(
            receipt_text.contains(anchor),
            "ds_hunk_receipts.json must store anchored text containing `{anchor}`"
        );
    }
    let receipt_json: Value = serde_json::from_str(&receipt_text).expect("receipt JSON");
    let receipt_entry = receipt_json["receipts"]
        .get(receipt_id.as_str())
        .expect("persisted receipt entry");
    assert!(
        receipt_entry["before_digest"]
            .as_str()
            .is_some_and(|digest| digest.starts_with("blake3:")),
        "before_digest must be a content revision"
    );
    #[cfg(feature = "directory")]
    let manifest_path = {
        let history_snapshot_id = receipt_entry["history_snapshot_id"]
            .as_str()
            .expect("history_snapshot_id")
            .to_string();
        assert!(
            !history_snapshot_id.is_empty(),
            "history_snapshot_id must be recorded"
        );
        let manifest_path = state_dir
            .join("history_vault")
            .join("manifests")
            .join(format!("{history_snapshot_id}.manifest"));
        assert!(
            manifest_path.is_file(),
            "HistoryVault snapshot manifest must exist on disk: {}",
            manifest_path.display()
        );
        let chunk_entries = fs::read_dir(state_dir.join("history_vault").join("chunks"))
            .expect("history vault chunks dir")
            .count();
        assert!(
            chunk_entries > 0,
            "HistoryVault pre-commit snapshot must persist chunks"
        );
        manifest_path
    };
    #[cfg(not(feature = "directory"))]
    {
        let _ = &state_dir;
        assert!(
            receipt_entry["history_snapshot_id"].is_null(),
            "history_snapshot_id must be absent without the directory feature"
        );
    }

    // --- Self-signed undo guard: approved=true without host token fails closed ---
    let self_signed_undo = call_tool(
        &mut server,
        44,
        "undo_rehydrated_hunks",
        json!({
            "receipt_id": receipt_id.as_str(),
            "hunk_ids": ["hunk_001"],
            "approved": true,
        }),
    );
    assert_rpc_error_code(&self_signed_undo, -32603, "self-signed undo");
    assert!(
        self_signed_undo.json["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("Host-signed approval token required")),
        "self-signed undo must explain the missing host token: {}",
        self_signed_undo.raw
    );
    assert_no_raw_needles(&self_signed_undo.raw, "self-signed undo");
    assert_eq!(
        fs::read(&config_path)
            .expect("read config after self-signed undo")
            .as_slice(),
        EXPECTED_AFTER_WRITE.as_bytes(),
        "self-signed undo must leave the file byte-for-byte unchanged"
    );

    // --- Undo preview returns plan_digest without touching disk ---
    let partial_preview = call_tool(
        &mut server,
        45,
        "undo_rehydrated_hunks",
        json!({
            "receipt_id": receipt_id.as_str(),
            "hunk_ids": ["hunk_001"],
            "approved": false,
        }),
    );
    assert_no_rpc_error(&partial_preview, "partial undo preview");
    assert_no_raw_needles(&partial_preview.raw, "partial undo preview");
    let partial_preview_sc = structured(&partial_preview);
    assert_eq!(partial_preview_sc["committed"], json!(false));
    assert_eq!(partial_preview_sc["requires_approval"], json!(true));
    assert_eq!(partial_preview_sc["would_revert"], json!(["hunk_001"]));
    assert_eq!(partial_preview_sc["would_preserve"], json!(["hunk_002"]));
    let partial_plan_digest = partial_preview_sc["plan_digest"]
        .as_str()
        .expect("undo preview plan_digest")
        .to_string();
    assert_eq!(
        fs::read(&config_path)
            .expect("read config after undo preview")
            .as_slice(),
        EXPECTED_AFTER_WRITE.as_bytes(),
        "undo preview must not touch the file"
    );

    // --- Invalid undo token is rejected ---
    let invalid_undo_token = call_tool(
        &mut server,
        46,
        "undo_rehydrated_hunks",
        json!({
            "receipt_id": receipt_id.as_str(),
            "hunk_ids": ["hunk_001"],
            "approved": true,
            "host_approval_token": "not-a-valid-host-token",
        }),
    );
    assert_rpc_error_code(&invalid_undo_token, -32603, "invalid undo token");
    assert_eq!(
        fs::read(&config_path)
            .expect("read config after invalid undo token")
            .as_slice(),
        EXPECTED_AFTER_WRITE.as_bytes(),
        "invalid undo token must leave the file byte-for-byte unchanged"
    );

    // --- Selective hunk-level partial undo: revert hunk_001, keep hunk_002 ---
    let partial_token = server.issue_ds_host_approval(&partial_plan_digest, "test-host");
    let partial_undo = call_tool(
        &mut server,
        7,
        "undo_rehydrated_hunks",
        json!({
            "receipt_id": receipt_id.as_str(),
            "hunk_ids": ["hunk_001"],
            "approved": true,
            "host_approval_token": partial_token.as_str(),
        }),
    );
    assert_no_rpc_error(&partial_undo, "partial undo");
    assert_no_raw_needles(&partial_undo.raw, "partial undo");
    let partial_sc = structured(&partial_undo);
    assert_eq!(partial_sc["committed"], json!(true));
    assert_eq!(partial_sc["reverted_hunk_ids"], json!(["hunk_001"]));
    assert_eq!(partial_sc["preserved_hunk_ids"], json!(["hunk_002"]));
    let partial_disk = fs::read_to_string(&config_path).expect("read config after partial undo");
    assert_eq!(partial_disk, EXPECTED_AFTER_PARTIAL_UNDO);
    assert!(
        !partial_disk.contains(SECRET_ROTATED),
        "reverted header hunk must remove the rotated token"
    );
    assert!(partial_disk.contains("mode=production"));
    assert!(partial_disk.contains(ENTITY_NAME));
    let receipt_after_partial =
        fs::read_to_string(&receipt_path).expect("read receipt after partial undo");
    assert_no_raw_needles(&receipt_after_partial, "receipt after partial undo");
    assert!(
        receipt_after_partial.contains("<<DS:SECRET_001>>")
            && receipt_after_partial.contains("<<DS:ENTITY_001>>"),
        "updated receipt current_text must remain anchored"
    );

    // --- Reload from the same state_dir, then undo the remaining hunk_002 ---
    let mut reloaded =
        StdioToolServer::new_ds_gateway(root.clone(), 1_048_576, vec![], Some(state_dir.clone()))
            .expect("reloaded ds gateway server");
    let reloaded_init = initialize(&mut reloaded);
    assert_no_rpc_error(&reloaded_init, "reloaded initialize");
    assert_eq!(
        reloaded_init.json["result"]["toolProfile"],
        json!("ds-gateway")
    );
    let stale_token_undo = call_tool(
        &mut reloaded,
        47,
        "undo_rehydrated_hunks",
        json!({
            "receipt_id": receipt_id.as_str(),
            "hunk_ids": ["hunk_002"],
            "approved": true,
            "host_approval_token": partial_token.as_str(),
        }),
    );
    assert_rpc_error_code(&stale_token_undo, -32603, "replayed token after reload");
    let final_preview = call_tool(
        &mut reloaded,
        48,
        "undo_rehydrated_hunks",
        json!({
            "receipt_id": receipt_id.as_str(),
            "hunk_ids": ["hunk_002"],
            "approved": false,
        }),
    );
    assert_no_rpc_error(&final_preview, "final undo preview after reload");
    assert_no_raw_needles(&final_preview.raw, "final undo preview after reload");
    let final_preview_sc = structured(&final_preview);
    assert_eq!(final_preview_sc["committed"], json!(false));
    assert_eq!(final_preview_sc["requires_approval"], json!(true));
    assert_eq!(final_preview_sc["would_revert"], json!(["hunk_002"]));
    assert_eq!(final_preview_sc["would_preserve"], json!([]));
    let final_plan_digest = final_preview_sc["plan_digest"]
        .as_str()
        .expect("final undo preview plan_digest")
        .to_string();
    let final_token = reloaded.issue_ds_host_approval(&final_plan_digest, "test-host");
    let final_undo = call_tool(
        &mut reloaded,
        8,
        "undo_rehydrated_hunks",
        json!({
            "receipt_id": receipt_id.as_str(),
            "hunk_ids": ["hunk_002"],
            "approved": true,
            "host_approval_token": final_token.as_str(),
        }),
    );
    assert_no_rpc_error(&final_undo, "final undo after reload");
    assert_no_raw_needles(&final_undo.raw, "final undo after reload");
    let final_sc = structured(&final_undo);
    assert_eq!(final_sc["committed"], json!(true));
    assert_eq!(final_sc["reverted_hunk_ids"], json!(["hunk_002"]));
    assert_eq!(final_sc["preserved_hunk_ids"], json!([]));
    assert_eq!(
        fs::read(&config_path)
            .expect("read config after final undo")
            .as_slice(),
        ORIGINAL_CONFIG.as_bytes(),
        "undoing every hunk must restore the original file byte-for-byte"
    );
    let final_receipt_text =
        fs::read_to_string(&receipt_path).expect("read receipt after final undo");
    assert_no_raw_needles(&final_receipt_text, "receipt after final undo");
    #[cfg(feature = "directory")]
    assert!(
        manifest_path.is_file(),
        "HistoryVault snapshot manifest must remain after undo"
    );

    // --- Path traversal escape rejection ---
    let traversal_write = call_tool(
        &mut reloaded,
        9,
        "write_rehydrated",
        json!({
            "path": "../outside.txt",
            "content": "escaped write",
            "approved": true,
        }),
    );
    assert_rpc_error_code(&traversal_write, -32602, "write_rehydrated traversal");
    let traversal_redact = call_tool(
        &mut reloaded,
        10,
        "ds_redact_context",
        json!({
            "seed_path": "../outside.txt",
            "sensitive_entities": [],
        }),
    );
    assert_rpc_error_code(&traversal_redact, -32602, "ds_redact_context traversal");
    assert_eq!(
        fs::read(&outside_path)
            .expect("read outside file")
            .as_slice(),
        b"outside-original\n".as_slice(),
        "path traversal must never touch a file outside the workspace root"
    );
}

#[test]
fn ds_gateway_luhn_valid_timestamp_approval_id_passes_without_false_positive() {
    let temp = TempDir::new("luhn_approval");
    let root = temp.path().join("workspace");
    let state_dir = temp.path().join("state");
    fs::create_dir_all(&root).expect("create workspace root");
    fs::create_dir_all(&state_dir).expect("create state dir");
    let config_path = root.join("config.env.txt");
    fs::write(&config_path, ORIGINAL_CONFIG).expect("write config.env.txt");
    fs::write(root.join("service.conf"), ORIGINAL_SERVICE).expect("write service.conf");

    let mut server =
        StdioToolServer::new_ds_gateway(root.clone(), 1_048_576, vec![], Some(state_dir.clone()))
            .expect("ds gateway server");
    let init = initialize(&mut server);
    assert_no_rpc_error(&init, "initialize");

    let redact = call_tool(
        &mut server,
        1,
        "ds_redact_context",
        json!({
            "seed_path": "config.env.txt",
            "sensitive_entities": [ENTITY_NAME],
            "sensitive_secrets": [SECRET_ROTATED],
        }),
    );
    assert_no_rpc_error(&redact, "redact config for luhn approval");
    assert_no_raw_needles(&redact.raw, "redact config for luhn approval");

    // Preview with a deterministic Luhn-valid 13-digit Unix millisecond
    // timestamp. This exact shape previously tripped the gateway's raw-secret
    // scanner and produced "Raw secret leak blocked by @ds gateway".
    let preview = call_tool(
        &mut server,
        2,
        "write_rehydrated",
        json!({
            "path": "config.env.txt",
            "content": UPDATED_ANCHORED_CONTENT,
            "approved": false,
            "approval_id": "ds_appr_write_1798533519125",
        }),
    );
    assert_no_rpc_error(&preview, "write preview luhn approval");
    assert_no_raw_needles(&preview.raw, "write preview luhn approval");
    let preview_sc = structured(&preview);
    assert_eq!(preview_sc["requires_approval"], json!(true));
    let plan_digest = preview_sc["plan_digest"]
        .as_str()
        .expect("plan_digest")
        .to_string();

    let write_token = server.issue_ds_host_approval(&plan_digest, "test-host");
    let commit = call_tool(
        &mut server,
        3,
        "write_rehydrated",
        json!({
            "path": "config.env.txt",
            "content": UPDATED_ANCHORED_CONTENT,
            "approved": true,
            "host_approval_token": write_token.as_str(),
            "approval_id": "ds_appr_write_1798533519125_1",
        }),
    );
    assert_no_rpc_error(&commit, "write commit luhn approval");
    assert_no_raw_needles(&commit.raw, "write commit luhn approval");
    let commit_sc = structured(&commit);
    assert_eq!(commit_sc["committed"], json!(true));
    let receipt_id = commit_sc["receipt_id"]
        .as_str()
        .expect("receipt_id")
        .to_string();
    let hunk_ids = commit_sc["hunk_ids"].clone();
    assert_eq!(
        fs::read(&config_path)
            .expect("read config after write")
            .as_slice(),
        EXPECTED_AFTER_WRITE.as_bytes(),
        "approved write must produce EXPECTED_AFTER_WRITE"
    );

    let undo_preview = call_tool(
        &mut server,
        4,
        "undo_rehydrated_hunks",
        json!({
            "receipt_id": receipt_id.as_str(),
            "hunk_ids": hunk_ids.clone(),
            "approved": false,
            "approval_id": "ds_appr_undo_1798533519125_2",
        }),
    );
    assert_no_rpc_error(&undo_preview, "undo preview luhn approval");
    assert_no_raw_needles(&undo_preview.raw, "undo preview luhn approval");
    let undo_preview_sc = structured(&undo_preview);
    assert_eq!(undo_preview_sc["requires_approval"], json!(true));
    let undo_plan_digest = undo_preview_sc["plan_digest"]
        .as_str()
        .expect("undo plan_digest")
        .to_string();

    let undo_token = server.issue_ds_host_approval(&undo_plan_digest, "test-host");
    let undo_commit = call_tool(
        &mut server,
        5,
        "undo_rehydrated_hunks",
        json!({
            "receipt_id": receipt_id.as_str(),
            "hunk_ids": hunk_ids,
            "approved": true,
            "host_approval_token": undo_token.as_str(),
            "approval_id": "ds_appr_undo_1798533519125_2",
        }),
    );
    assert_no_rpc_error(&undo_commit, "undo commit luhn approval");
    assert_no_raw_needles(&undo_commit.raw, "undo commit luhn approval");
    let undo_commit_sc = structured(&undo_commit);
    assert_eq!(undo_commit_sc["committed"], json!(true));
    assert_eq!(
        fs::read(&config_path)
            .expect("read config after undo")
            .as_slice(),
        ORIGINAL_CONFIG.as_bytes(),
        "undoing every hunk must restore the original file byte-for-byte"
    );
}

#[test]
fn ds_gateway_fifty_iterations_approval_stability_stress() {
    let temp = TempDir::new("fifty_iterations_stress");
    let root = temp.path().join("workspace");
    let state_dir = temp.path().join("state");
    fs::create_dir_all(&root).expect("create workspace root");
    fs::create_dir_all(&state_dir).expect("create state dir");
    let config_path = root.join("config.env.txt");
    fs::write(&config_path, ORIGINAL_CONFIG).expect("write config.env.txt");
    fs::write(root.join("service.conf"), ORIGINAL_SERVICE).expect("write service.conf");

    let mut server =
        StdioToolServer::new_ds_gateway(root.clone(), 1_048_576, vec![], Some(state_dir.clone()))
            .expect("ds gateway server");
    let init = initialize(&mut server);
    assert_no_rpc_error(&init, "initialize");

    let mut seen_approval_ids: Vec<String> = Vec::new();
    let pid_marker = format!("_{}_", std::process::id());

    for iter in 0..50usize {
        fs::write(&config_path, ORIGINAL_CONFIG).expect("restore config for iteration");
        let base_call_id = (iter as i64) * 10 + 1;

        let redact = call_tool(
            &mut server,
            base_call_id,
            "ds_redact_context",
            json!({
                "seed_path": "config.env.txt",
                "sensitive_entities": [ENTITY_NAME],
                "sensitive_secrets": [SECRET_ROTATED],
            }),
        );
        assert_no_rpc_error(&redact, &format!("iteration {iter} redact"));
        assert_no_raw_needles(&redact.raw, &format!("iteration {iter} redact"));

        // Preview without an explicit approval_id so the gateway's default
        // monotonic `ds_appr_write_<millis>_<pid>_<seq>` generator is exercised.
        let preview = call_tool(
            &mut server,
            base_call_id + 1,
            "write_rehydrated",
            json!({
                "path": "config.env.txt",
                "content": UPDATED_ANCHORED_CONTENT,
                "approved": false,
            }),
        );
        assert_no_rpc_error(&preview, &format!("iteration {iter} write preview"));
        assert_no_raw_needles(&preview.raw, &format!("iteration {iter} write preview"));
        let preview_sc = structured(&preview);
        assert_eq!(
            preview_sc["requires_approval"],
            json!(true),
            "iteration {iter} write preview must require approval"
        );
        let plan_digest = preview_sc["plan_digest"]
            .as_str()
            .expect("write plan_digest")
            .to_string();

        let write_token = server.issue_ds_host_approval(&plan_digest, "test-host");
        let commit = call_tool(
            &mut server,
            base_call_id + 2,
            "write_rehydrated",
            json!({
                "path": "config.env.txt",
                "content": UPDATED_ANCHORED_CONTENT,
                "approved": true,
                "host_approval_token": write_token.as_str(),
            }),
        );
        assert_no_rpc_error(&commit, &format!("iteration {iter} write commit"));
        assert_no_raw_needles(&commit.raw, &format!("iteration {iter} write commit"));
        let commit_sc = structured(&commit);
        assert_eq!(
            commit_sc["committed"],
            json!(true),
            "iteration {iter} write must commit"
        );
        let write_approval_id = commit_sc["approval_id"]
            .as_str()
            .expect("write commit must return approval_id");
        assert!(
            write_approval_id.starts_with("ds_appr_"),
            "write approval_id must use the ds_appr_ prefix: {write_approval_id}"
        );
        assert!(
            write_approval_id.contains(&pid_marker),
            "write approval_id must include the process PID: {write_approval_id}"
        );
        seen_approval_ids.push(write_approval_id.to_string());
        let receipt_id = commit_sc["receipt_id"]
            .as_str()
            .expect("receipt_id")
            .to_string();
        let hunk_ids = commit_sc["hunk_ids"].clone();
        assert_eq!(
            fs::read(&config_path)
                .expect("read config after write")
                .as_slice(),
            EXPECTED_AFTER_WRITE.as_bytes(),
            "iteration {iter} write must produce EXPECTED_AFTER_WRITE"
        );

        let undo_preview = call_tool(
            &mut server,
            base_call_id + 3,
            "undo_rehydrated_hunks",
            json!({
                "receipt_id": receipt_id.as_str(),
                "hunk_ids": hunk_ids.clone(),
                "approved": false,
            }),
        );
        assert_no_rpc_error(&undo_preview, &format!("iteration {iter} undo preview"));
        assert_no_raw_needles(&undo_preview.raw, &format!("iteration {iter} undo preview"));
        let undo_preview_sc = structured(&undo_preview);
        assert_eq!(
            undo_preview_sc["requires_approval"],
            json!(true),
            "iteration {iter} undo preview must require approval"
        );
        let undo_plan_digest = undo_preview_sc["plan_digest"]
            .as_str()
            .expect("undo plan_digest")
            .to_string();

        let undo_token = server.issue_ds_host_approval(&undo_plan_digest, "test-host");
        let undo_commit = call_tool(
            &mut server,
            base_call_id + 4,
            "undo_rehydrated_hunks",
            json!({
                "receipt_id": receipt_id.as_str(),
                "hunk_ids": hunk_ids,
                "approved": true,
                "host_approval_token": undo_token.as_str(),
            }),
        );
        assert_no_rpc_error(&undo_commit, &format!("iteration {iter} undo commit"));
        assert_no_raw_needles(&undo_commit.raw, &format!("iteration {iter} undo commit"));
        let undo_commit_sc = structured(&undo_commit);
        assert_eq!(
            undo_commit_sc["committed"],
            json!(true),
            "iteration {iter} undo must commit"
        );
        let undo_approval_id = undo_commit_sc["approval_id"]
            .as_str()
            .expect("undo commit must return approval_id");
        assert!(
            undo_approval_id.starts_with("ds_appr_"),
            "undo approval_id must use the ds_appr_ prefix: {undo_approval_id}"
        );
        assert!(
            undo_approval_id.contains(&pid_marker),
            "undo approval_id must include the process PID: {undo_approval_id}"
        );
        seen_approval_ids.push(undo_approval_id.to_string());
        assert_eq!(
            fs::read(&config_path)
                .expect("read config after undo")
                .as_slice(),
            ORIGINAL_CONFIG.as_bytes(),
            "iteration {iter} undo must restore ORIGINAL_CONFIG byte-for-byte"
        );
    }

    assert!(
        !seen_approval_ids.is_empty(),
        "stress run must collect approval_ids from commit calls"
    );
    assert_eq!(
        seen_approval_ids.len(),
        100,
        "50 iterations x (write commit + undo commit) must yield 100 approval_ids"
    );

    let mut unique_ids = std::collections::HashSet::new();
    for id in &seen_approval_ids {
        assert!(
            unique_ids.insert(id.clone()),
            "approval_id collision across rapid same-millisecond calls: {id}"
        );
    }
    assert_eq!(
        unique_ids.len(),
        100,
        "all 100 approval_ids must be globally unique"
    );
}

#[test]
fn ds_gateway_multithreaded_concurrent_approval_race_free() {
    const THREADS: usize = 8;
    const CYCLES_PER_THREAD: usize = 10;

    let mut all_approval_ids: Vec<String> = Vec::new();
    let mut all_receipt_ids: Vec<String> = Vec::new();

    let barrier = std::sync::Barrier::new(THREADS);
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(THREADS);

        for thread_idx in 0..THREADS {
            let barrier = &barrier;
            handles.push(scope.spawn(move || {
                let temp = TempDir::new(&format!("mt_t{thread_idx}"));
                let root = temp.path().join("workspace");
                let state_dir = temp.path().join("state");
                fs::create_dir_all(&root).expect("create workspace root");
                fs::create_dir_all(&state_dir).expect("create state dir");
                let config_path = root.join("config.env.txt");
                fs::write(&config_path, ORIGINAL_CONFIG).expect("write config.env.txt");
                fs::write(root.join("service.conf"), ORIGINAL_SERVICE)
                    .expect("write service.conf");

                let mut server = StdioToolServer::new_ds_gateway(
                    root.clone(),
                    1_048_576,
                    vec![],
                    Some(state_dir.clone()),
                )
                .expect("ds gateway server");
                let init = initialize(&mut server);
                assert_no_rpc_error(&init, &format!("thread {thread_idx} initialize"));

                barrier.wait();

                let pid_marker = format!("_{}_", std::process::id());
                let mut approval_ids: Vec<String> = Vec::with_capacity(CYCLES_PER_THREAD * 2);
                let mut receipt_ids: Vec<String> = Vec::with_capacity(CYCLES_PER_THREAD);

                for iter in 0..CYCLES_PER_THREAD {
                    fs::write(&config_path, ORIGINAL_CONFIG)
                        .expect("restore config for iteration");
                    let base_call_id = (iter as i64) * 10 + 1;

                    let redact = call_tool(
                        &mut server,
                        base_call_id,
                        "ds_redact_context",
                        json!({
                            "seed_path": "config.env.txt",
                            "sensitive_entities": [ENTITY_NAME],
                            "sensitive_secrets": [SECRET_ROTATED],
                        }),
                    );
                    assert_no_rpc_error(
                        &redact,
                        &format!("thread {thread_idx} iteration {iter} redact"),
                    );
                    assert_no_raw_needles(
                        &redact.raw,
                        &format!("thread {thread_idx} iteration {iter} redact"),
                    );

                    let write_preview = call_tool(
                        &mut server,
                        base_call_id + 1,
                        "write_rehydrated",
                        json!({
                            "path": "config.env.txt",
                            "content": UPDATED_ANCHORED_CONTENT,
                            "approved": false,
                        }),
                    );
                    assert_no_rpc_error(
                        &write_preview,
                        &format!("thread {thread_idx} iteration {iter} write preview"),
                    );
                    assert_no_raw_needles(
                        &write_preview.raw,
                        &format!("thread {thread_idx} iteration {iter} write preview"),
                    );
                    let write_preview_sc = structured(&write_preview);
                    assert_eq!(
                        write_preview_sc["requires_approval"],
                        json!(true),
                        "thread {thread_idx} iteration {iter} write preview must require approval"
                    );
                    let write_plan_digest = write_preview_sc["plan_digest"]
                        .as_str()
                        .expect("write plan_digest")
                        .to_string();

                    let write_token =
                        server.issue_ds_host_approval(&write_plan_digest, "test-host");
                    let write_commit = call_tool(
                        &mut server,
                        base_call_id + 2,
                        "write_rehydrated",
                        json!({
                            "path": "config.env.txt",
                            "content": UPDATED_ANCHORED_CONTENT,
                            "approved": true,
                            "host_approval_token": write_token.as_str(),
                        }),
                    );
                    assert_no_rpc_error(
                        &write_commit,
                        &format!("thread {thread_idx} iteration {iter} write commit"),
                    );
                    assert_no_raw_needles(
                        &write_commit.raw,
                        &format!("thread {thread_idx} iteration {iter} write commit"),
                    );
                    let write_commit_sc = structured(&write_commit);
                    assert_eq!(
                        write_commit_sc["committed"],
                        json!(true),
                        "thread {thread_idx} iteration {iter} write must commit"
                    );
                    let write_approval_id = write_commit_sc["approval_id"]
                        .as_str()
                        .expect("write commit must return approval_id");
                    assert!(
                        write_approval_id.starts_with("ds_appr_"),
                        "write approval_id must use the ds_appr_ prefix: {write_approval_id}"
                    );
                    assert!(
                        write_approval_id.contains(&pid_marker),
                        "write approval_id must include the process PID: {write_approval_id}"
                    );
                    approval_ids.push(write_approval_id.to_string());

                    let receipt_id = write_commit_sc["receipt_id"]
                        .as_str()
                        .expect("write commit must return receipt_id");
                    assert!(
                        !receipt_id.is_empty(),
                        "thread {thread_idx} iteration {iter} receipt_id must be non-empty"
                    );
                    let hunk_ids = write_commit_sc["hunk_ids"].clone();
                    assert_eq!(
                        fs::read(&config_path)
                            .expect("read config after write")
                            .as_slice(),
                        EXPECTED_AFTER_WRITE.as_bytes(),
                        "thread {thread_idx} iteration {iter} write must produce EXPECTED_AFTER_WRITE"
                    );

                    let undo_preview = call_tool(
                        &mut server,
                        base_call_id + 3,
                        "undo_rehydrated_hunks",
                        json!({
                            "receipt_id": receipt_id,
                            "hunk_ids": hunk_ids.clone(),
                            "approved": false,
                        }),
                    );
                    assert_no_rpc_error(
                        &undo_preview,
                        &format!("thread {thread_idx} iteration {iter} undo preview"),
                    );
                    assert_no_raw_needles(
                        &undo_preview.raw,
                        &format!("thread {thread_idx} iteration {iter} undo preview"),
                    );
                    let undo_preview_sc = structured(&undo_preview);
                    assert_eq!(
                        undo_preview_sc["requires_approval"],
                        json!(true),
                        "thread {thread_idx} iteration {iter} undo preview must require approval"
                    );
                    let undo_plan_digest = undo_preview_sc["plan_digest"]
                        .as_str()
                        .expect("undo plan_digest")
                        .to_string();

                    let undo_token =
                        server.issue_ds_host_approval(&undo_plan_digest, "test-host");
                    let undo_commit = call_tool(
                        &mut server,
                        base_call_id + 4,
                        "undo_rehydrated_hunks",
                        json!({
                            "receipt_id": receipt_id,
                            "hunk_ids": hunk_ids,
                            "approved": true,
                            "host_approval_token": undo_token.as_str(),
                        }),
                    );
                    assert_no_rpc_error(
                        &undo_commit,
                        &format!("thread {thread_idx} iteration {iter} undo commit"),
                    );
                    assert_no_raw_needles(
                        &undo_commit.raw,
                        &format!("thread {thread_idx} iteration {iter} undo commit"),
                    );
                    let undo_commit_sc = structured(&undo_commit);
                    assert_eq!(
                        undo_commit_sc["committed"],
                        json!(true),
                        "thread {thread_idx} iteration {iter} undo must commit"
                    );
                    let undo_approval_id = undo_commit_sc["approval_id"]
                        .as_str()
                        .expect("undo commit must return approval_id");
                    assert!(
                        undo_approval_id.starts_with("ds_appr_"),
                        "undo approval_id must use the ds_appr_ prefix: {undo_approval_id}"
                    );
                    assert!(
                        undo_approval_id.contains(&pid_marker),
                        "undo approval_id must include the process PID: {undo_approval_id}"
                    );
                    approval_ids.push(undo_approval_id.to_string());

                    assert_eq!(
                        fs::read(&config_path)
                            .expect("read config after undo")
                            .as_slice(),
                        ORIGINAL_CONFIG.as_bytes(),
                        "thread {thread_idx} iteration {iter} undo must restore ORIGINAL_CONFIG byte-for-byte"
                    );

                    receipt_ids.push(receipt_id.to_string());
                }

                (approval_ids, receipt_ids)
            }));
        }

        for handle in handles {
            let (approval_ids, receipt_ids) = handle.join().expect("worker thread panicked");
            all_approval_ids.extend(approval_ids);
            all_receipt_ids.extend(receipt_ids);
        }
    });

    assert!(
        !all_approval_ids.is_empty(),
        "concurrent stress run must collect approval_ids"
    );
    assert_eq!(
        all_approval_ids.len(),
        THREADS * CYCLES_PER_THREAD * 2,
        "8 threads x 10 cycles x 2 commits must yield 160 approval_ids"
    );
    let pid_marker = format!("_{}_", std::process::id());
    for id in &all_approval_ids {
        assert!(
            id.starts_with("ds_appr_"),
            "approval_id must use the ds_appr_ prefix: {id}"
        );
        assert!(
            id.contains(&pid_marker),
            "approval_id must include the process PID: {id}"
        );
    }
    let unique_approval_ids: std::collections::HashSet<String> =
        all_approval_ids.iter().cloned().collect();
    assert_eq!(
        unique_approval_ids.len(),
        THREADS * CYCLES_PER_THREAD * 2,
        "all 160 approval_ids must be globally unique across 8 concurrent threads"
    );

    assert_eq!(
        all_receipt_ids.len(),
        THREADS * CYCLES_PER_THREAD,
        "8 threads x 10 cycles must yield 80 receipt_ids"
    );
    for id in &all_receipt_ids {
        assert!(!id.is_empty(), "receipt_id must be non-empty");
        assert!(
            id.starts_with("ds_rcpt_"),
            "receipt_id must use the ds_rcpt_ prefix: {id}"
        );
    }
    let unique_receipt_ids: std::collections::HashSet<String> =
        all_receipt_ids.iter().cloned().collect();
    assert_eq!(
        unique_receipt_ids.len(),
        THREADS * CYCLES_PER_THREAD,
        "all 80 receipt_ids must be globally unique across 8 concurrent threads"
    );
}
