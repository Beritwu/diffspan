//! Black-box CLI & MCP integration wire tests for `diff-cli private-op` and `diffspan mcp`.
//!
//! Covers:
//! - Stdin/stdout dispatch of all 28 read-only private operations
//! - Feature-gated directory refusals when `directory` is disabled
//! - Malformed JSON / unknown op framing errors
//! - Three-port `context_pack` parity across `diff_sdk`, `diff-cli private-op`,
//!   and `diffspan mcp` (including cursor continuation and cross-session rejection)

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use diff_sdk::bm25_index::IndexConfig;
use diff_sdk::candidate_retrieval::{
    CandidateCorpusFile, CandidateSearchEntry, CandidateSearchQuery,
};
use diff_sdk::context_pack::{
    build_task_context_pack, continue_context_pack, ContextBudget, ContextCandidate,
    ContextCandidateKind, ContextSeed, ContinuationScope,
};
use diff_sdk::eval_baseline::{
    EvalBaselineManifest, EvalMetricEntry, EvalMetricUnit, EvalRunParams,
};
use diff_sdk::multi_hop_impact::{
    BridgeEdge, ImpactBudget, ImpactCandidate, ImpactObject, ImpactReviewRequest,
    IMPACT_SCHEMA_VERSION,
};
use diff_sdk::policy_governance::{ImpactPreview, RuleBinding, RuleContent, RuleScopeKey};
#[cfg(feature = "enterprise-self-host")]
use diff_sdk::project_isolation::ProjectScope;
use diff_sdk::proof_bundle::ProofBundle;
use diff_sdk::rerank_bench::{RerankCandidate, RerankMode};
use diff_sdk::scale_concurrency::ConcurrencyLevel;
use diff_sdk::searchable_segments::SegmentInput;
use diff_sdk::tree_restore_engine::TreeSnapshot as RestoreTreeSnapshot;
use diff_sdk::{
    ByteInput, CompareInput, CompareMode, CompareRequest, ContentRevision, SdkRequest, SourceInput,
};
use serde_json::{json, Value};

const MCP_PROTOCOL_VERSION: &str = "2025-06-18";

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "diffspan_priv_wire_{label}_{}_{}_{}",
            std::process::id(),
            nanos,
            seq
        ));
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_private_op_raw(stdin_text: &str) -> (i32, Value) {
    let payload = stdin_text.to_string();
    let mut child = Command::new(env!("CARGO_BIN_EXE_diff-cli"))
        .arg("private-op")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn diff-cli private-op");
    let mut handle = child.stdin.take().expect("stdin pipe");
    let writer = std::thread::spawn(move || {
        let _ = handle.write_all(payload.as_bytes());
    });
    let output: Output = child.wait_with_output().expect("wait for diff-cli");
    writer.join().expect("join stdin writer");

    let code = output.status.code().expect("diff-cli terminated by signal");
    let stdout = String::from_utf8(output.stdout).expect("stdout must be UTF-8");
    let parsed: Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("stdout is not valid JSON ({e}): {stdout}"));
    (code, parsed)
}

fn run_private_op_cli(request: &Value) -> (i32, Value) {
    run_private_op_raw(&request.to_string())
}

fn assert_ok_readonly(code: i32, resp: &Value, expected_op: &str) {
    assert_eq!(
        code, 0,
        "expected exit 0 for `{expected_op}`, got {code}: {resp}"
    );
    assert_eq!(
        resp["ok"], true,
        "expected ok=true for `{expected_op}`: {resp}"
    );
    assert_eq!(
        resp["read_only"], true,
        "expected read_only=true for `{expected_op}`: {resp}"
    );
    assert_eq!(
        resp["applicable"], false,
        "expected applicable=false for `{expected_op}`: {resp}"
    );
    assert_eq!(resp["op"], expected_op, "expected op={expected_op}: {resp}");
    assert!(
        resp["error"].is_null(),
        "unexpected error for `{expected_op}`: {resp}"
    );
}

#[cfg(any(
    not(feature = "enterprise-self-host"),
    not(feature = "multi-device-sync")
))]
fn assert_disabled_v1_op(code: i32, resp: &Value, expected_op: &str) {
    assert_eq!(
        code, 0,
        "expected graceful V1-disabled envelope for `{expected_op}`, got {code}: {resp}"
    );
    assert_eq!(
        resp["ok"], false,
        "expected ok=false for V1-disabled `{expected_op}`: {resp}"
    );
    assert_eq!(
        resp["read_only"], true,
        "expected read_only=true for V1-disabled `{expected_op}`: {resp}"
    );
    assert_eq!(
        resp["applicable"], false,
        "expected applicable=false for V1-disabled `{expected_op}`: {resp}"
    );
    assert_eq!(resp["op"], expected_op, "expected op={expected_op}: {resp}");
    assert_eq!(
        resp["error"]["code"], "unsupported_format",
        "expected unsupported_format for V1-disabled `{expected_op}`: {resp}"
    );
    let message = resp["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("disabled in V1 default build"),
        "expected V1-disabled message for `{expected_op}`: {resp}"
    );
}

struct McpChild {
    child: Child,
    stdin: std::process::ChildStdin,
    reader: BufReader<std::process::ChildStdout>,
}

impl McpChild {
    fn start(root: &Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_diffspan"))
            .arg("mcp")
            .arg("--root")
            .arg(root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn diffspan mcp");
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
                "clientInfo": { "name": "private-ops-wire", "version": "0.1.0" }
            }),
        );
        assert_eq!(
            init["result"]["protocolVersion"].as_str(),
            Some(MCP_PROTOCOL_VERSION),
            "MCP initialize failed: {init}"
        );
        me.notify("notifications/initialized", json!({}));
        me
    }

    fn request(&mut self, id: i64, method: &str, params: Value) -> Value {
        let line = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        })
        .to_string();
        writeln!(self.stdin, "{line}").expect("write json-rpc line");
        self.stdin.flush().expect("flush json-rpc line");
        let mut reply = String::new();
        let bytes = self
            .reader
            .read_line(&mut reply)
            .expect("read json-rpc reply");
        assert!(bytes > 0, "diffspan mcp closed stdout unexpectedly");
        serde_json::from_str(reply.trim())
            .unwrap_or_else(|e| panic!("invalid json-rpc reply ({e}): {reply}"))
    }

    fn notify(&mut self, method: &str, params: Value) {
        let line = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params
        })
        .to_string();
        writeln!(self.stdin, "{line}").expect("write notification");
        self.stdin.flush().expect("flush notification");
    }

    fn call_tool(&mut self, id: i64, name: &str, arguments: Value) -> Value {
        self.request(
            id,
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        )
    }

    fn shutdown(&mut self, id: i64) {
        let _ = self.request(id, "shutdown", json!({}));
    }
}

impl Drop for McpChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn inline_compare_sdk_request(id: &str, scope: &str, left: &str, right: &str) -> SdkRequest {
    SdkRequest {
        format: None,
        request: CompareRequest::new(
            id,
            scope,
            CompareMode::Exact,
            SourceInput::new("left.txt"),
            SourceInput::new("right.txt"),
        ),
        input: CompareInput::Inline {
            left: ByteInput::utf8(left),
            right: ByteInput::utf8(right),
        },
    }
}

#[test]
fn cli_private_op_covers_all_28_ops_readonly() {
    let dir = TempDirGuard::new("all28");
    let root = dir.path();
    let left_file = root.join("left.txt");
    let right_file = root.join("right.txt");
    let volume_dir = root.join("index_vol");
    fs::write(&left_file, b"retention_days = 30\n").unwrap();
    fs::write(&right_file, b"retention_days = 45\n").unwrap();
    #[cfg(feature = "enterprise-self-host")]
    fs::create_dir_all(&volume_dir).unwrap();

    let sdk_req = inline_compare_sdk_request("req-1", "policy.txt", "a\n", "b\n");
    let root_str = root.to_string_lossy().into_owned();
    let sample_rev = ContentRevision::of_bytes(b"retention_days = 30\n");

    let seg_input = SegmentInput {
        segment_id: "seg-1".to_string(),
        scope_id: "scope-a".to_string(),
        object_path: "docs/policy.txt".to_string(),
        revision: sample_rev.clone(),
        parser_version: "text/1".to_string(),
        source_text: "retention_days policy requires audit".to_string(),
        missing_ranges: Vec::new(),
        byte_ranges: vec![(0, 36)],
        line: Some(1),
        column: Some("1".to_string()),
        field_name: Some("retention_days".to_string()),
    };

    let candidate_query = CandidateSearchQuery {
        entries: vec![CandidateSearchEntry::FileExcerpt {
            path: "query.txt".to_string(),
            content: b"retention_days policy".to_vec(),
        }],
        authorized_roots: vec!["workspace".to_string()],
        candidate_pool: vec![CandidateCorpusFile {
            path: "workspace/policy.txt".to_string(),
            bytes: b"retention_days policy audit".to_vec(),
            revision: Some(ContentRevision::of_bytes(b"retention_days policy audit")),
        }],
        top_k: 5,
    };

    let impact_seed_bytes = b"retention_days = 30; downstream".to_vec();
    let impact_child_bytes = b"uses retention_days".to_vec();
    let mut impact_objects = BTreeMap::new();
    impact_objects.insert(
        "seed.txt".to_string(),
        ImpactObject {
            object_id: "seed.txt".to_string(),
            bytes: Some(impact_seed_bytes),
            before: Some("retention_days = 30".to_string()),
            after: Some("retention_days = 45".to_string()),
            change_span: None,
            read_authorized: true,
        },
    );
    impact_objects.insert(
        "child.txt".to_string(),
        ImpactObject {
            object_id: "child.txt".to_string(),
            bytes: Some(impact_child_bytes.clone()),
            before: None,
            after: None,
            change_span: None,
            read_authorized: true,
        },
    );
    let mut impact_edge = BridgeEdge::new("seed.txt", "child.txt", "retention_days");
    impact_edge.target_revision = Some(ContentRevision::of_bytes(&impact_child_bytes));
    let impact_graph = ImpactReviewRequest {
        schema_version: IMPACT_SCHEMA_VERSION.to_string(),
        seed: "seed.txt".to_string(),
        objects: impact_objects,
        edges: vec![impact_edge],
        budget: ImpactBudget::new(2, 4, 16, 1000),
    };

    let rule_content = RuleContent {
        name: "pii_redaction".to_string(),
        threshold: 0.85,
        required: true,
        required_capabilities: vec!["pii_scan".to_string()],
        scope: "docs/**".to_string(),
        params: json!({ "mode": "strict" }),
    };
    let rule_binding = RuleBinding {
        rule_id: "rule-1".to_string(),
        version: 1,
        name: "pii_redaction".to_string(),
        owner: "alice".to_string(),
        valid_from_ms: 0,
        valid_until_ms: 1_000_000,
        required_capabilities: vec!["pii_scan".to_string()],
        priority: 10,
        content_digest: RuleBinding::content_digest_of(&rule_content),
        content: rule_content,
        impact_preview: ImpactPreview {
            prior_version: None,
            changes: Vec::new(),
            parameters_changed: false,
        },
        rollback_of: None,
        forward_dated: false,
    };

    let proof_bundle = ProofBundle {
        engine_revision: "0.1.0".to_string(),
        input_digest: sample_rev.clone(),
        rule_version: "1".to_string(),
        effective_rule_digest: ContentRevision::of_bytes(b"rule-v1"),
        left_locators: vec!["left.txt".to_string()],
        right_locators: vec!["right.txt".to_string()],
        coverage_complete: true,
        errors: Vec::new(),
        attachments: Vec::new(),
        shareable_redacted_summary: "1 change".to_string(),
        recomputable_origin_refs: vec!["left.txt".to_string()],
        bundle_integrity_digest: ContentRevision("blake3:placeholder".to_string()),
    };

    let eval_manifest = EvalBaselineManifest {
        schema_version: "diff-sdk/eval-baseline/1".to_string(),
        baseline_id: "base-1".to_string(),
        dataset: "policy-set".to_string(),
        model: "deterministic".to_string(),
        prompt_template: "none".to_string(),
        params: EvalRunParams::default(),
        run_batch: "batch-1".to_string(),
        canonical_input_digest: Some("blake3:in".to_string()),
        canonical_output_digest: Some("blake3:out".to_string()),
        rule_version: "1".to_string(),
        metric_units: vec![EvalMetricEntry {
            name: "exact_match_rate".to_string(),
            value: 1.0,
            unit: EvalMetricUnit::Fraction,
        }],
        expected_sample_ids: vec!["s1".to_string()],
    };

    let ctx_candidates = vec![ContextCandidate {
        ref_id: "seed.md".to_string(),
        locator: "seed.md#L1".to_string(),
        source_location: "seed.md".to_string(),
        critical: true,
        body: "retention_days = 30".to_string(),
        revision: ContentRevision::of_bytes(b"retention_days = 30"),
        origin: "seed".to_string(),
        kind: ContextCandidateKind::SourceExcerpt,
    }];

    let _cfg_marker = IndexConfig::new("1", 30);

    let ops: Vec<(&str, Value)> = vec![
        (
            "scope_guard",
            json!({
                "contexts": [{
                    "context_id": "ctx-alpha",
                    "principal_id": "alice",
                    "account_id": "acct-1",
                    "token_binding": "tok-1",
                    "roots": [root_str]
                }],
                "context_id": "ctx-alpha",
                "principal_id": "alice",
                "token_binding": "tok-1",
                "request": sdk_req
            }),
        ),
        ("cabi_probe", json!({ "request": sdk_req })),
        (
            "searchable_segments",
            json!({
                "authorized_scopes": ["scope-a"],
                "entries": [seg_input]
            }),
        ),
        (
            "bm25_index",
            json!({
                "rule_version": "1",
                "retention_days": 30,
                "authorized_scopes": ["scope-a"],
                "query": "retention_days",
                "limit": 5,
                "inputs": [seg_input]
            }),
        ),
        (
            "candidate_retrieval",
            json!({ "action": "search", "query": candidate_query }),
        ),
        (
            "rerank_bench",
            json!({
                "action": "rerank",
                "mode": RerankMode::NoModelBaseline,
                "top_k": 5,
                "candidates": [RerankCandidate {
                    id: "cand-1".to_string(),
                    diff_fact_digest: "blake3:fact1".to_string(),
                    scope_id: "scope-a".to_string(),
                    evidence_kind: "policy".to_string(),
                    content: b"retention_days".to_vec(),
                    authorized: true,
                }]
            }),
        ),
        (
            "lineage_history",
            json!({ "action": "lineage", "observations": [] }),
        ),
        (
            "cross_format_alias",
            json!({ "action": "trace", "facts": [], "alias_table": [] }),
        ),
        (
            "multi_hop_impact",
            json!({
                "action": "verify",
                "graph": impact_graph,
                "candidates": [ImpactCandidate {
                    object_id: "child.txt".to_string(),
                    read_authorized: true,
                    expected_revision: Some(ContentRevision::of_bytes(&impact_child_bytes)),
                }]
            }),
        ),
        (
            "stale_recheck",
            json!({ "action": "classify", "claims": [] }),
        ),
        (
            "context_pack",
            json!({
                "action": "build",
                "budget": ContextBudget { max_bytes: 1024, max_fragments: 4 },
                "seed": ContextSeed {
                    seed_id: "seed-1".to_string(),
                    change_id: "chg-1".to_string(),
                },
                "candidates": ctx_candidates
            }),
        ),
        (
            "proof_bundle",
            json!({
                "bundle": proof_bundle,
                "originals_available": true,
                "seal": true
            }),
        ),
        (
            "policy_governance",
            json!({
                "scope": RuleScopeKey::new("org-1", "proj-1", "ds-1"),
                "host_capabilities": ["pii_scan"],
                "binding": rule_binding,
                "now_ms": 100
            }),
        ),
        (
            "scale_concurrency",
            json!({
                "action": "scheduler",
                "level": ConcurrencyLevel::C8,
                "quotas": { "proj-1": { "max_queue_depth": 4, "op_timeout_ms": 1000 } },
                "ops": [{ "project_id": "proj-1", "op_id": "op-1", "payload_fingerprint": 99 }]
            }),
        ),
        (
            "host_workspace_pilot",
            json!({ "action": "classify", "left": [], "right": [] }),
        ),
        (
            "work_product_guard",
            json!({ "action": "preview", "artifacts": [] }),
        ),
        (
            "merge_preview",
            json!({ "base": "a\nb\nc\n", "left": "A\nb\nc\n", "right": "a\nb\nc\n" }),
        ),
        (
            "tree_three_way_merge",
            json!({ "base": {}, "left": {}, "right": {}, "resolutions": {} }),
        ),
        (
            "tree_restore_engine",
            json!({
                "action": "renames",
                "earlier": RestoreTreeSnapshot::new(1, "g1", 100, true, Vec::new()),
                "later": RestoreTreeSnapshot::new(2, "g2", 200, true, Vec::new())
            }),
        ),
        (
            "desktop_workbench_readonly",
            json!({
                "left_files": [left_file.to_string_lossy()],
                "right_files": [right_file.to_string_lossy()],
                "open_viewer": true
            }),
        ),
        (
            "eval_baseline",
            json!({
                "action": "pair",
                "baseline": eval_manifest,
                "baseline_samples": [],
                "candidate_samples": []
            }),
        ),
        (
            "ci_verdict_report",
            json!({ "action": "verdict", "items": [], "strip_ephemeral": true }),
        ),
        ("git_style_organizer", json!({ "workspace_root": root_str })),
    ];

    assert_eq!(ops.len(), 23, "expected all 23 V1 default private ops");
    for &(op_name, ref payload) in &ops {
        let (code, resp) = run_private_op_cli(&json!({
            "op": op_name,
            "payload": payload
        }));
        assert_ok_readonly(code, &resp, op_name);
    }

    let (code, resp) = run_private_op_cli(&json!({ "op": "entitlements", "payload": {} }));
    assert_disabled_v1_op(code, &resp, "entitlements");

    #[cfg(feature = "enterprise-self-host")]
    let project_scope = json!(ProjectScope {
        org_id: "org-1".to_string(),
        project_id: "proj-1".to_string(),
    });
    #[cfg(not(feature = "enterprise-self-host"))]
    let project_scope = json!({ "org_id": "org-1", "project_id": "proj-1" });

    let enterprise_ops: Vec<(&str, Value)> = vec![
        (
            "self_host_service",
            json!({
                "index_volume": volume_dir.to_string_lossy(),
                "disk_budget_bytes": 1_000_000,
                "simulated_free_bytes": 1_000_000,
                "read_only_mounts": ["docs"],
                "docs": [{ "doc_id": "d1", "scope": "docs", "text": "retention policy" }],
                "authorized_mounts": ["docs"],
                "query": "retention",
                "left_text": "alpha\n",
                "right_text": "beta\n"
            }),
        ),
        (
            "project_isolation",
            json!({
                "scope": project_scope,
                "principal": "alice",
                "documents": [],
                "test_backup_restore": true
            }),
        ),
        (
            "enterprise_release_pack",
            json!({ "action": "pack", "components": [] }),
        ),
    ];
    let sync_ops: Vec<(&str, Value)> = vec![(
        "sync_endpoint_engine",
        json!({
            "action": "transfer",
            "payload_text": "sync transfer payload",
            "chunk_size": 8
        }),
    )];
    assert_eq!(
        ops.len() + enterprise_ops.len() + sync_ops.len(),
        27,
        "expected all 27 feature-routed private ops (+1 entitlements = 28 total)"
    );

    for &(op_name, ref payload) in &enterprise_ops {
        let (code, resp) = run_private_op_cli(&json!({
            "op": op_name,
            "payload": payload
        }));
        #[cfg(feature = "enterprise-self-host")]
        assert_ok_readonly(code, &resp, op_name);
        #[cfg(not(feature = "enterprise-self-host"))]
        assert_disabled_v1_op(code, &resp, op_name);
    }
    for &(op_name, ref payload) in &sync_ops {
        let (code, resp) = run_private_op_cli(&json!({
            "op": op_name,
            "payload": payload
        }));
        #[cfg(feature = "multi-device-sync")]
        assert_ok_readonly(code, &resp, op_name);
        #[cfg(not(feature = "multi-device-sync"))]
        assert_disabled_v1_op(code, &resp, op_name);
    }
}

#[test]
fn cli_private_op_rejects_invalid_json_unknown_op_and_respects_directory_gate() {
    let (bad_code, bad_resp) = run_private_op_raw("{not-json");
    assert_eq!(bad_code, 1);
    assert_eq!(bad_resp["ok"], false);
    assert_eq!(bad_resp["error"]["code"], "invalid_json");

    let (unk_code, unk_resp) = run_private_op_cli(&json!({
        "op": "nonexistent_private_op",
        "payload": {}
    }));
    assert_eq!(unk_code, 0);
    assert_eq!(unk_resp["ok"], false);
    assert_eq!(unk_resp["error"]["code"], "invalid_request");

    let (removed_code, removed_resp) = run_private_op_cli(&json!({
        "op": "saved_checks_alerts",
        "payload": { "action": "alerts", "deliveries": [], "principal": "ops" }
    }));
    assert_eq!(removed_code, 0);
    assert_eq!(removed_resp["ok"], false);
    assert_eq!(removed_resp["error"]["code"], "invalid_request");
    assert!(
        removed_resp["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("unknown private op"),
        "saved_checks_alerts must be permanently removed: {removed_resp}"
    );

    let gated_req = json!({
        "op": "work_product_guard",
        "payload": {
            "require_directory": true,
            "action": "preview",
            "artifacts": []
        }
    });
    let (gate_code, gate_resp) = run_private_op_cli(&gated_req);
    assert_eq!(gate_code, 0);
    #[cfg(not(feature = "directory"))]
    {
        assert_eq!(gate_resp["ok"], false);
        assert_eq!(gate_resp["error"]["code"], "unsupported_format");
    }
    #[cfg(feature = "directory")]
    {
        assert_ok_readonly(gate_code, &gate_resp, "work_product_guard");
    }
}

#[test]
fn context_pack_three_port_parity_sdk_cli_and_mcp() {
    let dir = TempDirGuard::new("ctx_parity");
    let root = dir.path();

    let files: [(&str, &[u8], bool); 3] = [
        (
            "alpha_seed.md",
            b"retention_days policy baseline is thirty days",
            true,
        ),
        (
            "beta_notes.txt",
            b"retention_days audit retention_days secondary detail",
            false,
        ),
        (
            "gamma_extra.md",
            b"retention_days archive compliance supplemental text",
            false,
        ),
    ];

    for (rel, content, _) in &files {
        fs::write(root.join(rel), content).unwrap();
    }

    let query = "retention_days";
    let budget = ContextBudget {
        max_bytes: 256,
        max_fragments: 1,
    };
    let seed = ContextSeed {
        seed_id: "pack-parity-1".to_string(),
        change_id: query.to_string(),
    };
    let candidates: Vec<ContextCandidate> = files
        .iter()
        .map(|(rel, bytes, critical)| ContextCandidate {
            ref_id: (*rel).to_string(),
            locator: format!("{rel}#L1"),
            source_location: (*rel).to_string(),
            critical: *critical,
            body: String::from_utf8_lossy(bytes).into_owned(),
            revision: ContentRevision::of_bytes(bytes),
            origin: if *critical {
                "seed".to_string()
            } else {
                "candidate".to_string()
            },
            kind: ContextCandidateKind::SourceExcerpt,
        })
        .collect();

    // Port 1: diff_sdk direct call
    let sdk_page1 = build_task_context_pack(budget, &seed, &candidates);

    // Port 2: diff-cli private-op
    let (cli_code1, cli_resp1) = run_private_op_cli(&json!({
        "op": "context_pack",
        "payload": {
            "action": "build",
            "budget": budget,
            "seed": seed,
            "candidates": candidates
        }
    }));
    assert_ok_readonly(cli_code1, &cli_resp1, "context_pack");
    let cli_page1 = &cli_resp1["result"];

    // Port 3: diffspan mcp
    let mut mcp = McpChild::start(root);
    let mcp_resp1 = mcp.call_tool(
        2,
        "context_pack",
        json!({
            "query": query,
            "seed_paths": ["alpha_seed.md"],
            "candidate_roots": ["beta_notes.txt", "gamma_extra.md"],
            "max_bytes": budget.max_bytes,
            "budget_fragments": budget.max_fragments,
            "session_id": "parity-sess"
        }),
    );
    assert_eq!(
        mcp_resp1["result"]["isError"], false,
        "MCP error: {mcp_resp1}"
    );
    let mcp_page1 = &mcp_resp1["result"]["structuredContent"];

    // Assert 3-port parity on Page 1.
    let sdk_p1_val = serde_json::to_value(&sdk_page1).unwrap();
    assert_eq!(cli_page1, &sdk_p1_val);
    assert_eq!(mcp_page1["read_only"], true);
    assert_eq!(mcp_page1["executed_instructions"], false);
    assert_eq!(mcp_page1["distinct_sources_preserved"], true);
    assert_eq!(mcp_page1["used_bytes"], sdk_p1_val["used_bytes"]);
    assert_eq!(mcp_page1["fragments"], sdk_p1_val["fragments"]);
    assert_eq!(mcp_page1["omitted"], sdk_p1_val["omitted"]);
    assert_eq!(
        mcp_page1["continuation"]["pending_refs"],
        sdk_p1_val["continuation"]["pending_refs"]
    );

    // Page 2 continuation parity across all 3 ports.
    let sdk_cursor1 = sdk_page1.continuation.clone().expect("sdk cursor page 1");
    let mcp_cursor1 = mcp_page1["continuation"]["token"]
        .as_str()
        .expect("mcp cursor token")
        .to_string();

    let scope = ContinuationScope {
        authorized_scope: true,
        revoked: false,
        expired: false,
        disconnected: false,
    };
    let sdk_page2 = continue_context_pack(budget, &seed, &candidates, &sdk_cursor1, &scope);

    let (cli_code2, cli_resp2) = run_private_op_cli(&json!({
        "op": "context_pack",
        "payload": {
            "action": "continue",
            "budget": budget,
            "seed": seed,
            "candidates": candidates,
            "cursor": sdk_cursor1,
            "scope": {
                "authorized_scope": true,
                "revoked": false,
                "expired": false,
                "disconnected": false
            }
        }
    }));
    assert_ok_readonly(cli_code2, &cli_resp2, "context_pack");
    let cli_page2 = &cli_resp2["result"];

    // Cross-session attempt on MCP must be rejected without consuming cursor.
    let mcp_bad = mcp.call_tool(
        3,
        "context_pack_continue",
        json!({
            "cursor": mcp_cursor1,
            "session_id": "foreign-session"
        }),
    );
    assert!(mcp_bad.get("error").is_some(), "foreign session must fail");

    let mcp_resp2 = mcp.call_tool(
        4,
        "context_pack_continue",
        json!({
            "cursor": mcp_cursor1,
            "session_id": "parity-sess"
        }),
    );
    assert_eq!(
        mcp_resp2["result"]["isError"], false,
        "MCP page 2 error: {mcp_resp2}"
    );
    let mcp_page2 = &mcp_resp2["result"]["structuredContent"];

    let sdk_p2_val = serde_json::to_value(&sdk_page2).unwrap();
    assert_eq!(cli_page2, &sdk_p2_val);
    assert_eq!(mcp_page2["used_bytes"], sdk_p2_val["used_bytes"]);
    assert_eq!(mcp_page2["fragments"], sdk_p2_val["fragments"]);
    assert_eq!(mcp_page2["omitted"], sdk_p2_val["omitted"]);
    assert_eq!(mcp_page2["executed_instructions"], false);

    mcp.shutdown(5);
}

#[test]
fn cli_private_op_ai_draft_groups_roundtrip() {
    let (code, resp) = run_private_op_cli(&json!({
        "op": "ai_draft_groups",
        "payload": {
            "action": "both",
            "baseline_index": 0,
            "members": [
                { "draft": { "name": "v1.txt", "bytes": b"alpha\nbeta\n".to_vec() }, "dialect": "text" },
                { "draft": { "name": "v2.txt", "bytes": b"alpha\nBETA\n".to_vec() }, "dialect": "text" }
            ]
        }
    }));
    assert_ok_readonly(code, &resp, "ai_draft_groups");
    assert!(resp["result"].is_object(), "expected result object: {resp}");
}

#[test]
fn cli_private_op_cleanup_quarantine_preflight_roundtrip() {
    let dir = TempDirGuard::new("cleanup_q");
    let cleanup_root = dir.path().join("cleanup_root");
    let staging_root = dir.path().join("cleanup_staging");
    fs::create_dir_all(&cleanup_root).unwrap();
    fs::create_dir_all(&staging_root).unwrap();
    fs::write(cleanup_root.join("scratch.tmp"), b"scratch bytes\n").unwrap();

    let (code, resp) = run_private_op_cli(&json!({
        "op": "cleanup_quarantine",
        "payload": {
            "action": "preflight",
            "request": {
                "root": cleanup_root.to_string_lossy(),
                "staging_root": staging_root.to_string_lossy(),
                "items": [],
                "authorization": Value::Null,
                "budget": {
                    "staging_free_bytes": 1_048_576_u64,
                    "recovery_free_bytes": 1_048_576_u64,
                    "required_staging_free_bytes": 1_024_u64,
                    "required_recovery_free_bytes": 1_024_u64
                },
                "same_volume": true,
                "now_unix_seconds": 1_700_000_000_u64,
                "protected_rel_paths": []
            },
            "read_only_overrides": []
        }
    }));
    assert_ok_readonly(code, &resp, "cleanup_quarantine");
    assert!(resp["result"].is_object(), "expected result object: {resp}");
}

#[test]
fn cli_private_op_sync_conflict_soak_and_conflicts_roundtrip() {
    let (soak_code, soak_resp) = run_private_op_cli(&json!({
        "op": "sync_conflict_soak",
        "payload": { "action": "default_soak" }
    }));

    let rev_base = ContentRevision::of_bytes(b"v0");
    let rev_a = ContentRevision::of_bytes(b"v1-a");
    let rev_b = ContentRevision::of_bytes(b"v1-b");
    let (conf_code, conf_resp) = run_private_op_cli(&json!({
        "op": "sync_conflict_soak",
        "payload": {
            "action": "conflicts",
            "now_unix_ms": 1_000_u64,
            "policy": "keep_both",
            "observations": {
                "notes.md": {
                    "baseline": {
                        "revision": rev_base,
                        "new_path": Value::Null,
                        "produced_unix_ms": 100_u64,
                        "tombstone_expiry_unix_ms": Value::Null
                    },
                    "endpoint_a": {
                        "revision": rev_a,
                        "new_path": Value::Null,
                        "produced_unix_ms": 200_u64,
                        "tombstone_expiry_unix_ms": Value::Null
                    },
                    "endpoint_b": {
                        "revision": rev_b,
                        "new_path": Value::Null,
                        "produced_unix_ms": 300_u64,
                        "tombstone_expiry_unix_ms": Value::Null
                    }
                }
            }
        }
    }));

    #[cfg(feature = "multi-device-sync")]
    {
        assert_ok_readonly(soak_code, &soak_resp, "sync_conflict_soak");
        assert!(
            soak_resp["result"].is_object(),
            "expected default_soak result object: {soak_resp}"
        );
        assert_ok_readonly(conf_code, &conf_resp, "sync_conflict_soak");
        assert!(
            conf_resp["result"].is_object(),
            "expected conflicts result object: {conf_resp}"
        );
    }
    #[cfg(not(feature = "multi-device-sync"))]
    {
        assert_disabled_v1_op(soak_code, &soak_resp, "sync_conflict_soak");
        assert_disabled_v1_op(conf_code, &conf_resp, "sync_conflict_soak");
    }
}

#[test]
fn cli_private_op_eval_thresholds_budget_roundtrip() {
    let (code, resp) = run_private_op_cli(&json!({
        "op": "eval_thresholds",
        "payload": {
            "action": "budget",
            "decls": [
                {
                    "name": "accuracy",
                    "label": "Exact Match Accuracy",
                    "direction": "higher_better",
                    "unit": "percentage_points",
                    "max_pp_degradation": 2.0,
                    "max_relative_degradation": 0.05
                }
            ],
            "pairs": [
                {
                    "name": "accuracy",
                    "baseline": { "name": "accuracy", "value": 95.0, "unit": "percentage_points" },
                    "candidate": { "name": "accuracy", "value": 94.5, "unit": "percentage_points" }
                }
            ]
        }
    }));
    assert_ok_readonly(code, &resp, "eval_thresholds");
    assert!(resp["result"].is_object(), "expected result object: {resp}");
}

#[test]
fn cli_private_op_action_pr_runner_compare_roundtrip() {
    let (code, resp) = run_private_op_cli(&json!({
        "op": "action_pr_runner",
        "payload": {
            "action": "compare",
            "config": {
                "expected_engine_version": "0.1.0",
                "trusted_rule_sources": ["rules/default.json"],
                "baseline_commit_sha": "1111111111111111111111111111111111111111",
                "allow_shallow_clone": false
            },
            "request": {
                "job_id": "pr-job-1",
                "base_commit_sha": "1111111111111111111111111111111111111111",
                "candidate_commit_sha": "2222222222222222222222222222222222222222",
                "rule_digest": "blake3:2222222222222222222222222222222222222222222222222222222222222222",
                "config_checksum": Value::Null,
                "engine_version": "0.1.0",
                "merge_base_commit_sha": "1111111111111111111111111111111111111111"
            },
            "left_text": "alpha\nbeta\n",
            "right_text": "alpha\nBETA\n"
        }
    }));
    assert_ok_readonly(code, &resp, "action_pr_runner");
    assert!(resp["result"].is_object(), "expected result object: {resp}");
}

#[test]
fn cli_private_op_eval_history_replay_timeline_roundtrip() {
    let (code, resp) = run_private_op_cli(&json!({
        "op": "eval_history_replay",
        "payload": {
            "action": "timeline",
            "boundaries": [{
                "metric": "accuracy",
                "direction": "higher_better",
                "unit": "percentage_points",
                "boundary": 90.0
            }],
            "runs": [
                {
                    "run_id": "r1",
                    "rule_version": "1",
                    "model_alias": "m1",
                    "recorded_at_ms": 1000,
                    "samples": [],
                    "metrics": [{
                        "name": "accuracy",
                        "value": 92.0,
                        "unit": "percentage_points"
                    }]
                },
                {
                    "run_id": "r2",
                    "rule_version": "1",
                    "model_alias": "m1",
                    "recorded_at_ms": 2000,
                    "samples": [],
                    "metrics": [{
                        "name": "accuracy",
                        "value": 88.0,
                        "unit": "percentage_points"
                    }]
                }
            ],
            "transitions": [{
                "baseline_id": "r1",
                "candidate_id": "r2",
                "rule_version": "1",
                "model_alias": "m1"
            }]
        }
    }));
    assert_ok_readonly(code, &resp, "eval_history_replay");
    assert!(resp["result"].is_object(), "expected result object: {resp}");
}

#[test]
fn cli_private_op_eval_ci_release_evaluate_roundtrip() {
    let (code, resp) = run_private_op_cli(&json!({
        "op": "eval_ci_release",
        "payload": {
            "action": "evaluate",
            "selected_groups": [],
            "groups": [],
            "samples": [],
            "checks": []
        }
    }));
    assert_ok_readonly(code, &resp, "eval_ci_release");
    assert!(resp["result"].is_object(), "expected result object: {resp}");
}

#[test]
fn cli_private_op_audit_retention_acceptance_evaluate_roundtrip() {
    let (code, resp) = run_private_op_cli(&json!({
        "op": "audit_retention_acceptance",
        "payload": {
            "action": "evaluate",
            "max_clock_skew_seconds": 60,
            "now_unix_seconds": 1000,
            "items": [],
            "holds": [],
            "chain": [],
            "restores": [],
            "clock_observations": []
        }
    }));
    assert_ok_readonly(code, &resp, "audit_retention_acceptance");
    assert!(resp["result"].is_object(), "expected result object: {resp}");
}

#[test]
fn cli_private_op_membership_lifecycle_roundtrip() {
    let (code, resp) = run_private_op_cli(&json!({
        "op": "membership_lifecycle",
        "payload": {
            "verifier_state": "available",
            "grants": [{
                "grant_id": "g1",
                "origin": "core_direct",
                "is_gift": false,
                "expires_at_ms": 9_999_999,
                "revoked": false
            }],
            "authorized_dirs": ["workspace-a"],
            "now_ms": 1000,
            "gate_feature": "context_pack",
            "gate_dir": "workspace-a"
        }
    }));
    assert_ok_readonly(code, &resp, "membership_lifecycle");
    assert!(resp["result"].is_object(), "expected result object: {resp}");
}

#[test]
fn cli_private_op_draft_retain_merge_preview_roundtrip() {
    let (code, resp) = run_private_op_cli(&json!({
        "op": "draft_retain_merge",
        "payload": {
            "action": "preview",
            "left_text": "alpha\n\nbeta\n",
            "right_text": "alpha\n\nbeta\n\ngamma\n",
            "decisions": []
        }
    }));
    assert_ok_readonly(code, &resp, "draft_retain_merge");
    assert!(resp["result"].is_object(), "expected result object: {resp}");
}

#[test]
fn cli_private_op_desktop_organizer_flows_preview_and_status_roundtrip() {
    let dir = TempDirGuard::new("desktop_org");
    let workspace_root = dir.path().join("workspace");
    let quarantine_root = dir.path().join("quarantine");
    fs::create_dir_all(&workspace_root).unwrap();
    fs::create_dir_all(&quarantine_root).unwrap();
    fs::write(workspace_root.join("sample.txt"), b"organizer sample\n").unwrap();

    let (prev_code, prev_resp) = run_private_op_cli(&json!({
        "op": "desktop_organizer_flows",
        "payload": {
            "action": "preview",
            "root": workspace_root.to_string_lossy(),
            "quarantine_root": quarantine_root.to_string_lossy(),
            "now_unix_seconds": 1_700_000_000_u64,
            "select_all_reclaimable": false,
            "prepare_quarantine": false,
            "confirm_quarantine": false
        }
    }));
    assert_ok_readonly(prev_code, &prev_resp, "desktop_organizer_flows");
    assert!(
        prev_resp["result"].is_object(),
        "expected preview result object: {prev_resp}"
    );

    let (status_code, status_resp) = run_private_op_cli(&json!({
        "op": "desktop_organizer_flows",
        "payload": {
            "action": "status"
        }
    }));
    assert_ok_readonly(status_code, &status_resp, "desktop_organizer_flows");
    assert!(
        status_resp["result"].is_object(),
        "expected status result object: {status_resp}"
    );
}

#[test]
fn cli_private_op_desktop_organizer_flows_history_and_selective_undo() {
    let dir = TempDirGuard::new("desktop_org_p0");
    let workspace_root = dir.path().join("workspace");
    let quarantine_root = dir.path().join("quarantine");
    fs::create_dir_all(workspace_root.join("cache")).unwrap();
    fs::create_dir_all(&quarantine_root).unwrap();
    let a_bytes = b"cache-a-bytes";
    let b_bytes = b"cache-b-bytes-longer";
    fs::write(workspace_root.join("cache/a.tmp"), a_bytes).unwrap();
    fs::write(workspace_root.join("cache/b.tmp"), b_bytes).unwrap();

    // First open with `prior_sizes: null`: history is insufficient and no
    // recent deltas may be fabricated.
    let (code, resp) = run_private_op_cli(&json!({
        "op": "desktop_organizer_flows",
        "payload": {
            "action": "preview",
            "root": workspace_root.to_string_lossy(),
            "quarantine_root": quarantine_root.to_string_lossy(),
            "now_unix_seconds": 1_700_000_000_u64,
            "prior_sizes": Value::Null,
            "select_all_reclaimable": true,
            "prepare_quarantine": true,
            "confirm_quarantine": true
        }
    }));
    assert_ok_readonly(code, &resp, "desktop_organizer_flows");
    let result = &resp["result"];
    assert_eq!(
        result["analysis"]["history_insufficient"], true,
        "expected history_insufficient=true: {resp}"
    );
    assert_eq!(
        result["analysis"]["deltas"],
        json!([]),
        "expected no fabricated deltas: {resp}"
    );
    assert_eq!(
        result["analysis"]["recent_delta_bytes"], 0,
        "expected zero recent_delta_bytes: {resp}"
    );
    assert_eq!(
        result["quarantine_report"]["quarantined"]
            .as_array()
            .map(Vec::len),
        Some(2),
        "expected both cache files quarantined: {resp}"
    );
    assert!(!workspace_root.join("cache/a.tmp").exists());
    assert!(!workspace_root.join("cache/b.tmp").exists());

    // Second CLI call over the existing quarantine root with
    // `confirm_quarantine: false`: selective `undo_paths` restores only
    // `cache/b.tmp` and leaves `cache/a.tmp` quarantined.
    let (undo_code, undo_resp) = run_private_op_cli(&json!({
        "op": "desktop_organizer_flows",
        "payload": {
            "action": "preview",
            "root": workspace_root.to_string_lossy(),
            "quarantine_root": quarantine_root.to_string_lossy(),
            "now_unix_seconds": 1_700_000_000_u64,
            "prior_sizes": Value::Null,
            "select_all_reclaimable": false,
            "prepare_quarantine": false,
            "confirm_quarantine": false,
            "undo_paths": ["cache/b.tmp"],
            "verify_restored_paths": ["cache/b.tmp", "cache/a.tmp"]
        }
    }));
    assert_ok_readonly(undo_code, &undo_resp, "desktop_organizer_flows");
    let undo_result = &undo_resp["result"];
    assert_eq!(
        undo_result["undo_report"]["restored"]
            .as_array()
            .map(Vec::len),
        Some(1),
        "expected exactly one selectively restored item: {undo_resp}"
    );
    assert_eq!(
        undo_result["undo_report"]["restored"][0]["rel_path"], "cache/b.tmp",
        "expected cache/b.tmp restored: {undo_resp}"
    );
    assert_eq!(
        undo_result["undo_report"]["all_verified"], true,
        "expected selective undo verified: {undo_resp}"
    );
    assert_eq!(
        undo_result["verified_restores"]["cache/b.tmp"], true,
        "expected restored file to verify: {undo_resp}"
    );
    assert_eq!(
        undo_result["verified_restores"]["cache/a.tmp"], false,
        "expected still-quarantined file to fail verification: {undo_resp}"
    );
    assert_eq!(
        fs::read(workspace_root.join("cache/b.tmp")).unwrap(),
        b_bytes,
        "cache/b.tmp must be restored byte-for-byte"
    );
    assert!(
        !workspace_root.join("cache/a.tmp").exists(),
        "cache/a.tmp must remain quarantined"
    );
    assert!(
        quarantine_root.join("quarantine/cache/a.tmp").is_file(),
        "cache/a.tmp must remain staged in quarantine"
    );

    // Third CLI call with `confirm_quarantine: false` and `undo: true`
    // restores the remaining active quarantine record.
    let (all_code, all_resp) = run_private_op_cli(&json!({
        "op": "desktop_organizer_flows",
        "payload": {
            "action": "preview",
            "root": workspace_root.to_string_lossy(),
            "quarantine_root": quarantine_root.to_string_lossy(),
            "now_unix_seconds": 1_700_000_000_u64,
            "prior_sizes": Value::Null,
            "confirm_quarantine": false,
            "undo": true,
            "verify_restored_paths": ["cache/a.tmp"]
        }
    }));
    assert_ok_readonly(all_code, &all_resp, "desktop_organizer_flows");
    let all_result = &all_resp["result"];
    assert_eq!(
        all_result["undo_report"]["restored"]
            .as_array()
            .map(Vec::len),
        Some(1),
        "expected remaining item restored by undo:true: {all_resp}"
    );
    assert_eq!(
        all_result["verified_restores"]["cache/a.tmp"], true,
        "expected remaining restored file to verify: {all_resp}"
    );
    assert_eq!(
        fs::read(workspace_root.join("cache/a.tmp")).unwrap(),
        a_bytes,
        "cache/a.tmp must be restored byte-for-byte"
    );
}

#[test]
fn cli_private_op_cleanup_quarantine_sandbox_tree_restore_verify() {
    let dir = TempDirGuard::new("cleanup_q_tree");
    let cleanup_root = dir.path().join("cleanup_root");
    let staging_root = dir.path().join("cleanup_staging");
    let nested_root = cleanup_root.join("dir");
    fs::create_dir_all(nested_root.join("sub")).unwrap();
    fs::create_dir_all(&staging_root).unwrap();
    fs::write(nested_root.join("a.txt"), b"nested alpha content\n").unwrap();
    fs::write(
        nested_root.join("sub/b.bin"),
        b"nested binary payload\x00\x01\x02",
    )
    .unwrap();

    let budget = json!({
        "schema_version": "diff-sdk/cleanup-quarantine/1",
        "same_volume": true,
        "budget": {
            "staging_free_bytes": 1_000_000_u64,
            "recovery_free_bytes": 1_000_000_u64,
            "required_staging_free_bytes": 1_000_000_u64,
            "required_recovery_free_bytes": 1_000_000_u64
        }
    });

    // Quarantine the nested directory, restore it, and verify the manifest.
    let (code, resp) = run_private_op_cli(&json!({
        "op": "cleanup_quarantine",
        "payload": {
            "action": "sandbox",
            "cleanup_root": cleanup_root.to_string_lossy(),
            "staging_root": staging_root.to_string_lossy(),
            "budget": budget.clone(),
            "quarantine_rel_paths": ["dir"],
            "restore": [{ "rel_path": "dir" }],
            "verify_restored_rel_paths": ["dir"]
        }
    }));
    assert_ok_readonly(code, &resp, "cleanup_quarantine");
    let result = &resp["result"];
    assert_eq!(
        result["quarantined_items"].as_array().map(Vec::len),
        Some(1),
        "expected one quarantined directory: {resp}"
    );
    assert_eq!(
        result["restored_items"][0]["verified"], true,
        "expected restore verified: {resp}"
    );
    assert_eq!(
        result["verified_restores"]["dir"], true,
        "expected nested directory restore to verify: {resp}"
    );
    assert_eq!(
        fs::read(nested_root.join("sub/b.bin")).unwrap(),
        b"nested binary payload\x00\x01\x02",
        "nested file must be restored byte-for-byte"
    );

    // Corrupt one nested file on disk and re-verify from a fresh CLI process.
    fs::write(nested_root.join("sub/b.bin"), b"corrupted nested bytes").unwrap();
    let (tampered_code, tampered_resp) = run_private_op_cli(&json!({
        "op": "cleanup_quarantine",
        "payload": {
            "action": "sandbox",
            "cleanup_root": cleanup_root.to_string_lossy(),
            "staging_root": staging_root.to_string_lossy(),
            "budget": budget,
            "verify_restored_rel_paths": ["dir"]
        }
    }));
    assert_ok_readonly(tampered_code, &tampered_resp, "cleanup_quarantine");
    assert_eq!(
        tampered_resp["result"]["verified_restores"]["dir"], false,
        "expected corrupted nested file to fail verification: {tampered_resp}"
    );
}

#[test]
fn cli_private_op_work_product_guard_auto_classify_blocks_work_products() {
    let (code, resp) = run_private_op_cli(&json!({
        "op": "work_product_guard",
        "payload": {
            "action": "auto_classify",
            "paths": [
                "target/debug/weights.safetensors",
                "runs/exp/metrics.json"
            ]
        }
    }));
    assert_ok_readonly(code, &resp, "work_product_guard");
    let result = &resp["result"];
    let classified = result["classified"].as_array().expect("classified array");
    assert_eq!(classified.len(), 2, "expected two classified paths: {resp}");
    assert_eq!(classified[0]["path"], "target/debug/weights.safetensors");
    assert_eq!(classified[0]["classification"], "ModelCheckpoint");
    assert_eq!(classified[0]["attribution_status"], "Unattributed");
    assert_eq!(classified[0]["auto_protected"], true);
    assert_eq!(classified[1]["path"], "runs/exp/metrics.json");
    assert_eq!(classified[1]["classification"], "ExperimentOutput");
    assert_eq!(classified[1]["attribution_status"], "Attributed");
    assert_eq!(classified[1]["auto_protected"], true);
    assert_eq!(
        result["preview"]["suggestions"],
        json!([]),
        "auto-protected work products must never be cleanup-suggested: {resp}"
    );
    assert_eq!(
        result["preview"]["protected"],
        json!(["target/debug/weights.safetensors", "runs/exp/metrics.json"]),
        "expected both work products protected: {resp}"
    );

    // Single `path` form is also accepted.
    let (single_code, single_resp) = run_private_op_cli(&json!({
        "op": "work_product_guard",
        "payload": {
            "action": "auto_classify",
            "path": "target/debug/weights.safetensors"
        }
    }));
    assert_ok_readonly(single_code, &single_resp, "work_product_guard");
    assert_eq!(
        single_resp["result"]["classified"].as_array().map(Vec::len),
        Some(1),
        "expected single path classified: {single_resp}"
    );
    assert_eq!(
        single_resp["result"]["classified"][0]["auto_protected"], true,
        "expected single path auto-protected: {single_resp}"
    );
}

#[test]
fn cli_private_op_p2_2_merge_preview() {
    // merge_preview: clean inline merge reports no conflicts and stays read-only.
    let (code, resp) = run_private_op_cli(&json!({
        "op": "merge_preview",
        "payload": {
            "base": "a\nb\nc\nd\ne\n",
            "left": "A\nb\nc\nd\ne\n",
            "right": "a\nb\nc\nd\nE\n"
        }
    }));
    assert_eq!(code, 0, "merge_preview exit code: {resp}");
    assert_eq!(resp["ok"], true, "merge_preview ok: {resp}");
    assert_eq!(resp["read_only"], true, "merge_preview read_only: {resp}");
    assert_eq!(resp["completed"], false, "merge_preview completed: {resp}");
    assert_eq!(
        resp["result"]["can_auto_merge"], true,
        "expected auto-mergeable result: {resp}"
    );
    assert_eq!(
        resp["result"]["conflicts"], 0,
        "expected zero conflicts: {resp}"
    );
    assert_eq!(
        resp["result"]["merged_text"].as_str(),
        Some("A\nb\nc\nd\nE\n"),
        "expected exact merged text: {resp}"
    );

    // single_file_merge3 reads base/left/right from disk.
    let dir = TempDirGuard::new("cli-merge-preview");
    let base = dir.path().join("base.txt");
    let left = dir.path().join("left.txt");
    let right = dir.path().join("right.txt");
    fs::write(&base, "base\n").unwrap();
    fs::write(&left, "left\n").unwrap();
    fs::write(&right, "right\n").unwrap();
    let request = |strategy: &str| {
        json!({
            "op": "single_file_merge3",
            "payload": {
                "base_path": base.display().to_string(),
                "left_path": left.display().to_string(),
                "right_path": right.display().to_string(),
                "strategy": strategy
            }
        })
    };

    let (_, resp) = run_private_op_cli(&request("conflict_markers"));
    assert_eq!(resp["ok"], true, "merge3 conflict_markers ok: {resp}");
    assert!(
        resp["result"]["conflicts"].as_u64() >= Some(1),
        "expected at least one conflict: {resp}"
    );
    assert_eq!(
        resp["result"]["can_auto_merge"], false,
        "expected conflicts to block auto merge: {resp}"
    );
    assert_eq!(
        resp["result"]["merged_text"].as_str(),
        Some("<<<<<<< left\nleft\n=======\nright\n>>>>>>> right\n"),
        "expected exact conflict marker merged_text: {resp}"
    );

    let (_, resp) = run_private_op_cli(&request("prefer_left"));
    assert_eq!(resp["ok"], true, "merge3 prefer_left ok: {resp}");
    assert_eq!(resp["read_only"], true, "merge3 prefer_left read_only: {resp}");
    assert_eq!(
        resp["result"]["conflicts"], 1,
        "expected one conflict for prefer_left: {resp}"
    );
    assert_eq!(
        resp["result"]["can_auto_merge"], false,
        "expected prefer_left to block auto merge: {resp}"
    );
    assert_eq!(
        resp["result"]["merged_text"].as_str(),
        Some("left\n"),
        "expected exact prefer_left merged_text: {resp}"
    );

    let (_, resp) = run_private_op_cli(&request("prefer_right"));
    assert_eq!(resp["ok"], true, "merge3 prefer_right ok: {resp}");
    assert_eq!(resp["read_only"], true, "merge3 prefer_right read_only: {resp}");
    assert_eq!(
        resp["result"]["conflicts"], 1,
        "expected one conflict for prefer_right: {resp}"
    );
    assert_eq!(
        resp["result"]["can_auto_merge"], false,
        "expected prefer_right to block auto merge: {resp}"
    );
    assert_eq!(
        resp["result"]["merged_text"].as_str(),
        Some("right\n"),
        "expected exact prefer_right merged_text: {resp}"
    );

    let (_, resp) = run_private_op_cli(&request("fail_on_conflict"));
    assert_eq!(resp["ok"], false, "fail_on_conflict ok: {resp}");
    assert_eq!(
        resp["error"]["code"], "merge_conflict",
        "expected merge_conflict error: {resp}"
    );

    let (_, resp) = run_private_op_cli(&json!({"op": "single_file_merge3", "payload": {}}));
    assert_eq!(resp["ok"], false, "empty payload ok: {resp}");
    assert_eq!(
        resp["error"]["code"], "invalid_request",
        "expected invalid_request error: {resp}"
    );

    let (_, resp) = run_private_op_cli(&json!({
        "op": "single_file_merge3",
        "payload": {
            "left_path": left.display().to_string(),
            "right_path": right.display().to_string(),
            "base_path": dir.path().join("nonexistent.txt").display().to_string(),
        }
    }));
    assert_eq!(resp["ok"], false, "missing base_path ok: {resp}");
    assert_eq!(
        resp["error"]["code"], "io_error",
        "expected io_error for missing base_path: {resp}"
    );

    // Multi-region UTF-8 merge: verify exact byte-for-byte full text for each strategy.
    fs::write(&base, "头\n旧\n尾\n").unwrap();
    fs::write(&left, "头\n左\n尾\n").unwrap();
    fs::write(&right, "头\n右\n尾\n").unwrap();

    let (_, resp) = run_private_op_cli(&request("prefer_left"));
    assert_eq!(
        resp["result"]["merged_text"].as_str(),
        Some("头\n左\n尾\n"),
        "expected exact UTF-8 prefer_left merged_text: {resp}"
    );

    let (_, resp) = run_private_op_cli(&request("prefer_right"));
    assert_eq!(
        resp["result"]["merged_text"].as_str(),
        Some("头\n右\n尾\n"),
        "expected exact UTF-8 prefer_right merged_text: {resp}"
    );

    let (_, resp) = run_private_op_cli(&request("conflict_markers"));
    assert_eq!(
        resp["result"]["merged_text"].as_str(),
        Some("头\n<<<<<<< left\n左\n=======\n右\n>>>>>>> right\n尾\n"),
        "expected exact UTF-8 conflict_markers merged_text: {resp}"
    );
}

#[test]
fn cli_private_op_p2_2_tree_merge_undo_and_receipts() {
    use diff_sdk::tree_three_way_merge::{TreeNode, TreeSnapshot};

    let snap = |files: &[(&str, &[u8])]| -> TreeSnapshot {
        files
            .iter()
            .map(|(p, b)| {
                (
                    (*p).to_string(),
                    TreeNode::file(ContentRevision::of_bytes(b), BTreeMap::new()),
                )
            })
            .collect()
    };
    let dir = TempDirGuard::new("cli-ttm-p22");
    let left = dir.path().join("left");
    let right = dir.path().join("right");
    let target = dir.path().join("target");
    for d in [&left, &right, &target] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(left.join("a.txt"), b"a1\n").unwrap();
    fs::write(left.join("b.txt"), b"b1\n").unwrap();
    let journal = dir.path().join("journal.jsonl");
    let empty_snap = snap(&[]);
    let left_snap = snap(&[("a.txt", b"a1\n"), ("b.txt", b"b1\n")]);

    let payload = |action: &str| {
        json!({
            "action": action,
            "base": empty_snap,
            "left": left_snap,
            "right": empty_snap,
            "left_root": left.display().to_string(),
            "right_root": right.display().to_string(),
            "target_root": target.display().to_string(),
            "journal_path": journal.display().to_string(),
        })
    };

    let (_, resp) = run_private_op_cli(&json!({
        "op": "tree_three_way_merge",
        "payload": payload("undo")
    }));
    assert_eq!(resp["ok"], false, "undo on empty journal ok: {resp}");
    assert_eq!(resp["read_only"], false, "undo on empty journal read_only: {resp}");
    assert_eq!(resp["completed"], false, "undo on empty journal completed: {resp}");
    assert_eq!(
        resp["error"]["code"], "nothing_to_undo",
        "expected nothing_to_undo error: {resp}"
    );
    assert_eq!(fs::read_dir(&target).unwrap().count(), 0);

    let (_, resp) = run_private_op_cli(&json!({
        "op": "tree_three_way_merge",
        "payload": payload("plan")
    }));
    assert_eq!(resp["ok"], true, "plan ok: {resp}");
    assert_eq!(resp["read_only"], true, "plan read_only: {resp}");
    assert_eq!(resp["completed"], false, "plan completed: {resp}");

    let (_, resp) = run_private_op_cli(&json!({
        "op": "tree_three_way_merge",
        "payload": payload("execute")
    }));
    assert_eq!(resp["ok"], true, "execute ok: {resp}");
    assert_eq!(resp["read_only"], false, "execute read_only: {resp}");
    assert_eq!(resp["completed"], true, "execute completed: {resp}");
    assert_eq!(
        resp["changed_paths"].as_array().unwrap().len(), 2,
        "execute changed_paths: {resp}"
    );

    fs::write(target.join("a.txt"), b"hand-edit\n").unwrap();
    let (_, resp) = run_private_op_cli(&json!({
        "op": "tree_three_way_merge",
        "payload": payload("undo")
    }));
    assert_eq!(resp["ok"], true, "undo ok: {resp}");
    assert_eq!(resp["read_only"], false, "undo read_only: {resp}");
    assert_eq!(resp["completed"], false, "undo completed: {resp}");
    assert_eq!(fs::read(target.join("a.txt")).unwrap(), b"hand-edit\n");
    assert_eq!(resp["changed_paths"], json!(["b.txt"]), "undo changed_paths: {resp}");
    assert_eq!(
        resp["unresolved_paths"], json!(["a.txt"]),
        "undo unresolved_paths: {resp}"
    );
}

#[test]
fn cli_private_op_p2_2_tree_restore_scope_and_auth() {
    use diff_sdk::tree_restore_engine::{SnapshotEntry, SnapshotEntryKind};

    let snap = RestoreTreeSnapshot::new(
        1,
        "g1",
        100,
        true,
        vec![SnapshotEntry::new(
            "docs/a.txt",
            SnapshotEntryKind::File,
            Some(b"orig\n".to_vec()),
            Some(ContentRevision::of_bytes(b"orig\n")),
        )],
    );

    let (_, resp) = run_private_op_cli(&json!({
        "op": "tree_restore_engine",
        "payload": {
            "action": "preview",
            "snapshot": snap.clone()
        }
    }));
    assert_eq!(resp["ok"], false, "missing scope: {resp}");
    assert_eq!(resp["error"]["code"], "invalid_request", "missing scope code: {resp}");

    let (_, resp) = run_private_op_cli(&json!({
        "op": "tree_restore_engine",
        "payload": {
            "action": "preview",
            "scope": {"subtree": {"prefix": ""}},
            "snapshot": snap.clone()
        }
    }));
    assert_eq!(resp["ok"], false, "empty prefix scope: {resp}");
    assert_eq!(resp["error"]["code"], "invalid_request", "empty prefix code: {resp}");

    let guard = TempDirGuard::new("cli-restore-p22");
    let dest = guard.path().join("dest");
    let ckpt = guard.path().join("ckpt");
    fs::create_dir_all(dest.join("docs")).unwrap();
    fs::create_dir_all(&ckpt).unwrap();
    fs::write(dest.join("docs/a.txt"), b"edited\n").unwrap();

    let (_, resp) = run_private_op_cli(&json!({
        "op": "tree_restore_engine",
        "payload": {
            "action": "execute",
            "destination_root": dest.to_string_lossy(),
            "checkpoint_dir": ckpt.to_string_lossy(),
            "scope": {"subtree": {"prefix": "docs"}},
            "authorization": {
                "authorized_overwrites": {"docs/a.txt": ContentRevision::of_bytes(b"edited\n")}
            },
            "snapshot": snap
        }
    }));
    assert_eq!(resp["ok"], true, "execute ok: {resp}");
    assert_eq!(resp["read_only"], false, "execute read_only: {resp}");
    assert_eq!(resp["completed"], true, "execute completed: {resp}");
    assert_eq!(resp["changed_paths"], json!(["docs/a.txt"]), "execute changed_paths: {resp}");
    assert_eq!(fs::read(dest.join("docs/a.txt")).unwrap(), b"orig\n");
}

#[test]
fn cli_private_op_p3_3_draft_retain_merge_conflict_halts_honestly() {
    let (code, resp) = run_private_op_cli(&json!({
        "op": "draft_retain_merge",
        "payload": {
            "action": "preview",
            "left_path": "draft_a.md",
            "left_text": "Header\n\nPrice: 30\n",
            "right_path": "draft_b.md",
            "right_text": "Header\n\nPrice: 90\n",
            "decisions": []
        }
    }));

    assert_eq!(code, 0, "cli exit: {resp}");
    assert_eq!(resp["ok"], true, "ok: {resp}");
    assert_eq!(resp["read_only"], true, "read_only: {resp}");
    assert_eq!(resp["completed"], false, "completed: {resp}");
    assert_eq!(resp["result"]["ok_merge"], false, "ok_merge: {resp}");
    assert_eq!(resp["result"]["halted"], true, "halted: {resp}");

    let unresolved = resp["unresolved_paths"]
        .as_array()
        .unwrap_or_else(|| panic!("unresolved_paths must be an array: {resp}"));
    assert!(
        !unresolved.is_empty(),
        "unresolved_paths must be non-empty: {resp}"
    );

    let hunk_ids = resp["result"]["preview"]["unresolved_hunk_ids"]
        .as_array()
        .unwrap_or_else(|| panic!("unresolved_hunk_ids must be an array: {resp}"));
    assert!(
        !hunk_ids.is_empty(),
        "unresolved_hunk_ids must be non-empty: {resp}"
    );

    for hunk_id in hunk_ids {
        let needle = hunk_id
            .as_str()
            .map(|s| s.to_string())
            .unwrap_or_else(|| hunk_id.to_string());
        let referenced = unresolved
            .iter()
            .any(|entry| entry.to_string().contains(&needle));
        assert!(
            referenced,
            "unresolved_paths must reference unresolved hunk id {needle}: {resp}"
        );
    }
}

#[test]
fn cli_private_op_p3_3_desktop_organizer_drafts_30_to_90_conflict_reports_unresolved() {
    let tmp = TempDirGuard::new("p3_3_desktop_organizer_drafts");
    let root = tmp.path();

    fs::write(root.join("d1.md"), "Title\nPrice: 30\nEnd\n").unwrap();
    fs::write(root.join("d2.md"), "Title\nPrice: 60\nEnd\n").unwrap();
    fs::write(root.join("d3.md"), "Title\nPrice: 90\nEnd\n").unwrap();

    let merged = root.join("merged.md");
    let (code, resp) = run_private_op_cli(&json!({
        "op": "desktop_organizer_flows",
        "payload": {
            "action": "drafts",
            "workspace_root": root.to_string_lossy(),
            "baseline_name": "d1.md",
            "build_preview": true,
            "prepare_save_target": merged.to_string_lossy()
        }
    }));

    assert_eq!(code, 0, "cli exit: {resp}");
    assert_eq!(resp["ok"], true, "ok: {resp}");
    assert_eq!(resp["read_only"], true, "read_only: {resp}");
    assert_eq!(resp["completed"], false, "completed: {resp}");

    let unresolved = resp["unresolved_paths"]
        .as_array()
        .unwrap_or_else(|| panic!("unresolved_paths must be an array: {resp}"));
    assert!(
        !unresolved.is_empty(),
        "unresolved_paths must be non-empty: {resp}"
    );

    let entries: Vec<String> = unresolved
        .iter()
        .map(|entry| {
            entry
                .as_str()
                .map(|s| s.to_string())
                .unwrap_or_else(|| entry.to_string())
        })
        .collect();

    for expected in ["d1.md", "d2.md", "d3.md"] {
        assert!(
            entries.iter().any(|entry| entry.contains(expected)),
            "unresolved_paths must contain {expected}: {resp}"
        );
    }
    assert!(
        entries.iter().any(|entry| entry.starts_with("conflict:")),
        "unresolved_paths must contain a conflict: entry: {resp}"
    );

    assert!(
        !merged.exists(),
        "prepare_save_target must not be created before conflict resolution: {resp}"
    );
}

#[test]
fn cli_private_op_p3_rework1_desktop_organizer_drafts_two_draft_30_to_90_conflict() {
    let tmp = TempDirGuard::new("p3_rework1_desktop_organizer_two_draft_30_to_90");
    let root = tmp.path();

    fs::write(root.join("draft_a.md"), "Header\nTotal: 30\nFooter\n").unwrap();
    fs::write(root.join("draft_b.md"), "Header\nTotal: 90\nFooter\n").unwrap();

    let merged = root.join("merged.md");

    let (code, resp) = run_private_op_cli(&json!({
        "op": "desktop_organizer_flows",
        "payload": {
            "action": "drafts",
            "workspace_root": root.to_string_lossy(),
            "baseline_name": "draft_a.md",
            "build_preview": true,
            "prepare_save_target": merged.to_string_lossy()
        }
    }));
    assert_eq!(code, 0, "drafts conflict cli exit: {resp}");
    assert_eq!(resp["ok"], true, "drafts conflict ok: {resp}");
    assert_eq!(resp["read_only"], true, "drafts conflict read_only: {resp}");
    assert_eq!(resp["completed"], false, "drafts conflict completed: {resp}");

    let conflicts = resp["result"]["preview"]["conflicts"]
        .as_array()
        .unwrap_or_else(|| panic!("preview.conflicts must be an array: {resp}"));
    assert!(
        conflicts.len() >= 1,
        "preview.conflicts must report at least one conflict: {resp}"
    );

    let unresolved_conflict_count = resp["result"]["save_plan"]["unresolved_conflict_count"]
        .as_u64()
        .unwrap_or_else(|| panic!("save_plan.unresolved_conflict_count must be a number: {resp}"));
    assert!(
        unresolved_conflict_count >= 1,
        "save_plan.unresolved_conflict_count must be >= 1: {resp}"
    );

    let unresolved_entries = resp["unresolved_paths"]
        .as_array()
        .unwrap_or_else(|| panic!("unresolved_paths must be an array: {resp}"));
    let conflict_entry = unresolved_entries
        .iter()
        .filter_map(|entry| entry.as_str())
        .find(|entry| {
            entry.starts_with("conflict:")
                && entry.contains("draft_a.md")
                && entry.contains("draft_b.md")
        });
    assert!(
        conflict_entry.is_some(),
        "unresolved_paths must contain a conflict: entry referencing draft_a.md and draft_b.md: {resp}"
    );

    assert!(
        !merged.exists(),
        "prepare_save_target must not be created before conflict resolution: {resp}"
    );
}

#[test]
fn cli_private_op_p3_3_git_style_organizer_plan_apply_repeat_and_undo() {
    let tmp = TempDirGuard::new("p3_3_git_style_organizer");
    let root = tmp.path();

    fs::write(
        root.join("spec_v1.md"),
        "Shared architecture design baseline document.\nSection one details.\n",
    )
    .unwrap();
    fs::write(
        root.join("spec_v2.md"),
        "Shared architecture design baseline document.\nSection one details.\nSection two update.\n",
    )
    .unwrap();

    // Step 1: plan is read-only and must not touch the workspace.
    let (code, resp) = run_private_op_cli(&json!({
        "op": "git_style_organizer",
        "payload": {
            "action": "plan",
            "workspace_root": root.to_string_lossy()
        }
    }));
    assert_eq!(code, 0, "plan cli exit: {resp}");
    assert_eq!(resp["ok"], true, "plan ok: {resp}");
    assert_eq!(resp["read_only"], true, "plan read_only: {resp}");
    assert_eq!(resp["completed"], false, "plan completed: {resp}");
    assert_eq!(resp["changed_paths"], json!([]), "plan changed_paths: {resp}");
    assert!(
        !root.join("_目录索引.md").exists(),
        "plan must not create _目录索引.md"
    );
    assert!(
        !root.join("_历史版本_spec").exists(),
        "plan must not create _历史版本_spec"
    );

    // Step 2: apply performs the plan and records an undo manifest.
    let (code, resp) = run_private_op_cli(&json!({
        "op": "git_style_organizer",
        "payload": {
            "action": "apply",
            "workspace_root": root.to_string_lossy()
        }
    }));
    assert_eq!(code, 0, "apply cli exit: {resp}");
    assert_eq!(resp["ok"], true, "apply ok: {resp}");
    assert_eq!(resp["read_only"], false, "apply read_only: {resp}");
    assert_eq!(resp["completed"], true, "apply completed: {resp}");
    assert_eq!(resp["result"]["applied"], true, "apply applied: {resp}");
    assert!(
        resp["changed_paths"]
            .as_array()
            .map(|paths| !paths.is_empty())
            .unwrap_or(false),
        "apply changed_paths must be non-empty: {resp}"
    );
    assert!(
        resp["result"]["run_id"].is_string(),
        "apply run_id must be a string: {resp}"
    );
    let undo_log_rel = resp["result"]["undo_log_path"]
        .as_str()
        .unwrap_or_else(|| panic!("apply undo_log_path must be a string: {resp}"));
    let undo_log_path = root.join(undo_log_rel);
    let first_log_rev = ContentRevision::of_bytes(&fs::read(&undo_log_path).unwrap());

    // Step 3: a repeated apply with zero moves is a no-op and must not rewrite the undo log.
    let (code, resp) = run_private_op_cli(&json!({
        "op": "git_style_organizer",
        "payload": {
            "action": "apply",
            "workspace_root": root.to_string_lossy()
        }
    }));
    assert_eq!(code, 0, "repeat apply cli exit: {resp}");
    assert_eq!(resp["ok"], true, "repeat apply ok: {resp}");
    assert_eq!(resp["read_only"], false, "repeat apply read_only: {resp}");
    assert_eq!(resp["completed"], false, "repeat apply completed: {resp}");
    assert_eq!(resp["result"]["applied"], false, "repeat apply applied: {resp}");
    assert_eq!(
        resp["changed_paths"],
        json!([]),
        "repeat apply changed_paths: {resp}"
    );
    assert!(
        resp["result"]["undo_log_path"].is_null(),
        "repeat apply undo_log_path must be null: {resp}"
    );
    assert_eq!(
        ContentRevision::of_bytes(&fs::read(&undo_log_path).unwrap()),
        first_log_rev,
        "repeat apply must not rewrite the undo log"
    );

    // Step 4: the user edits the generated index; undo must preserve it and report it.
    fs::write(root.join("_目录索引.md"), "User custom directory notes\n").unwrap();

    let (code, resp) = run_private_op_cli(&json!({
        "op": "git_style_organizer",
        "payload": {
            "action": "undo",
            "workspace_root": root.to_string_lossy(),
            "undo_manifest_path": undo_log_path.to_string_lossy()
        }
    }));
    assert_eq!(code, 0, "undo cli exit: {resp}");
    assert_eq!(resp["ok"], true, "undo ok: {resp}");
    assert_eq!(resp["read_only"], false, "undo read_only: {resp}");
    assert_eq!(resp["completed"], false, "undo completed: {resp}");

    let contains = |value: &serde_json::Value, needle: &str| -> bool {
        value
            .as_array()
            .map(|items| {
                items.iter().any(|item| {
                    item.as_str()
                        .map(|s| s.contains(needle))
                        .unwrap_or_else(|| item.to_string().contains(needle))
                })
            })
            .unwrap_or(false)
    };

    assert!(
        contains(&resp["result"]["preserved_auxiliary_files"], "_目录索引.md"),
        "undo preserved_auxiliary_files must contain _目录索引.md: {resp}"
    );
    assert!(
        contains(&resp["result"]["skipped_unverified_files"], "_目录索引.md"),
        "undo skipped_unverified_files must contain _目录索引.md: {resp}"
    );
    assert!(
        contains(&resp["unresolved_paths"], "_目录索引.md"),
        "undo unresolved_paths must contain _目录索引.md: {resp}"
    );
    assert!(
        contains(&resp["changed_paths"], "spec_v1.md"),
        "undo changed_paths must contain spec_v1.md: {resp}"
    );
    assert_eq!(
        fs::read_to_string(root.join("_目录索引.md")).unwrap(),
        "User custom directory notes\n",
        "undo must preserve the user-modified index: {resp}"
    );
    assert!(
        root.join("spec_v1.md").is_file(),
        "undo must restore spec_v1.md: {resp}"
    );

    // Step 5: unknown actions are rejected cleanly with invalid_request.
    let (code, resp) = run_private_op_cli(&json!({
        "op": "git_style_organizer",
        "payload": {
            "action": "bogus",
            "workspace_root": root.to_string_lossy()
        }
    }));
    assert_eq!(code, 0, "bogus action cli exit: {resp}");
    assert_eq!(resp["ok"], false, "bogus action ok: {resp}");
    assert_eq!(
        resp["error"]["code"], "invalid_request",
        "bogus action error code: {resp}"
    );
}
