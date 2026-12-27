//! Security, protocol, and end-to-end JSON-RPC tests for the co-create visual
//! canvas MCP tools (`svg_sanitizer`, `canvas_session`, `StdioToolServer`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use diff_mcp::canvas_session::{
    commit_annotations_up_to, load_scene, project_session_id_for_root, read_committed_annotations,
    validate_session_id, write_annotations, write_scene, write_session, CanvasAnnotationV1,
    CanvasAnnotationsFileV1, CanvasBlockV1, CoCreateSessionV1, ANNOTATIONS_SCHEMA_VERSION,
    ANNOTATION_SCHEMA_VERSION, MAX_SCENE_BLOCKS, MAX_SCENE_BYTES, SESSION_SCHEMA_VERSION,
};
use diff_mcp::ds_gateway_redact::{AnchorKind, DsGatewayState};
use diff_mcp::stdio_tools::{StdioToolServer, ToolProfile};
use diff_mcp::svg_sanitizer::{sanitize_markdown_note, sanitize_svg, MAX_SVG_ELEMENTS};
use serde_json::{json, Value};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "diffspan-canvas-sec-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn make_session(
    workspace_root: &Path,
    session_id: &str,
    redaction_mode: bool,
) -> CoCreateSessionV1 {
    CoCreateSessionV1 {
        schema_version: SESSION_SCHEMA_VERSION.to_string(),
        session_id: session_id.to_string(),
        workspace_root: workspace_root.display().to_string(),
        workspace_name: "sample-ws".to_string(),
        target_kind: "directory".to_string(),
        selected_rel_paths: vec!["report.xlsx".to_string()],
        baseline_anchor_id: "sha256:baseline-001".to_string(),
        baseline_verified_bytes: true,
        redaction_mode,
        read_only_fallback: false,
        status: "active".to_string(),
        created_at_ms: 1_700_000_000_000,
    }
}

fn send_rpc(server: &mut StdioToolServer, id: i64, method: &str, params: Value) -> Value {
    let req = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params
    });
    let line = server
        .handle_line(&req.to_string())
        .expect("JSON-RPC request must return a reply");
    serde_json::from_str(&line).expect("valid JSON-RPC reply")
}

#[test]
fn svg_sanitizer_blocks_xss_vectors_and_keeps_safe_local_refs() {
    let payload = concat!(
        r#"<?xml-stylesheet type="text/xsl" href="https://evil.example/x.xsl"?>"#,
        r#"<!DOCTYPE svg [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>"#,
        r#"<!-- hidden comment -->"#,
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 100" onload="alert(1)" style="background:url(https://evil.example/bg)">"#,
        r#"<title>Safe &amp; Clean</title>"#,
        r##"<defs><marker id="localArrow" markerWidth="10" markerHeight="10" refX="8" refY="3" orient="auto"><path d="M0,0 L0,6 L9,3 z" fill="#0b7285"/></marker></defs>"##,
        r#"<script>alert("top");<rect x="0" y="0" width="1" height="1"/><script>inner()</script>trailing</script>"#,
        r#"<foreignObject width="10" height="10"><div>html payload</div></foreignObject>"#,
        r#"<iframe src="https://evil.example">fallback</iframe>"#,
        r#"<style>rect { fill: red; }</style>"#,
        r#"<image href="https://evil.example/track.png" xlink:href="https://evil.example/t2.png"/>"#,
        r#"<object data="javascript:alert(2)">obj</object>"#,
        r#"<embed src="data:text/html,<script>alert(3)</script>"/>"#,
        r#"<svg:script>namespaced()</svg:script>"#,
        r#"<use href="https://evil.example/sprite.svg#x"/>"#,
        r#"<animate attributeName="x" from="0" to="10"/>"#,
        r#"<g xmlns="https://evil.example/ns" onclick="boom()">"#,
        r#"<rect x="10" y="10" width="50" height="30" fill="url(file:///etc/passwd)" stroke="url(https://evil.example/s)" clip-rule="evenodd"/>"#,
        r##"<path d="M 10 10 L 80 80" stroke="#334155" stroke-width="2" marker-end="url(#localArrow)" fill="&#106;avascript:alert(4)"/>"##,
        r#"<circle cx="50" cy="50" r="10" fill="java	script:alert(5)" opacity="vbscript:msgbox(1)"/>"#,
        r#"<ellipse cx="30" cy="30" rx="5" ry="3" fill="data:text/html,evil"/>"#,
        r#"<polyline points="0,0 10,10" fill="url(#ok) url(https://evil.example/b)"/>"#,
        r#"<text x="15" y="25" font-size="12" href="https://evil.example">Hello</text>"#,
        r#"<![CDATA[<script>cdata()</script>]]>"#,
        r#"</g></svg>"#
    );

    let res = sanitize_svg(payload);
    let lower = res.sanitized_svg.to_ascii_lowercase();

    for forbidden in [
        "script",
        "foreignobject",
        "iframe",
        "<style",
        "<image",
        "<object",
        "<embed",
        "<use",
        "<animate",
        "onload",
        "onclick",
        "style=",
        "href=",
        "xlink:",
        "javascript:",
        "vbscript:",
        "data:",
        "file://",
        "https://",
        "evil.example",
        "<!doctype",
        "<!entity",
        "<?xml-stylesheet",
        "<!--",
        "cdata",
        "inner()",
        "trailing",
        "html payload",
    ] {
        assert!(
            !lower.contains(forbidden),
            "forbidden token `{forbidden}` leaked into sanitized SVG: {}",
            res.sanitized_svg
        );
    }

    assert!(res.sanitized_svg.contains("url(#localArrow)"));
    assert!(res
        .sanitized_svg
        .contains("xmlns=\"http://www.w3.org/2000/svg\""));
    assert!(res
        .sanitized_svg
        .contains("<title>Safe &amp; Clean</title>"));
    assert!(res.sanitized_svg.contains("Hello"));
    assert!(res.removed_tags.contains(&"script".to_string()));
    assert!(res.removed_tags.contains(&"foreignobject".to_string()));
    assert!(res.removed_tags.contains(&"iframe".to_string()));
    assert!(res.removed_attrs >= 10);
    assert!(!res.truncated);
}

#[test]
fn svg_sanitizer_caps_elements_at_500_and_marks_truncated() {
    let mut raw = String::from(r#"<svg viewBox="0 0 100 100">"#);
    for i in 0..600 {
        raw.push_str(&format!(r#"<rect x="{i}" y="0" width="1" height="1"/>"#));
    }
    raw.push_str("</svg>");

    let res = sanitize_svg(&raw);
    assert!(res.truncated, "expected truncated=true for >500 elements");
    let rect_count = res.sanitized_svg.matches("<rect ").count();
    assert_eq!(rect_count, MAX_SVG_ELEMENTS - 1);
    assert!(res.sanitized_svg.ends_with("</svg>"));
}

#[test]
fn markdown_note_sanitizer_strips_html_and_dangerous_uris() {
    let raw = "Summary\n<script>alert(1)</script><img src=x onerror=alert(2)> [bad](javascript:alert(3)) [vb](vbscript:x) [f](file:///etc/passwd) [d](data:text/html,hi)";
    let clean = sanitize_markdown_note(raw);
    let lower = clean.to_ascii_lowercase();
    assert!(clean.contains("Summary"));
    assert!(!lower.contains("<script"));
    assert!(!lower.contains("alert(1)"));
    assert!(!lower.contains("onerror"));
    assert!(!lower.contains("javascript:"));
    assert!(!lower.contains("vbscript:"));
    assert!(!lower.contains("file://"));
    assert!(!lower.contains("data:"));
}

#[test]
fn session_id_validation_and_symlink_traversal_are_rejected() {
    for bad in [
        "../other",
        "..\\other",
        "/etc/passwd",
        "C:\\Windows\\System32",
        "sess\0evil",
        "ab",
        "a/b/c",
        "sess:1",
        "bad id",
        "sess.dot",
    ] {
        assert!(
            validate_session_id(bad).is_err(),
            "expected `{bad}` to be rejected"
        );
    }
    let too_long = "a".repeat(65);
    assert!(validate_session_id(&too_long).is_err());
    assert!(validate_session_id("sess_01-OK").is_ok());

    let temp = TempDir::new("traversal");
    let sessions_root = temp.path().join("sessions");
    let outside = temp.path().join("outside");
    fs::create_dir_all(&sessions_root).unwrap();
    fs::create_dir_all(&outside).unwrap();
    let outside_session = make_session(&outside, "sym-sess", false);
    fs::write(
        outside.join("session.json"),
        serde_json::to_string(&outside_session).unwrap(),
    )
    .unwrap();

    // Traversal through read/write APIs must fail without touching outside.
    assert!(read_committed_annotations(&sessions_root, "../outside", 0).is_err());
    assert!(read_committed_annotations(&sessions_root, "..\\outside", 0).is_err());

    // Attempt creating a real symlink dir pointing outside sessions_root.
    let sym_path = sessions_root.join("sym-sess");
    #[cfg(unix)]
    let sym_result = std::os::unix::fs::symlink(&outside, &sym_path);
    #[cfg(windows)]
    let sym_result = std::os::windows::fs::symlink_dir(&outside, &sym_path);

    if sym_result.is_ok() {
        let err = read_committed_annotations(&sessions_root, "sym-sess", 0)
            .expect_err("symlinked session directory must be rejected");
        assert!(
            err.message.to_ascii_lowercase().contains("symlink"),
            "unexpected error: {}",
            err.message
        );
        let write_err = write_scene(&sessions_root, "sym-sess", None, vec![], true, None)
            .expect_err("write to symlinked session directory must be rejected");
        assert!(write_err.message.to_ascii_lowercase().contains("symlink"));
    } else {
        eprintln!("note: skipping live symlink creation test (OS privilege not granted)");
    }
}

#[test]
fn canvas_render_enforces_missing_session_caps_and_workspace_isolation() {
    let temp = TempDir::new("caps");
    let ws = temp.path().join("workspace");
    let sessions_root = temp.path().join("sessions");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&sessions_root).unwrap();

    let ws_file = ws.join("source.txt");
    let original_bytes = b"immutable source bytes\n";
    fs::write(&ws_file, original_bytes).unwrap();

    // Missing session rejected.
    let err = write_scene(&sessions_root, "missing-01", None, vec![], true, None)
        .expect_err("missing session must fail");
    assert_eq!(err.code, -32602);

    // Create valid session.
    let session = make_session(&ws, "sess-caps-01", false);
    write_session(&sessions_root, &session).unwrap();

    // >64 blocks rejected.
    let too_many: Vec<CanvasBlockV1> = (0..=MAX_SCENE_BLOCKS)
        .map(|i| CanvasBlockV1 {
            id: format!("b-{i}"),
            block_type: "markdown_note".to_string(),
            title: None,
            payload: BTreeMap::from([("markdown".to_string(), json!("ok"))]),
        })
        .collect();
    let err = write_scene(&sessions_root, "sess-caps-01", None, too_many, true, None)
        .expect_err(">64 blocks must fail");
    assert_eq!(err.code, -32602);

    // >2 MiB payload rejected.
    let huge = vec![CanvasBlockV1 {
        id: "huge-1".to_string(),
        block_type: "markdown_note".to_string(),
        title: None,
        payload: BTreeMap::from([(
            "markdown".to_string(),
            json!("x".repeat(MAX_SCENE_BYTES + 1024)),
        )]),
    }];
    let err = write_scene(&sessions_root, "sess-caps-01", None, huge, true, None)
        .expect_err(">2 MiB scene must fail");
    assert_eq!(err.code, -32602);

    // Valid scene + checklist remains unapproved and workspace stays untouched.
    let valid = vec![CanvasBlockV1 {
        id: "chk-1".to_string(),
        block_type: "checklist_approval".to_string(),
        title: Some("Review".to_string()),
        payload: BTreeMap::from([(
            "items".to_string(),
            json!([{"id": "item-1", "label": "Apply change"}]),
        )]),
    }];
    let summary = write_scene(
        &sessions_root,
        "sess-caps-01",
        Some("Title".into()),
        valid,
        true,
        None,
    )
    .unwrap();
    assert_eq!(summary.scene_version, 1);
    assert_eq!(summary.accepted_blocks, 1);

    let read = read_committed_annotations(&sessions_root, "sess-caps-01", 0).unwrap();
    assert_eq!(read.pending_approval_count, 1);
    assert_eq!(fs::read(&ws_file).unwrap(), original_bytes);
}

#[test]
fn non_blocking_draft_vs_committed_seq_protocol() {
    let temp = TempDir::new("draft-commit");
    let ws = temp.path().join("workspace");
    let sessions_root = temp.path().join("sessions");
    fs::create_dir_all(&ws).unwrap();

    let session = make_session(&ws, "sess-proto-01", false);
    write_session(&sessions_root, &session).unwrap();

    let drafts = CanvasAnnotationsFileV1 {
        schema_version: ANNOTATIONS_SCHEMA_VERSION.to_string(),
        session_id: "sess-proto-01".to_string(),
        draft_seq: 2,
        committed_seq: 0,
        annotations: vec![
            CanvasAnnotationV1 {
                schema_version: ANNOTATION_SCHEMA_VERSION.to_string(),
                annotation_id: "ann-1".to_string(),
                seq: 1,
                committed: false,
                session_id: "sess-proto-01".to_string(),
                tool: "pin".to_string(),
                anchor: json!({"block_id": "b1", "item_id": "i1"}),
                decision: Some("approve".to_string()),
                edited_value: None,
                note: Some("draft 1".to_string()),
                ink_svg_path: None,
                norm_bbox: None,
                created_at_ms: 1,
            },
            CanvasAnnotationV1 {
                schema_version: ANNOTATION_SCHEMA_VERSION.to_string(),
                annotation_id: "ann-2".to_string(),
                seq: 2,
                committed: false,
                session_id: "sess-proto-01".to_string(),
                tool: "edit".to_string(),
                anchor: json!({"block_id": "b1", "cell": "B4"}),
                decision: None,
                edited_value: Some(json!(42)),
                note: Some("draft 2".to_string()),
                ink_svg_path: None,
                norm_bbox: Some([0.1, 0.2, 0.3, 0.4]),
                created_at_ms: 2,
            },
        ],
    };
    write_annotations(&sessions_root, &drafts, None).unwrap();

    // Must return immediately without blocking and hide uncommitted drafts.
    let started = Instant::now();
    let res0 = read_committed_annotations(&sessions_root, "sess-proto-01", 0).unwrap();
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "read_committed_annotations must never block"
    );
    assert_eq!(res0.status, "awaiting_human_commit");
    assert!(res0.annotations.is_empty());
    assert_eq!(res0.draft_seq, 2);
    assert_eq!(res0.committed_seq, 0);
    assert_eq!(res0.uncommitted_draft_count, 2);

    // Human commits up to seq 2.
    commit_annotations_up_to(&sessions_root, "sess-proto-01", 2, None).unwrap();

    let res1 = read_committed_annotations(&sessions_root, "sess-proto-01", 0).unwrap();
    assert_eq!(res1.status, "committed");
    assert_eq!(res1.committed_seq, 2);
    assert_eq!(res1.draft_seq, 2);
    assert_eq!(res1.uncommitted_draft_count, 0);
    assert_eq!(res1.latest_seq, 2);
    let seqs: Vec<u64> = res1.annotations.iter().map(|a| a.seq).collect();
    assert_eq!(seqs, vec![1, 2]);

    let res2 = read_committed_annotations(&sessions_root, "sess-proto-01", 2).unwrap();
    assert_eq!(res2.status, "awaiting_human_commit");
    assert!(res2.annotations.is_empty());
}

#[test]
fn ds_mode_blocks_raw_secrets_and_allows_clean_anchors() {
    let temp = TempDir::new("ds-mode");
    let ws = temp.path().join("workspace");
    let sessions_root = temp.path().join("sessions");
    fs::create_dir_all(&ws).unwrap();

    let session = make_session(&ws, "sess-ds-01", true);
    write_session(&sessions_root, &session).unwrap();

    let mut ds_state = DsGatewayState::default();
    let mapped_raw = "InternalProjectAlphaToken987654";
    let anchor = ds_state.register_anchor(AnchorKind::Secret, mapped_raw);
    let fake_api_key = concat!("sk_", "live_", "51AbCdEfGhIjKlMnOpQrStUvWxYz");

    // 1. Raw API key in scene rejected, no scene.json written.
    let bad_api_block = vec![CanvasBlockV1 {
        id: "b1".to_string(),
        block_type: "markdown_note".to_string(),
        title: None,
        payload: BTreeMap::from([(
            "markdown".to_string(),
            json!(format!("leaked key {fake_api_key}")),
        )]),
    }];
    let err = write_scene(
        &sessions_root,
        "sess-ds-01",
        None,
        bad_api_block,
        true,
        Some(&ds_state),
    )
    .expect_err("raw API key must be blocked in @ds mode");
    assert_eq!(err.code, -32603);
    assert!(!err.message.contains(fake_api_key));
    assert!(!sessions_root.join("sess-ds-01").join("scene.json").exists());

    // 2. Registered mapped secret token in scene rejected.
    let bad_mapped_block = vec![CanvasBlockV1 {
        id: "b2".to_string(),
        block_type: "markdown_note".to_string(),
        title: None,
        payload: BTreeMap::from([(
            "markdown".to_string(),
            json!(format!("leaked mapped {mapped_raw}")),
        )]),
    }];
    let err = write_scene(
        &sessions_root,
        "sess-ds-01",
        None,
        bad_mapped_block,
        true,
        Some(&ds_state),
    )
    .expect_err("registered secret must be blocked in @ds mode");
    assert_eq!(err.code, -32603);
    assert!(!err.message.contains(mapped_raw));
    assert!(!sessions_root.join("sess-ds-01").join("scene.json").exists());

    // 3. Raw secret in annotations rejected.
    let bad_ann = CanvasAnnotationsFileV1 {
        schema_version: ANNOTATIONS_SCHEMA_VERSION.to_string(),
        session_id: "sess-ds-01".to_string(),
        draft_seq: 1,
        committed_seq: 1,
        annotations: vec![CanvasAnnotationV1 {
            schema_version: ANNOTATION_SCHEMA_VERSION.to_string(),
            annotation_id: "ann-bad".to_string(),
            seq: 1,
            committed: true,
            session_id: "sess-ds-01".to_string(),
            tool: "pin".to_string(),
            anchor: json!({"block_id": "b1"}),
            decision: None,
            edited_value: None,
            note: Some(format!("oops {fake_api_key}")),
            ink_svg_path: None,
            norm_bbox: None,
            created_at_ms: 1,
        }],
    };
    let err = write_annotations(&sessions_root, &bad_ann, Some(&ds_state))
        .expect_err("raw secret in annotations must be blocked in @ds mode");
    assert_eq!(err.code, -32603);
    assert!(!sessions_root
        .join("sess-ds-01")
        .join("annotations.json")
        .exists());

    // 4. Clean <<DS:...>> anchored scene and annotations succeed.
    let clean_block = vec![CanvasBlockV1 {
        id: "b-clean".to_string(),
        block_type: "markdown_note".to_string(),
        title: Some("Anchored Note".to_string()),
        payload: BTreeMap::from([(
            "markdown".to_string(),
            json!(format!("Rotated credential {anchor} for <<DS:ENTITY_001>>")),
        )]),
    }];
    write_scene(
        &sessions_root,
        "sess-ds-01",
        None,
        clean_block,
        true,
        Some(&ds_state),
    )
    .expect("clean anchored scene must succeed in @ds mode");

    let clean_ann = CanvasAnnotationsFileV1 {
        schema_version: ANNOTATIONS_SCHEMA_VERSION.to_string(),
        session_id: "sess-ds-01".to_string(),
        draft_seq: 1,
        committed_seq: 1,
        annotations: vec![CanvasAnnotationV1 {
            schema_version: ANNOTATION_SCHEMA_VERSION.to_string(),
            annotation_id: "ann-clean".to_string(),
            seq: 1,
            committed: true,
            session_id: "sess-ds-01".to_string(),
            tool: "pin".to_string(),
            anchor: json!({"block_id": "b-clean"}),
            decision: Some("approve".to_string()),
            edited_value: None,
            note: Some(format!("Confirmed {anchor}")),
            ink_svg_path: None,
            norm_bbox: None,
            created_at_ms: 10,
        }],
    };
    write_annotations(&sessions_root, &clean_ann, Some(&ds_state))
        .expect("clean anchored annotations must succeed in @ds mode");

    let scene_disk =
        fs::read_to_string(sessions_root.join("sess-ds-01").join("scene.json")).unwrap();
    let ann_disk =
        fs::read_to_string(sessions_root.join("sess-ds-01").join("annotations.json")).unwrap();
    for disk in [&scene_disk, &ann_disk] {
        assert!(!disk.contains(fake_api_key));
        assert!(!disk.contains(mapped_raw));
        assert!(disk.contains(&anchor));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for name in ["scene.json", "annotations.json"] {
            let mode = fs::metadata(sessions_root.join("sess-ds-01").join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{name} must have 0600 permissions");
        }
    }
}

#[test]
fn stdio_server_jsonrpc_lists_annotations_and_dispatches_canvas_tools() {
    let temp = TempDir::new("jsonrpc");
    let ws = temp.path().join("workspace");
    let state_dir = temp.path().join("state");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(ws.join("data.csv"), "id,val\n1,10\n").unwrap();

    let mut server =
        StdioToolServer::new_ds_gateway(ws.clone(), 1_048_576, vec![], Some(state_dir.clone()))
            .expect("create ds_gateway server");
    let sessions_root = server.canvas_sessions_root().expect("sessions root");

    let session = make_session(&ws, "sess-e2e-01", false);
    write_session(&sessions_root, &session).unwrap();

    // 1. tools/list advertises both canvas tools with exact MCP annotations.
    let list = send_rpc(&mut server, 1, "tools/list", json!({}));
    let tools = list["result"]["tools"].as_array().expect("tools array");
    let find = |name: &str| {
        tools
            .iter()
            .find(|t| t["name"] == json!(name))
            .unwrap_or_else(|| panic!("missing tool `{name}`"))
    };
    assert_eq!(
        find("diffspan_canvas_render")["annotations"],
        json!({
            "readOnlyHint": false,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        })
    );
    assert_eq!(
        find("diffspan_canvas_read_annotations")["annotations"],
        json!({
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        })
    );

    // 2. diffspan_canvas_render sanitizes SVG & markdown blocks and persists scene.json.
    let render_reply = send_rpc(
        &mut server,
        2,
        "tools/call",
        json!({
            "name": "diffspan_canvas_render",
            "arguments": {
                "session_id": "sess-e2e-01",
                "title": "Diff Review",
                "blocks": [
                    {
                        "id": "svg-1",
                        "type": "svg_diagram",
                        "svg": r#"<svg viewBox="0 0 100 50"><script>evil()</script><rect x="0" y="0" width="20" height="20" onclick="x()"/><defs><marker id="arr"><path d="M0,0 L5,5"/></marker></defs><line x1="0" y1="0" x2="10" y2="10" marker-end="url(#arr)"/></svg>"#
                    },
                    {
                        "id": "note-1",
                        "type": "markdown_note",
                        "markdown": "Hello <script>bad()</script> [link](javascript:alert(1))"
                    },
                    {
                        "id": "chk-1",
                        "type": "checklist_approval",
                        "items": [{"id": "op-1", "label": "Approve edit"}]
                    }
                ],
                "replace": true
            }
        }),
    );
    assert!(render_reply.get("error").is_none(), "{render_reply}");
    let sc = &render_reply["result"]["structuredContent"];
    assert_eq!(sc["session_id"], json!("sess-e2e-01"));
    assert_eq!(sc["scene_version"], json!(1));
    assert_eq!(sc["accepted_blocks"], json!(3));
    assert_eq!(sc["truncated"], json!(false));
    assert!(sc["sanitized_removed_tags"]
        .as_array()
        .unwrap()
        .contains(&json!("script")));
    assert!(sc["sanitized_removed_attrs"].as_u64().unwrap() >= 1);

    let saved_scene = load_scene(&sessions_root, "sess-e2e-01")
        .unwrap()
        .expect("scene.json must exist");
    let svg_out = saved_scene.blocks[0].payload["svg"].as_str().unwrap();
    assert!(!svg_out.contains("script"));
    assert!(!svg_out.contains("onclick"));
    assert!(svg_out.contains("url(#arr)"));

    // 3. diffspan_canvas_read_annotations is non-blocking and awaits human commit.
    let read_wait = send_rpc(
        &mut server,
        3,
        "tools/call",
        json!({
            "name": "diffspan_canvas_read_annotations",
            "arguments": {
                "session_id": "sess-e2e-01",
                "since_seq": 0
            }
        }),
    );
    let rsc = &read_wait["result"]["structuredContent"];
    assert_eq!(rsc["status"], json!("awaiting_human_commit"));
    assert_eq!(rsc["pending_approval_count"], json!(1));
    assert_eq!(rsc["annotations"], json!([]));

    // 4. After human drafts and commits, read_annotations returns committed entry.
    let anns = CanvasAnnotationsFileV1 {
        schema_version: ANNOTATIONS_SCHEMA_VERSION.to_string(),
        session_id: "sess-e2e-01".to_string(),
        draft_seq: 1,
        committed_seq: 0,
        annotations: vec![CanvasAnnotationV1 {
            schema_version: ANNOTATION_SCHEMA_VERSION.to_string(),
            annotation_id: "a-1".to_string(),
            seq: 1,
            committed: false,
            session_id: "sess-e2e-01".to_string(),
            tool: "approve".to_string(),
            anchor: json!({"item_id": "op-1"}),
            decision: Some("approve".to_string()),
            edited_value: None,
            note: Some("Looks good".to_string()),
            ink_svg_path: None,
            norm_bbox: None,
            created_at_ms: 99,
        }],
    };
    write_annotations(&sessions_root, &anns, None).unwrap();
    commit_annotations_up_to(&sessions_root, "sess-e2e-01", 1, None).unwrap();

    let read_committed = send_rpc(
        &mut server,
        4,
        "tools/call",
        json!({
            "name": "diffspan_canvas_read_annotations",
            "arguments": {
                "session_id": "sess-e2e-01",
                "since_seq": 0
            }
        }),
    );
    let csc = &read_committed["result"]["structuredContent"];
    assert_eq!(csc["status"], json!("committed"));
    assert_eq!(csc["committed_seq"], json!(1));
    assert_eq!(csc["pending_approval_count"], json!(0));
    assert_eq!(csc["annotations"].as_array().unwrap().len(), 1);
    assert_eq!(csc["annotations"][0]["note"], json!("Looks good"));

    // 5. Workspace data file was never altered.
    assert_eq!(
        fs::read_to_string(ws.join("data.csv")).unwrap(),
        "id,val\n1,10\n"
    );
}

#[test]
fn project_session_id_is_deterministic_and_strictly_valid() {
    let temp = TempDir::new("proj-id");
    let proj_a = temp.path().join("my app (v2)");
    let proj_b = temp.path().join("x".repeat(120));
    fs::create_dir_all(&proj_a).unwrap();
    fs::create_dir_all(&proj_b).unwrap();

    let canon_a = proj_a.canonicalize().unwrap();
    let canon_b = proj_b.canonicalize().unwrap();
    let id_a1 = project_session_id_for_root(&canon_a);
    let id_a2 = project_session_id_for_root(&canon_a);
    let id_b = project_session_id_for_root(&canon_b);

    assert_eq!(id_a1, id_a2);
    assert_ne!(id_a1, id_b);
    assert!(id_a1.starts_with("proj_"));
    assert!(id_b.starts_with("proj_"));
    validate_session_id(&id_a1).expect("id_a1 matches [A-Za-z0-9_-]{4,64}");
    validate_session_id(&id_b).expect("id_b matches [A-Za-z0-9_-]{4,64}");

    let win_plain = Path::new(r"C:\work\demo-repo");
    let win_verbatim = Path::new(r"\\?\C:\work\demo-repo");
    assert_eq!(
        project_session_id_for_root(win_plain),
        project_session_id_for_root(win_verbatim)
    );
}

#[test]
fn canvas_tools_auto_resolve_project_session_and_reject_unauthorized_root() {
    let temp = TempDir::new("auto-sess");
    let root_a = temp.path().join("alpha");
    let root_b = temp.path().join("beta");
    let outside = temp.path().join("outside");
    let secrets_dir = root_a.join("secrets");
    let state_dir = temp.path().join("state");
    for dir in [&root_a, &root_b, &outside, &secrets_dir, &state_dir] {
        fs::create_dir_all(dir).unwrap();
    }

    let canon_a = root_a.canonicalize().unwrap();
    let canon_b = root_b.canonicalize().unwrap();
    let expected_a = project_session_id_for_root(&canon_a);
    let expected_b = project_session_id_for_root(&canon_b);

    let mut server = StdioToolServer::with_bridge_roots(
        vec![root_a.clone(), root_b.clone()],
        1_048_576,
        vec![],
        ToolProfile::HighLeverage5,
        Some(state_dir),
    )
    .expect("create high-leverage-5 server");
    let sessions_root = server.canvas_sessions_root().expect("sessions root");

    // 1. Omitted session_id defaults to primary root and auto-creates session.json.
    let render_default = send_rpc(
        &mut server,
        1,
        "tools/call",
        json!({
            "name": "diffspan_canvas_render",
            "arguments": {
                "title": "Alpha Deck",
                "blocks": [{ "id": "n1", "type": "markdown_note", "markdown": "hello alpha" }]
            }
        }),
    );
    assert!(render_default.get("error").is_none(), "{render_default}");
    assert_eq!(
        render_default["result"]["structuredContent"]["session_id"],
        json!(expected_a)
    );
    assert!(sessions_root
        .join(&expected_a)
        .join("session.json")
        .is_file());

    let read_default = send_rpc(
        &mut server,
        2,
        "tools/call",
        json!({
            "name": "diffspan_canvas_read_annotations",
            "arguments": {}
        }),
    );
    assert!(read_default.get("error").is_none(), "{read_default}");
    assert_eq!(
        read_default["result"]["structuredContent"]["session_id"],
        json!(expected_a)
    );
    assert_eq!(
        read_default["result"]["structuredContent"]["status"],
        json!("awaiting_human_commit")
    );

    // 2. Explicit authorized secondary project_root resolves to its own deterministic session.
    let render_b = send_rpc(
        &mut server,
        3,
        "tools/call",
        json!({
            "name": "diffspan_canvas_render",
            "arguments": {
                "project_root": root_b.display().to_string(),
                "blocks": [{ "id": "n2", "type": "markdown_note", "markdown": "hello beta" }]
            }
        }),
    );
    assert!(render_b.get("error").is_none(), "{render_b}");
    assert_eq!(
        render_b["result"]["structuredContent"]["session_id"],
        json!(expected_b)
    );
    assert!(sessions_root
        .join(&expected_b)
        .join("session.json")
        .is_file());

    // 3. Unauthorized project_root outside allowed roots is rejected with -32603.
    let render_outside = send_rpc(
        &mut server,
        4,
        "tools/call",
        json!({
            "name": "diffspan_canvas_render",
            "arguments": {
                "project_root": outside.display().to_string(),
                "blocks": [{ "id": "n3", "type": "markdown_note", "markdown": "nope" }]
            }
        }),
    );
    assert_eq!(render_outside["error"]["code"], json!(-32603));

    let read_outside = send_rpc(
        &mut server,
        5,
        "tools/call",
        json!({
            "name": "diffspan_canvas_read_annotations",
            "arguments": {
                "project_root": outside.display().to_string()
            }
        }),
    );
    assert_eq!(read_outside["error"]["code"], json!(-32603));

    // 4. Traversal and sensitive project_root values are rejected with -32603.
    let render_traversal = send_rpc(
        &mut server,
        6,
        "tools/call",
        json!({
            "name": "diffspan_canvas_render",
            "arguments": {
                "project_root": "../outside",
                "blocks": [{ "id": "n4", "type": "markdown_note", "markdown": "nope" }]
            }
        }),
    );
    assert_eq!(render_traversal["error"]["code"], json!(-32603));

    let render_sensitive = send_rpc(
        &mut server,
        7,
        "tools/call",
        json!({
            "name": "diffspan_canvas_render",
            "arguments": {
                "project_root": secrets_dir.display().to_string(),
                "blocks": [{ "id": "n5", "type": "markdown_note", "markdown": "nope" }]
            }
        }),
    );
    assert_eq!(render_sensitive["error"]["code"], json!(-32603));
}
