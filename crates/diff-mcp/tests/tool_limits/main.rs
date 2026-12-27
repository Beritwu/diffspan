//! Adversarial integration tests for MCP session confinement and limits.
//!
//! These tests attack the public surface of [`diff_mcp::session::{McpConfig,
//! McpSession}`] and [`diff_mcp::list_tools`] from a hostile-host perspective:
//! empty allowlists, `..` traversal, out-of-root targets, symlink escapes,
//! foreign and unknown job ids, oversized responses, session teardown and
//! write-tool exposure. Every assertion drives only documented public API;
//! no internal job ids, runtime handles or private state are touched.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use diff_mcp::list_tools;
use diff_mcp::session::{McpConfig, McpSession};
use diff_sdk::{LimitKind, SdkErrorCode};
use serde_json::{json, Value};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// A fresh, unique scratch directory under the system temp dir.
fn scratch_dir(label: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!(
        "diff-mcp-tool-limits-{}-{}-{}",
        label,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    fs::create_dir_all(&dir).expect("scratch directory must be creatable");
    dir
}

/// Remove a scratch directory best-effort.
fn remove_dir(path: &Path) {
    let _ = fs::remove_dir_all(path);
}

/// One inline `SdkRequest` fixture (identical envelope to the P0 fixtures).
fn inline_request_json(left: &str, right: &str, request_id: &str) -> Value {
    json!({
        "format": "text",
        "request": {
            "schema_version": "diff-engine/1",
            "request_id": request_id,
            "scope": "settings.txt",
            "left": { "locator": "before/settings.txt" },
            "right": { "locator": "after/settings.txt" },
            "mode": "semantic",
            "profile": { "id": "text/default", "rule_revision": "1" },
            "rules": { "text": { "ignore_case": false, "ignore_line_endings": true } },
            "options": { "include_changes": true },
            "limits": {
                "read_bytes": 67108864,
                "decode_item_bytes": 4194304,
                "return_bytes": 4194304,
                "max_changes": 10000,
                "time_ms": 60000
            }
        },
        "input": {
            "kind": "inline",
            "left": { "encoding": "utf8", "data": left },
            "right": { "encoding": "utf8", "data": right }
        }
    })
}

/// One `Files`-input `SdkRequest` fixture pointing at two explicit paths.
fn files_request_json(left: &str, right: &str, request_id: &str) -> Value {
    let mut request = inline_request_json("", "", request_id);
    request["input"] = json!({
        "kind": "files",
        "left_path": left,
        "right_path": right,
    });
    request
}

/// One `LocalDirectory`-input `SdkRequest` fixture.
fn directory_request_json(left_root: &str, right_root: &str, request_id: &str) -> Value {
    let mut request = inline_request_json("", "", request_id);
    request["input"] = json!({
        "kind": "local_directory",
        "left_root": left_root,
        "right_root": right_root,
    });
    request
}

/// Run one `compare` call and require a structured SDK rejection whose error
/// code serializes to `code_wire` (e.g. `invalid_request`).
fn assert_compare_rejected(session: &mut McpSession, request: &Value, code_wire: &str) {
    let error = session
        .compare(request.clone())
        .err()
        .unwrap_or_else(|| panic!("compare must be rejected with `{code_wire}`, got Ok"));
    let serialized = serde_json::to_value(&error)
        .expect("SdkError must serialize")
        .to_string();
    assert!(
        serialized.contains(&format!("\"{code_wire}\"")),
        "expected rejection code `{code_wire}` in serialized error: {serialized}"
    );
}

/// Create a background job with the inline fixture and return its public
/// `job_id` string exactly as the session reports it.
fn create_inline_job(session: &mut McpSession, request_id: &str) -> String {
    let status = session
        .job_create(json!({"request": inline_request_json(
            "model=local\nlimit=100\n",
            "model=local\nlimit=200\n",
            request_id,
        )}))
        .unwrap_or_else(|error| panic!("inline job_create must succeed: {error:?}"));
    status
        .get("job_id")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| panic!("job status must carry a job_id: {status}"))
}

/// Drain a job's pages so the job is warm and the test never races the
/// runtime's completion transition.
fn drain_job_pages(session: &mut McpSession, job_id: &str) {
    let mut cursor: Option<String> = None;
    for _ in 0..1_000 {
        let mut command = json!({"job_id": job_id, "wait_ms": 5_000});
        if let Some(next) = &cursor {
            command["cursor"] = json!(next);
        }
        let page = session
            .next_page(command)
            .unwrap_or_else(|error| panic!("drain next_page must succeed: {error:?}"));
        let page_body = page
            .get("page")
            .unwrap_or_else(|| panic!("page reply must carry a `page` object: {page}"));
        if page_body
            .get("has_more")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            cursor = page_body
                .get("next_cursor")
                .and_then(Value::as_str)
                .map(str::to_string);
            if cursor.is_none() {
                break;
            }
        } else {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// 1. Empty allowed_roots: filesystem inputs rejected, inline allowed
// ---------------------------------------------------------------------------

#[test]
fn empty_allowed_roots_reject_files_and_directory_but_allow_inline() {
    let mut session = McpSession::new(McpConfig::default());
    assert!(
        session.config().allowed_roots.is_empty(),
        "default config must carry an empty allowlist"
    );

    // Files input against an absolute, real path is still rejected because no
    // root is configured at all.
    let scratch = scratch_dir("empty-roots");
    let left = scratch.join("left.txt");
    let right = scratch.join("right.txt");
    fs::write(&left, b"model=local\nlimit=100\n").expect("write fixture left");
    fs::write(&right, b"model=local\nlimit=200\n").expect("write fixture right");

    let files_request = files_request_json(
        &left.to_string_lossy(),
        &right.to_string_lossy(),
        "empty-roots-files",
    );
    assert_compare_rejected(&mut session, &files_request, "invalid_request");

    let directory_request = directory_request_json(
        &scratch.to_string_lossy(),
        &scratch.to_string_lossy(),
        "empty-roots-dir",
    );
    assert_compare_rejected(&mut session, &directory_request, "invalid_request");

    // Relative filesystem paths are rejected too (empty allowlist short-circuits
    // before any filesystem access).
    assert_compare_rejected(
        &mut session,
        &files_request_json("relative/left.txt", "relative/right.txt", "empty-roots-rel"),
        "invalid_request",
    );

    // Inline input is never gated by the allowlist and must succeed.
    let response = session
        .compare(inline_request_json(
            "model=local\nlimit=100\n",
            "model=local\nlimit=200\n",
            "empty-roots-inline",
        ))
        .expect("inline compare must succeed with an empty allowlist");
    assert_eq!(response["status"].as_str(), Some("completed"));

    remove_dir(&scratch);
}

// ---------------------------------------------------------------------------
// 2. Configured allowed_roots: traversal, out-of-root and symlink escapes
// ---------------------------------------------------------------------------

#[test]
fn configured_roots_reject_traversal_out_of_root_and_symlink_escapes() {
    let scratch = scratch_dir("configured-roots");
    let root = scratch.join("root");
    let outside = scratch.join("outside");
    fs::create_dir_all(&root).expect("create allowed root");
    fs::create_dir_all(&outside).expect("create outside directory");

    let config = McpConfig {
        allowed_roots: vec![root.clone()],
        ..McpConfig::default()
    };
    let mut session = McpSession::new(config);

    // Baseline: a real file inside the allowed root validates.
    let inside_file = root.join("inside.txt");
    fs::write(&inside_file, b"model=local\nlimit=100\n").expect("write inside file");
    assert!(
        session.validate_path(&inside_file).is_ok(),
        "a path inside the allowed root must validate"
    );

    // `..` traversal is rejected syntactically, even when it would land back
    // inside the root.
    let traversal = root.join("nested").join("..").join("inside.txt");
    let error = session
        .validate_path(&traversal)
        .expect_err("`..` traversal must be rejected");
    assert_eq!(error.code, SdkErrorCode::InvalidRequest);

    // A fully qualified absolute path outside every allowed root is rejected
    // after canonicalization.
    let outside_file = outside.join("secret.txt");
    fs::write(&outside_file, b"model=local\nlimit=999\n").expect("write outside file");
    assert!(
        session.validate_path(&outside_file).is_err(),
        "an absolute path outside allowed roots must be rejected"
    );
    assert_compare_rejected(
        &mut session,
        &files_request_json(
            &outside_file.to_string_lossy(),
            &inside_file.to_string_lossy(),
            "roots-outside-file",
        ),
        "invalid_request",
    );

    // LocalDirectory roots outside the allowlist are rejected too.
    assert_compare_rejected(
        &mut session,
        &directory_request_json(
            &outside.to_string_lossy(),
            &root.to_string_lossy(),
            "roots-outside-dir",
        ),
        "invalid_request",
    );

    // Symlink escape: a link inside the root pointing at the outside
    // directory/file must be rejected because canonicalization resolves it
    // away from the allowlist. (Skipped where symlink creation lacks
    // privilege; the traversal and out-of-root cases above still enforce the
    // same confinement class.)
    let link_target = root.join("escape-link");
    if create_dir_symlink(&link_target, &outside).is_ok() {
        assert!(
            session.validate_path(&link_target).is_err(),
            "a symlink resolving outside allowed roots must be rejected"
        );
    }
    let file_link = root.join("escape-file-link");
    if create_dir_symlink(&file_link, &outside_file).is_ok() {
        assert!(
            session.validate_path(&file_link).is_err(),
            "a file symlink resolving outside allowed roots must be rejected"
        );
    }

    remove_dir(&scratch);
}

/// Create a symlink `link -> target` (directory or file target), returning
/// the OS error when the platform refuses (e.g. missing Windows privilege).
fn create_dir_symlink(link: &Path, target: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        // Best effort: Windows symlink creation may require Developer Mode or
        // elevated privileges; the caller tolerates failure.
        if target.is_dir() {
            std::os::windows::fs::symlink_dir(target, link)?;
        } else {
            std::os::windows::fs::symlink_file(target, link)?;
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        std::os::unix::fs::symlink(target, link)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 3. Cross-session / unknown job_id rejection on next_page, cancel, release
// ---------------------------------------------------------------------------

#[test]
fn foreign_and_unknown_job_ids_are_rejected_cleanly() {
    let mut session_a = McpSession::new(McpConfig::default());
    let mut session_b = McpSession::new(McpConfig::default());

    // A job created in session A.
    let job_id = create_inline_job(&mut session_a, "cross-session-job");
    drain_job_pages(&mut session_a, &job_id);
    assert_eq!(session_a.live_job_count(), 1);

    // Unknown id: rejected as invalid_request in every lifecycle tool.
    for op in ["next_page", "cancel", "release"] {
        let error = lifecycle_call(&mut session_a, op, "never-existed-job-000")
            .expect_err(&format!("unknown job id on {op} must be rejected"));
        assert_eq!(error.code, SdkErrorCode::InvalidRequest);
        assert!(
            error.message.contains("not owned") || error.message.contains("no longer live"),
            "unknown-id rejection must say the job is not owned: {}",
            error.message
        );
    }

    // Cross-session id: session B must reject the id it never created.
    for op in ["next_page", "cancel", "release"] {
        let error = lifecycle_call(&mut session_b, op, &job_id)
            .expect_err(&format!("foreign job id on {op} must be rejected"));
        assert_eq!(error.code, SdkErrorCode::InvalidRequest);
        assert!(
            error.message.contains("not owned"),
            "foreign-id rejection must say the job is not owned: {}",
            error.message
        );
    }
    assert_eq!(
        session_b.live_job_count(),
        0,
        "a rejected foreign id must not create session-local state"
    );

    // Session A still owns its job after all the hostile calls.
    assert_eq!(session_a.live_job_count(), 1);

    // After a legitimate release, the retired id keeps being rejected with a
    // stable "no longer live" reason instead of ever reaching the runtime.
    lifecycle_call(&mut session_a, "release", &job_id)
        .expect("release of an owned job must succeed");
    assert_eq!(session_a.live_job_count(), 0);
    for op in ["next_page", "cancel", "release"] {
        let error = lifecycle_call(&mut session_a, op, &job_id)
            .expect_err(&format!("released job id on {op} must be rejected"));
        assert_eq!(error.code, SdkErrorCode::InvalidRequest);
        assert!(
            error.message.contains("no longer live"),
            "released-id rejection must say the job is no longer live: {}",
            error.message
        );
    }
}

/// Invoke one lifecycle tool by name against the session's public API.
#[allow(clippy::result_large_err)]
fn lifecycle_call(
    session: &mut McpSession,
    op: &str,
    job_id: &str,
) -> Result<Value, diff_sdk::SdkError> {
    let command = json!({"job_id": job_id, "wait_ms": 0});
    match op {
        "next_page" => session.next_page(command),
        "cancel" => session.cancel(command),
        "release" => session.release(command),
        other => panic!("unknown lifecycle operation `{other}`"),
    }
}

// ---------------------------------------------------------------------------
// 4. max_response_bytes enforcement rejects oversized responses
// ---------------------------------------------------------------------------

#[test]
fn oversized_responses_are_rejected_with_limit_exceeded() {
    // Cap far below any real response: every compare must trip the cap.
    let config = McpConfig {
        max_response_bytes: 64,
        ..McpConfig::default()
    };
    let mut session = McpSession::new(config);

    let error = session
        .compare(inline_request_json(
            "model=local\nlimit=100\n",
            "model=local\nlimit=200\n",
            "oversize-compare",
        ))
        .expect_err("a 64-byte cap must reject any real response");
    assert_eq!(error.code, SdkErrorCode::LimitExceeded);
    assert_eq!(error.limit, Some(LimitKind::ReturnBytes));
    let serialized = serde_json::to_value(&error)
        .expect("error serializes")
        .to_string();
    assert!(
        serialized.contains("return_bytes"),
        "the exceeded budget must be reported as return_bytes: {serialized}"
    );
    assert!(
        serialized.contains("64"),
        "the rejection message must name the configured cap: {serialized}"
    );

    // A generous cap accepts the same request.
    let generous = McpConfig {
        max_response_bytes: 8 * 1024 * 1024,
        ..McpConfig::default()
    };
    let mut relaxed = McpSession::new(generous);
    relaxed
        .compare(inline_request_json(
            "model=local\nlimit=100\n",
            "model=local\nlimit=200\n",
            "under-cap-compare",
        ))
        .expect("an 8 MiB cap must accept the same response");
}

// ---------------------------------------------------------------------------
// 5. Drop on McpSession cleans up active jobs and runtime without hanging
// ---------------------------------------------------------------------------

#[test]
fn drop_cleans_up_active_jobs_without_hanging() {
    let jobs_before = thread_count();
    {
        let mut session = McpSession::new(McpConfig::default());
        // Several owned jobs, including one drained and one left hot.
        let first = create_inline_job(&mut session, "drop-job-1");
        let _second = create_inline_job(&mut session, "drop-job-2");
        assert_eq!(session.live_job_count(), 2);
        drain_job_pages(&mut session, &first);
        // `_second` is intentionally not drained: Drop must cancel and join it.
    }
    // Scope ended: Drop released both jobs and shut the runtime down. If the
    // runtime leaked worker threads or deadlocked on join, the harness would
    // hang here; reaching this point already proves no hang.
    for _ in 0..200 {
        if thread_count() <= jobs_before.saturating_add(1) {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let jobs_after = thread_count();
    assert!(
        jobs_after <= jobs_before.saturating_add(1),
        "dropping the session must not leak worker threads (before: {jobs_before}, after: {jobs_after})"
    );

    // A second session created after the drop still starts cleanly.
    let mut survivor = McpSession::new(McpConfig::default());
    let job_id = create_inline_job(&mut survivor, "drop-survivor-job");
    drain_job_pages(&mut survivor, &job_id);
    assert_eq!(survivor.live_job_count(), 1);
    lifecycle_call(&mut survivor, "cancel", &job_id)
        .expect("cancel after a previous session teardown must succeed");
    lifecycle_call(&mut survivor, "release", &job_id)
        .expect("release after a previous session teardown must succeed");
}

/// Best-effort live thread count; returns `u64::MAX` when the platform query
/// is unavailable (the leak assertion then degrades to "no hang").
fn thread_count() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(entries) = fs::read_dir("/proc/self/task") {
            return entries.count() as u64;
        }
        u64::MAX
    }
    #[cfg(not(target_os = "linux"))]
    {
        // std exposes no portable thread enumerator; the test still proves
        // Drop never hangs, which is the safety-critical property.
        u64::MAX
    }
}

// ---------------------------------------------------------------------------
// 6. list_tools() contains ZERO write tools
// ---------------------------------------------------------------------------

#[test]
fn list_tools_exposes_zero_write_tools() {
    const BANNED_SUBSTRINGS: &[&str] = &[
        "write", "apply", "delete", "remove", "patch", "save", "sync", "upload", "move", "rename",
        "commit", "put", "create", "update", "insert", "drop", "edit", "set", "execute", "run",
        "spawn", "send", "post",
    ];

    let tools = list_tools();
    assert!(
        !tools.is_empty(),
        "the read-only surface must still advertise its tools"
    );
    for tool in &tools {
        let name = tool.name.to_ascii_lowercase();
        for banned in BANNED_SUBSTRINGS {
            assert!(
                !name.contains(banned),
                "advertised tool `{}` contains mutating fragment `{banned}`",
                tool.name
            );
        }
        // The listing is exactly the five documented read-only tools.
        assert!(
            ["capabilities", "compare", "next_page", "cancel", "release"].contains(&tool.name),
            "tool `{}` is outside the documented read-only set",
            tool.name
        );
    }

    // Descriptions and schemas must not smuggle write behaviour either: the
    // capabilities description pins read_only/write_back explicitly.
    let capabilities = tools
        .iter()
        .find(|tool| tool.name == "capabilities")
        .expect("capabilities tool must be listed");
    assert!(
        capabilities.description.contains("read_only is true"),
        "capabilities must describe itself as read-only: {}",
        capabilities.description
    );
    assert!(
        capabilities.description.contains("write_back is false"),
        "capabilities must describe write_back == false: {}",
        capabilities.description
    );
}
