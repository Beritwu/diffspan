//! Integration tests for read-only `diffspan storage` and
//! `diffspan clean --preview` CLI subcommands using synthetic temp fixtures.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = NEXT_TEMP.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "diffspan_storage_cli_{tag}_{}_{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, rel: &str, bytes: &[u8]) {
        let target = self.0.join(rel);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).expect("create parent");
        }
        std::fs::write(target, bytes).expect("write fixture");
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_diffspan(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_diffspan"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run diffspan")
}

fn stdout_text(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("stdout utf8")
}

fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn fixture() -> TempDir {
    let temp = TempDir::new("fixture");
    temp.write(".codex/auth.json", b"{\"token\":\"top-secret-token\"}");
    temp.write(".codex/config.toml", b"model = \"test\"\n");
    temp.write(".codex/cache/blob.bin", b"cache-bytes");
    temp.write(".codex/sessions/2025/session.jsonl", b"session-history");
    temp.write(".claude/settings.json", b"{\"theme\":\"dark\"}");
    temp.write(".claude/projects/p1/chat.jsonl", b"chat-history");
    temp.write(".claude/cache/temp.bin", b"claude-cache");
    temp.write(".npm/_cacache/index-v5/a/b", b"npm-cache");
    temp.write("docs/readme.md", b"project docs");
    temp.write("docs/readme-copy.md", b"project docs");
    temp.write(".cache/OldApp/pack.tmp", b"residual-cache");
    temp
}

#[test]
fn storage_json_buckets_agent_dirs_and_protects_secrets() {
    let temp = fixture();
    let root = temp.path().to_string_lossy().into_owned();
    let output = run_diffspan(&["storage", &root, "--json", "--redact-paths", "--residuals"]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        stderr_text(&output)
    );
    let report: Value = serde_json::from_str(stdout_text(&output).trim()).expect("parse json");
    assert_eq!(report["read_only"], true);
    assert_eq!(report["root"], "<ROOT>");
    assert_eq!(report["redact_paths"], true);
    assert!(
        report["buckets"]["clearable"]["bytes"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );
    assert!(report["buckets"]["keep"]["bytes"].as_u64().unwrap_or(0) > 0);
    assert!(report["buckets"]["history"]["bytes"].as_u64().unwrap_or(0) > 0);
    assert!(report["buckets"]["work"]["bytes"].as_u64().unwrap_or(0) > 0);
    assert!(!stdout_text(&output).contains("top-secret-token"));

    let findings = report["agent_findings"]
        .as_array()
        .expect("agent findings array");
    let auth = findings
        .iter()
        .find(|finding| finding["path"].as_str().unwrap_or("").contains("auth.json"))
        .expect("auth finding");
    assert_eq!(auth["bucket"], "keep");
    assert!(findings.iter().all(|finding| {
        !(finding["path"].as_str().unwrap_or("").contains("auth.json")
            && finding["bucket"] == "clearable")
    }));
    let session = findings
        .iter()
        .find(|finding| finding["path"].as_str().unwrap_or("") == ".codex/sessions")
        .expect("session finding");
    assert_eq!(session["bucket"], "history");
    let npm = findings
        .iter()
        .find(|finding| finding["path"].as_str().unwrap_or("") == ".npm/_cacache")
        .expect("npm cache finding");
    assert_eq!(npm["bucket"], "clearable");

    // Duplicate summary is present and does not contain protected secrets.
    assert!(
        report["duplicate_summary"]["group_count"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );
    let residual = &report["residual_preview"];
    assert!(residual.is_object());
    assert_eq!(residual["host_paths_redacted"], true);
    assert!(residual["candidate_count"].as_u64().unwrap_or(0) >= 1);
    assert!(!serde_json::to_string(residual)
        .expect("serialize residual")
        .contains(&root));

    // Fixture remains untouched (read-only).
    assert!(temp.path().join(".codex/auth.json").exists());
    assert!(temp.path().join(".cache/OldApp/pack.tmp").exists());
}

#[test]
fn storage_text_and_clean_preview_outputs() {
    let temp = fixture();
    let root = temp.path().to_string_lossy().into_owned();

    let storage = run_diffspan(&["storage", &root]);
    assert_eq!(
        storage.status.code(),
        Some(0),
        "stderr: {}",
        stderr_text(&storage)
    );
    let text = stdout_text(&storage);
    assert!(text.contains("Storage scan (read-only)"));
    assert!(text.contains("Buckets:"));
    assert!(text.contains(".codex/auth.json [keep]"));
    assert!(text.contains("Duplicates:"));

    let clean = run_diffspan(&["clean", "--preview", &root]);
    assert_eq!(
        clean.status.code(),
        Some(0),
        "stderr: {}",
        stderr_text(&clean)
    );
    assert!(stdout_text(&clean).contains("Storage scan (read-only)"));

    let clean_json = run_diffspan(&["clean", "--preview", &root, "--json"]);
    assert_eq!(clean_json.status.code(), Some(0));
    let value: Value =
        serde_json::from_str(stdout_text(&clean_json).trim()).expect("parse clean json");
    assert_eq!(value["read_only"], true);
    assert!(value["version"].is_null());
}

#[test]
fn clean_without_preview_is_refused_without_modification() {
    let temp = fixture();
    let root = temp.path().to_string_lossy().into_owned();
    let before = std::fs::read(temp.path().join(".codex/auth.json")).expect("read fixture");
    let output = run_diffspan(&["clean", &root]);
    assert!(!output.status.success());
    assert_eq!(output.status.code(), Some(2));
    let stderr = stderr_text(&output);
    assert!(stderr.contains("--preview"), "stderr: {stderr}");
    assert!(stderr.contains("read-only"), "stderr: {stderr}");
    assert!(
        stderr.contains("no files were modified"),
        "stderr: {stderr}"
    );
    assert_eq!(
        std::fs::read(temp.path().join(".codex/auth.json")).expect("read fixture"),
        before
    );
}

#[test]
fn storage_and_clean_help_and_errors() {
    for command in ["storage", "clean"] {
        let help = run_diffspan(&[command, "--help"]);
        assert_eq!(help.status.code(), Some(0));
        let text = stdout_text(&help);
        assert!(text.contains(&format!("diffspan {command}")));
    }
    let clean_help = run_diffspan(&["clean", "-h"]);
    assert!(stdout_text(&clean_help).contains("--preview"));

    let root_help = run_diffspan(&["--help"]);
    assert_eq!(root_help.status.code(), Some(0));
    let help_text = stdout_text(&root_help);
    assert!(help_text.contains("diffspan storage"));
    assert!(help_text.contains("diffspan clean --preview"));

    let missing = run_diffspan(&["storage", "/definitely/not/here/diffspan"]);
    assert!(!missing.status.success());
    let unknown = run_diffspan(&["storage", ".", "--bogus"]);
    assert_eq!(unknown.status.code(), Some(2));
}

fn create_linked_worktree(root: &std::path::Path) -> Option<std::path::PathBuf> {
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).ok()?;
    let run = |args: &[&str]| -> bool {
        std::process::Command::new("git")
            .args(args)
            .current_dir(&repo)
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false)
    };
    if !run(&["init", "-q"]) {
        return None;
    }
    if !run(&["config", "user.email", "diffspan@example.invalid"]) {
        return None;
    }
    if !run(&["config", "user.name", "DiffSpan Test"]) {
        return None;
    }
    std::fs::write(repo.join("README.md"), b"fixture\n").ok()?;
    if !run(&["add", "README.md"]) {
        return None;
    }
    if !run(&["commit", "-q", "-m", "fixture"]) {
        return None;
    }
    let linked = root.join("linked-worktree");
    let linked_arg = linked.to_str()?;
    if !run(&["worktree", "add", "-q", "--detach", linked_arg]) {
        return None;
    }
    Some(linked)
}

#[test]
fn storage_default_includes_agent_findings_and_worktrees() {
    let temp = TempDir::new("storage_default_includes_agent_findings_and_worktrees");
    let root = temp.path();
    std::fs::create_dir_all(root.join(".codex")).expect("create .codex");
    std::fs::write(root.join(".codex/auth.json"), b"{}").expect("write auth fixture");
    let linked = create_linked_worktree(root);

    let root_arg = root.to_str().expect("utf-8 root");
    let output = run_diffspan(&["storage", root_arg, "--json"]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_str(&stdout_text(&output)).expect("parse storage json");
    let agent_findings = report["agent_findings"]
        .as_array()
        .expect("agent_findings array");
    assert!(
        !agent_findings.is_empty(),
        "expected agent findings: {report}"
    );
    let worktrees = report["worktrees"].as_array().expect("worktrees array");
    if linked.is_some() {
        assert!(
            !worktrees.is_empty(),
            "expected linked worktree findings: {report}"
        );
    }
}

#[test]
fn storage_and_clean_honor_no_agent_dirs_and_no_worktrees() {
    let temp = TempDir::new("storage_and_clean_honor_no_agent_dirs_and_no_worktrees");
    let root = temp.path();
    std::fs::create_dir_all(root.join(".codex")).expect("create .codex");
    std::fs::write(root.join(".codex/auth.json"), b"{}").expect("write auth fixture");
    let _ = create_linked_worktree(root);
    let root_arg = root.to_str().expect("utf-8 root");

    let invocations: [&[&str]; 2] = [
        &[
            "storage",
            root_arg,
            "--no-agent-dirs",
            "--no-worktrees",
            "--json",
        ],
        &[
            "clean",
            "--preview",
            root_arg,
            "--no-agent-dirs",
            "--no-worktrees",
            "--json",
        ],
    ];
    for args in invocations {
        let output = run_diffspan(args);
        assert_eq!(
            output.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: serde_json::Value =
            serde_json::from_str(&stdout_text(&output)).expect("parse json report");
        assert_eq!(report["agent_findings"], serde_json::json!([]));
        assert_eq!(report["worktrees"], serde_json::json!([]));
    }
}

#[test]
fn storage_rejects_conflicting_agent_and_worktree_flags() {
    let temp = TempDir::new("storage_rejects_conflicting_agent_and_worktree_flags");
    let root_arg = temp.path().to_str().expect("utf-8 root");
    let invocations: [&[&str]; 2] = [
        &["storage", root_arg, "--agent-dirs", "--no-agent-dirs"],
        &["storage", root_arg, "--worktrees", "--no-worktrees"],
    ];
    for args in invocations {
        let output = run_diffspan(args);
        assert_eq!(
            output.status.code(),
            Some(2),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
