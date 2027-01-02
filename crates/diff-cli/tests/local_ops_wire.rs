//! Black-box CLI integration wire tests for `diff-cli local-op`.
//!
//! Exercises the compiled `diff-cli` binary through stdin/stdout JSON pipes:
//! - Feature-agnostic `manifest_delta` dispatch and unknown-op error handling
//! - Clean `unsupported_format` refusal for directory ops when `directory` is disabled
//! - Real subprocess coverage of directory-backed local operations when
//!   compiled with `--features directory` / `--all-features`

#![forbid(unsafe_code)]

use std::io::Write;
use std::process::{Command, Output, Stdio};

use serde_json::{json, Value};

fn run_local_op_cli(request: &Value) -> (i32, Value) {
    let payload = request.to_string();
    let mut child = Command::new(env!("CARGO_BIN_EXE_diff-cli"))
        .arg("local-op")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn diff-cli local-op");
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

fn assert_ok_readonly_response(code: i32, resp: &Value, expected_op: &str) {
    assert_eq!(code, 0, "expected exit 0, got {code}: {resp}");
    assert_eq!(resp["ok"], true, "expected ok=true: {resp}");
    assert_eq!(resp["read_only"], true, "expected read_only=true: {resp}");
    assert_eq!(
        resp["applicable"], false,
        "expected applicable=false: {resp}"
    );
    assert_eq!(resp["op"], expected_op, "expected op={expected_op}: {resp}");
    assert!(resp["error"].is_null(), "unexpected error field: {resp}");
}

#[test]
fn cli_local_op_manifest_delta_and_unknown_op_work_without_directory_feature() {
    let shared_rev = diff_sdk::ContentRevision::of_bytes(b"shared payload").0;
    let added_rev = diff_sdk::ContentRevision::of_bytes(b"brand new").0;

    let req = json!({
        "op": "manifest_delta",
        "payload": {
            "left": {
                "revision_label": "snap-1",
                "entries": [
                    {
                        "path": "old.txt",
                        "kind": "File",
                        "size_bytes": 14,
                        "revision": shared_rev,
                        "conflict_key": "old.txt",
                        "reason": null
                    }
                ],
                "excluded_prefixes": [],
                "unreadable_prefixes": [],
                "incomplete_prefixes": []
            },
            "right": {
                "revision_label": "snap-2",
                "entries": [
                    {
                        "path": "new.txt",
                        "kind": "File",
                        "size_bytes": 14,
                        "revision": shared_rev,
                        "conflict_key": "new.txt",
                        "reason": null
                    },
                    {
                        "path": "added.txt",
                        "kind": "File",
                        "size_bytes": 9,
                        "revision": added_rev,
                        "conflict_key": "added.txt",
                        "reason": null
                    }
                ],
                "excluded_prefixes": [],
                "unreadable_prefixes": [],
                "incomplete_prefixes": []
            }
        }
    });

    let (code, resp) = run_local_op_cli(&req);
    assert_ok_readonly_response(code, &resp, "manifest_delta");
    let moves = &resp["result"]["moves"]["deterministic_moves"];
    assert_eq!(moves.as_array().map(Vec::len), Some(1));
    assert_eq!(moves[0]["left_path"], "old.txt");
    assert_eq!(moves[0]["right_path"], "new.txt");

    let delta = &resp["result"]["delta"];
    assert_eq!(delta["complete"], true);
    let delta_items = delta["items"].as_array().expect("delta items");
    let added: Vec<&str> = delta_items
        .iter()
        .filter(|item| item["kind"] == "Added")
        .filter_map(|item| item["key"].as_str())
        .collect();
    let removed: Vec<&str> = delta_items
        .iter()
        .filter(|item| item["kind"] == "Removed")
        .filter_map(|item| item["key"].as_str())
        .collect();
    assert_eq!(added, vec!["added.txt", "new.txt"]);
    assert_eq!(removed, vec!["old.txt"]);

    let (bad_code, bad_resp) = run_local_op_cli(&json!({
        "op": "no_such_op",
        "payload": {}
    }));
    assert_eq!(bad_code, 0, "protocol failure still returns exit 0");
    assert_eq!(bad_resp["ok"], false);
    assert_eq!(bad_resp["read_only"], true);
    assert_eq!(bad_resp["applicable"], false);
    assert_eq!(bad_resp["error"]["code"], "invalid_request");
}

#[test]
fn cli_local_op_session_report_save_and_replay_roundtrip() {
    let (save_code, save_resp) = run_local_op_cli(&json!({
        "op": "session_report",
        "payload": {
            "action": "save",
            "session_id": "cli-wire-session-1",
            "scope": "data/sample.csv",
            "left_utf8": "id,v\n1,a\n",
            "right_utf8": "id,v\n1,b\n",
            "rule_version": "rules-v1",
            "diagnostics": ["API_KEY=sk-secret-token"],
            "run_compare": true,
            "verify_replay": true
        }
    }));
    assert_ok_readonly_response(save_code, &save_resp, "session_report");
    let save_res = &save_resp["result"];
    assert_eq!(save_res["replay_verified"], true);
    assert_eq!(save_res["compare_status"], "completed");
    assert!(!save_res["session"]["authorized_refs"]
        .as_array()
        .expect("authorized_refs")
        .is_empty());
    assert!(!save_resp.to_string().contains("sk-secret-token"));

    let session = save_res["session"].clone();
    let (ok_code, ok_resp) = run_local_op_cli(&json!({
        "op": "session_report",
        "payload": {
            "action": "replay",
            "session": session.clone(),
            "left_utf8": "id,v\n1,a\n",
            "right_utf8": "id,v\n1,b\n",
            "active_rule_version": "rules-v1"
        }
    }));
    assert_ok_readonly_response(ok_code, &ok_resp, "session_report");
    assert_eq!(ok_resp["result"]["verified"], true);

    let (tamper_code, tamper_resp) = run_local_op_cli(&json!({
        "op": "session_report",
        "payload": {
            "action": "replay",
            "session": session,
            "left_utf8": "id,v\n1,TAMPERED\n",
            "right_utf8": "id,v\n1,b\n",
            "active_rule_version": "rules-v1"
        }
    }));
    assert_ok_readonly_response(tamper_code, &tamper_resp, "session_report");
    assert_eq!(tamper_resp["result"]["verified"], false);
    assert_eq!(
        tamper_resp["result"]["mismatch"],
        "replaced_original_content"
    );
}

#[cfg(not(feature = "directory"))]
#[test]
fn cli_local_op_directory_ops_fail_cleanly_when_disabled() {
    for op in [
        "watch_poll",
        "space_dups",
        "remote",
        "git_input",
        "identity_scan",
        "manifest_snapshot",
        "read_amplification",
        "index_watch",
    ] {
        let (code, resp) = run_local_op_cli(&json!({
            "op": op,
            "payload": {}
        }));
        assert_eq!(code, 0, "op={op}: {resp}");
        assert_eq!(resp["ok"], false, "op={op}: {resp}");
        assert_eq!(resp["read_only"], true, "op={op}: {resp}");
        assert_eq!(resp["applicable"], false, "op={op}: {resp}");
        assert_eq!(
            resp["error"]["code"], "unsupported_format",
            "op={op}: {resp}"
        );
    }
}

#[cfg(feature = "directory")]
mod directory_ops {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("diffspan_{prefix}_{}_{id}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create temp test dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn run_git(repo: &Path, args: &[&str]) {
        let status = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(args)
            .status()
            .expect("invoke git");
        assert!(status.success(), "git {:?} failed with {status}", args);
    }

    #[test]
    fn cli_local_op_git_roundtrip_and_remote_rejected() {
        // 1. Real git_input against a temporary Git repository.
        let tmp = TempDir::new("local_ops_git_remote");
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&repo).expect("create repo dir");

        run_git(&repo, &["init"]);
        run_git(&repo, &["config", "user.name", "DiffSpan Test"]);
        run_git(&repo, &["config", "user.email", "test@diffspan.local"]);
        std::fs::write(repo.join("hello.txt"), b"commit-one\n").expect("write hello.txt");
        run_git(&repo, &["add", "hello.txt"]);
        run_git(&repo, &["commit", "-m", "initial"]);

        std::fs::write(repo.join("hello.txt"), b"worktree-two\n").expect("modify hello.txt");
        std::fs::write(repo.join("untracked.tmp"), b"temp").expect("write untracked.tmp");

        let (code, git_resp) = run_local_op_cli(&json!({
            "op": "git_input",
            "payload": {
                "repo_root": repo.to_string_lossy(),
                "rev": "HEAD",
                "check_worktree": true,
                "ignore_prefixes": ["*.tmp"]
            }
        }));
        assert_ok_readonly_response(code, &git_resp, "git_input");
        assert_eq!(git_resp["result"]["tree"]["complete"], true);
        let tree_entries = git_resp["result"]["tree"]["entries"]
            .as_array()
            .expect("tree entries");
        assert!(tree_entries.iter().any(|e| e["path"] == "hello.txt"));

        assert_eq!(git_resp["result"]["worktree"]["complete"], true);
        let worktree_items = git_resp["result"]["worktree"]["items"]
            .as_array()
            .expect("worktree items");
        assert!(worktree_items
            .iter()
            .any(|e| e["locator"]["path"] == "hello.txt"));

        // 2. `remote` object storage has been removed; wire dispatch fails
        // closed with a protocol-level non-error exit.
        let (remote_code, remote_resp) = run_local_op_cli(&json!({
            "op": "remote",
            "payload": {}
        }));
        assert_eq!(remote_code, 0, "remote wire response: {remote_resp}");
        assert_eq!(remote_resp["ok"], false, "{remote_resp}");
        assert_eq!(remote_resp["read_only"], true, "{remote_resp}");
        assert_eq!(remote_resp["applicable"], false, "{remote_resp}");
        assert_eq!(
            remote_resp["error"]["code"], "unsupported_format",
            "{remote_resp}"
        );
    }

    #[test]
    fn cli_local_op_watch_index_and_chunks() {
        let tmp = TempDir::new("local_ops_watch_index_chunks");
        let watch_dir = tmp.path().join("watch");
        let cp_path = tmp.path().join("watch_cp.json");
        std::fs::create_dir_all(&watch_dir).expect("create watch dir");
        std::fs::write(watch_dir.join("a.txt"), b"v1").expect("write a.txt");

        // 1. watch_poll: init -> modify + add -> poll -> pause_resume -> stop.
        let (init_code, init_resp) = run_local_op_cli(&json!({
            "op": "watch_poll",
            "payload": {
                "root": watch_dir.to_string_lossy(),
                "checkpoint_path": cp_path.to_string_lossy(),
                "action": "init"
            }
        }));
        assert_ok_readonly_response(init_code, &init_resp, "watch_poll");

        std::fs::write(watch_dir.join("a.txt"), b"v2").expect("modify a.txt");
        std::fs::write(watch_dir.join("b.txt"), b"created").expect("write b.txt");
        let (poll_code, poll_resp) = run_local_op_cli(&json!({
            "op": "watch_poll",
            "payload": {
                "root": watch_dir.to_string_lossy(),
                "checkpoint_path": cp_path.to_string_lossy(),
                "action": "poll"
            }
        }));
        assert_ok_readonly_response(poll_code, &poll_resp, "watch_poll");
        let changes = poll_resp["result"]["changes"]
            .as_array()
            .expect("watch changes");
        assert!(changes.iter().any(|c| c["rel_path"] == "a.txt"));
        assert!(changes.iter().any(|c| c["rel_path"] == "b.txt"));

        let (pr_code, pr_resp) = run_local_op_cli(&json!({
            "op": "watch_poll",
            "payload": {
                "root": watch_dir.to_string_lossy(),
                "checkpoint_path": cp_path.to_string_lossy(),
                "action": "pause_resume",
                "gap_note": "wire-test-pause"
            }
        }));
        assert_ok_readonly_response(pr_code, &pr_resp, "watch_poll");
        assert!(!pr_resp["result"]["gap_markers"]
            .as_array()
            .expect("gap_markers")
            .is_empty());

        let (stop_code, stop_resp) = run_local_op_cli(&json!({
            "op": "watch_poll",
            "payload": {
                "root": watch_dir.to_string_lossy(),
                "checkpoint_path": cp_path.to_string_lossy(),
                "action": "stop"
            }
        }));
        assert_ok_readonly_response(stop_code, &stop_resp, "watch_poll");

        // 2. index_scope: minimal scoped compare from event hints.
        let (scope_code, scope_resp) = run_local_op_cli(&json!({
            "op": "index_scope",
            "payload": {
                "event_hints": ["src/changed.rs"],
                "full_scan_fallback": false,
                "left": [
                    { "path": "src/changed.rs", "utf8": "fn a() {}" },
                    { "path": "src/same.rs", "utf8": "fn b() {}" }
                ],
                "right": [
                    { "path": "src/changed.rs", "utf8": "fn a() { 1 }" },
                    { "path": "src/same.rs", "utf8": "fn b() {}" }
                ]
            }
        }));
        assert_ok_readonly_response(scope_code, &scope_resp, "index_scope");
        let changed_paths = scope_resp["result"]["changed_paths"]
            .as_array()
            .expect("changed_paths");
        assert_eq!(changed_paths.len(), 1);
        assert_eq!(changed_paths[0], "src/changed.rs");

        // 3. index_store: transactional commit + reload + checked lookup.
        let store_dir = tmp.path().join("idx_store");
        std::fs::create_dir_all(&store_dir).expect("create idx_store dir");
        let entry_rev = diff_sdk::ContentRevision::of_bytes(b"fn a() {}").0;
        let parsed_rev = diff_sdk::ContentRevision::of_bytes(b"ast:a").0;
        let (idx_code, idx_resp) = run_local_op_cli(&json!({
            "op": "index_store",
            "payload": {
                "store_dir": store_dir.to_string_lossy(),
                "root_label": "repo-main",
                "updates": [
                    {
                        "rel_path": "src/changed.rs",
                        "content_revision": entry_rev,
                        "parser_version": "rust/1",
                        "parsed_digest": parsed_rev,
                        "stamp_len": 9,
                        "modified_nanos": 1000
                    }
                ],
                "lookup": {
                    "left_utf8": "left",
                    "right_utf8": "right",
                    "rule_version": "r1"
                }
            }
        }));
        assert_ok_readonly_response(idx_code, &idx_resp, "index_store");
        assert_eq!(
            idx_resp["result"]["state"]["entries"]["src/changed.rs"]["parser_version"],
            "rust/1"
        );
        assert!(idx_resp["result"]["lookup"].is_object());

        // Reopen existing store and verify persistence.
        let (reopen_code, reopen_resp) = run_local_op_cli(&json!({
            "op": "index_store",
            "payload": {
                "store_dir": store_dir.to_string_lossy(),
                "root_label": "repo-main"
            }
        }));
        assert_ok_readonly_response(reopen_code, &reopen_resp, "index_store");
        assert_eq!(reopen_resp["result"]["recovery_mode"], "NormalLoaded");
        assert_eq!(
            reopen_resp["result"]["state"]["entries"]["src/changed.rs"]["stamp_len"],
            9
        );

        // 4. chunk_verify: stream mode + staging files mode on disk.
        let chunk_payload = b"alpha-beta-chunk";
        let c0 = diff_sdk::ContentRevision::of_bytes(&chunk_payload[..6]).0;
        let c1 = diff_sdk::ContentRevision::of_bytes(&chunk_payload[6..]).0;
        let manifest = json!({
            "total_bytes": chunk_payload.len(),
            "expected_whole_digest": null,
            "chunks": [
                {
                    "index": 0,
                    "rel_path": "part0.bin",
                    "offset": 0,
                    "len": 6,
                    "expected_digest": c0
                },
                {
                    "index": 1,
                    "rel_path": "part1.bin",
                    "offset": 6,
                    "len": 10,
                    "expected_digest": c1
                }
            ],
            "require_unique_chunk_paths": true
        });
        let budget = json!({
            "max_read_bytes": 1024,
            "max_buffer_bytes": 16
        });

        let (stream_code, stream_resp) = run_local_op_cli(&json!({
            "op": "chunk_verify",
            "payload": {
                "manifest": manifest,
                "budget": budget,
                "data_utf8": "alpha-beta-chunk"
            }
        }));
        assert_ok_readonly_response(stream_code, &stream_resp, "chunk_verify");
        assert_eq!(stream_resp["result"]["mode"], "chunk_stream");
        assert_eq!(stream_resp["result"]["complete"], true);
        assert_eq!(stream_resp["result"]["verified_equal"], true);
        assert_eq!(stream_resp["result"]["verified_bytes"], chunk_payload.len());

        let src_file = tmp.path().join("source.bin");
        let stg_file = tmp.path().join("staging.bin");
        std::fs::write(&src_file, chunk_payload).expect("write source.bin");
        std::fs::write(&stg_file, chunk_payload).expect("write staging.bin");
        let (stg_code, stg_resp) = run_local_op_cli(&json!({
            "op": "chunk_verify",
            "payload": {
                "manifest": manifest,
                "budget": budget,
                "source_path": src_file.to_string_lossy(),
                "staging_path": stg_file.to_string_lossy(),
                "space_limit_bytes": 1024,
                "digest_only": false
            }
        }));
        assert_ok_readonly_response(stg_code, &stg_resp, "chunk_verify");
        assert_eq!(stg_resp["result"]["mode"], "staging_files");
        assert!(stg_resp["result"]["rejected_reason"].is_null());
        assert_eq!(
            stg_resp["result"]["usable_intervals"],
            json!([[0, chunk_payload.len()]])
        );
    }

    #[test]
    fn cli_local_op_space_tree_timeline_mirror_history_stream() {
        let tmp = TempDir::new("local_ops_remaining");

        // 1. space_dups on real disk directory with duplicate pair.
        let dups_dir = tmp.path().join("dups");
        std::fs::create_dir_all(&dups_dir).expect("create dups dir");
        std::fs::write(dups_dir.join("d1.txt"), b"identical-content").expect("write d1");
        std::fs::write(dups_dir.join("d2.txt"), b"identical-content").expect("write d2");
        std::fs::write(dups_dir.join("unique.txt"), b"different").expect("write unique");

        let (dups_code, dups_resp) = run_local_op_cli(&json!({
            "op": "space_dups",
            "payload": {
                "root": dups_dir.to_string_lossy(),
                "verify_duplicates": true
            }
        }));
        assert_ok_readonly_response(dups_code, &dups_resp, "space_dups");
        assert_eq!(dups_resp["result"]["scan_complete"], true);
        assert_eq!(dups_resp["result"]["record_count"], 3);
        assert_eq!(
            dups_resp["result"]["duplicates"]["groups"]
                .as_array()
                .map(Vec::len),
            Some(1)
        );

        // 2. tree_similarity on matching candidate trees + fragment pair.
        let (tree_code, tree_resp) = run_local_op_cli(&json!({
            "op": "tree_similarity",
            "payload": {
                "trees": [
                    {
                        "root_path": "tree-a",
                        "total_logical_bytes": 5,
                        "items": [
                            {
                                "rel_path": "doc.txt",
                                "is_dir": false,
                                "is_symlink": false,
                                "symlink_target": null,
                                "hidden": false,
                                "unreadable": false,
                                "bytes": [104, 101, 108, 108, 111]
                            }
                        ]
                    },
                    {
                        "root_path": "tree-b",
                        "total_logical_bytes": 5,
                        "items": [
                            {
                                "rel_path": "doc.txt",
                                "is_dir": false,
                                "is_symlink": false,
                                "symlink_target": null,
                                "hidden": false,
                                "unreadable": false,
                                "bytes": [104, 101, 108, 108, 111]
                            }
                        ]
                    }
                ],
                "fragment_pair": {
                    "left_id": "left.txt",
                    "left_utf8": "alpha\nbeta\ngamma\n",
                    "right_id": "right.txt",
                    "right_utf8": "alpha\nbeta\ndelta\n",
                    "min_score_per_mille": 100
                }
            }
        }));
        assert_ok_readonly_response(tree_code, &tree_resp, "tree_similarity");
        assert_eq!(
            tree_resp["result"]["groups"].as_array().map(Vec::len),
            Some(1)
        );
        assert!(tree_resp["result"]["similarity"].is_object());

        // 3. space_timeline waterfall + aged large unchanged object detection.
        let big_rev = diff_sdk::ContentRevision::of_bytes(b"big-unchanged-blob").0;
        let (tl_code, tl_resp) = run_local_op_cli(&json!({
            "op": "space_timeline",
            "payload": {
                "snapshots": [
                    {
                        "day_index": 1,
                        "objects": [
                            {
                                "path": "big.bin",
                                "physical_id": 101,
                                "volume_id": 1,
                                "logical_bytes": 4096,
                                "physical_bytes": 4096,
                                "content_revision": big_rev,
                                "mtime_days": 10,
                                "unreadable": false
                            }
                        ],
                        "unreadable_bytes_hint": 0
                    },
                    {
                        "day_index": 5,
                        "objects": [
                            {
                                "path": "big.bin",
                                "physical_id": 101,
                                "volume_id": 1,
                                "logical_bytes": 4096,
                                "physical_bytes": 4096,
                                "content_revision": big_rev,
                                "mtime_days": 14,
                                "unreadable": false
                            }
                        ],
                        "unreadable_bytes_hint": 0
                    }
                ],
                "min_bytes": 1024,
                "min_stable_days": 3
            }
        }));
        assert_ok_readonly_response(tl_code, &tl_resp, "space_timeline");
        assert!(tl_resp["result"]["waterfall"].is_object());
        assert_eq!(
            tl_resp["result"]["aged_large"].as_array().map(Vec::len),
            Some(1)
        );

        // 4. mirror_preview directional plan without mutating destination.
        let mirror_src = tmp.path().join("mirror_src");
        let mirror_dst = tmp.path().join("mirror_dst");
        std::fs::create_dir_all(&mirror_src).expect("create mirror_src");
        std::fs::create_dir_all(&mirror_dst).expect("create mirror_dst");
        std::fs::write(mirror_src.join("keep.txt"), b"same").expect("write src keep");
        std::fs::write(mirror_dst.join("keep.txt"), b"same").expect("write dst keep");
        std::fs::write(mirror_src.join("new.txt"), b"copy-me").expect("write src new");

        let (mirror_code, mirror_resp) = run_local_op_cli(&json!({
            "op": "mirror_preview",
            "payload": {
                "source_root": mirror_src.to_string_lossy(),
                "dest_root": mirror_dst.to_string_lossy(),
                "options": {
                    "mode": "UpdateExistingAndAdd",
                    "exclude_prefixes": [],
                    "include_extensions": [],
                    "available_dest_bytes": 1048576,
                    "expected_source_manifest": null,
                    "expected_dest_manifest": null
                }
            }
        }));
        assert_ok_readonly_response(mirror_code, &mirror_resp, "mirror_preview");
        assert_eq!(mirror_resp["result"]["report"]["safe_to_execute"], true);
        let planned_items = mirror_resp["result"]["report"]["items"]
            .as_array()
            .expect("mirror items");
        assert!(planned_items.iter().any(|i| i["rel_path"] == "new.txt"));
        assert!(!mirror_dst.join("new.txt").exists());

        // 5. history_verify: snapshot -> inspect -> restore -> gc dry-run.
        let vault_dir = tmp.path().join("vault");
        let hist_src = tmp.path().join("hist_src");
        let hist_restore = tmp.path().join("hist_restore");
        std::fs::create_dir_all(&hist_src).expect("create hist_src");
        std::fs::write(hist_src.join("note.txt"), b"archived-note").expect("write note");

        let (snap_code, snap_resp) = run_local_op_cli(&json!({
            "op": "history_verify",
            "payload": {
                "vault_dir": vault_dir.to_string_lossy(),
                "action": "snapshot",
                "snapshot_id": "snap-01",
                "source_root": hist_src.to_string_lossy(),
                "epoch_secs": 1000,
                "complete": true
            }
        }));
        assert_ok_readonly_response(snap_code, &snap_resp, "history_verify");
        assert_eq!(snap_resp["result"]["snapshot"]["snapshot_id"], "snap-01");

        let (insp_code, insp_resp) = run_local_op_cli(&json!({
            "op": "history_verify",
            "payload": {
                "vault_dir": vault_dir.to_string_lossy(),
                "action": "inspect",
                "snapshot_id": "snap-01"
            }
        }));
        assert_ok_readonly_response(insp_code, &insp_resp, "history_verify");
        assert_eq!(insp_resp["result"]["restorable"], true);

        let (rest_code, rest_resp) = run_local_op_cli(&json!({
            "op": "history_verify",
            "payload": {
                "vault_dir": vault_dir.to_string_lossy(),
                "action": "restore",
                "snapshot_id": "snap-01",
                "target_dir": hist_restore.to_string_lossy()
            }
        }));
        assert_ok_readonly_response(rest_code, &rest_resp, "history_verify");
        assert_eq!(rest_resp["result"]["entries_written"], 1);
        assert_eq!(
            std::fs::read(hist_restore.join("note.txt")).expect("read restored note"),
            b"archived-note"
        );

        let (gc_code, gc_resp) = run_local_op_cli(&json!({
            "op": "history_verify",
            "payload": {
                "vault_dir": vault_dir.to_string_lossy(),
                "action": "gc",
                "epoch_secs": 2000,
                "policy": {
                    "max_age_secs": 5000,
                    "quota_bytes": 1048576,
                    "dry_run_authorized": true
                },
                "execute_authorized": false
            }
        }));
        assert_ok_readonly_response(gc_code, &gc_resp, "history_verify");
        assert_eq!(gc_resp["result"]["gc"]["protected_snapshots_intact"], true);
        assert_eq!(gc_resp["result"]["gc"]["bytes_reclaimed"], 0);

        // 6. stream_sort: external merge sort over JSONL records on disk.
        let sort_input = tmp.path().join("records.jsonl");
        let sort_spill = tmp.path().join("sort_spill");
        std::fs::create_dir_all(&sort_spill).expect("create sort spill dir");
        std::fs::write(
            &sort_input,
            "{\"id\":\"b\",\"val\":2}\n{\"id\":\"a\",\"val\":1}\n",
        )
        .expect("write records.jsonl");

        let (sort_code, sort_resp) = run_local_op_cli(&json!({
            "op": "stream_sort",
            "payload": {
                "format": "Jsonl",
                "key_fields": ["id"],
                "budget": {
                    "read_chunk_bytes": 32,
                    "max_line_bytes": 1024,
                    "max_in_memory_bytes": 32,
                    "max_temp_bytes": 65536
                },
                "input_path": sort_input.to_string_lossy(),
                "temp_dir": sort_spill.to_string_lossy()
            }
        }));
        assert_ok_readonly_response(sort_code, &sort_resp, "stream_sort");
        assert_eq!(sort_resp["result"]["stats"]["input_records"], 2);
        let sorted = sort_resp["result"]["records"]
            .as_array()
            .expect("sorted records");
        assert_eq!(sorted.len(), 2);
        assert!(sorted[0]["payload"].as_str().unwrap().contains("\"a\""));
        assert!(sorted[1]["payload"].as_str().unwrap().contains("\"b\""));
    }

    #[test]
    fn cli_local_op_identity_manifest_read_amp_and_index_watch() {
        let tmp = TempDir::new("local_ops_new_dir");
        let left_dir = tmp.path().join("left");
        let right_dir = tmp.path().join("right");
        let store_dir = tmp.path().join("store");
        let collision_dir = tmp.path().join("collisions");
        std::fs::create_dir_all(&left_dir).expect("create left_dir");
        std::fs::create_dir_all(&right_dir).expect("create right_dir");
        std::fs::create_dir_all(&store_dir).expect("create store_dir");
        std::fs::create_dir_all(&collision_dir).expect("create collision_dir");

        std::fs::write(left_dir.join("alpha.txt"), b"same-content").expect("write left alpha");
        std::fs::write(left_dir.join("beta.txt"), b"same-content").expect("write left beta");
        std::fs::write(right_dir.join("alpha.txt"), b"same-content").expect("write right alpha");
        std::fs::write(right_dir.join("beta.txt"), b"diff-content").expect("write right beta");

        // 1. identity_scan: chunk fingerprinting + normalized Unicode collision detection.
        let (id_code, id_resp) = run_local_op_cli(&json!({
            "op": "identity_scan",
            "payload": {
                "root": left_dir.to_string_lossy(),
                "case_policy": "sensitive",
                "unicode_policy": "exact_codepoints",
                "fingerprint_files": true,
                "compare_pair": ["alpha.txt", "beta.txt"]
            }
        }));
        assert_ok_readonly_response(id_code, &id_resp, "identity_scan");
        assert_eq!(id_resp["result"]["identical_pair"], true);
        assert_eq!(
            id_resp["result"]["report"]["entries"]
                .as_array()
                .map(Vec::len),
            Some(2)
        );

        std::fs::write(collision_dir.join("caf\u{00e9}.txt"), b"nfc").expect("write nfc");
        std::fs::write(collision_dir.join("cafe\u{0301}.txt"), b"nfd").expect("write nfd");
        let on_disk_unicode_entries = std::fs::read_dir(&collision_dir)
            .expect("read collision_dir")
            .count();
        let (col_code, col_resp) = run_local_op_cli(&json!({
            "op": "identity_scan",
            "payload": {
                "root": collision_dir.to_string_lossy(),
                "case_policy": "sensitive",
                "unicode_policy": "detect_normalized_collision",
                "fingerprint_files": false
            }
        }));
        assert_ok_readonly_response(col_code, &col_resp, "identity_scan");
        if on_disk_unicode_entries == 2 {
            assert!(
                !col_resp["result"]["report"]["collisions"]
                    .as_array()
                    .expect("collisions")
                    .is_empty(),
                "{col_resp}"
            );
        } else {
            assert_eq!(on_disk_unicode_entries, 1);
            assert_eq!(
                col_resp["result"]["report"]["entries"]
                    .as_array()
                    .map(Vec::len),
                Some(1),
                "{col_resp}"
            );
        }

        // 2. manifest_snapshot: identical vs differing trees + window drift detection.
        let (man_same_code, man_same_resp) = run_local_op_cli(&json!({
            "op": "manifest_snapshot",
            "payload": {
                "left_root": left_dir.to_string_lossy(),
                "right_root": left_dir.to_string_lossy(),
                "before_window": [
                    ["alpha.txt", { "len": 12, "modified_unix_nanos": [100, 0] }]
                ],
                "after_window": [
                    ["alpha.txt", { "len": 12, "modified_unix_nanos": [100, 0] }]
                ]
            }
        }));
        assert_ok_readonly_response(man_same_code, &man_same_resp, "manifest_snapshot");
        assert_eq!(man_same_resp["result"]["can_claim_identical"], true);
        assert_eq!(man_same_resp["result"]["window_drift"], "UnchangedWindow");
        assert!(man_same_resp["result"]["left_canonical_digest"]
            .as_str()
            .expect("digest")
            .starts_with("blake3:"));

        let (man_diff_code, man_diff_resp) = run_local_op_cli(&json!({
            "op": "manifest_snapshot",
            "payload": {
                "left_root": left_dir.to_string_lossy(),
                "right_root": right_dir.to_string_lossy(),
                "before_window": [
                    ["beta.txt", { "len": 12, "modified_unix_nanos": [100, 0] }]
                ],
                "after_window": [
                    ["beta.txt", { "len": 15, "modified_unix_nanos": [200, 0] }]
                ]
            }
        }));
        assert_ok_readonly_response(man_diff_code, &man_diff_resp, "manifest_snapshot");
        assert_eq!(man_diff_resp["result"]["can_claim_identical"], false);
        assert_eq!(
            man_diff_resp["result"]["window_drift"]["DriftDetected"]["drifted_paths"],
            json!(["beta.txt"])
        );

        // 3. read_amplification: StrongReVerify catch vs DigestReuseIfClean cache reuse.
        let (ra_strong_code, ra_strong_resp) = run_local_op_cli(&json!({
            "op": "read_amplification",
            "payload": {
                "left_path": left_dir.join("beta.txt").to_string_lossy(),
                "right_path": right_dir.join("beta.txt").to_string_lossy(),
                "rel_path": "beta.txt",
                "policy": "StrongReVerify",
                "same_stamp_observed": true
            }
        }));
        assert_ok_readonly_response(ra_strong_code, &ra_strong_resp, "read_amplification");
        assert_eq!(
            ra_strong_resp["result"]["drift_check"]["outcome"],
            "VerifiedDifferent"
        );
        assert_eq!(
            ra_strong_resp["result"]["sdk_compare"]["bytes_verdict"],
            "different"
        );

        let same_rev = diff_sdk::ContentRevision::of_bytes(b"same-content").0;
        let (ra_reuse_code, ra_reuse_resp) = run_local_op_cli(&json!({
            "op": "read_amplification",
            "payload": {
                "left_path": left_dir.join("alpha.txt").to_string_lossy(),
                "right_path": right_dir.join("alpha.txt").to_string_lossy(),
                "rel_path": "alpha.txt",
                "policy": "DigestReuseIfClean",
                "same_stamp_observed": false,
                "cached_left": {
                    "rel_path": "alpha.txt",
                    "size_bytes": 12,
                    "modified_unix_nanos": [100, 0],
                    "content_revision": same_rev,
                    "stale": false
                },
                "cached_right": {
                    "rel_path": "alpha.txt",
                    "size_bytes": 12,
                    "modified_unix_nanos": [100, 0],
                    "content_revision": same_rev,
                    "stale": false
                }
            }
        }));
        assert_ok_readonly_response(ra_reuse_code, &ra_reuse_resp, "read_amplification");
        assert_eq!(
            ra_reuse_resp["result"]["drift_check"]["outcome"],
            "VerifiedEqual"
        );
        assert_eq!(ra_reuse_resp["result"]["drift_check"]["read_bytes"], 0);
        assert_eq!(
            ra_reuse_resp["result"]["sdk_compare"]["bytes_verdict"],
            "same"
        );

        // 4. index_watch: WatchEvent + reconcile_trees + evaluate_index_enablement + render_decision_markdown.
        let (iw_code, iw_resp) = run_local_op_cli(&json!({
            "op": "index_watch",
            "payload": {
                "left_root": left_dir.to_string_lossy(),
                "right_root": right_dir.to_string_lossy(),
                "store_dir": store_dir.to_string_lossy(),
                "root_label": "wire-watch-root",
                "rule_version": "rules/v1",
                "events": [
                    { "Modify": { "rel_path": "beta.txt" } }
                ],
                "samples": [
                    {
                        "label": "warm-1pct",
                        "density_label": "1-percent",
                        "cold": false,
                        "baseline_median_ms": 20.0,
                        "baseline_p95_ms": 25.0,
                        "candidate_median_ms": 5.0,
                        "candidate_p95_ms": 7.0,
                        "bytes_read_baseline": 1000,
                        "bytes_read_candidate": 100,
                        "first_result_ms": 2.0,
                        "fallback_cost_ms": 1.0
                    }
                ]
            }
        }));
        assert_ok_readonly_response(iw_code, &iw_resp, "index_watch");
        assert_eq!(iw_resp["result"]["enablement"]["decision"], "OnDemandOnly");
        assert!(iw_resp["result"]["decision_markdown"]
            .as_str()
            .expect("decision_markdown")
            .contains("# Index enablement decision"));
        assert_eq!(
            iw_resp["result"]["reconcile"]["entries"]
                .as_array()
                .map(Vec::len),
            Some(2)
        );
    }
}
