//! Black-box HTTP/1.1 TCP daemon integration tests for `diffspan-service`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempWorkspace {
    root: PathBuf,
}

impl TempWorkspace {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let root = std::env::temp_dir().join(format!("diffspan_svc_wire_{prefix}_{pid}_{seq}"));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create temp workspace");
        Self { root }
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct DaemonProcess {
    child: Option<Child>,
    addr: String,
}

impl DaemonProcess {
    fn start(
        corpus_dir: &Path,
        index_dir: &Path,
        max_index_bytes: u64,
        workers: usize,
        disable_retrieval: bool,
    ) -> Self {
        let bin = env!("CARGO_BIN_EXE_diffspan-service");
        let mut cmd = Command::new(bin);
        cmd.arg("--listen")
            .arg("127.0.0.1:0")
            .arg("--readonly-corpus")
            .arg(corpus_dir)
            .arg("--index-volume")
            .arg(index_dir)
            .arg("--max-index-bytes")
            .arg(max_index_bytes.to_string())
            .arg("--workers")
            .arg(workers.to_string())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if disable_retrieval {
            cmd.arg("--disable-retrieval");
        }

        let mut child = cmd.spawn().expect("spawn diffspan-service");
        let stdout = child.stdout.take().expect("capture stdout");
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 {
                let trimmed = line.trim().to_string();
                if let Some(addr) = trimmed.strip_prefix("LISTENING ") {
                    let _ = tx.send(addr.trim().to_string());
                    break;
                }
                line.clear();
            }
        });

        let addr = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("daemon must print LISTENING <addr> promptly");

        Self {
            child: Some(child),
            addr,
        }
    }

    fn addr(&self) -> &str {
        &self.addr
    }

    fn shutdown_clean(mut self) {
        let (status, body) = http_json(&self.addr, "POST", "/v1/admin/shutdown", &json!({}));
        assert_eq!(status, 200, "shutdown response: {body}");
        assert_eq!(body["status"], "shutting_down");
        if let Some(mut child) = self.child.take() {
            let exit = child.wait().expect("wait daemon exit");
            assert!(exit.success(), "daemon should exit 0 cleanly, got {exit}");
        }
    }
}

impl Drop for DaemonProcess {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn http_raw(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).expect("connect daemon TCP socket");
    stream
        .set_read_timeout(Some(Duration::from_secs(180)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(30)))
        .expect("set write timeout");

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .expect("write request headers");
    if !body.is_empty() {
        stream.write_all(body).expect("write request body");
    }
    stream.flush().expect("flush request");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read HTTP response");

    let split_pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response header terminator");
    let head_str = String::from_utf8_lossy(&raw[..split_pos]);
    let mut lines = head_str.lines();
    let status_line = lines.next().expect("HTTP status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("HTTP status code")
        .parse()
        .expect("parse HTTP status code");

    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().ok();
            }
        }
    }
    let body_slice = &raw[split_pos + 4..];
    let payload = match content_length {
        Some(len) => &body_slice[..len.min(body_slice.len())],
        None => body_slice,
    };
    let parsed: Value = serde_json::from_slice(payload).unwrap_or_else(|err| {
        panic!(
            "invalid JSON response ({err}): {}",
            String::from_utf8_lossy(payload)
        )
    });
    (status, parsed)
}

fn http_json(addr: &str, method: &str, path: &str, body: &Value) -> (u16, Value) {
    let encoded = serde_json::to_vec(body).expect("encode JSON body");
    http_raw(addr, method, path, &[], &encoded)
}

fn http_get(addr: &str, path: &str) -> (u16, Value) {
    http_raw(addr, "GET", path, &[], &[])
}

fn write_corpus_file(base: &Path, rel: &str, contents: &str) {
    let target = base.join(rel);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).expect("create corpus parent");
    }
    let mut f = File::create(&target).expect("create corpus file");
    f.write_all(contents.as_bytes()).expect("write corpus file");
}

fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("read corpus dir") {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                let rel = path.strip_prefix(root).expect("strip prefix").to_path_buf();
                out.insert(rel, fs::read(&path).expect("read corpus bytes"));
            }
        }
    }
    out
}

fn dir_disk_bytes(root: &Path) -> u64 {
    if !root.exists() {
        return 0;
    }
    let mut total = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("read dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                total += fs::metadata(&path).expect("metadata").len();
            }
        }
    }
    total
}

#[test]
fn service_wire_project_isolation_revocation_and_sanitized_audit() {
    let ws = TempWorkspace::new("isolation");
    let corpus = ws.path().join("corpus");
    let volume = ws.path().join("volume");

    write_corpus_file(
        &corpus,
        "proj-alpha/docs/policy.md",
        "retention 30 days alpha_token_xyz policy_bridge_ref\n",
    );
    write_corpus_file(
        &corpus,
        "proj-alpha/config/app.toml",
        "retention_days = 30 # policy_bridge_ref\n",
    );
    write_corpus_file(
        &corpus,
        "proj-alpha/docs/v2.md",
        "retention 90 days alpha_token_xyz policy_bridge_ref\n",
    );
    write_corpus_file(
        &corpus,
        "proj-alpha/secret/key.txt",
        "top_secret_cred_123 never_index_me\n",
    );
    write_corpus_file(
        &corpus,
        "proj-beta/docs/policy.md",
        "retention 60 days beta_secret_987 private_beta_marker\n",
    );

    let before_corpus = snapshot_tree(&corpus);
    let daemon = DaemonProcess::start(&corpus, &volume, 4 * 1024 * 1024, 4, false);
    let addr = daemon.addr().to_string();

    let (st, health) = http_get(&addr, "/health");
    assert_eq!(st, 200);
    assert_eq!(health["healthy"], true);
    assert_eq!(health["read_only_corpus"], true);

    let (st, caps) = http_get(&addr, "/capabilities");
    assert_eq!(st, 200);
    assert_eq!(caps["sdk"]["read_only"], true);
    assert_eq!(caps["service"]["model_calls_performed"], 0);
    assert_eq!(caps["service"]["project_isolation"], true);

    let (st, idx_a) = http_json(&addr, "POST", "/v1/projects/proj-alpha/index", &json!({}));
    assert_eq!(st, 200, "index alpha: {idx_a}");
    assert_eq!(idx_a["status"], "built");
    assert_eq!(idx_a["model_calls_performed"], 0);

    let (st, idx_b) = http_json(&addr, "POST", "/v1/projects/proj-beta/index", &json!({}));
    assert_eq!(st, 200, "index beta: {idx_b}");
    assert_eq!(idx_b["status"], "built");

    // Cross-project token and secret/ subtree must yield zero hits in proj-alpha.
    let (st, cross) = http_json(
        &addr,
        "POST",
        "/v1/projects/proj-alpha/search",
        &json!({ "query": "beta_secret_987" }),
    );
    assert_eq!(st, 200);
    assert_eq!(cross["total_hits"], 0);

    let (st, sec_res) = http_json(
        &addr,
        "POST",
        "/v1/projects/proj-alpha/search",
        &json!({ "query": "top_secret_cred_123" }),
    );
    assert_eq!(st, 200);
    assert_eq!(sec_res["total_hits"], 0);

    // Authorized search returns proj-alpha hits + scoped cursor.
    let (st, ok_search) = http_json(
        &addr,
        "POST",
        "/v1/projects/proj-alpha/search",
        &json!({ "query": "alpha_token_xyz" }),
    );
    assert_eq!(st, 200);
    assert!(ok_search["total_hits"].as_u64().unwrap_or(0) >= 1);
    let alpha_cursor = ok_search["cursor"]
        .as_str()
        .expect("cursor token")
        .to_string();

    // Cursor minted under proj-alpha must be rejected on proj-beta.
    let (st, cross_cursor) = http_json(
        &addr,
        "POST",
        "/v1/projects/proj-beta/search",
        &json!({ "query": "beta_secret_987", "cursor": alpha_cursor }),
    );
    assert_eq!(
        st, 403,
        "cross-project cursor should be denied: {cross_cursor}"
    );

    // Compare inside proj-alpha succeeds; traversal into proj-beta is denied.
    let (st, cmp_ok) = http_json(
        &addr,
        "POST",
        "/v1/projects/proj-alpha/compare",
        &json!({ "left_path": "docs/policy.md", "right_path": "docs/v2.md", "mode": "semantic" }),
    );
    assert_eq!(st, 200, "compare ok: {cmp_ok}");
    assert_eq!(cmp_ok["read_only"], true);
    assert_eq!(cmp_ok["applicable"], false);

    let (st, cmp_escape) = http_json(
        &addr,
        "POST",
        "/v1/projects/proj-alpha/compare",
        &json!({ "left_path": "docs/policy.md", "right_path": "../proj-beta/docs/policy.md" }),
    );
    assert_eq!(st, 403, "traversal compare must be denied: {cmp_escape}");

    // Multi-hop impact within proj-alpha.
    let (st, impact) = http_json(
        &addr,
        "POST",
        "/v1/projects/proj-alpha/impact",
        &json!({
            "seed": "docs/policy.md",
            "before": "retention 30 days alpha_token_xyz policy_bridge_ref\n",
            "after": "retention 90 days alpha_token_xyz policy_bridge_ref\n",
            "change_span": [10, 12],
            "edges": [{"from": "docs/policy.md", "to": "config/app.toml", "term": "policy_bridge_ref"}],
            "candidates": ["config/app.toml"],
            "max_hops": 3,
            "max_fanout": 8,
            "max_reads": 16,
            "time_budget_ms": 2000
        }),
    );
    assert_eq!(st, 200, "impact response: {impact}");
    assert!(impact["verified_count"].as_u64().unwrap_or(0) >= 1);

    // Revoking proj-beta blocks search/compare immediately.
    let (st, rev_resp) = http_json(&addr, "POST", "/v1/projects/proj-beta/revoke", &json!({}));
    assert_eq!(st, 200, "revoke: {rev_resp}");
    assert_eq!(rev_resp["revoked"], true);

    let (st, blocked_search) = http_json(
        &addr,
        "POST",
        "/v1/projects/proj-beta/search",
        &json!({ "query": "beta_secret_987" }),
    );
    assert_eq!(
        st, 403,
        "revoked project search must be denied: {blocked_search}"
    );

    // Sanitized audit export isolates per project and never leaks file bodies or secrets.
    let (st, audit_a) = http_get(&addr, "/v1/projects/proj-alpha/audit");
    assert_eq!(st, 200);
    let audit_a_str = serde_json::to_string(&audit_a).unwrap();
    assert!(!audit_a_str.contains("alpha_token_xyz"));
    assert!(!audit_a_str.contains("beta_secret_987"));
    assert!(!audit_a_str.contains("top_secret_cred_123"));
    for ev in audit_a["events"].as_array().expect("events array") {
        assert_eq!(ev["project_id"], "proj-alpha");
    }

    daemon.shutdown_clean();

    // Restarting on the same volume preserves revocation state across restarts.
    let daemon2 = DaemonProcess::start(&corpus, &volume, 4 * 1024 * 1024, 2, false);
    let (st, still_blocked) = http_json(
        daemon2.addr(),
        "POST",
        "/v1/projects/proj-beta/search",
        &json!({ "query": "beta_secret_987" }),
    );
    assert_eq!(
        st, 403,
        "revocation must persist across restart: {still_blocked}"
    );
    daemon2.shutdown_clean();

    // Corpus must never be mutated.
    assert_eq!(before_corpus, snapshot_tree(&corpus));
}

#[test]
fn service_wire_disk_quota_retrieval_disabled_and_backup_rollback_rebuild() {
    let ws = TempWorkspace::new("ops");
    let corpus = ws.path().join("corpus");
    let volume = ws.path().join("volume");

    for i in 0..25 {
        write_corpus_file(
            &corpus,
            &format!("proj-ops/doc_{i:02}.txt"),
            &format!("operational clause {i} quota_needle_token baseline_value_30\n"),
        );
    }

    // 1. Tight real on-disk byte quota degrades index build cleanly while compare works.
    let tight_limit: u64 = 1536;
    let daemon_tight = DaemonProcess::start(&corpus, &volume, tight_limit, 2, false);
    let (st, deg_idx) = http_json(
        daemon_tight.addr(),
        "POST",
        "/v1/projects/proj-ops/index",
        &json!({}),
    );
    assert_eq!(st, 200);
    assert_eq!(deg_idx["status"], "degraded_disk_budget");
    assert_eq!(deg_idx["disk_full"], true);
    assert_eq!(deg_idx["written"], false);
    assert!(
        dir_disk_bytes(&volume) <= tight_limit,
        "actual disk usage {} exceeded limit {}",
        dir_disk_bytes(&volume),
        tight_limit
    );

    let (st, cmp_deg) = http_json(
        daemon_tight.addr(),
        "POST",
        "/v1/projects/proj-ops/compare",
        &json!({ "left_path": "doc_00.txt", "right_path": "doc_01.txt" }),
    );
    assert_eq!(st, 200, "compare fallback under disk pressure: {cmp_deg}");
    assert_eq!(cmp_deg["read_only"], true);
    daemon_tight.shutdown_clean();

    // 2. Retrieval disabled degrades search cleanly while compare still works.
    let daemon_no_ret = DaemonProcess::start(&corpus, &volume, 8 * 1024 * 1024, 2, true);
    let (st, _) = http_json(
        daemon_no_ret.addr(),
        "POST",
        "/v1/projects/proj-ops/index",
        &json!({}),
    );
    assert_eq!(st, 200);
    let (st, search_disabled) = http_json(
        daemon_no_ret.addr(),
        "POST",
        "/v1/projects/proj-ops/search",
        &json!({ "query": "quota_needle_token" }),
    );
    assert_eq!(st, 200);
    assert_eq!(search_disabled["retrieval_enabled"], false);
    assert_eq!(search_disabled["total_hits"], 0);

    let (st, cmp_no_ret) = http_json(
        daemon_no_ret.addr(),
        "POST",
        "/v1/projects/proj-ops/compare",
        &json!({ "left_path": "doc_00.txt", "right_path": "doc_01.txt" }),
    );
    assert_eq!(
        st, 200,
        "compare works with retrieval disabled: {cmp_no_ret}"
    );
    daemon_no_ret.shutdown_clean();

    // 3. Normal mode: backup, mid-upgrade interrupt rollback, corrupt backup rejection, corrupt rebuild.
    let daemon = DaemonProcess::start(&corpus, &volume, 8 * 1024 * 1024, 2, false);
    let addr = daemon.addr().to_string();

    let (st, built) = http_json(&addr, "POST", "/v1/projects/proj-ops/index", &json!({}));
    assert_eq!(st, 200);
    assert_eq!(built["status"], "built");

    let (st, backup) = http_json(&addr, "POST", "/v1/admin/backup", &json!({}));
    assert_eq!(st, 200, "backup: {backup}");
    let backup_id = backup["backup_id"].as_str().expect("backup_id").to_string();

    let (st, mid_rb) = http_json(
        &addr,
        "POST",
        "/v1/admin/rollback",
        &json!({ "simulate_mid_upgrade_interrupt": true }),
    );
    assert_eq!(st, 200);
    assert_eq!(mid_rb["status"], "rolled_back");

    // Corrupt backup artifact on disk and assert rollback rejects without harming active index.
    let backup_file = volume.join("backups").join(&backup_id).join("backup.json");
    fs::write(&backup_file, b"{corrupt_backup").expect("corrupt backup file");
    let (st, bad_rb) = http_json(
        &addr,
        "POST",
        "/v1/admin/rollback",
        &json!({ "backup_id": backup_id }),
    );
    assert_eq!(st, 422, "corrupt backup must be rejected: {bad_rb}");

    // Active index must still serve searches cleanly.
    let (st, intact_search) = http_json(
        &addr,
        "POST",
        "/v1/projects/proj-ops/search",
        &json!({ "query": "quota_needle_token" }),
    );
    assert_eq!(st, 200);
    assert!(intact_search["total_hits"].as_u64().unwrap_or(0) >= 1);

    // Corrupt on-disk project index and trigger /v1/admin/rebuild.
    let idx_file = volume
        .join("projects")
        .join("default__proj-ops")
        .join("index.json");
    fs::write(&idx_file, b"corrupted_index_bytes").expect("corrupt active index");
    let (st, rebuilt) = http_json(&addr, "POST", "/v1/admin/rebuild", &json!({}));
    assert_eq!(st, 200, "rebuild: {rebuilt}");
    assert_eq!(rebuilt["artifact_was_corrupt"], true);
    assert_eq!(rebuilt["rebuilt"], true);
    assert_eq!(rebuilt["history_missing"], true);

    let (st, post_rebuild_search) = http_json(
        &addr,
        "POST",
        "/v1/projects/proj-ops/search",
        &json!({ "query": "quota_needle_token" }),
    );
    assert_eq!(st, 200);
    assert!(post_rebuild_search["total_hits"].as_u64().unwrap_or(0) >= 1);

    daemon.shutdown_clean();
}

#[test]
fn service_wire_concurrent_workers_1_8_32_and_fairness() {
    let ws = TempWorkspace::new("concurrency");
    let corpus = ws.path().join("corpus");
    let volume = ws.path().join("volume");

    for i in 0..8 {
        write_corpus_file(
            &corpus,
            &format!("proj-heavy/h_{i}.txt"),
            &format!("heavy_project_token_{i} common_term_alpha\n"),
        );
        write_corpus_file(
            &corpus,
            &format!("proj-light/l_{i}.txt"),
            &format!("light_project_token_{i} common_term_alpha\n"),
        );
    }

    for workers in [1usize, 8, 32] {
        let daemon = DaemonProcess::start(&corpus, &volume, 16 * 1024 * 1024, workers, false);
        let addr = Arc::new(daemon.addr().to_string());

        let (st, _) = http_json(&addr, "POST", "/v1/projects/proj-heavy/index", &json!({}));
        assert_eq!(st, 200);
        let (st, _) = http_json(&addr, "POST", "/v1/projects/proj-light/index", &json!({}));
        assert_eq!(st, 200);

        let client_count = workers;
        let mut handles = Vec::with_capacity(client_count);
        for tid in 0..client_count {
            let addr_cl = Arc::clone(&addr);
            handles.push(thread::spawn(move || {
                let is_light = tid % 4 == 0;
                let (proj, q) = if is_light {
                    ("proj-light", "light_project_token_0")
                } else {
                    ("proj-heavy", "heavy_project_token_0")
                };
                for _ in 0..3 {
                    let (st, s_resp) = http_json(
                        &addr_cl,
                        "POST",
                        &format!("/v1/projects/{proj}/search"),
                        &json!({ "query": q }),
                    );
                    assert_eq!(st, 200, "concurrent search failed for {proj}: {s_resp}");
                    assert!(s_resp["total_hits"].as_u64().unwrap_or(0) >= 1);

                    let left_rel = if is_light { "l_0.txt" } else { "h_0.txt" };
                    let right_rel = if is_light { "l_1.txt" } else { "h_1.txt" };
                    let (st, c_resp) = http_json(
                        &addr_cl,
                        "POST",
                        &format!("/v1/projects/{proj}/compare"),
                        &json!({ "left_path": left_rel, "right_path": right_rel }),
                    );
                    assert_eq!(st, 200, "concurrent compare failed for {proj}: {c_resp}");
                }
            }));
        }

        for h in handles {
            h.join().expect("client worker thread joined cleanly");
        }
        daemon.shutdown_clean();
    }
}

#[test]
fn service_wire_100k_object_corpus_scale_latency_and_accuracy() {
    let ws = TempWorkspace::new("scale100k");
    let corpus = ws.path().join("corpus");
    let volume = ws.path().join("volume");

    let proj_root = corpus.join("scale100k");
    let shards = 100usize;
    let per_shard = 1000usize;
    let total_objects = shards * per_shard;

    for shard in 0..shards {
        let shard_dir = proj_root.join(format!("s{shard:02}"));
        fs::create_dir_all(&shard_dir).expect("create shard dir");
        for item in 0..per_shard {
            let id = shard * per_shard + item;
            let file_path = shard_dir.join(format!("f{item:03}.txt"));
            let mut f = File::create(&file_path).expect("create corpus shard file");
            if id == 42_197 {
                f.write_all(b"zephyran42197 retention 90 days\n")
                    .expect("write needle");
            } else if id == 88_511 {
                f.write_all(b"quasar88511 compliance window\n")
                    .expect("write needle 2");
            } else {
                writeln!(f, "item_{id} common_scale_doc").expect("write doc");
            }
        }
    }
    write_corpus_file(
        &corpus,
        "other-proj/doc.txt",
        "zephyran42197 foreign_only_token\n",
    );

    let daemon = DaemonProcess::start(&corpus, &volume, 512 * 1024 * 1024, 4, false);
    let addr = daemon.addr().to_string();

    let t0 = Instant::now();
    let (st, indexed) = http_json(&addr, "POST", "/v1/projects/scale100k/index", &json!({}));
    let index_elapsed = t0.elapsed();
    assert_eq!(st, 200, "100k index build failed: {indexed}");
    assert_eq!(indexed["status"], "built");
    assert_eq!(
        indexed["indexed_doc_count"].as_u64(),
        Some(total_objects as u64)
    );
    assert_eq!(indexed["model_calls_performed"], 0);
    assert!(
        index_elapsed < Duration::from_secs(180),
        "100k index build took too long: {index_elapsed:?}"
    );

    let t1 = Instant::now();
    let (st, hit_resp) = http_json(
        &addr,
        "POST",
        "/v1/projects/scale100k/search",
        &json!({ "query": "zephyran42197", "limit": 5 }),
    );
    let search_elapsed = t1.elapsed();
    assert_eq!(st, 200, "100k search failed: {hit_resp}");
    assert_eq!(hit_resp["total_hits"], 1);
    assert_eq!(hit_resp["hits"][0]["doc_id"], "s42/f197.txt");
    assert_eq!(hit_resp["model_calls_performed"], 0);
    assert!(
        search_elapsed < Duration::from_secs(2),
        "100k search should stay fast, took {search_elapsed:?}"
    );

    let (st, hit2_resp) = http_json(
        &addr,
        "POST",
        "/v1/projects/scale100k/search",
        &json!({ "query": "quasar88511", "limit": 5 }),
    );
    assert_eq!(st, 200);
    assert_eq!(hit2_resp["total_hits"], 1);
    assert_eq!(hit2_resp["hits"][0]["doc_id"], "s88/f511.txt");

    // Cross-project term from other-proj must not appear in scale100k.
    let (st, neg_resp) = http_json(
        &addr,
        "POST",
        "/v1/projects/scale100k/search",
        &json!({ "query": "foreign_only_token", "limit": 5 }),
    );
    assert_eq!(st, 200);
    assert_eq!(neg_resp["total_hits"], 0);

    daemon.shutdown_clean();
}
