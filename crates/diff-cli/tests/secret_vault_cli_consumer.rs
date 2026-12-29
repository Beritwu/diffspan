//! Real-binary consumer integration tests for `diffspan vault`, `diffspan run`,
//! and the `ds-gateway` MCP profile.
//!
//! Every case spawns the compiled `diffspan` binary via
//! `CARGO_BIN_EXE_diffspan`; no mocks or stubs are used.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use diff_sdk::dsvault_container::{open_file, seal_file, DsvaultCryptoConfig};
use serde_json::{json, Value};

const PASS: &str = "pw";
const API_TOKEN_VALUE: &str = "SecretVal_Alpha99!";
const DB_PASS_VALUE: &str = "DbVal_Beta77#";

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
            "diffspan_secret_vault_cli_{tag}_{}_{nanos}_{seq}",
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

fn diffspan() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_diffspan"));
    command.env_remove("DIFFSPAN_VAULT_PASSPHRASE");
    command.env_remove("PROD_TOKEN");
    command.env_remove("DB_SECRET");
    command
}

fn run_diffspan(cwd: &Path, args: &[&str]) -> Output {
    let child = diffspan()
        .current_dir(cwd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn diffspan");
    wait_for_child_output(child, "diffspan", Duration::from_secs(20))
}

fn stdout_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files(&path, out);
        } else {
            out.push(path);
        }
    }
}

fn find_key<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    match value {
        Value::Object(map) => {
            if let Some(found) = map.get(key) {
                return Some(found);
            }
            map.values().find_map(|child| find_key(child, key))
        }
        Value::Array(items) => items.iter().find_map(|child| find_key(child, key)),
        _ => None,
    }
}

fn read_response_for_id(reader: &mut BufReader<std::process::ChildStdout>, id: u64) -> Value {
    for _ in 0..64 {
        let mut line = String::new();
        let read = reader.read_line(&mut line).expect("read mcp stdout line");
        if read == 0 {
            panic!("mcp stdout closed before response for id {id}");
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(trimmed)
            .unwrap_or_else(|error| panic!("invalid JSON-RPC line `{trimmed}`: {error}"));
        if value.get("id").and_then(Value::as_u64) == Some(id) {
            return value;
        }
    }
    panic!("no response for id {id} within 64 lines");
}

fn write_json_line(stdin: &mut ChildStdin, value: &Value) {
    let line = value.to_string();
    stdin
        .write_all(line.as_bytes())
        .expect("write mcp stdin line");
    stdin.write_all(b"\n").expect("write mcp newline");
    stdin.flush().expect("flush mcp stdin");
}

#[test]
fn diffspan_vault_and_run_end_to_end_real_subprocess() {
    let tmp = TempDir::new("e2e");
    let vault_dir = tmp.path().join("vault");
    let vault_dir_s = vault_dir.to_string_lossy().into_owned();
    let env_ds = tmp.path().join(".env.ds");
    fs::write(
        &env_ds,
        "PROD_TOKEN={{DS_SECRET:api_tok}}\nDB_SECRET=ds-vault://db_pass\nPLAIN_FLAG=yes\n",
    )
    .expect("write .env.ds");
    let env_ds_s = env_ds.to_string_lossy().into_owned();

    // 1. Initialize vault with fast KDF.
    let init = run_diffspan(
        tmp.path(),
        &[
            "vault",
            "init",
            "--vault-dir",
            &vault_dir_s,
            "--passphrase",
            PASS,
            "--kdf-fast",
        ],
    );
    assert!(
        init.status.success(),
        "vault init failed: stdout={} stderr={}",
        stdout_text(&init),
        stderr_text(&init)
    );

    // 2. Store api_tok; neither stream may echo the secret.
    let set_api = run_diffspan(
        tmp.path(),
        &[
            "vault",
            "set",
            "--vault-dir",
            &vault_dir_s,
            "--passphrase",
            PASS,
            "api_tok",
            API_TOKEN_VALUE,
        ],
    );
    assert!(
        set_api.status.success(),
        "vault set api_tok failed: {}",
        stderr_text(&set_api)
    );
    assert!(!stdout_text(&set_api).contains(API_TOKEN_VALUE));
    assert!(!stderr_text(&set_api).contains(API_TOKEN_VALUE));

    // 3. Store db_pass.
    let set_db = run_diffspan(
        tmp.path(),
        &[
            "vault",
            "set",
            "--vault-dir",
            &vault_dir_s,
            "--passphrase",
            PASS,
            "db_pass",
            DB_PASS_VALUE,
        ],
    );
    assert!(
        set_db.status.success(),
        "vault set db_pass failed: {}",
        stderr_text(&set_db)
    );
    assert!(!stdout_text(&set_db).contains(DB_PASS_VALUE));
    assert!(!stderr_text(&set_db).contains(DB_PASS_VALUE));

    // 4. List keys only; never values.
    let list = run_diffspan(
        tmp.path(),
        &[
            "vault",
            "list",
            "--vault-dir",
            &vault_dir_s,
            "--passphrase",
            PASS,
        ],
    );
    assert!(
        list.status.success(),
        "vault list failed: {}",
        stderr_text(&list)
    );
    let list_out = stdout_text(&list);
    assert!(
        list_out.contains("api_tok"),
        "list missing api_tok: {list_out}"
    );
    assert!(
        list_out.contains("db_pass"),
        "list missing db_pass: {list_out}"
    );
    assert!(!list_out.contains(API_TOKEN_VALUE), "list leaked api_tok");
    assert!(!list_out.contains(DB_PASS_VALUE), "list leaked db_pass");

    // 5. Run a real child that only exits 5 if it really received the resolved secret.
    #[cfg(windows)]
    let child_cmd = r#"if "%PROD_TOKEN%"=="SecretVal_Alpha99!" (echo OUT=%PROD_TOKEN%& echo ERR=%DB_SECRET% 1>&2& exit /b 5) else (exit /b 9)"#;
    #[cfg(not(windows))]
    let child_cmd = r#"if [ "$PROD_TOKEN" = "SecretVal_Alpha99!" ]; then printf "OUT=%s\n" "$PROD_TOKEN"; printf "ERR=%s\n" "$DB_SECRET" >&2; exit 5; else exit 9; fi"#;

    let mut run_args: Vec<&str> = vec![
        "run",
        "--vault-dir",
        &vault_dir_s,
        "--passphrase",
        PASS,
        "--env-ds",
        &env_ds_s,
        "--",
    ];
    #[cfg(windows)]
    run_args.extend(["cmd", "/c", child_cmd]);
    #[cfg(not(windows))]
    run_args.extend(["sh", "-c", child_cmd]);

    let run = diffspan()
        .current_dir(tmp.path())
        .args(&run_args)
        .output()
        .expect("spawn diffspan run");
    assert_eq!(
        run.status.code(),
        Some(5),
        "child must receive resolved secret and exit 5; stdout={} stderr={}",
        stdout_text(&run),
        stderr_text(&run)
    );
    let run_out = stdout_text(&run);
    let run_err = stderr_text(&run);
    assert!(
        run_out.contains("OUT=[MASKED:api_tok]"),
        "stdout missing masked api_tok: {run_out}"
    );
    assert!(
        !run_out.contains(API_TOKEN_VALUE),
        "stdout leaked api_tok: {run_out}"
    );
    assert!(
        !run_out.contains(DB_PASS_VALUE),
        "stdout leaked db_pass: {run_out}"
    );
    assert!(
        run_err.contains("ERR=[MASKED:db_pass]"),
        "stderr missing masked db_pass: {run_err}"
    );
    assert!(
        !run_err.contains(DB_PASS_VALUE),
        "stderr leaked db_pass: {run_err}"
    );
    assert!(
        !run_err.contains(API_TOKEN_VALUE),
        "stderr leaked api_tok: {run_err}"
    );

    // No `.env` file may be materialized anywhere in the working tree.
    let mut files = Vec::new();
    collect_files(tmp.path(), &mut files);
    for file in &files {
        assert_ne!(
            file.file_name().and_then(|name| name.to_str()),
            Some(".env"),
            "diffspan run must not write a .env file: {}",
            file.display()
        );
    }

    // 6. Delete db_pass, then a subsequent run must fail before launching the child.
    let delete = run_diffspan(
        tmp.path(),
        &[
            "vault",
            "delete",
            "--vault-dir",
            &vault_dir_s,
            "--passphrase",
            PASS,
            "db_pass",
        ],
    );
    assert!(
        delete.status.success(),
        "vault delete failed: {}",
        stderr_text(&delete)
    );
    assert!(!stdout_text(&delete).contains(DB_PASS_VALUE));

    let marker = tmp.path().join("child_launched.marker");
    #[cfg(windows)]
    let marker_cmd = format!(r#"echo launched>"{0}""#, marker.display());
    #[cfg(not(windows))]
    let marker_cmd = format!("echo launched > '{}'", marker.display());

    let mut missing_args: Vec<&str> = vec![
        "run",
        "--vault-dir",
        &vault_dir_s,
        "--passphrase",
        PASS,
        "--env-ds",
        &env_ds_s,
        "--",
    ];
    #[cfg(windows)]
    missing_args.extend(["cmd", "/c", marker_cmd.as_str()]);
    #[cfg(not(windows))]
    missing_args.extend(["sh", "-c", marker_cmd.as_str()]);

    let missing = diffspan()
        .current_dir(tmp.path())
        .args(&missing_args)
        .output()
        .expect("spawn diffspan run after delete");
    assert!(
        !missing.status.success(),
        "run with missing secret must fail; stdout={} stderr={}",
        stdout_text(&missing),
        stderr_text(&missing)
    );
    assert_ne!(missing.status.code(), Some(0));
    assert!(
        !stderr_text(&missing).trim().is_empty(),
        "missing-secret run should report an error"
    );
    assert!(
        !marker.exists(),
        "child must not be launched when env_ds resolution fails: {}",
        marker.display()
    );
    assert!(!stderr_text(&missing).contains(DB_PASS_VALUE));

    // Still no `.env` file after the failed run.
    let mut files_after = Vec::new();
    collect_files(tmp.path(), &mut files_after);
    for file in &files_after {
        assert_ne!(
            file.file_name().and_then(|name| name.to_str()),
            Some(".env"),
            "failed run must not write a .env file: {}",
            file.display()
        );
    }
}

#[test]
fn diffspan_vault_file_key_json_and_mcp_ds_gateway_cli() {
    let tmp = TempDir::new("filekey");
    let vault_dir = tmp.path().join("vault");
    fs::create_dir_all(&vault_dir).expect("create vault dir");
    let vault_dir_s = vault_dir.to_string_lossy().into_owned();
    let key_file = vault_dir.join("master.key");
    let key_file_s = key_file.to_string_lossy().into_owned();

    // 1. init with --key-file --json creates the master key and returns JSON summary.
    let init = run_diffspan(
        tmp.path(),
        &[
            "vault",
            "init",
            "--vault-dir",
            &vault_dir_s,
            "--key-file",
            &key_file_s,
            "--json",
        ],
    );
    assert!(
        init.status.success(),
        "vault init --key-file failed: stdout={} stderr={}",
        stdout_text(&init),
        stderr_text(&init)
    );
    assert!(
        key_file.is_file(),
        "master.key was not created at {}",
        key_file.display()
    );
    let key_content = fs::read_to_string(&key_file).expect("read master.key");
    let key_trimmed = key_content.trim();
    assert_eq!(
        key_trimmed.len(),
        64,
        "master key must be 64 hex chars, got {} chars",
        key_trimmed.len()
    );
    assert!(
        key_trimmed.chars().all(|c| c.is_ascii_hexdigit()),
        "master key must be hex"
    );
    let init_json: Value = serde_json::from_str(stdout_text(&init).trim())
        .unwrap_or_else(|e| panic!("init stdout not JSON: {e}: {}", stdout_text(&init)));
    assert_eq!(init_json.get("status").and_then(Value::as_str), Some("ok"));
    assert_eq!(
        init_json.get("operation").and_then(Value::as_str),
        Some("init")
    );
    assert_eq!(
        init_json.get("vault_dir").and_then(Value::as_str),
        Some(vault_dir_s.as_str())
    );
    assert!(
        !stdout_text(&init).contains(key_trimmed),
        "init leaked master key"
    );
    assert!(
        !stderr_text(&init).contains(key_trimmed),
        "init leaked master key"
    );

    // 2. set via --key-file --json; no secret leaks.
    for (key, value) in [("api_tok", API_TOKEN_VALUE), ("db_pass", DB_PASS_VALUE)] {
        let set = run_diffspan(
            tmp.path(),
            &[
                "vault",
                "set",
                "--vault-dir",
                &vault_dir_s,
                "--key-file",
                &key_file_s,
                "--json",
                key,
                value,
            ],
        );
        assert!(
            set.status.success(),
            "vault set {key} failed: {}",
            stderr_text(&set)
        );
        let out = stdout_text(&set);
        let err = stderr_text(&set);
        assert!(!out.contains(value), "set leaked secret {key}");
        assert!(!err.contains(value), "set stderr leaked secret {key}");
        assert!(!out.contains(key_trimmed), "set leaked master key");
        let parsed: Value = serde_json::from_str(out.trim())
            .unwrap_or_else(|e| panic!("set stdout not JSON: {e}: {out}"));
        assert_eq!(parsed.get("status").and_then(Value::as_str), Some("ok"));
        assert_eq!(parsed.get("operation").and_then(Value::as_str), Some("set"));
        assert_eq!(parsed.get("key").and_then(Value::as_str), Some(key));
    }

    // 3. list --json returns key names only, never values or the master key.
    let list = run_diffspan(
        tmp.path(),
        &[
            "vault",
            "list",
            "--vault-dir",
            &vault_dir_s,
            "--key-file",
            &key_file_s,
            "--json",
        ],
    );
    assert!(
        list.status.success(),
        "vault list failed: {}",
        stderr_text(&list)
    );
    let list_out = stdout_text(&list);
    assert!(!list_out.contains(API_TOKEN_VALUE), "list leaked api_tok");
    assert!(!list_out.contains(DB_PASS_VALUE), "list leaked db_pass");
    assert!(!list_out.contains(key_trimmed), "list leaked master key");
    let list_json: Value = serde_json::from_str(list_out.trim())
        .unwrap_or_else(|e| panic!("list stdout not JSON: {e}: {list_out}"));
    assert_eq!(list_json.get("status").and_then(Value::as_str), Some("ok"));
    assert_eq!(
        list_json.get("operation").and_then(Value::as_str),
        Some("list")
    );
    let keys = list_json
        .get("keys")
        .and_then(Value::as_array)
        .expect("list JSON keys array");
    let key_names: Vec<&str> = keys.iter().filter_map(Value::as_str).collect();
    assert!(
        key_names.contains(&"api_tok"),
        "list JSON missing api_tok: {key_names:?}"
    );
    assert!(
        key_names.contains(&"db_pass"),
        "list JSON missing db_pass: {key_names:?}"
    );

    // 4. Real-binary MCP stdio session with the ds-gateway profile.
    let ws = tmp.path().join("ws");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&ws).expect("create ws");
    fs::create_dir_all(&state_dir).expect("create state dir");

    let mut child: Child = Command::new(env!("CARGO_BIN_EXE_diffspan"))
        .arg("mcp")
        .arg("--root")
        .arg(&ws)
        .arg("--state-dir")
        .arg(&state_dir)
        .arg("--tool-profile")
        .arg("ds-gateway")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn diffspan mcp");
    let mut stdin = child.stdin.take().expect("mcp stdin pipe");
    let mut reader = BufReader::new(child.stdout.take().expect("mcp stdout pipe"));

    write_json_line(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {
                    "name": "secret-vault-cli-consumer",
                    "version": "0.1.0"
                }
            }
        }),
    );
    let init_reply = read_response_for_id(&mut reader, 1);
    assert!(
        init_reply.get("error").is_none(),
        "initialize returned error: {init_reply}"
    );
    assert!(
        init_reply.get("result").is_some(),
        "initialize missing result: {init_reply}"
    );
    let profile = find_key(&init_reply, "toolProfile")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("initialize response missing toolProfile: {init_reply}"));
    assert_eq!(
        profile, "ds-gateway",
        "unexpected toolProfile in {init_reply}"
    );

    write_json_line(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
    );
    write_json_line(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }),
    );
    let list_reply = read_response_for_id(&mut reader, 2);
    assert!(
        list_reply.get("error").is_none(),
        "tools/list returned error: {list_reply}"
    );
    let tools = list_reply
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("tools/list missing result.tools: {list_reply}"));
    let tool_names: Vec<&str> = tools
        .iter()
        .filter_map(|tool| tool.get("name").and_then(Value::as_str))
        .collect();
    for expected in [
        "ds_redact_context",
        "write_rehydrated",
        "undo_rehydrated_hunks",
    ] {
        assert!(
            tool_names.contains(&expected),
            "ds-gateway profile missing tool `{expected}`; advertised: {tool_names:?}"
        );
    }

    drop(stdin);
    let status = child.wait().expect("wait diffspan mcp");
    assert!(status.success(), "diffspan mcp exited with {status}");
}

fn wait_for_ready_file(child: &mut Child, ready: &Path, timeout: Duration) -> bool {
    let start = Instant::now();
    loop {
        if ready.is_file() {
            return true;
        }
        if let Ok(Some(_)) = child.try_wait() {
            return false;
        }
        if start.elapsed() >= timeout {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_for_child_output(mut child: Child, context: &str, timeout: Duration) -> Output {
    let stdout = child.stdout.take().expect("diffspan stdout pipe");
    let stderr = child.stderr.take().expect("diffspan stderr pipe");

    let stdout_thread = std::thread::spawn(move || {
        let mut reader = stdout;
        let mut buffer = Vec::new();
        std::io::Read::read_to_end(&mut reader, &mut buffer)
            .map(|_| buffer)
            .expect("read diffspan stdout")
    });
    let stderr_thread = std::thread::spawn(move || {
        let mut reader = stderr;
        let mut buffer = Vec::new();
        std::io::Read::read_to_end(&mut reader, &mut buffer)
            .map(|_| buffer)
            .expect("read diffspan stderr")
    });

    let start = Instant::now();
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if start.elapsed() < timeout => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(None) => {
                timed_out = true;
                let _ = child.kill();
                let status = child.wait().expect("wait for killed diffspan child");
                break status;
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{context}: wait failed: {error}");
            }
        }
    };

    let stdout = stdout_thread.join().expect("join diffspan stdout reader");
    let stderr = stderr_thread.join().expect("join diffspan stderr reader");
    let output = Output {
        status,
        stdout,
        stderr,
    };

    if timed_out {
        panic!(
            "{context}: process did not exit within {timeout:?}; stdout_bytes={} stderr_bytes={} exit_code={:?}",
            output.stdout.len(),
            output.stderr.len(),
            output.status.code()
        );
    }

    let err = stderr_text(&output);
    assert!(
        !err.contains("panicked at"),
        "{context}: child stderr contains a panic marker (stderr_bytes={})",
        output.stderr.len()
    );
    assert!(
        !err.contains("RUST_BACKTRACE"),
        "{context}: child stderr mentions RUST_BACKTRACE (stderr_bytes={})",
        output.stderr.len()
    );
    assert_no_host_home_leak(&err);

    output
}

fn run_locked_open_scenario(tag: &str, vault_suffix: &str, use_vault_subcommand: bool) {
    let tmp = TempDir::new(tag);
    let source_path = tmp.path().join("contract.docx");
    let original = b"Version one of the contract\n".to_vec();
    fs::write(&source_path, &original).expect("write source document");
    let vault_path = tmp.path().join(format!("secret{vault_suffix}"));
    seal_file(
        &source_path,
        &vault_path,
        PASS,
        DsvaultCryptoConfig::fast_for_tests(),
    )
    .expect("seal source into dsvault");

    let session_temp_dir = tmp.path().join("session-temp");
    let session_ledger_dir = tmp.path().join("session-ledger");
    let ready_file = tmp.path().join("ready.json");
    let vault_s = vault_path.to_string_lossy().into_owned();
    let temp_s = session_temp_dir.to_string_lossy().into_owned();
    let ledger_s = session_ledger_dir.to_string_lossy().into_owned();
    let ready_s = ready_file.to_string_lossy().into_owned();

    let mut args: Vec<&str> = Vec::new();
    if use_vault_subcommand {
        args.extend(["vault", "open", vault_s.as_str()]);
    } else {
        args.extend(["--open", vault_s.as_str()]);
    }
    args.extend([
        "--passphrase",
        PASS,
        "--temp-dir",
        temp_s.as_str(),
        "--ledger-dir",
        ledger_s.as_str(),
        "--ready-file",
        ready_s.as_str(),
        "--poll-ms",
        "25",
        "--idle-grace-ms",
        "100",
        "--kdf-fast",
        "--json",
    ]);

    let mut child = diffspan()
        .current_dir(tmp.path())
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn diffspan open");

    if !wait_for_ready_file(&mut child, &ready_file, Duration::from_secs(10)) {
        let output = wait_for_child_output(
            child,
            "diffspan open (ready-file wait)",
            Duration::from_secs(5),
        );
        panic!(
            "ready file never appeared: exists={} stdout={} stderr={}",
            ready_file.exists(),
            stdout_text(&output),
            stderr_text(&output)
        );
    }

    let ready_text = fs::read_to_string(&ready_file).expect("read ready file");
    let ready_json: Value = serde_json::from_str(ready_text.trim())
        .unwrap_or_else(|error| panic!("ready file is not JSON: {error}: {ready_text}"));
    let temp_path = PathBuf::from(
        ready_json
            .get("temp_path")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("ready file missing temp_path: {ready_json}")),
    );
    let session_dir = PathBuf::from(
        ready_json
            .get("session_dir")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("ready file missing session_dir: {ready_json}")),
    );
    assert!(
        session_dir.starts_with(&session_temp_dir),
        "session_dir {} must live under {}",
        session_dir.display(),
        session_temp_dir.display()
    );
    let temp_meta = fs::symlink_metadata(&temp_path).expect("stat decrypted temp file");
    assert!(
        temp_meta.is_file() && !temp_meta.file_type().is_symlink(),
        "decrypted temp file must be a regular non-symlink file: {}",
        temp_path.display()
    );
    assert!(
        session_dir.is_dir(),
        "session_dir missing: {}",
        session_dir.display()
    );
    assert_eq!(
        fs::read(&temp_path).expect("read decrypted temp file"),
        original,
        "decrypted temp bytes must match sealed source"
    );

    // Simulate an Office/LibreOffice session: create the ~$ owner lock, make an
    // atomic edit-save replacement under the lock, then release the lock.
    let lock_path = session_dir.join("~$contract.docx");
    fs::write(&lock_path, b"office-lock").expect("create office lock file");
    std::thread::sleep(Duration::from_millis(120));
    let edited = b"Updated clause under lock\n";
    let atomic_tmp = session_dir.join("contract.docx.save.tmp");
    fs::write(&atomic_tmp, edited).expect("write edited replacement");
    fs::rename(&atomic_tmp, &temp_path).expect("atomic replace decrypted file");
    assert_eq!(
        fs::read(&temp_path)
            .expect("read edited temp file")
            .as_slice(),
        edited.as_slice()
    );
    std::thread::sleep(Duration::from_millis(80));
    fs::remove_file(&lock_path).expect("remove office lock file");

    let output = wait_for_child_output(child, "diffspan open", Duration::from_secs(10));
    assert_eq!(
        output.status.code(),
        Some(0),
        "diffspan open must exit 0; stdout={} stderr={}",
        stdout_text(&output),
        stderr_text(&output)
    );
    let stdout = stdout_text(&output);
    let receipt: Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|error| panic!("receipt is not JSON: {error}: {stdout}"));
    assert_eq!(receipt["status"], "ok");
    assert_eq!(receipt["operation"], "open");
    assert_eq!(
        PathBuf::from(
            receipt["vault_path"]
                .as_str()
                .unwrap_or_else(|| panic!("receipt missing vault_path: {receipt}"))
        ),
        vault_path
    );
    assert_eq!(receipt["reencrypted"], true, "receipt: {receipt}");
    assert_eq!(receipt["saw_office_lock"], true, "receipt: {receipt}");
    assert_eq!(receipt["lock_released"], true, "receipt: {receipt}");
    assert_eq!(receipt["content_changed"], true, "receipt: {receipt}");
    assert!(
        receipt["save_events"].as_u64().unwrap_or(0) >= 1,
        "expected at least one save event: {receipt}"
    );
    let digest = receipt["digest"]
        .as_str()
        .unwrap_or_else(|| panic!("receipt missing digest: {receipt}"));
    assert_eq!(digest.len(), 64, "digest must be SHA-256 hex: {digest}");
    assert!(
        digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "digest must be hex: {digest}"
    );
    for forbidden in ["Updated clause under lock", "Version one of the contract"] {
        assert!(
            !stdout.contains(forbidden),
            "receipt must not contain plaintext (`{forbidden}`): {stdout}"
        );
    }
    assert!(
        !stdout.contains("\"passphrase\"") && !stdout.contains("\"temp_path\""),
        "receipt must not expose passphrases or temporary paths: {stdout}"
    );

    assert!(
        !temp_path.exists(),
        "decrypted temp file must be wiped: {}",
        temp_path.display()
    );
    assert!(
        !session_dir.exists(),
        "session_dir must be removed: {}",
        session_dir.display()
    );
    let mut leftovers = Vec::new();
    if session_temp_dir.exists() {
        collect_files(&session_temp_dir, &mut leftovers);
    }
    assert!(
        leftovers.is_empty(),
        "session temp root must have no leftovers: {leftovers:?}"
    );

    let reopened = tmp.path().join("reopened.docx");
    let info = open_file(&vault_path, &reopened, PASS).expect("reopen re-sealed vault");
    assert_eq!(
        fs::read(&reopened)
            .expect("read reopened plaintext")
            .as_slice(),
        edited.as_slice(),
        "re-sealed vault must contain the edit made under lock"
    );
    assert_eq!(info.plaintext_sha256_hex, digest);
}

#[test]
fn diffspan_open_top_level_flag_office_lock_reseal_real_subprocess() {
    run_locked_open_scenario("open-flag", ".dsvault", false);
}

#[test]
fn diffspan_vault_open_subcommand_office_lock_reseal_real_subprocess() {
    run_locked_open_scenario("open-subcmd", ".ds", true);
}

#[test]
fn diffspan_open_wrong_passphrase_fails_and_leaves_no_plaintext() {
    let tmp = TempDir::new("open-wrong-pass");
    let source_path = tmp.path().join("note.txt");
    let original = b"top secret body";
    fs::write(&source_path, original).expect("write source");
    let vault_path = tmp.path().join("note.dsvault");
    seal_file(
        &source_path,
        &vault_path,
        PASS,
        DsvaultCryptoConfig::fast_for_tests(),
    )
    .expect("seal source");

    let session_temp_dir = tmp.path().join("session-temp");
    let session_ledger_dir = tmp.path().join("session-ledger");
    let ready_file = tmp.path().join("ready.json");
    let vault_s = vault_path.to_string_lossy().into_owned();
    let temp_s = session_temp_dir.to_string_lossy().into_owned();
    let ledger_s = session_ledger_dir.to_string_lossy().into_owned();
    let ready_s = ready_file.to_string_lossy().into_owned();

    let output = diffspan()
        .current_dir(tmp.path())
        .args([
            "--open",
            vault_s.as_str(),
            "--passphrase",
            "wrong-passphrase",
            "--temp-dir",
            temp_s.as_str(),
            "--ledger-dir",
            ledger_s.as_str(),
            "--ready-file",
            ready_s.as_str(),
            "--kdf-fast",
            "--timeout-secs",
            "5",
            "--json",
        ])
        .output()
        .expect("spawn diffspan open with wrong passphrase");
    assert_ne!(
        output.status.code(),
        Some(0),
        "wrong passphrase must fail; stdout={} stderr={}",
        stdout_text(&output),
        stderr_text(&output)
    );
    assert!(
        !ready_file.exists(),
        "ready file must not be written when decryption fails"
    );
    let mut leftovers = Vec::new();
    if session_temp_dir.exists() {
        collect_files(&session_temp_dir, &mut leftovers);
    }
    assert!(
        leftovers.is_empty(),
        "failed open must not leave decrypted files: {leftovers:?}"
    );
    assert!(
        !stderr_text(&output).contains("top secret body"),
        "error output must not leak plaintext: {}",
        stderr_text(&output)
    );
    let reopened = tmp.path().join("reopened.txt");
    open_file(&vault_path, &reopened, PASS).expect("vault must remain intact");
    assert_eq!(
        fs::read(&reopened).expect("read reopened").as_slice(),
        original.as_slice()
    );
}

// ---------------------------------------------------------------------------
// P7-3 real-subprocess coverage: stdin passphrases, rotation, env stripping,
// tamper handling, and host-home redaction.
// ---------------------------------------------------------------------------

fn run_diffspan_with_stdin_and_env(
    cwd: &Path,
    args: &[&str],
    stdin_bytes: &[u8],
    envs: &[(&str, &str)],
) -> Output {
    let mut command = diffspan();
    command.current_dir(cwd).args(args);
    for (key, value) in envs {
        command.env(key, value);
    }
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("spawn diffspan");
    let mut stdin = child.stdin.take().expect("diffspan stdin pipe");
    let stdin_bytes = stdin_bytes.to_vec();
    let stdin_thread = std::thread::spawn(move || {
        // Validation/conflict failures may exit before consuming stdin; ignore
        // broken-pipe errors so the exit status can still be inspected.
        let _ = stdin.write_all(&stdin_bytes);
    });
    let output = wait_for_child_output(child, "diffspan with stdin", Duration::from_secs(20));
    let _ = stdin_thread.join();
    output
}

fn assert_code(output: &Output, expected: i32, context: &str) {
    let out = stdout_text(output);
    let err = stderr_text(output);
    assert_eq!(
        output.status.code(),
        Some(expected),
        "{context}: expected exit {expected}; stdout={out} stderr={err}"
    );
}

fn assert_failed(output: &Output, context: &str) {
    let out = stdout_text(output);
    let err = stderr_text(output);
    assert!(
        !output.status.success(),
        "{context}: expected non-zero exit; stdout={out} stderr={err}"
    );
}

fn parse_json_output(output: &Output, context: &str) -> Value {
    let out = stdout_text(output);
    serde_json::from_str(out.trim())
        .unwrap_or_else(|error| panic!("{context}: stdout is not JSON: {error}: {out}"))
}

fn assert_no_tmp_or_bak(dir: &Path) {
    let mut files = Vec::new();
    collect_files(dir, &mut files);
    for file in &files {
        let name = file
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or_default();
        assert!(
            !name.ends_with(".tmp"),
            "leftover temp file in vault dir: {}",
            file.display()
        );
        assert!(
            !name.ends_with(".bak"),
            "leftover backup file in vault dir: {}",
            file.display()
        );
    }
}

fn derive_host_home_from_temp() -> Option<PathBuf> {
    let temp = std::env::temp_dir();
    let mut child: Option<&Path> = None;
    for ancestor in temp.ancestors() {
        let is_users = ancestor
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case("Users"));
        let home = child
            .filter(|_| is_users)
            .filter(|home| home.to_string_lossy().len() > 3);
        if let Some(home) = home {
            return Some(home.to_path_buf());
        }
        child = Some(ancestor);
    }
    temp.parent()
        .filter(|p| p.to_string_lossy().len() > 3)
        .map(Path::to_path_buf)
}

fn host_home_dir() -> Option<PathBuf> {
    for var in ["USERPROFILE", "HOME"] {
        if let Ok(value) = std::env::var(var) {
            let trimmed = value.trim();
            if trimmed.len() > 3 {
                return Some(PathBuf::from(trimmed));
            }
        }
    }
    if let Some(derived) = derive_host_home_from_temp() {
        if derived.to_string_lossy().len() > 3 {
            return Some(derived);
        }
    }
    for var in ["USERNAME", "USER"] {
        if let Ok(value) = std::env::var(var) {
            let name = value.trim();
            if name.len() >= 3 {
                let home = if cfg!(windows) {
                    format!("C:\\Users\\{name}")
                } else if cfg!(target_os = "macos") {
                    format!("/Users/{name}")
                } else {
                    format!("/home/{name}")
                };
                return Some(PathBuf::from(home));
            }
        }
    }
    None
}

fn assert_no_host_home_leak(text: &str) {
    let mut concrete_checks = 0usize;
    for var in ["USERPROFILE", "HOME"] {
        let Ok(value) = std::env::var(var) else {
            continue;
        };
        let home = value.trim();
        // Skip filesystem roots such as `/` or `C:\`, which would match almost
        // any path and make the assertion meaningless.
        if home.len() <= 3 {
            continue;
        }
        concrete_checks += 1;
        assert!(
            !text.contains(home),
            "output leaked host home path from {var} (exact match, len={})",
            home.len()
        );
        let forward = home.replace('\\', "/");
        if forward != home {
            assert!(
                !text.contains(&forward),
                "output leaked host home path (forward slashes) from {var} (len={})",
                forward.len()
            );
        }
    }

    if concrete_checks == 0 {
        if let Some(derived) = derive_host_home_from_temp() {
            let derived_s = derived.to_string_lossy();
            if derived_s.len() > 3 {
                concrete_checks += 1;
                assert!(
                    !text.contains(derived_s.as_ref()),
                    "output leaked host home path derived from temp dir (exact match, len={})",
                    derived_s.len()
                );
                let forward = derived_s.replace('\\', "/");
                if forward != derived_s.as_ref() {
                    assert!(
                        !text.contains(&forward),
                        "output leaked host home path (forward slashes) derived from temp dir (len={})",
                        forward.len()
                    );
                }
            }
        }
    }

    if concrete_checks == 0 {
        for var in ["USERNAME", "USER"] {
            let Ok(value) = std::env::var(var) else {
                continue;
            };
            let name = value.trim();
            if name.len() < 3 {
                continue;
            }
            concrete_checks += 1;
            for (prefix_idx, prefix) in ["C:\\Users\\", "C:/Users/", "/Users/", "/home/"]
                .iter()
                .copied()
                .enumerate()
            {
                let candidate = format!("{prefix}{name}");
                assert!(
                    !text.contains(&candidate),
                    "output leaked host home path from {var} (prefix index #{prefix_idx}, len={})",
                    candidate.len()
                );
                let forward = candidate.replace('\\', "/");
                if forward != candidate {
                    assert!(
                        !text.contains(&forward),
                        "output leaked host home path (forward slashes) from {var} (prefix index #{prefix_idx}, len={})",
                        forward.len()
                    );
                }
            }
        }
    }

    // Never skip verification: always scan for concrete host-home prefixes,
    // including JSON-escaped Windows paths. Generic placeholders such as
    // `<user>`, `$HOME`, `[redacted]`, and `...` remain allowed.
    let lower = text.to_ascii_lowercase();
    let mut concrete_prefix_hits = 0usize;
    for (prefix_idx, prefix) in ["c:\\users\\", "c:\\\\users\\\\", "/users/", "/home/"]
        .iter()
        .copied()
        .enumerate()
    {
        for rest in lower.split(prefix).skip(1) {
            concrete_prefix_hits += 1;
            let segment = rest
                .split(|ch: char| {
                    ch.is_whitespace()
                        || matches!(
                            ch,
                            '\\' | '/' | '"' | '\'' | ',' | ')' | ']' | '}' | ':' | ';'
                        )
                })
                .next()
                .unwrap_or_default();
            let allowed = segment.is_empty()
                || segment.starts_with('<')
                || segment.starts_with('$')
                || segment.starts_with('[')
                || segment.starts_with('%')
                || segment == "..."
                || segment == "redacted";
            assert!(
                allowed,
                "output leaked host home path prefix index #{prefix_idx} (segment chars={})",
                segment.chars().count()
            );
        }
    }

    assert!(
        concrete_checks > 0 || concrete_prefix_hits > 0,
        "assert_no_host_home_leak ran no concrete host-home checks; cannot verify redaction"
    );
}

#[test]
fn p7_3_positive_stdin_rotate_and_child_env_stripping() {
    let tmp = TempDir::new("p73-positive");
    let vault_dir = tmp.path().join("vault");
    let vault_dir_s = vault_dir.to_string_lossy().into_owned();
    let old_pass = "old-p73-pass";
    let new_pass = "new-p73-pass";
    let api_secret = format!("{}_{}_{}", "tok", "p73", "canary_alpha_99");
    let db_secret = format!("{}_{}_{}", "db", "p73", "canary_beta_77");

    // 1. Initialize vault with the passphrase fed on stdin.
    let init_stdin = format!("{old_pass}\n");
    let init = run_diffspan_with_stdin_and_env(
        tmp.path(),
        &[
            "vault",
            "init",
            "--vault-dir",
            &vault_dir_s,
            "--passphrase-stdin",
            "--kdf-fast",
            "--json",
        ],
        init_stdin.as_bytes(),
        &[],
    );
    assert_code(&init, 0, "vault init --passphrase-stdin");
    let init_json = parse_json_output(&init, "vault init");
    assert_eq!(
        init_json.get("status").and_then(Value::as_str),
        Some("ok"),
        "init JSON: {init_json}"
    );

    // 2. Store secrets via --value-stdin so plaintext never appears in argv.
    for (key, value) in [
        ("API_TOKEN", api_secret.as_str()),
        ("DB_SECRET", db_secret.as_str()),
    ] {
        let value_stdin = format!("{value}\n");
        let set = run_diffspan_with_stdin_and_env(
            tmp.path(),
            &[
                "vault",
                "set",
                "--vault-dir",
                &vault_dir_s,
                "--passphrase-env",
                "TEST_OLD_PW",
                "--value-stdin",
                "--json",
                key,
            ],
            value_stdin.as_bytes(),
            &[("TEST_OLD_PW", old_pass)],
        );
        assert_code(&set, 0, "vault set --value-stdin");
        let set_out = stdout_text(&set);
        let set_err = stderr_text(&set);
        assert!(
            !set_out.contains(value),
            "set stdout leaked {key}: {set_out}"
        );
        assert!(
            !set_err.contains(value),
            "set stderr leaked {key}: {set_err}"
        );
        assert!(!set_out.contains(old_pass), "set stdout leaked passphrase");
        assert!(!set_err.contains(old_pass), "set stderr leaked passphrase");
    }

    // 3. .env.ds resolves both placeholder styles from the vault.
    let env_ds = tmp.path().join(".env.ds");
    fs::write(
        &env_ds,
        "APP_TOKEN={{DS_SECRET:API_TOKEN}}\nAPP_DB=ds-vault://DB_SECRET\n",
    )
    .expect("write .env.ds");
    let env_ds_s = env_ds.to_string_lossy().into_owned();

    // 4. Child verifies it received the resolved secret, prints masked output,
    //    and echoes whether vault/passphrase env vars survived into its env.
    #[cfg(windows)]
    let child_cmd = format!(
        r#"if "%APP_TOKEN%"=="{api_secret}" (if defined DIFFSPAN_VAULT_PASSPHRASE (exit /b 7) else (if defined MY_VAULT_PW (exit /b 8) else (echo OUT=%APP_TOKEN%& echo ERR=%APP_DB% 1>&2& echo STRIPPED=^|^|^|& exit /b 0))) else (exit /b 9)"#
    );
    #[cfg(not(windows))]
    let child_cmd = format!(
        "if [ \"$APP_TOKEN\" = \"{api_secret}\" ]; then printf 'OUT=%s\\n' \"$APP_TOKEN\"; printf 'ERR=%s\\n' \"$APP_DB\" >&2; printf 'STRIPPED=|%s|%s|\\n' \"$DIFFSPAN_VAULT_PASSPHRASE\" \"$MY_VAULT_PW\"; exit 0; else exit 9; fi"
    );

    let run_with_passphrase = |passphrase: &str| -> Output {
        let mut run_args: Vec<&str> = vec![
            "run",
            "--vault-dir",
            &vault_dir_s,
            "--passphrase-env",
            "MY_VAULT_PW",
            "--env-ds",
            &env_ds_s,
            "--",
        ];
        #[cfg(windows)]
        run_args.extend(["cmd", "/c", child_cmd.as_str()]);
        #[cfg(not(windows))]
        run_args.extend(["sh", "-c", child_cmd.as_str()]);
        diffspan()
            .current_dir(tmp.path())
            .args(&run_args)
            .env("MY_VAULT_PW", passphrase)
            .env("DIFFSPAN_VAULT_PASSPHRASE", passphrase)
            .output()
            .expect("spawn diffspan run")
    };

    let run = run_with_passphrase(old_pass);
    let run_out = stdout_text(&run);
    let run_err = stderr_text(&run);
    assert_code(&run, 0, "diffspan run with old passphrase");
    assert!(
        run_out.contains("OUT=[MASKED:API_TOKEN]"),
        "stdout missing masked API_TOKEN: {run_out}"
    );
    assert!(
        run_err.contains("ERR=[MASKED:DB_SECRET]"),
        "stderr missing masked DB_SECRET: {run_err}"
    );
    assert!(
        run_out.contains("STRIPPED=|||"),
        "child inherited vault env vars: {run_out}"
    );
    for secret in [api_secret.as_str(), db_secret.as_str()] {
        assert!(
            !run_out.contains(secret),
            "run stdout leaked secret: {run_out}"
        );
        assert!(
            !run_err.contains(secret),
            "run stderr leaked secret: {run_err}"
        );
    }
    for passphrase in [old_pass, new_pass] {
        assert!(
            !run_out.contains(passphrase),
            "run stdout leaked passphrase: {run_out}"
        );
        assert!(
            !run_err.contains(passphrase),
            "run stderr leaked passphrase: {run_err}"
        );
    }

    // 5. Rotate passphrase via stdin; JSON reports the new key count.
    let rotate_stdin = format!("{new_pass}\n");
    let rotate = run_diffspan_with_stdin_and_env(
        tmp.path(),
        &[
            "vault",
            "rotate",
            "--vault-dir",
            &vault_dir_s,
            "--passphrase-env",
            "TEST_OLD_PW",
            "--new-passphrase-stdin",
            "--kdf-fast",
            "--json",
        ],
        rotate_stdin.as_bytes(),
        &[("TEST_OLD_PW", old_pass)],
    );
    assert_code(&rotate, 0, "vault rotate --new-passphrase-stdin");
    let rotate_out = stdout_text(&rotate);
    let rotate_err = stderr_text(&rotate);
    let rotate_json = parse_json_output(&rotate, "vault rotate");
    assert_eq!(
        rotate_json.get("ok").and_then(Value::as_bool),
        Some(true),
        "rotate JSON: {rotate_json}"
    );
    assert_eq!(
        rotate_json.get("action").and_then(Value::as_str),
        Some("rotate"),
        "rotate JSON: {rotate_json}"
    );
    assert_eq!(
        rotate_json.get("key_count").and_then(Value::as_u64),
        Some(2),
        "rotate JSON: {rotate_json}"
    );
    let reported_dir = rotate_json
        .get("vault_dir")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("rotate JSON missing vault_dir: {rotate_json}"));
    assert!(
        !reported_dir.is_empty(),
        "rotate JSON vault_dir must be non-empty: {rotate_json}"
    );
    for forbidden in [old_pass, new_pass, api_secret.as_str(), db_secret.as_str()] {
        assert!(
            !rotate_out.contains(forbidden),
            "rotate stdout leaked `{forbidden}`: {rotate_out}"
        );
        assert!(
            !rotate_err.contains(forbidden),
            "rotate stderr leaked `{forbidden}`: {rotate_err}"
        );
    }
    assert_no_host_home_leak(&rotate_out);
    assert_no_host_home_leak(&rotate_err);

    // 6. Old passphrase no longer opens the vault; new passphrase does.
    let old_list = run_diffspan_with_stdin_and_env(
        tmp.path(),
        &[
            "vault",
            "list",
            "--vault-dir",
            &vault_dir_s,
            "--passphrase-env",
            "TEST_OLD_PW",
        ],
        b"",
        &[("TEST_OLD_PW", old_pass)],
    );
    assert_failed(&old_list, "vault list with old passphrase after rotate");
    assert_no_host_home_leak(&stdout_text(&old_list));
    assert_no_host_home_leak(&stderr_text(&old_list));

    let new_list = run_diffspan_with_stdin_and_env(
        tmp.path(),
        &[
            "vault",
            "list",
            "--vault-dir",
            &vault_dir_s,
            "--passphrase-env",
            "TEST_NEW_PW",
            "--json",
        ],
        b"",
        &[("TEST_NEW_PW", new_pass)],
    );
    assert_code(&new_list, 0, "vault list with new passphrase");
    let new_list_out = stdout_text(&new_list);
    let new_list_err = stderr_text(&new_list);
    assert!(
        new_list_out.contains("API_TOKEN"),
        "list missing API_TOKEN: {new_list_out}"
    );
    assert!(
        new_list_out.contains("DB_SECRET"),
        "list missing DB_SECRET: {new_list_out}"
    );
    for forbidden in [old_pass, new_pass, api_secret.as_str(), db_secret.as_str()] {
        assert!(
            !new_list_out.contains(forbidden),
            "list stdout leaked `{forbidden}`: {new_list_out}"
        );
        assert!(
            !new_list_err.contains(forbidden),
            "list stderr leaked `{forbidden}`: {new_list_err}"
        );
    }
    assert_no_host_home_leak(&new_list_out);
    assert_no_host_home_leak(&new_list_err);

    // 7. Zero data loss: run resolves the exact same secrets after rotation.
    let run_new = run_with_passphrase(new_pass);
    let run_new_out = stdout_text(&run_new);
    let run_new_err = stderr_text(&run_new);
    assert_code(&run_new, 0, "diffspan run with rotated passphrase");
    assert!(
        run_new_out.contains("OUT=[MASKED:API_TOKEN]"),
        "rotated run stdout missing masked API_TOKEN: {run_new_out}"
    );
    assert!(
        run_new_err.contains("ERR=[MASKED:DB_SECRET]"),
        "rotated run stderr missing masked DB_SECRET: {run_new_err}"
    );
    assert!(
        run_new_out.contains("STRIPPED=|||"),
        "rotated run child inherited vault env vars: {run_new_out}"
    );
    for secret in [api_secret.as_str(), db_secret.as_str()] {
        assert!(
            !run_new_out.contains(secret),
            "rotated run stdout leaked secret: {run_new_out}"
        );
        assert!(
            !run_new_err.contains(secret),
            "rotated run stderr leaked secret: {run_new_err}"
        );
    }
    assert_no_host_home_leak(&run_new_out);
    assert_no_host_home_leak(&run_new_err);

    assert_no_tmp_or_bak(&vault_dir);
    assert!(
        vault_dir.join("vault.dskv").is_file(),
        "rotate must preserve vault.dskv"
    );
}

#[test]
fn p7_3_variation_rotate_to_key_file_and_failure_rollback() {
    let tmp = TempDir::new("p73-keyfile");
    let vault_dir = tmp.path().join("vault");
    let vault_dir_s = vault_dir.to_string_lossy().into_owned();
    let pass = "p73-var-old-pass";
    let secret_value = format!("{}_{}_{}", "val", "p73", "variation_secret");

    let pass_stdin = format!("{pass}\n");
    let init = run_diffspan_with_stdin_and_env(
        tmp.path(),
        &[
            "vault",
            "init",
            "--vault-dir",
            &vault_dir_s,
            "--passphrase-stdin",
            "--kdf-fast",
            "--json",
        ],
        pass_stdin.as_bytes(),
        &[],
    );
    assert_code(&init, 0, "vault init for key-file rotation");

    let value_stdin = format!("{secret_value}\n");
    let set = run_diffspan_with_stdin_and_env(
        tmp.path(),
        &[
            "vault",
            "set",
            "--vault-dir",
            &vault_dir_s,
            "--passphrase-env",
            "TEST_OLD_PW",
            "--value-stdin",
            "--json",
            "ROTATE_SECRET",
        ],
        value_stdin.as_bytes(),
        &[("TEST_OLD_PW", pass)],
    );
    assert_code(&set, 0, "vault set ROTATE_SECRET");
    let set_out = stdout_text(&set);
    let set_err = stderr_text(&set);
    assert!(!set_out.contains(&secret_value), "set stdout leaked secret");
    assert!(!set_err.contains(&secret_value), "set stderr leaked secret");

    let vault_file = vault_dir.join("vault.dskv");
    assert!(
        vault_file.is_file(),
        "vault.dskv missing: {}",
        vault_file.display()
    );
    let before = fs::read(&vault_file).expect("read vault.dskv before rotate");

    // A directory as --new-key-file must fail without mutating the vault.
    let bad_key_dir = tmp.path().join("bad_key_dir");
    fs::create_dir_all(&bad_key_dir).expect("create bad_key_dir");
    let bad_key_dir_s = bad_key_dir.to_string_lossy().into_owned();
    let bad_rotate = run_diffspan_with_stdin_and_env(
        tmp.path(),
        &[
            "vault",
            "rotate",
            "--vault-dir",
            &vault_dir_s,
            "--passphrase-env",
            "TEST_OLD_PW",
            "--new-key-file",
            &bad_key_dir_s,
            "--kdf-fast",
            "--json",
        ],
        b"",
        &[("TEST_OLD_PW", pass)],
    );
    assert_failed(&bad_rotate, "rotate with directory as --new-key-file");

    let after_bad = fs::read(&vault_file).expect("read vault.dskv after failed rotate");
    assert_eq!(
        after_bad, before,
        "failed rotate must leave vault.dskv byte-for-byte unchanged"
    );

    let list_after_bad = run_diffspan_with_stdin_and_env(
        tmp.path(),
        &[
            "vault",
            "list",
            "--vault-dir",
            &vault_dir_s,
            "--passphrase-env",
            "TEST_OLD_PW",
            "--json",
        ],
        b"",
        &[("TEST_OLD_PW", pass)],
    );
    assert_code(&list_after_bad, 0, "vault list after failed rotate");
    let list_after_bad_out = stdout_text(&list_after_bad);
    assert!(
        list_after_bad_out.contains("ROTATE_SECRET"),
        "list after failed rotate missing ROTATE_SECRET: {list_after_bad_out}"
    );
    assert!(!list_after_bad_out.contains(&secret_value));
    assert_no_tmp_or_bak(&vault_dir);

    // Rotate to a real key file.
    let new_key_file = tmp.path().join("new_master.key");
    let new_key_file_s = new_key_file.to_string_lossy().into_owned();
    let rotate = run_diffspan_with_stdin_and_env(
        tmp.path(),
        &[
            "vault",
            "rotate",
            "--vault-dir",
            &vault_dir_s,
            "--passphrase-env",
            "TEST_OLD_PW",
            "--new-key-file",
            &new_key_file_s,
            "--kdf-fast",
            "--json",
        ],
        b"",
        &[("TEST_OLD_PW", pass)],
    );
    assert_code(&rotate, 0, "vault rotate --new-key-file");
    let rotate_out = stdout_text(&rotate);
    let rotate_err = stderr_text(&rotate);
    let rotate_json = parse_json_output(&rotate, "vault rotate --new-key-file");
    assert_eq!(
        rotate_json.get("ok").and_then(Value::as_bool),
        Some(true),
        "rotate JSON: {rotate_json}"
    );
    assert_eq!(
        rotate_json.get("action").and_then(Value::as_str),
        Some("rotate"),
        "rotate JSON: {rotate_json}"
    );
    assert_eq!(
        rotate_json.get("key_count").and_then(Value::as_u64),
        Some(1),
        "rotate JSON: {rotate_json}"
    );
    assert!(
        !rotate_out.contains(&secret_value),
        "rotate stdout leaked secret"
    );
    assert!(
        !rotate_err.contains(&secret_value),
        "rotate stderr leaked secret"
    );
    assert!(
        !rotate_out.contains(pass),
        "rotate stdout leaked passphrase"
    );
    assert!(
        !rotate_err.contains(pass),
        "rotate stderr leaked passphrase"
    );

    assert!(
        new_key_file.is_file(),
        "new_master.key not created at {}",
        new_key_file.display()
    );
    let key_content = fs::read_to_string(&new_key_file).expect("read new_master.key");
    let key_trimmed = key_content.trim();
    assert_eq!(
        key_trimmed.len(),
        64,
        "new master key must be 64 hex chars, got {}",
        key_trimmed.len()
    );
    assert!(
        key_trimmed.chars().all(|ch| ch.is_ascii_hexdigit()),
        "new master key must be hex"
    );

    let old_list = run_diffspan_with_stdin_and_env(
        tmp.path(),
        &[
            "vault",
            "list",
            "--vault-dir",
            &vault_dir_s,
            "--passphrase-env",
            "TEST_OLD_PW",
        ],
        b"",
        &[("TEST_OLD_PW", pass)],
    );
    assert_failed(
        &old_list,
        "vault list with old passphrase after key-file rotate",
    );

    let keyed_list = run_diffspan_with_stdin_and_env(
        tmp.path(),
        &[
            "vault",
            "list",
            "--vault-dir",
            &vault_dir_s,
            "--key-file",
            &new_key_file_s,
            "--json",
        ],
        b"",
        &[],
    );
    assert_code(&keyed_list, 0, "vault list with rotated key file");
    let keyed_out = stdout_text(&keyed_list);
    let keyed_err = stderr_text(&keyed_list);
    assert!(
        keyed_out.contains("ROTATE_SECRET"),
        "keyed list missing ROTATE_SECRET: {keyed_out}"
    );
    assert!(
        !keyed_out.contains(&secret_value),
        "keyed list leaked secret: {keyed_out}"
    );
    assert!(
        !keyed_err.contains(&secret_value),
        "keyed list stderr leaked secret: {keyed_err}"
    );
    assert!(
        !keyed_out.contains(key_trimmed),
        "keyed list leaked master key: {keyed_out}"
    );
    assert_no_tmp_or_bak(&vault_dir);
}

#[test]
fn p7_3_failure_conflicts_tampering_and_zero_host_path_leak() {
    let tmp = TempDir::new("p73-failures");
    let vault_dir = tmp.path().join("conflict_vault");
    let vault_dir_s = vault_dir.to_string_lossy().into_owned();
    let pass = "p73-conflict-pass";

    // 1. Conflicting or missing flag combinations exit 2 before touching disk.
    let set_conflict = run_diffspan_with_stdin_and_env(
        tmp.path(),
        &[
            "vault",
            "set",
            "--vault-dir",
            &vault_dir_s,
            "--passphrase-stdin",
            "--value-stdin",
            "CONFLICT_KEY",
        ],
        b"",
        &[],
    );
    assert_code(&set_conflict, 2, "vault set with two stdin secret flags");

    let rotate_stdin_conflict = run_diffspan_with_stdin_and_env(
        tmp.path(),
        &[
            "vault",
            "rotate",
            "--vault-dir",
            &vault_dir_s,
            "--passphrase-stdin",
            "--new-passphrase-stdin",
        ],
        b"",
        &[],
    );
    assert_code(
        &rotate_stdin_conflict,
        2,
        "vault rotate with two stdin passphrase flags",
    );

    let rotate_missing_new = run_diffspan_with_stdin_and_env(
        tmp.path(),
        &[
            "vault",
            "rotate",
            "--vault-dir",
            &vault_dir_s,
            "--passphrase-env",
            "TEST_PW",
        ],
        b"",
        &[("TEST_PW", pass)],
    );
    assert_code(&rotate_missing_new, 2, "vault rotate missing --new-* flag");

    let rotate_dup_new = run_diffspan_with_stdin_and_env(
        tmp.path(),
        &[
            "vault",
            "rotate",
            "--vault-dir",
            &vault_dir_s,
            "--passphrase-env",
            "TEST_PW",
            "--new-passphrase",
            "rotation-value",
            "--new-os-keyring",
        ],
        b"",
        &[("TEST_PW", pass)],
    );
    assert_code(&rotate_dup_new, 2, "vault rotate with duplicate --new-*");

    assert!(
        !vault_dir.exists(),
        "conflicting flag combinations must write nothing to disk: {}",
        vault_dir.display()
    );

    // 2. Initialize and store a dynamic secret for tamper checks.
    let pass_stdin = format!("{pass}\n");
    let init = run_diffspan_with_stdin_and_env(
        tmp.path(),
        &[
            "vault",
            "init",
            "--vault-dir",
            &vault_dir_s,
            "--passphrase-stdin",
            "--kdf-fast",
            "--json",
        ],
        pass_stdin.as_bytes(),
        &[],
    );
    assert_code(&init, 0, "vault init for tamper checks");

    let secret_value = format!("{}_{}_{}", "secret", "p73", "tamper_body");
    let value_stdin = format!("{secret_value}\n");
    let set = run_diffspan_with_stdin_and_env(
        tmp.path(),
        &[
            "vault",
            "set",
            "--vault-dir",
            &vault_dir_s,
            "--passphrase-env",
            "TEST_PW",
            "--value-stdin",
            "--json",
            "TAMPER_SECRET",
        ],
        value_stdin.as_bytes(),
        &[("TEST_PW", pass)],
    );
    assert_code(&set, 0, "vault set TAMPER_SECRET");

    let vault_file = vault_dir.join("vault.dskv");
    assert!(
        vault_file.is_file(),
        "vault.dskv missing: {}",
        vault_file.display()
    );
    let good_bytes = fs::read(&vault_file).expect("read vault.dskv");
    assert!(
        good_bytes.len() > 32,
        "vault.dskv unexpectedly short: {} bytes",
        good_bytes.len()
    );

    // 3. Ciphertext tamper: list must fail and leak neither plaintext nor home.
    let mut ciphertext_tampered = good_bytes.clone();
    let last_index = ciphertext_tampered.len() - 1;
    ciphertext_tampered[last_index] ^= 0xFF;
    fs::write(&vault_file, &ciphertext_tampered).expect("write ciphertext-tampered vault");

    let tampered_list = run_diffspan_with_stdin_and_env(
        tmp.path(),
        &[
            "vault",
            "list",
            "--vault-dir",
            &vault_dir_s,
            "--passphrase-env",
            "TEST_PW",
        ],
        b"",
        &[("TEST_PW", pass)],
    );
    assert_failed(&tampered_list, "vault list with tampered ciphertext");
    let tampered_list_out = stdout_text(&tampered_list);
    let tampered_list_err = stderr_text(&tampered_list);
    assert!(
        !tampered_list_err.contains(&secret_value),
        "tampered vault stderr leaked plaintext: {tampered_list_err}"
    );
    assert!(
        !tampered_list_out.contains(&secret_value),
        "tampered vault stdout leaked plaintext: {tampered_list_out}"
    );
    assert_no_host_home_leak(&tampered_list_err);
    assert_no_host_home_leak(&tampered_list_out);

    // 4. Header magic tamper: list must fail and not leak the host home path.
    let mut header_tampered = good_bytes.clone();
    header_tampered[0] ^= 0xFF;
    fs::write(&vault_file, &header_tampered).expect("write header-tampered vault");

    let header_list = run_diffspan_with_stdin_and_env(
        tmp.path(),
        &[
            "vault",
            "list",
            "--vault-dir",
            &vault_dir_s,
            "--passphrase-env",
            "TEST_PW",
        ],
        b"",
        &[("TEST_PW", pass)],
    );
    assert_failed(&header_list, "vault list with tampered header magic");
    let header_list_out = stdout_text(&header_list);
    let header_list_err = stderr_text(&header_list);
    assert!(
        !header_list_err.contains(&secret_value),
        "tampered header stderr leaked plaintext: {header_list_err}"
    );
    assert!(
        !header_list_out.contains(&secret_value),
        "tampered header stdout leaked plaintext: {header_list_out}"
    );
    assert_no_host_home_leak(&header_list_err);
    assert_no_host_home_leak(&header_list_out);

    // 5. Tampered .dsvault container fails to open and leaves no plaintext.
    let source_path = tmp.path().join("tamper-note.txt");
    let plaintext = format!("{}_{}", "note", "p73_plaintext_canary");
    fs::write(&source_path, plaintext.as_bytes()).expect("write source");
    let sealed_path = tmp.path().join("tamper-note.dsvault");
    seal_file(
        &source_path,
        &sealed_path,
        pass,
        DsvaultCryptoConfig::fast_for_tests(),
    )
    .expect("seal source into dsvault");
    let mut sealed_bytes = fs::read(&sealed_path).expect("read sealed dsvault");
    assert!(
        sealed_bytes.len() > 16,
        "sealed dsvault unexpectedly short: {} bytes",
        sealed_bytes.len()
    );
    let sealed_last = sealed_bytes.len() - 1;
    sealed_bytes[sealed_last] ^= 0xFF;
    fs::write(&sealed_path, &sealed_bytes).expect("write tampered dsvault");

    let session_temp_dir = tmp.path().join("tamper-session-temp");
    let session_ledger_dir = tmp.path().join("tamper-session-ledger");
    let ready_file = tmp.path().join("tamper-ready.json");
    let sealed_s = sealed_path.to_string_lossy().into_owned();
    let temp_s = session_temp_dir.to_string_lossy().into_owned();
    let ledger_s = session_ledger_dir.to_string_lossy().into_owned();
    let ready_s = ready_file.to_string_lossy().into_owned();

    let open_child = diffspan()
        .current_dir(tmp.path())
        .args([
            "vault",
            "open",
            sealed_s.as_str(),
            "--passphrase",
            pass,
            "--temp-dir",
            temp_s.as_str(),
            "--ledger-dir",
            ledger_s.as_str(),
            "--ready-file",
            ready_s.as_str(),
            "--kdf-fast",
            "--json",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn diffspan vault open on tampered dsvault");
    let open = wait_for_child_output(open_child, "tampered dsvault open", Duration::from_secs(10));
    assert_failed(&open, "diffspan vault open on tampered dsvault");
    let open_out = stdout_text(&open);
    let open_err = stderr_text(&open);
    assert!(
        !ready_file.exists(),
        "ready file must not be written for tampered dsvault"
    );
    let mut leftovers = Vec::new();
    if session_temp_dir.exists() {
        collect_files(&session_temp_dir, &mut leftovers);
    }
    assert!(
        leftovers.is_empty(),
        "tampered dsvault open must leave zero decrypted temp files: {leftovers:?}"
    );
    assert!(
        !open_err.contains(&plaintext),
        "tampered open stderr leaked plaintext: {open_err}"
    );
    assert!(
        !open_out.contains(&plaintext),
        "tampered open stdout leaked plaintext: {open_out}"
    );
    assert_no_host_home_leak(&open_err);
    assert_no_host_home_leak(&open_out);

    // 6. Error messages for a vault path under the host home must redact it.
    if let Some(home) = host_home_dir() {
        let missing_vault = home.join("nonexistent-p73-vault");
        let missing_vault_s = missing_vault.to_string_lossy().into_owned();
        let missing_list = run_diffspan_with_stdin_and_env(
            tmp.path(),
            &[
                "vault",
                "list",
                "--vault-dir",
                &missing_vault_s,
                "--passphrase-env",
                "TEST_PW",
            ],
            b"",
            &[("TEST_PW", pass)],
        );
        assert_failed(&missing_list, "vault list under nonexistent home path");
        let missing_out = stdout_text(&missing_list);
        let missing_err = stderr_text(&missing_list);
        assert!(
            !missing_err.trim().is_empty(),
            "nonexistent vault failure must report an error"
        );
        assert_no_host_home_leak(&missing_err);
        assert_no_host_home_leak(&missing_out);
    }
}

#[test]
fn p7_3_empty_stdin_and_uninitialized_fail_closed() {
    let tmp = TempDir::new("p73-empty");

    // 1. Empty stdin passphrase aborts init before creating vault.dskv.
    let fresh_dir = tmp.path().join("fresh_vault");
    fs::create_dir_all(&fresh_dir).expect("create fresh vault dir");
    let fresh_dir_s = fresh_dir.to_string_lossy().into_owned();
    let init_empty = run_diffspan_with_stdin_and_env(
        tmp.path(),
        &[
            "vault",
            "init",
            "--vault-dir",
            &fresh_dir_s,
            "--passphrase-stdin",
            "--kdf-fast",
        ],
        b"",
        &[],
    );
    assert_code(&init_empty, 2, "vault init with empty stdin passphrase");
    assert!(
        !fresh_dir.join("vault.dskv").exists(),
        "failed init must not create vault.dskv"
    );
    let mut fresh_files = Vec::new();
    collect_files(&fresh_dir, &mut fresh_files);
    assert!(
        fresh_files.is_empty(),
        "failed init must write no files: {fresh_files:?}"
    );

    // 2. Empty value / new-passphrase stdin reject writes without mutating.
    let vault_dir = tmp.path().join("empty_vault");
    let vault_dir_s = vault_dir.to_string_lossy().into_owned();
    let pass = "p73-empty-old-pass";
    let new_pass = "p73-empty-new-pass";
    let pass_stdin = format!("{pass}\n");
    let init = run_diffspan_with_stdin_and_env(
        tmp.path(),
        &[
            "vault",
            "init",
            "--vault-dir",
            &vault_dir_s,
            "--passphrase-stdin",
            "--kdf-fast",
            "--json",
        ],
        pass_stdin.as_bytes(),
        &[],
    );
    assert_code(&init, 0, "vault init for empty-stdin checks");

    let vault_file = vault_dir.join("vault.dskv");
    assert!(
        vault_file.is_file(),
        "vault.dskv missing: {}",
        vault_file.display()
    );
    let before = fs::read(&vault_file).expect("read vault.dskv");

    let set_empty = run_diffspan_with_stdin_and_env(
        tmp.path(),
        &[
            "vault",
            "set",
            "--vault-dir",
            &vault_dir_s,
            "--passphrase-env",
            "TEST_PW",
            "--value-stdin",
            "K",
        ],
        b"\r\n",
        &[("TEST_PW", pass)],
    );
    assert_code(&set_empty, 2, "vault set with empty value stdin");
    assert_eq!(
        fs::read(&vault_file).expect("read vault.dskv after empty set"),
        before,
        "empty value stdin must not modify vault.dskv"
    );

    let rotate_empty = run_diffspan_with_stdin_and_env(
        tmp.path(),
        &[
            "vault",
            "rotate",
            "--vault-dir",
            &vault_dir_s,
            "--passphrase-env",
            "TEST_PW",
            "--new-passphrase-stdin",
        ],
        b"",
        &[("TEST_PW", pass)],
    );
    assert_code(
        &rotate_empty,
        2,
        "vault rotate with empty new-passphrase stdin",
    );
    assert_eq!(
        fs::read(&vault_file).expect("read vault.dskv after empty rotate"),
        before,
        "empty new-passphrase stdin must not modify vault.dskv"
    );

    // 3. Uninitialized directory: list and rotate fail closed without leaking home.
    let uninit_dir = tmp.path().join("uninit_vault");
    fs::create_dir_all(&uninit_dir).expect("create uninit vault dir");
    let uninit_dir_s = uninit_dir.to_string_lossy().into_owned();

    let uninit_list = run_diffspan_with_stdin_and_env(
        tmp.path(),
        &[
            "vault",
            "list",
            "--vault-dir",
            &uninit_dir_s,
            "--passphrase-env",
            "TEST_PW",
        ],
        b"",
        &[("TEST_PW", pass)],
    );
    assert_failed(&uninit_list, "vault list on uninitialized vault");
    let uninit_list_out = stdout_text(&uninit_list);
    let uninit_list_err = stderr_text(&uninit_list);
    assert!(
        !uninit_list_err.trim().is_empty(),
        "uninitialized list failure must report an error"
    );
    assert_no_host_home_leak(&uninit_list_err);
    assert_no_host_home_leak(&uninit_list_out);

    let uninit_rotate = run_diffspan_with_stdin_and_env(
        tmp.path(),
        &[
            "vault",
            "rotate",
            "--vault-dir",
            &uninit_dir_s,
            "--passphrase-env",
            "TEST_PW",
            "--new-passphrase-env",
            "TEST_NEW_PW",
        ],
        b"",
        &[("TEST_PW", pass), ("TEST_NEW_PW", new_pass)],
    );
    assert_failed(&uninit_rotate, "vault rotate on uninitialized vault");
    let uninit_rotate_out = stdout_text(&uninit_rotate);
    let uninit_rotate_err = stderr_text(&uninit_rotate);
    assert!(
        !uninit_rotate_err.trim().is_empty(),
        "uninitialized rotate failure must report an error"
    );
    assert!(
        !uninit_dir.join("vault.dskv").exists(),
        "failed rotate must not create vault.dskv"
    );
    assert_no_host_home_leak(&uninit_rotate_err);
    assert_no_host_home_leak(&uninit_rotate_out);
}

#[test]
fn p7_3_rework1_rotate_guards_multiline_stdin_and_run_stdin_passthrough() {
    let tmp = TempDir::new("p73-rework1");
    let host_cwd = tmp.path();

    // ------------------------------------------------------------------
    // K-33: equivalent provider rotation must be rejected and leave no
    // temp/backup files behind.
    // ------------------------------------------------------------------
    let eq_dir = tmp.path().join("eq_vault");
    let eq_dir_s = eq_dir.to_string_lossy().into_owned();
    let eq_init = run_diffspan_with_stdin_and_env(
        host_cwd,
        &[
            "vault",
            "init",
            "--vault-dir",
            &eq_dir_s,
            "--passphrase-stdin",
            "--kdf-fast",
            "--json",
        ],
        b"pass_a\n",
        &[],
    );
    assert_code(&eq_init, 0, "vault init for equivalent rotate");
    let eq_file = eq_dir.join("vault.dskv");
    let eq_before = fs::read(&eq_file).expect("read eq vault.dskv");

    let eq_rotate = run_diffspan_with_stdin_and_env(
        host_cwd,
        &[
            "vault",
            "rotate",
            "--vault-dir",
            &eq_dir_s,
            "--passphrase-env",
            "EQUIV_OLD_PW",
            "--new-passphrase-env",
            "EQUIV_NEW_PW",
            "--kdf-fast",
        ],
        b"",
        &[("EQUIV_OLD_PW", "pass_a"), ("EQUIV_NEW_PW", "pass_a")],
    );
    assert_failed(&eq_rotate, "vault rotate with equivalent passphrases");
    let eq_rotate_err = stderr_text(&eq_rotate);
    assert!(
        !eq_rotate_err.trim().is_empty(),
        "equivalent rotate failure must report an error"
    );
    assert_no_host_home_leak(&eq_rotate_err);
    assert_no_host_home_leak(&stdout_text(&eq_rotate));
    assert_eq!(
        fs::read(&eq_file).expect("read eq vault.dskv after failure"),
        eq_before,
        "equivalent passphrase rotate must not modify vault.dskv"
    );
    assert_no_tmp_or_bak(&eq_dir);

    // Equivalent key-file rotation.
    let key_dir = tmp.path().join("eq_key_vault");
    let key_dir_s = key_dir.to_string_lossy().into_owned();
    let key_file = tmp.path().join("k1");
    let master_key_hex = "a1b2c3d4e5f60718".repeat(4);
    fs::write(&key_file, master_key_hex.as_bytes()).expect("write k1 key file");
    let key_file_s = key_file.to_string_lossy().into_owned();
    let key_init = run_diffspan_with_stdin_and_env(
        host_cwd,
        &[
            "vault",
            "init",
            "--vault-dir",
            &key_dir_s,
            "--key-file",
            &key_file_s,
            "--json",
        ],
        b"",
        &[],
    );
    assert_code(&key_init, 0, "vault init --key-file");
    let key_vault_file = key_dir.join("vault.dskv");
    let key_before = fs::read(&key_vault_file).expect("read key vault.dskv");
    let key_rotate = run_diffspan_with_stdin_and_env(
        host_cwd,
        &[
            "vault",
            "rotate",
            "--vault-dir",
            &key_dir_s,
            "--key-file",
            &key_file_s,
            "--new-key-file",
            &key_file_s,
        ],
        b"",
        &[],
    );
    assert_failed(&key_rotate, "vault rotate with equivalent key files");
    let key_rotate_err = stderr_text(&key_rotate);
    assert!(
        !key_rotate_err.trim().is_empty(),
        "equivalent key-file rotate failure must report an error"
    );
    assert_no_host_home_leak(&key_rotate_err);
    assert_no_host_home_leak(&stdout_text(&key_rotate));
    assert_eq!(
        fs::read(&key_vault_file).expect("read key vault.dskv after failure"),
        key_before,
        "equivalent key-file rotate must not modify vault.dskv"
    );
    assert_no_tmp_or_bak(&key_dir);

    // ------------------------------------------------------------------
    // K-37: silent KDF downgrade is rejected unless explicitly allowed.
    // ------------------------------------------------------------------
    let high_dir = tmp.path().join("high_kdf_vault");
    let high_dir_s = high_dir.to_string_lossy().into_owned();
    let high_init = run_diffspan_with_stdin_and_env(
        host_cwd,
        &[
            "vault",
            "init",
            "--vault-dir",
            &high_dir_s,
            "--passphrase-stdin",
            "--json",
        ],
        b"pass_high\n",
        &[],
    );
    assert_code(&high_init, 0, "vault init with default high KDF");

    let kdf_secret = format!("{}_{}_{}", "kdf", "p73r", "canary_51b2");
    let kdf_set_stdin = format!("{kdf_secret}\n");
    let kdf_set = run_diffspan_with_stdin_and_env(
        host_cwd,
        &[
            "vault",
            "set",
            "--vault-dir",
            &high_dir_s,
            "--passphrase-env",
            "HIGH_PW",
            "--value-stdin",
            "--json",
            "KDF_TEST",
        ],
        kdf_set_stdin.as_bytes(),
        &[("HIGH_PW", "pass_high")],
    );
    assert_code(&kdf_set, 0, "vault set KDF_TEST");

    let high_file = high_dir.join("vault.dskv");
    let high_before = fs::read(&high_file).expect("read high KDF vault.dskv");
    let downgrade = run_diffspan_with_stdin_and_env(
        host_cwd,
        &[
            "vault",
            "rotate",
            "--vault-dir",
            &high_dir_s,
            "--passphrase-env",
            "HIGH_PW",
            "--new-passphrase-env",
            "HIGH_PW_2",
            "--kdf-fast",
        ],
        b"",
        &[("HIGH_PW", "pass_high"), ("HIGH_PW_2", "pass_high_2")],
    );
    assert_failed(&downgrade, "vault rotate silent KDF downgrade");
    let downgrade_err = stderr_text(&downgrade);
    let downgrade_err_lower = downgrade_err.to_ascii_lowercase();
    assert!(
        !downgrade_err.trim().is_empty(),
        "KDF downgrade failure must report an error"
    );
    assert!(
        downgrade_err_lower.contains("downgrade") || downgrade_err_lower.contains("kdf"),
        "KDF downgrade failure should mention downgrade or KDF: {downgrade_err}"
    );
    assert_no_host_home_leak(&downgrade_err);
    assert_no_host_home_leak(&stdout_text(&downgrade));
    assert_eq!(
        fs::read(&high_file).expect("read high KDF vault.dskv after rejection"),
        high_before,
        "rejected KDF downgrade must not modify vault.dskv"
    );
    assert_no_tmp_or_bak(&high_dir);

    let downgrade_ok = run_diffspan_with_stdin_and_env(
        host_cwd,
        &[
            "vault",
            "rotate",
            "--vault-dir",
            &high_dir_s,
            "--passphrase-env",
            "HIGH_PW",
            "--new-passphrase-env",
            "HIGH_PW_2",
            "--kdf-fast",
            "--allow-kdf-downgrade",
            "--json",
        ],
        b"",
        &[("HIGH_PW", "pass_high"), ("HIGH_PW_2", "pass_high_2")],
    );
    assert_code(&downgrade_ok, 0, "vault rotate explicit KDF downgrade");
    let downgrade_ok_out = stdout_text(&downgrade_ok);
    let downgrade_ok_err = stderr_text(&downgrade_ok);
    assert_no_host_home_leak(&downgrade_ok_out);
    assert_no_host_home_leak(&downgrade_ok_err);
    assert_no_tmp_or_bak(&high_dir);

    let high_list = run_diffspan_with_stdin_and_env(
        host_cwd,
        &[
            "vault",
            "list",
            "--vault-dir",
            &high_dir_s,
            "--passphrase-env",
            "HIGH_PW_2",
            "--json",
        ],
        b"",
        &[("HIGH_PW_2", "pass_high_2")],
    );
    assert_code(&high_list, 0, "vault list after explicit KDF downgrade");
    let high_list_out = stdout_text(&high_list);
    assert!(
        high_list_out.contains("KDF_TEST"),
        "list after downgrade missing KDF_TEST: {high_list_out}"
    );
    assert_no_host_home_leak(&high_list_out);
    assert_no_host_home_leak(&stderr_text(&high_list));

    // K-47: the actual KDF_TEST secret value must never appear in any CLI
    // output (stdout or stderr), not just the key name.
    let kdf_secret_outputs = [
        ("kdf_set stdout", stdout_text(&kdf_set)),
        ("kdf_set stderr", stderr_text(&kdf_set)),
        ("downgrade stdout", stdout_text(&downgrade)),
        ("downgrade stderr", stderr_text(&downgrade)),
        ("downgrade_ok stdout", stdout_text(&downgrade_ok)),
        ("downgrade_ok stderr", stderr_text(&downgrade_ok)),
        ("high_list stdout", stdout_text(&high_list)),
        ("high_list stderr", stderr_text(&high_list)),
    ];
    for (label, output_text) in kdf_secret_outputs {
        assert!(
            !output_text.contains(&kdf_secret),
            "output from {label} leaked the KDF_TEST secret value (bytes={})",
            output_text.len()
        );
    }

    // ------------------------------------------------------------------
    // K-36: multi-line stdin secrets/passphrases are rejected with exit 2.
    // ------------------------------------------------------------------
    let multi_init_dir = tmp.path().join("multiline_init_vault");
    let multi_init_dir_s = multi_init_dir.to_string_lossy().into_owned();
    let multi_init = run_diffspan_with_stdin_and_env(
        host_cwd,
        &[
            "vault",
            "init",
            "--vault-dir",
            &multi_init_dir_s,
            "--passphrase-stdin",
            "--kdf-fast",
        ],
        b"line_one_pass\nline_two_extra\n",
        &[],
    );
    assert_code(
        &multi_init,
        2,
        "vault init with multi-line stdin passphrase",
    );
    assert!(
        !multi_init_dir.join("vault.dskv").exists(),
        "multi-line init rejection must not create vault.dskv"
    );
    assert_no_host_home_leak(&stderr_text(&multi_init));
    assert_no_host_home_leak(&stdout_text(&multi_init));

    let multi_vault_dir = tmp.path().join("multiline_value_vault");
    let multi_vault_dir_s = multi_vault_dir.to_string_lossy().into_owned();
    let multi_init_ok = run_diffspan_with_stdin_and_env(
        host_cwd,
        &[
            "vault",
            "init",
            "--vault-dir",
            &multi_vault_dir_s,
            "--passphrase-stdin",
            "--kdf-fast",
            "--json",
        ],
        b"multiline_vault_pass\n",
        &[],
    );
    assert_code(&multi_init_ok, 0, "vault init for multiline value test");
    let multi_file = multi_vault_dir.join("vault.dskv");
    let multi_before = fs::read(&multi_file).expect("read multiline vault.dskv");
    let multi_set = run_diffspan_with_stdin_and_env(
        host_cwd,
        &[
            "vault",
            "set",
            "--vault-dir",
            &multi_vault_dir_s,
            "--passphrase-env",
            "MULTI_PW",
            "--value-stdin",
            "MULTILINE_K",
        ],
        b"first_line\nsecond_line_pem_body\n",
        &[("MULTI_PW", "multiline_vault_pass")],
    );
    assert_code(&multi_set, 2, "vault set with multi-line stdin value");
    assert_eq!(
        fs::read(&multi_file).expect("read multiline vault.dskv after rejected set"),
        multi_before,
        "multi-line value stdin must not modify vault.dskv"
    );
    assert_no_host_home_leak(&stderr_text(&multi_set));
    assert_no_host_home_leak(&stdout_text(&multi_set));
    assert_no_tmp_or_bak(&multi_vault_dir);

    // ------------------------------------------------------------------
    // K-36: `run --passphrase-stdin` must not swallow the child's stdin.
    // ------------------------------------------------------------------
    let run_dir = tmp.path().join("run_stdin_vault");
    let run_dir_s = run_dir.to_string_lossy().into_owned();
    let run_pass = "run_stdin_pass";
    let run_token = format!("{}_{}_{}", "run", "p73r", "tok_4d2a");
    let run_init = run_diffspan_with_stdin_and_env(
        host_cwd,
        &[
            "vault",
            "init",
            "--vault-dir",
            &run_dir_s,
            "--passphrase-stdin",
            "--kdf-fast",
            "--json",
        ],
        b"run_stdin_pass\n",
        &[],
    );
    assert_code(&run_init, 0, "vault init for run stdin passthrough");

    let run_set_stdin = format!("{run_token}\n");
    let run_set = run_diffspan_with_stdin_and_env(
        host_cwd,
        &[
            "vault",
            "set",
            "--vault-dir",
            &run_dir_s,
            "--passphrase-env",
            "RUN_STDIN_PW",
            "--value-stdin",
            "--json",
            "RUN_TOK",
        ],
        run_set_stdin.as_bytes(),
        &[("RUN_STDIN_PW", run_pass)],
    );
    assert_code(&run_set, 0, "vault set RUN_TOK for run stdin test");

    let env_ds = tmp.path().join("run_stdin.env.ds");
    fs::write(&env_ds, b"RUN_TOK=vault://RUN_TOK\n").expect("write run_stdin.env.ds");
    let env_ds_s = env_ds.to_string_lossy().into_owned();

    #[cfg(windows)]
    let (child_program, child_args): (&str, &[&str]) = (
        "powershell",
        &[
            "-NoProfile",
            "-Command",
            "Write-Host ('CHILD_GOT:' + [Console]::In.ReadToEnd().Trim())",
        ],
    );
    #[cfg(not(windows))]
    let (child_program, child_args): (&str, &[&str]) = ("sh", &["-c", "printf 'CHILD_GOT:'; cat"]);

    let mut run_args: Vec<&str> = vec![
        "run",
        "--vault-dir",
        &run_dir_s,
        "--env-ds",
        &env_ds_s,
        "--passphrase-stdin",
        "--",
        child_program,
    ];
    run_args.extend_from_slice(child_args);
    let run_passthrough = run_diffspan_with_stdin_and_env(
        host_cwd,
        &run_args,
        b"run_stdin_pass\nCHILD_LINE_1\nCHILD_LINE_2\n",
        &[],
    );
    assert_code(&run_passthrough, 0, "diffspan run stdin passthrough");
    let run_passthrough_out = stdout_text(&run_passthrough);
    let run_passthrough_err = stderr_text(&run_passthrough);
    assert!(
        run_passthrough_out.contains("CHILD_LINE_1"),
        "child did not receive first passthrough line: {run_passthrough_out}"
    );
    assert!(
        run_passthrough_out.contains("CHILD_LINE_2"),
        "child did not receive second passthrough line: {run_passthrough_out}"
    );
    assert!(
        !run_passthrough_out.contains(run_pass),
        "run passthrough stdout leaked passphrase: {run_passthrough_out}"
    );
    assert!(
        !run_passthrough_err.contains(run_pass),
        "run passthrough stderr leaked passphrase: {run_passthrough_err}"
    );
    assert!(
        !run_passthrough_out.contains(&run_token),
        "run passthrough stdout leaked secret: {run_passthrough_out}"
    );
    assert_no_host_home_leak(&run_passthrough_out);
    assert_no_host_home_leak(&run_passthrough_err);

    // ------------------------------------------------------------------
    // K-35: help text must not falsely promise secrets are "(never echoed)".
    // ------------------------------------------------------------------
    for args in &[
        &["vault", "--help"][..],
        &["vault", "open", "--help"][..],
        &["run", "--help"][..],
    ] {
        let help = run_diffspan_with_stdin_and_env(host_cwd, args, b"", &[]);
        assert_code(&help, 0, "diffspan help text");
        let help_out = stdout_text(&help);
        assert!(
            !help_out.contains("never echoed"),
            "help text falsely promises never echoed for {args:?}: {help_out}"
        );
    }
}
