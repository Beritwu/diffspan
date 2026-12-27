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
    diffspan()
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("spawn diffspan")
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
    let start = Instant::now();
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() < timeout => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(None) => {
                timed_out = true;
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
            Err(error) => panic!("{context}: wait failed: {error}"),
        }
    }
    let output = child.wait_with_output().expect("collect child output");
    if timed_out {
        panic!(
            "{context}: process did not exit within {timeout:?}; stdout={} stderr={}",
            stdout_text(&output),
            stderr_text(&output)
        );
    }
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
