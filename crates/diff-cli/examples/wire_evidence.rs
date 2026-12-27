//! V10 evidence generator for G2.1 T10: cross-entry wire equality.
//!
//! Runs the real compiled `diff-cli` binary as a child process (compare,
//! batch and jsonl modes) and calls the direct `diff-sdk` API for the same
//! requests. Emits ONE JSONL evidence document to stdout: a header line of
//! kind `header`, one line per case of kind `case`, and a final summary line
//! of kind `summary`. Diagnostics go to stderr only. Exits with status 1
//! after printing the complete document if any assertion failed.
//!
//! Protocol messages carry no random run id or timing fields, and fixture
//! roots are deterministic workspace paths (`target/evidence_r3/tmp-fixtures`)
//! with pinned file mtimes, so JSON values are compared and emitted as-is:
//! no protocol field is excluded or rewritten (`nondeterministic_fields_excluded`
//! and `normalization_policy` in the header document this).
//!
//! Binary resolution: when `DIFF_ENGINE_CLI_BIN` is set it is used directly
//! (and its capabilities must match the example's feature set); otherwise the
//! example invokes `cargo build --locked --offline -p diff-cli` (adding
//! `--no-default-features` when this example was compiled without the
//! `directory` feature) before resolving `target/debug/diff-cli[.exe]`, so the
//! CLI binary always matches the example's compile feature set. A feature
//! mismatch fails before any case runs with a clear build-required diagnostic.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, UNIX_EPOCH};

use serde_json::{json, Map, Value};

const MTIME_SECONDS: u64 = 1_700_000_000;
const REVIEW_LHS: &str = "id,score\n1,10.00\n2,20.00\n";
const WITHIN_RHS: &str = "id,score\n2,20.00\n1,10.04\n";
const BOUNDARY_RHS: &str = "id,score\n2,20.00\n1,10.05\n";
const OUTSIDE_RHS: &str = "id,score\n2,20.00\n1,10.06\n";

// ---------------------------------------------------------------------------
// Process and CLI location helpers
// ---------------------------------------------------------------------------

struct CliRun {
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
}

#[derive(Debug)]
struct CliBinary {
    path: PathBuf,
    sha256: String,
    build_command: String,
    build_performed: bool,
    directory_feature: bool,
}

fn expected_build_command() -> String {
    if cfg!(feature = "directory") {
        "cargo build --locked --offline -p diff-cli".to_string()
    } else {
        "cargo build --locked --offline -p diff-cli --no-default-features".to_string()
    }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn workspace_manifest_path() -> PathBuf {
    workspace_root().join("Cargo.toml")
}

/// Pure check of the binary's advertised `features.directory_inputs` against
/// the feature set this example was compiled with. Returns the exact mismatch
/// reason (without the binary path / rebuild hint) when they differ.
fn check_advertised_features(advertised: Option<bool>, expected: bool) -> Result<(), String> {
    if advertised == Some(expected) {
        Ok(())
    } else {
        Err(format!(
            "advertises features.directory_inputs={advertised:?} but this example was compiled with directory={expected}"
        ))
    }
}

/// Full stale-binary diagnostic emitted when the override binary (or freshly
/// built binary) advertises a different feature set than this example.
fn feature_mismatch_diagnostic(
    path: &Path,
    advertised: Option<bool>,
    expected: bool,
    build_command: &str,
) -> String {
    format!(
        "CLI binary {} advertises features.directory_inputs={:?} but this example was compiled with directory={}; rebuild the CLI with `{build_command}` or set DIFF_ENGINE_CLI_BIN to a matching binary",
        path.display(),
        advertised,
        expected
    )
}

fn probe_cli_features(path: &Path) -> Result<Option<bool>, String> {
    let probe = exec_cli(path, &["capabilities"], b"");
    if probe.exit_code != Some(0) {
        return Err(format!(
            "CLI capabilities probe failed for {} (exit {:?}): {}",
            path.display(),
            probe.exit_code,
            probe.stderr.trim()
        ));
    }
    let (caps, parsed) = parse_single_json(&probe.stdout);
    if !parsed {
        return Err(format!(
            "CLI capabilities probe did not return one JSON object for {}",
            path.display()
        ));
    }
    Ok(caps["features"]["directory_inputs"].as_bool())
}

fn build_cli_binary(directory_feature: bool, build_command: &str) -> Result<PathBuf, String> {
    let manifest = workspace_manifest_path();
    let mut command = Command::new("cargo");
    command
        .arg("build")
        .arg("--locked")
        .arg("--offline")
        .arg("--manifest-path")
        .arg(&manifest)
        .arg("-p")
        .arg("diff-cli");
    if !directory_feature {
        command.arg("--no-default-features");
    }
    match command.output() {
        Ok(output) if output.status.success() => {}
        Ok(output) => {
            return Err(format!(
                "`{build_command}` failed (status {:?}); rebuild the CLI with that command first. stdout={} stderr={}",
                output.status.code(),
                String::from_utf8_lossy(&output.stdout).trim(),
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        Err(err) => {
            return Err(format!(
                "failed to run `{build_command}`: {err}; build the CLI first or set DIFF_ENGINE_CLI_BIN"
            ));
        }
    }
    let exe = std::env::current_exe().map_err(|err| format!("current_exe failed: {err}"))?;
    let exe_dir = exe
        .parent()
        .ok_or_else(|| "current_exe has no parent directory".to_string())?;
    let name = if cfg!(windows) {
        "diff-cli.exe"
    } else {
        "diff-cli"
    };
    let candidate = exe_dir
        .parent()
        .map(|profile_dir| profile_dir.join(name))
        .unwrap_or_else(|| exe_dir.join(name));
    if candidate.exists() {
        Ok(candidate)
    } else {
        let sibling = exe_dir.join(name);
        if sibling.exists() {
            Ok(sibling)
        } else {
            Err(format!(
                "diff-cli binary not found at {} after `{build_command}`; set DIFF_ENGINE_CLI_BIN to a freshly built matching binary",
                candidate.display()
            ))
        }
    }
}

/// Resolve the CLI binary from an explicit override (or via the build
/// closure), hash it, and verify its advertised feature set via the probe
/// closure. Kept free of environment access so both the missing-override and
/// feature-mismatch diagnostics can be unit-tested deterministically.
fn resolve_cli_binary_with<B, P>(
    override_path: Option<String>,
    directory_feature: bool,
    build_command: &str,
    build_and_locate: B,
    probe_advertised: P,
) -> Result<CliBinary, String>
where
    B: FnOnce() -> Result<PathBuf, String>,
    P: FnOnce(&Path) -> Result<Option<bool>, String>,
{
    let override_path = override_path
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let mut build_performed = false;
    let path = if let Some(value) = override_path {
        let path = PathBuf::from(value);
        if !path.exists() {
            return Err(format!(
                "DIFF_ENGINE_CLI_BIN points to a missing file: {}",
                path.display()
            ));
        }
        path
    } else {
        let path = build_and_locate()?;
        build_performed = true;
        path
    };

    let bytes = std::fs::read(&path)
        .map_err(|err| format!("cannot read CLI binary {}: {err}", path.display()))?;
    let sha256 = sha256_hex(&bytes);

    let advertised = probe_advertised(&path)?;
    if check_advertised_features(advertised, directory_feature).is_err() {
        return Err(feature_mismatch_diagnostic(
            &path,
            advertised,
            directory_feature,
            build_command,
        ));
    }
    Ok(CliBinary {
        path,
        sha256,
        build_command: build_command.to_string(),
        build_performed,
        directory_feature,
    })
}

/// Ensure the CLI binary matches the example's compile feature set. When
/// `DIFF_ENGINE_CLI_BIN` is absent, build the CLI with the matching feature
/// flags before resolving the default path; in all cases verify the binary's
/// advertised `features.directory_inputs` equals the example's `directory`
/// feature before any case runs.
fn resolve_cli_binary() -> Result<CliBinary, String> {
    let directory_feature = cfg!(feature = "directory");
    let build_command = expected_build_command();
    let override_path = std::env::var("DIFF_ENGINE_CLI_BIN").ok();
    resolve_cli_binary_with(
        override_path,
        directory_feature,
        &build_command,
        || build_cli_binary(directory_feature, &build_command),
        probe_cli_features,
    )
}

fn exec_cli(cli: &Path, args: &[&str], stdin: &[u8]) -> CliRun {
    let mut child = match Command::new(cli)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(err) => {
            eprintln!("failed to spawn {}: {err}", cli.display());
            return CliRun {
                exit_code: None,
                stdout: String::new(),
                stderr: err.to_string(),
            };
        }
    };
    let mut handle = match child.stdin.take() {
        Some(handle) => handle,
        None => {
            return CliRun {
                exit_code: None,
                stdout: String::new(),
                stderr: "stdin pipe unavailable".to_string(),
            }
        }
    };
    let input = stdin.to_vec();
    let writer = std::thread::spawn(move || {
        use std::io::Write as _;
        let _ = handle.write_all(&input);
    });
    match child.wait_with_output() {
        Ok(output) => {
            let _ = writer.join();
            CliRun {
                exit_code: output.status.code(),
                stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            }
        }
        Err(err) => {
            eprintln!("failed to wait for {}: {err}", cli.display());
            CliRun {
                exit_code: None,
                stdout: String::new(),
                stderr: err.to_string(),
            }
        }
    }
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_hex(data: &[u8]) -> String {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut message = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in message.as_chunks::<64>().0 {
        let mut schedule = [0u32; 64];
        for (slot, &word) in schedule[..16].iter_mut().zip(chunk.as_chunks::<4>().0) {
            *slot = u32::from_be_bytes(word);
        }
        for index in 16..64 {
            let s0 = schedule[index - 15].rotate_right(7)
                ^ schedule[index - 15].rotate_right(18)
                ^ (schedule[index - 15] >> 3);
            let s1 = schedule[index - 2].rotate_right(17)
                ^ schedule[index - 2].rotate_right(19)
                ^ (schedule[index - 2] >> 10);
            schedule[index] = schedule[index - 16]
                .wrapping_add(s0)
                .wrapping_add(schedule[index - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for (&k_word, &sched_word) in SHA256_K.iter().zip(schedule.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k_word)
                .wrapping_add(sched_word);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }
    let mut hex = String::with_capacity(64);
    for word in state {
        let _ = write!(hex, "{word:08x}");
    }
    hex
}

fn parse_single_json(stdout: &str) -> (Value, bool) {
    let trimmed = stdout.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return (Value::Null, false);
    }
    match serde_json::from_str::<Value>(trimmed) {
        Ok(value) => (value, true),
        Err(_) => (Value::Null, false),
    }
}

struct JsonlOutput {
    raw_lines: Vec<String>,
    events: Vec<Value>,
    line_errors: usize,
}

fn parse_jsonl_stdout(stdout: &str) -> JsonlOutput {
    let mut raw_lines = Vec::new();
    let mut events = Vec::new();
    let mut line_errors = 0usize;
    for line in stdout.lines() {
        raw_lines.push(line.to_string());
        if line.trim().is_empty() || !line.trim_start().starts_with('{') {
            line_errors += 1;
            continue;
        }
        match serde_json::from_str::<Value>(line) {
            Ok(value) => events.push(value),
            Err(_) => line_errors += 1,
        }
    }
    JsonlOutput {
        raw_lines,
        events,
        line_errors,
    }
}

fn at<'a>(value: &'a Value, pointer: &str) -> &'a Value {
    value.pointer(pointer).unwrap_or(&Value::Null)
}

macro_rules! to_json {
    ($value:expr) => {
        serde_json::to_value($value).unwrap_or(Value::Null)
    };
}

// ---------------------------------------------------------------------------
// JSON comparison (field-level mismatches)
// ---------------------------------------------------------------------------

fn collect_mismatches(left: &Value, right: &Value, path: &str, out: &mut Vec<Value>) {
    if out.len() >= 64 {
        return;
    }
    match (left, right) {
        (Value::Object(a), Value::Object(b)) => {
            let mut keys: Vec<&String> = a.keys().chain(b.keys()).collect();
            keys.sort();
            keys.dedup();
            for key in keys {
                let child_path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                match (a.get(key), b.get(key)) {
                    (Some(x), Some(y)) => collect_mismatches(x, y, &child_path, out),
                    (Some(x), None) => {
                        out.push(json!({"path": child_path, "left": x, "right": null}))
                    }
                    (None, Some(y)) => {
                        out.push(json!({"path": child_path, "left": null, "right": y}))
                    }
                    (None, None) => {}
                }
            }
        }
        (Value::Array(a), Value::Array(b)) => {
            let len = a.len().max(b.len());
            for index in 0..len {
                let child_path = format!("{path}[{index}]");
                match (a.get(index), b.get(index)) {
                    (Some(x), Some(y)) => collect_mismatches(x, y, &child_path, out),
                    (Some(x), None) => {
                        out.push(json!({"path": child_path, "left": x, "right": null}))
                    }
                    (None, Some(y)) => {
                        out.push(json!({"path": child_path, "left": null, "right": y}))
                    }
                    (None, None) => {}
                }
            }
        }
        _ => {
            if left != right {
                out.push(json!({"path": path, "left": left, "right": right}));
            }
        }
    }
}

fn compare_values(left: &Value, right: &Value) -> Value {
    let mut mismatches = Vec::new();
    collect_mismatches(left, right, "", &mut mismatches);
    json!({
        "equal": mismatches.is_empty(),
        "mismatch_count": mismatches.len(),
        "mismatches": mismatches,
    })
}

// ---------------------------------------------------------------------------
// Assertion bookkeeping
// ---------------------------------------------------------------------------

struct Checks {
    items: Vec<Value>,
    failures: Vec<String>,
}

impl Checks {
    fn new() -> Self {
        Self {
            items: Vec::new(),
            failures: Vec::new(),
        }
    }

    fn record(&mut self, name: &str, ok: bool, detail: impl Into<String>) {
        let detail = detail.into();
        if !ok {
            self.failures.push(if detail.is_empty() {
                name.to_string()
            } else {
                format!("{name}: {detail}")
            });
        }
        self.items.push(json!({
            "name": name,
            "passed": ok,
            "detail": detail,
        }));
    }

    fn check(&mut self, name: &str, ok: bool) {
        self.record(name, ok, "");
    }

    fn eq_str(&mut self, name: &str, actual: &Value, expected: &str) {
        let ok = actual.as_str() == Some(expected);
        let detail = if ok {
            String::new()
        } else {
            format!("expected {expected:?}, got {actual}")
        };
        self.record(name, ok, detail);
    }

    fn eq_i64(&mut self, name: &str, actual: &Value, expected: i64) {
        let ok = actual.as_i64() == Some(expected);
        let detail = if ok {
            String::new()
        } else {
            format!("expected {expected}, got {actual}")
        };
        self.record(name, ok, detail);
    }

    fn eq_value(&mut self, name: &str, actual: &Value, expected: &Value) {
        let ok = actual == expected;
        let detail = if ok {
            String::new()
        } else {
            let comparison = compare_values(actual, expected);
            format!("mismatches: {}", comparison["mismatches"])
        };
        self.record(name, ok, detail);
    }

    fn eq_bool(&mut self, name: &str, actual: &Value, expected: bool) {
        let ok = actual.as_bool() == Some(expected);
        let detail = if ok {
            String::new()
        } else {
            format!("expected {expected}, got {actual}")
        };
        self.record(name, ok, detail);
    }

    fn eq_exit(&mut self, name: &str, actual: Option<i32>, expected: i32) {
        let ok = actual == Some(expected);
        let detail = if ok {
            String::new()
        } else {
            format!("expected exit {expected}, got {actual:?}")
        };
        self.record(name, ok, detail);
    }
}

struct Reporter {
    cases: usize,
    case_names: Vec<String>,
    assertions_total: usize,
    assertions_passed: usize,
    assertions_failed: usize,
    failures: Vec<String>,
}

impl Reporter {
    fn new() -> Self {
        Self {
            cases: 0,
            case_names: Vec::new(),
            assertions_total: 0,
            assertions_passed: 0,
            assertions_failed: 0,
            failures: Vec::new(),
        }
    }

    fn finish_case(&mut self, case_name: &str, mut record: Value, mut checks: Checks) {
        if let Err(detail) = protocol_record_consistency(&record) {
            checks.items.push(json!({
                "name": "emitted_protocol_record_consistency",
                "passed": false,
                "detail": detail,
            }));
            checks
                .failures
                .push(format!("emitted_protocol_record_consistency: {detail}"));
        } else {
            checks.items.push(json!({
                "name": "emitted_protocol_record_consistency",
                "passed": true,
                "detail": "",
            }));
        }
        let total = checks.items.len();
        let failed = checks.failures.len();
        self.cases += 1;
        self.case_names.push(case_name.to_string());
        self.assertions_total += total;
        self.assertions_failed += failed;
        self.assertions_passed += total - failed;
        for failure in &checks.failures {
            self.failures.push(format!("{case_name}: {failure}"));
        }
        record["assertions"] = Value::Array(checks.items);
        println!(
            "{}",
            serde_json::to_string(&record).unwrap_or_else(|_| "{}".to_string())
        );
    }

    fn record_synthetic_failure(&mut self, detail: String) {
        self.assertions_total += 1;
        self.assertions_failed += 1;
        self.failures.push(detail);
    }
}

fn check_mtime_field_types(value: &Value, path: &str) -> Result<(), String> {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                let child_path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                if key == "mtime_unix_seconds" || key == "mtime_nanos" {
                    if !(child.is_number() || child.is_null()) {
                        return Err(format!(
                            "{child_path} must be a number or null, got {child}"
                        ));
                    }
                } else {
                    check_mtime_field_types(child, &child_path)?;
                }
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                check_mtime_field_types(item, &format!("{path}[{index}]"))?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Verify that emitted protocol records are preserved as produced:
/// `mtime_unix_seconds`/`mtime_nanos` stay numeric (or null), and every
/// `raw_jsonl[i]` line parses to exactly `cli_jsonl_raw_stdout[i]`.
fn protocol_record_consistency(record: &Value) -> Result<(), String> {
    check_mtime_field_types(record, "")?;
    if let (Some(raw), Some(events)) = (record.get("raw_jsonl"), record.get("cli_jsonl_raw_stdout"))
    {
        let raw_lines = raw
            .as_array()
            .ok_or_else(|| "raw_jsonl must be an array".to_string())?;
        let parsed_events = events
            .as_array()
            .ok_or_else(|| "cli_jsonl_raw_stdout must be an array".to_string())?;
        if raw_lines.len() != parsed_events.len() {
            return Err(format!(
                "raw_jsonl has {} lines but cli_jsonl_raw_stdout has {} events",
                raw_lines.len(),
                parsed_events.len()
            ));
        }
        for (index, (raw_line, parsed)) in raw_lines.iter().zip(parsed_events).enumerate() {
            let text = raw_line
                .as_str()
                .ok_or_else(|| format!("raw_jsonl[{index}] must be a string"))?;
            let value: Value = serde_json::from_str(text)
                .map_err(|err| format!("raw_jsonl[{index}] does not parse as JSON: {err}"))?;
            if &value != parsed {
                return Err(format!(
                    "raw_jsonl[{index}] does not equal cli_jsonl_raw_stdout[{index}]"
                ));
            }
        }
    }
    Ok(())
}

/// Record lifecycle assertions for one started/item/finished event group.
/// Returns a small summary object describing the observed group.
fn check_event_group(
    events: &[Value],
    expected_framing_ok: bool,
    expected_request_id: Option<&str>,
    checks: &mut Checks,
    prefix: &str,
) -> bool {
    if events.len() != 3 {
        checks.record(
            &format!("{prefix}event_count_is_3"),
            false,
            format!("got {} events", events.len()),
        );
        return false;
    }
    let started = &events[0];
    let item = &events[1];
    let finished = &events[2];
    let order_ok =
        started["event"] == "started" && item["event"] == "item" && finished["event"] == "finished";
    checks.record(
        &format!("{prefix}event_order_started_item_finished"),
        order_ok,
        format!(
            "{}/{}/{}",
            started["event"], item["event"], finished["event"]
        ),
    );
    let schema_ok = events
        .iter()
        .all(|event| event["schema_version"] == "diff-engine/1");
    checks.record(
        &format!("{prefix}events_schema_version_diff_engine_1"),
        schema_ok,
        "",
    );
    let response = item.get("response").cloned().unwrap_or(Value::Null);
    let item_index_ok = item["item_index"].as_u64() == Some(0);
    checks.record(
        &format!("{prefix}item_index_is_0"),
        item_index_ok,
        format!("got {}", item["item_index"]),
    );
    let item_count_ok = finished["item_count"].as_u64() == Some(1);
    checks.record(
        &format!("{prefix}finished_item_count_is_1"),
        item_count_ok,
        format!("got {}", finished["item_count"]),
    );
    let status_ok = finished["status"] == response["status"] && finished["status"].is_string();
    checks.record(
        &format!("{prefix}finished_status_matches_item_response"),
        status_ok,
        format!(
            "finished={}, response={}",
            finished["status"], response["status"]
        ),
    );
    let expects_error = response["status"] == "failed" || response["outcome"]["kind"] == "error";
    let expected_error_count = if expects_error { 1 } else { 0 };
    let error_count_ok = finished["error_count"].as_i64() == Some(expected_error_count);
    checks.record(
        &format!("{prefix}finished_error_count_matches_status"),
        error_count_ok,
        format!(
            "expected {}, got {}",
            expected_error_count, finished["error_count"]
        ),
    );
    let ids_consistent = started["request_id"] == response["request_id"]
        && item["request_id"] == response["request_id"]
        && finished["request_id"] == response["request_id"];
    checks.record(
        &format!("{prefix}request_ids_consistent_across_events"),
        ids_consistent,
        "",
    );
    if let Some(expected_id) = expected_request_id {
        let id_ok = started["request_id"].as_str() == Some(expected_id)
            && response["request_id"].as_str() == Some(expected_id);
        checks.record(
            &format!("{prefix}request_id_equals_expected"),
            id_ok,
            format!(
                "expected {expected_id:?}, started={}, response={}",
                started["request_id"], response["request_id"]
            ),
        );
    }
    let framing_ok = finished["framing_ok"].as_bool() == Some(expected_framing_ok);
    checks.record(
        &format!("{prefix}framing_ok_is_{expected_framing_ok}"),
        framing_ok,
        format!("got {}", finished["framing_ok"]),
    );
    order_ok && schema_ok && status_ok
}

// ---------------------------------------------------------------------------
// Deterministic fixture directories
// ---------------------------------------------------------------------------

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    /// Create a fixture directory at a deterministic workspace path
    /// (`target/evidence_r3/tmp-fixtures/<label>`), cleaning any leftover from
    /// a previous run first. Deterministic paths keep emitted protocol
    /// objects byte-identical across repeated runs without post-processing.
    fn new(label: &str) -> Self {
        let path = workspace_root()
            .join("target")
            .join("evidence_r3")
            .join("tmp-fixtures")
            .join(label);
        if path.exists() {
            std::fs::remove_dir_all(&path).expect("clean deterministic fixture dir");
        }
        std::fs::create_dir_all(&path).expect("create deterministic fixture dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn write(&self, rel: &str, data: &[u8]) {
        let target = self.path.join(rel);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).expect("create temp subdir");
        }
        std::fs::write(&target, data).expect("write temp file");
        if let Ok(file) = std::fs::OpenOptions::new().write(true).open(&target) {
            let _ = file.set_modified(UNIX_EPOCH + Duration::from_secs(MTIME_SECONDS));
        }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

// ---------------------------------------------------------------------------
// Wire request fixtures
// ---------------------------------------------------------------------------

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn base_request(id: &str, scope: &str, mode: &str) -> Value {
    json!({
        "schema_version": "diff-engine/1",
        "request_id": id,
        "scope": scope,
        "left": {"locator": "left/demo.txt"},
        "right": {"locator": "right/demo.txt"},
        "mode": mode,
        "profile": {"id": "text/default", "rule_revision": "1"},
        "rules": {"text": {"ignore_case": false, "ignore_line_endings": true}},
        "options": {"include_changes": true},
        "limits": {
            "read_bytes": 67_108_864u64,
            "decode_item_bytes": 4_194_304u64,
            "return_bytes": 4_194_304u64,
            "max_changes": 10_000u64,
            "time_ms": 60_000u64
        },
        "fallbacks": {"allow_byte_fallback_on_decode_error": true}
    })
}

fn inline_input(left: (&str, &str), right: (&str, &str)) -> Value {
    json!({
        "kind": "inline",
        "left": {"encoding": left.0, "data": left.1},
        "right": {"encoding": right.0, "data": right.1}
    })
}

fn text_request(id: &str, left: &str, right: &str) -> Value {
    json!({
        "format": "text",
        "request": base_request(id, "demo.txt", "semantic"),
        "input": inline_input(("utf8", left), ("utf8", right))
    })
}

fn csv_request(id: &str, encoding: &str, lhs: &str, rhs: &str) -> Value {
    let (lhs_data, rhs_data) = if encoding == "hex" {
        (hex_encode(lhs.as_bytes()), hex_encode(rhs.as_bytes()))
    } else {
        (lhs.to_string(), rhs.to_string())
    };
    let request = json!({
        "schema_version": "diff-engine/1",
        "request_id": id,
        "scope": format!("{id}.csv"),
        "left": {"locator": "left.csv"},
        "right": {"locator": "right.csv"},
        "mode": "semantic",
        "profile": {"id": "csv-score", "rule_revision": "1"},
        "rules": {
            "text": {"ignore_case": false, "ignore_line_endings": true},
            "csv": {
                "key": "id",
                "key_type": "text",
                "order": "unordered",
                "column": "score",
                "type": "decimal",
                "absolute_tolerance": "0.05",
                "duplicate_keys": "ambiguous"
            }
        },
        "options": {"include_changes": true},
        "limits": {
            "read_bytes": 67_108_864u64,
            "decode_item_bytes": 4_194_304u64,
            "return_bytes": 4_194_304u64,
            "max_changes": 10_000u64,
            "time_ms": 60_000u64
        },
        "fallbacks": {"allow_byte_fallback_on_decode_error": true}
    });
    json!({
        "format": "csv",
        "request": request,
        "input": inline_input((encoding, &lhs_data), (encoding, &rhs_data))
    })
}

fn bytes_request(id: &str, left_hex: &str, right_hex: &str) -> Value {
    let mut request = base_request(id, "demo.bin", "exact");
    request["profile"] = json!({"id": "bytes/exact", "rule_revision": "1"});
    json!({
        "format": "bytes",
        "request": request,
        "input": inline_input(("hex", left_hex), ("hex", right_hex))
    })
}

fn unsupported_request(id: &str) -> Value {
    let mut request = base_request(id, "demo.yaml", "semantic");
    request["profile"] = json!({"id": "yaml/default", "rule_revision": "1"});
    json!({
        "format": "yaml",
        "request": request,
        "input": inline_input(("utf8", "a: 1\n"), ("utf8", "a: 2\n"))
    })
}

fn missing_file_request(id: &str, temp: &TempDir) -> Value {
    let left = temp.path().join("does-not-exist-left.txt");
    let right = temp.path().join("does-not-exist-right.txt");
    json!({
        "format": "text",
        "request": base_request(id, "missing.txt", "semantic"),
        "input": {
            "kind": "files",
            "left_path": left.to_string_lossy(),
            "right_path": right.to_string_lossy()
        }
    })
}

fn old_schema_request(id: &str) -> Value {
    let mut request = text_request(id, "alpha\n", "beta\n");
    request["request"]["schema_version"] = json!("draft-1");
    request
}

fn with_unknown_fields(mut request: Value) -> Value {
    request["future_top_field"] = json!({"anything": [1, 2, 3]});
    request["request"]["future_request_field"] = json!(true);
    request["request"]["rules"]["future_rule_field"] = json!("ignored");
    request["input"]["future_input_field"] = json!(42);
    request["input"]["left"]["future_byte_input_field"] = json!({"x": "y"});
    request
}

fn directory_request(id: &str, left_root: &Path, right_root: &Path, csv: bool) -> Value {
    let request = if csv {
        let full = csv_request(id, "utf8", "", "");
        full["request"].clone()
    } else {
        base_request(id, "dir", "semantic")
    };
    json!({
        "format": "local_directory",
        "request": request,
        "input": {
            "kind": "local_directory",
            "left_root": left_root.to_string_lossy(),
            "right_root": right_root.to_string_lossy()
        }
    })
}

// ---------------------------------------------------------------------------
// Direct SDK helpers
// ---------------------------------------------------------------------------

fn sdk_compare(request: &Value) -> Option<Value> {
    let parsed: diff_sdk::SdkRequest = serde_json::from_value(request.clone()).ok()?;
    Some(to_json!(diff_sdk::compare(&parsed)))
}

fn sdk_batch(requests: &[Value]) -> Option<Value> {
    let parsed: Vec<diff_sdk::SdkRequest> = requests
        .iter()
        .map(|request| serde_json::from_value(request.clone()).ok())
        .collect::<Option<Vec<_>>>()?;
    Some(to_json!(diff_sdk::batch(&parsed)))
}

fn reassemble_jsonl(jsonl: &str) -> Result<Vec<Value>, Value> {
    match diff_sdk::wire::reassemble_jsonl(jsonl) {
        Ok(responses) => Ok(responses
            .into_iter()
            .map(|response| to_json!(response))
            .collect()),
        Err(error) => Err(to_json!(error)),
    }
}

fn reassemble_status(result: &Result<Vec<Value>, Value>) -> Value {
    match result {
        Ok(responses) => json!({"ok": true, "response_count": responses.len()}),
        Err(error) => json!({"ok": false, "error": error}),
    }
}

// ---------------------------------------------------------------------------
// Generic single-request case: direct SDK vs CLI JSON vs CLI JSONL
// ---------------------------------------------------------------------------

struct SingleExpect {
    compare_exit: i32,
    jsonl_exit: i32,
    framing_ok: bool,
    reassemble_ok: bool,
}

fn single_request_case(
    cli: &Path,
    name: &str,
    request: &Value,
    expect: &SingleExpect,
    checks: &mut Checks,
) -> Value {
    let request_id = request["request"]["request_id"]
        .as_str()
        .map(|id| id.to_string());
    let sdk_value = sdk_compare(request).unwrap_or(Value::Null);
    checks.record(
        "direct_sdk_compare_available",
        !sdk_value.is_null(),
        "fixture must deserialize as SdkRequest",
    );

    let input_bytes = serde_json::to_vec(request).unwrap_or_default();
    let compare_run = exec_cli(cli, &["compare"], &input_bytes);
    checks.eq_exit(
        "cli_compare_exit_code",
        compare_run.exit_code,
        expect.compare_exit,
    );
    let (cli_json, cli_purity) = parse_single_json(&compare_run.stdout);
    checks.record(
        "cli_compare_stdout_is_single_json_object",
        cli_purity,
        if cli_purity {
            String::new()
        } else {
            format!("stdout={:?}", compare_run.stdout)
        },
    );
    checks.record(
        "cli_compare_stderr_empty",
        compare_run.stderr.trim().is_empty(),
        format!("stderr={:?}", compare_run.stderr),
    );

    // Single-item batch parity: same request through the batch JSON envelope.
    let batch_request = json!({
        "schema_version": "diff-engine/1",
        "requests": [request.clone()]
    });
    let batch_run = exec_cli(
        cli,
        &["batch"],
        &serde_json::to_vec(&batch_request).unwrap_or_default(),
    );
    checks.eq_exit("cli_batch_single_exit_code", batch_run.exit_code, 0);
    let (cli_batch_single, batch_purity) = parse_single_json(&batch_run.stdout);
    checks.record(
        "cli_batch_single_stdout_is_single_json_object",
        batch_purity,
        if batch_purity {
            String::new()
        } else {
            format!("stdout={:?}", batch_run.stdout)
        },
    );
    checks.record(
        "cli_batch_single_stderr_empty",
        batch_run.stderr.trim().is_empty(),
        format!("stderr={:?}", batch_run.stderr),
    );
    let sdk_batch_single = sdk_batch(std::slice::from_ref(request)).unwrap_or(Value::Null);
    let batch_single_response = cli_batch_single
        .get("responses")
        .and_then(|responses| responses.get(0))
        .cloned()
        .unwrap_or(Value::Null);
    let expected_succeeded = match sdk_value["status"].as_str() {
        Some("completed") | Some("partial") => 1,
        _ => 0,
    };
    checks.eq_i64(
        "cli_batch_single_total_is_1",
        at(&cli_batch_single, "/total"),
        1,
    );
    checks.eq_i64(
        "cli_batch_single_succeeded",
        at(&cli_batch_single, "/succeeded"),
        expected_succeeded,
    );
    checks.eq_i64(
        "cli_batch_single_failed",
        at(&cli_batch_single, "/failed"),
        1 - expected_succeeded,
    );
    let sdk_vs_batch = compare_values(&sdk_batch_single, &cli_batch_single);
    let batch_response_vs_sdk = compare_values(&batch_single_response, &sdk_value);
    checks.check(
        "sdk_batch_vs_cli_batch_single_equal",
        sdk_vs_batch["equal"] == Value::Bool(true),
    );
    checks.check(
        "cli_batch_single_response_vs_sdk_equal",
        batch_response_vs_sdk["equal"] == Value::Bool(true),
    );

    let line = serde_json::to_string(request).unwrap_or_default();
    let jsonl_input = format!("{line}\n");
    let jsonl_run = exec_cli(cli, &["jsonl"], jsonl_input.as_bytes());
    checks.eq_exit(
        "cli_jsonl_exit_code",
        jsonl_run.exit_code,
        expect.jsonl_exit,
    );
    let jsonl = parse_jsonl_stdout(&jsonl_run.stdout);
    checks.record(
        "cli_jsonl_every_line_parses_as_json",
        jsonl.line_errors == 0 && !jsonl.raw_lines.is_empty(),
        format!(
            "raw_lines={}, parsed_events={}, line_errors={}",
            jsonl.raw_lines.len(),
            jsonl.events.len(),
            jsonl.line_errors
        ),
    );
    checks.record(
        "cli_jsonl_stderr_empty",
        jsonl_run.stderr.trim().is_empty(),
        format!("stderr={:?}", jsonl_run.stderr),
    );
    let lifecycle_ok = check_event_group(
        &jsonl.events,
        expect.framing_ok,
        request_id.as_deref(),
        checks,
        "jsonl_",
    );
    let item_response = jsonl
        .events
        .get(1)
        .map(|item| item["response"].clone())
        .unwrap_or(Value::Null);

    let reassembled_result = reassemble_jsonl(&jsonl_run.stdout);
    let reassembled_ok = reassembled_result
        .as_ref()
        .map(|responses| responses.len() == 1)
        .unwrap_or(false);
    checks.record(
        "jsonl_reassemble_matches_expectation",
        reassembled_ok == expect.reassemble_ok,
        format!(
            "expected reassemble_ok={}, observed {}",
            expect.reassemble_ok,
            reassemble_status(&reassembled_result)
        ),
    );
    let reassembled_one = reassembled_result
        .as_ref()
        .ok()
        .and_then(|responses| responses.first().cloned())
        .unwrap_or(Value::Null);

    let sdk_vs_cli = compare_values(&sdk_value, &cli_json);
    let sdk_vs_jsonl = compare_values(&sdk_value, &item_response);
    let cli_vs_jsonl = compare_values(&cli_json, &item_response);
    let reassembled_vs_jsonl = compare_values(&reassembled_one, &item_response);
    let cli_vs_batch = compare_values(&cli_json, &batch_single_response);
    let batch_vs_jsonl = compare_values(&batch_single_response, &item_response);
    checks.check(
        "cli_json_vs_batch_single_response_equal",
        cli_vs_batch["equal"] == Value::Bool(true),
    );
    checks.check(
        "batch_single_response_vs_jsonl_item_response_equal",
        batch_vs_jsonl["equal"] == Value::Bool(true),
    );
    checks.check(
        "sdk_vs_cli_json_equal",
        sdk_vs_cli["equal"] == Value::Bool(true),
    );
    checks.check(
        "sdk_vs_cli_jsonl_item_response_equal",
        sdk_vs_jsonl["equal"] == Value::Bool(true),
    );
    checks.check(
        "cli_json_vs_cli_jsonl_item_response_equal",
        cli_vs_jsonl["equal"] == Value::Bool(true),
    );
    checks.check(
        "jsonl_reassembled_vs_item_response_equal",
        reassembled_vs_jsonl["equal"] == Value::Bool(true),
    );
    checks.check("jsonl_lifecycle_ok", lifecycle_ok);

    let all_equal = sdk_vs_cli["equal"] == Value::Bool(true)
        && sdk_vs_jsonl["equal"] == Value::Bool(true)
        && cli_vs_jsonl["equal"] == Value::Bool(true)
        && reassembled_vs_jsonl["equal"] == Value::Bool(true)
        && sdk_vs_batch["equal"] == Value::Bool(true)
        && batch_response_vs_sdk["equal"] == Value::Bool(true)
        && cli_vs_batch["equal"] == Value::Bool(true)
        && batch_vs_jsonl["equal"] == Value::Bool(true)
        && lifecycle_ok;

    let mut comparison = Map::new();
    comparison.insert("sdk_vs_cli_json".to_string(), sdk_vs_cli);
    comparison.insert("sdk_vs_cli_jsonl_item_response".to_string(), sdk_vs_jsonl);
    comparison.insert(
        "cli_json_vs_cli_jsonl_item_response".to_string(),
        cli_vs_jsonl,
    );
    comparison.insert(
        "jsonl_reassembled_vs_item_response".to_string(),
        reassembled_vs_jsonl,
    );
    comparison.insert("sdk_batch_vs_cli_batch_single".to_string(), sdk_vs_batch);
    comparison.insert(
        "cli_batch_single_response_vs_sdk".to_string(),
        batch_response_vs_sdk,
    );
    comparison.insert(
        "cli_json_vs_batch_single_response".to_string(),
        cli_vs_batch,
    );
    comparison.insert(
        "batch_single_response_vs_cli_jsonl_item_response".to_string(),
        batch_vs_jsonl,
    );

    json!({
        "kind": "case",
        "case": name,
        "request_ids": request_id,
        "sdk": sdk_value,
        "cli_json": cli_json,
        "cli_batch_single": cli_batch_single,
        "cli_jsonl_reassembled": if reassembled_one.is_null() { Value::Null } else { reassembled_one },
        "cli_jsonl_reassembly": reassemble_status(&reassembled_result),
        "cli_jsonl_raw_stdout": Value::Array(jsonl.events),
        "raw_jsonl": Value::Array(jsonl.raw_lines.iter().map(|line| Value::String(line.clone())).collect()),
        "exit_codes": {
            "cli_json": compare_run.exit_code,
            "cli_jsonl": jsonl_run.exit_code,
            "cli_batch_single": batch_run.exit_code
        },
        "comparison": Value::Object(comparison),
        "all_equal": all_equal,
    })
}

// ---------------------------------------------------------------------------
// Batch + JSONL batch-equivalent case
// ---------------------------------------------------------------------------

fn batch_case(
    cli: &Path,
    name: &str,
    batch_id: &str,
    requests: &[Value],
    require_jsonl_equal_to_batch: bool,
    checks: &mut Checks,
) -> Value {
    let request_ids: Vec<String> = requests
        .iter()
        .filter_map(|request| {
            request["request"]["request_id"]
                .as_str()
                .map(str::to_string)
        })
        .collect();
    let batch = json!({
        "schema_version": "diff-engine/1",
        "requests": requests
    });
    let batch_bytes = serde_json::to_vec(&batch).unwrap_or_default();
    let batch_run = exec_cli(cli, &["batch"], &batch_bytes);
    checks.eq_exit("cli_batch_exit_code", batch_run.exit_code, 0);
    checks.record(
        "cli_batch_stderr_empty",
        batch_run.stderr.trim().is_empty(),
        format!("stderr={:?}", batch_run.stderr),
    );
    let (cli_batch, batch_purity) = parse_single_json(&batch_run.stdout);
    checks.record(
        "cli_batch_stdout_is_single_json_object",
        batch_purity,
        if batch_purity {
            String::new()
        } else {
            format!("stdout={:?}", batch_run.stdout)
        },
    );

    let sdk_batch_value = sdk_batch(requests).unwrap_or(Value::Null);
    checks.record(
        "direct_sdk_batch_available",
        !sdk_batch_value.is_null(),
        "requests must deserialize as SdkRequest",
    );

    // The direct batch() API has no batch_id parameter; verify CLI echoing via
    // a separate invocation and require its responses to match the main run.
    let echo_batch = json!({
        "schema_version": "diff-engine/1",
        "batch_id": batch_id,
        "requests": requests
    });
    let echo_run = exec_cli(
        cli,
        &["batch"],
        &serde_json::to_vec(&echo_batch).unwrap_or_default(),
    );
    checks.eq_exit("cli_batch_with_id_exit_code", echo_run.exit_code, 0);
    let (echo_value, echo_purity) = parse_single_json(&echo_run.stdout);
    checks.record(
        "cli_batch_with_id_stdout_is_single_json_object",
        echo_purity,
        "",
    );
    checks.eq_str(
        "cli_batch_id_echoed",
        at(&echo_value, "/batch_id"),
        batch_id,
    );
    let echo_responses_match = echo_value.get("responses") == cli_batch.get("responses");
    checks.record(
        "cli_batch_id_echo_does_not_change_responses",
        echo_responses_match,
        "",
    );
    let sdk_vs_cli = compare_values(&sdk_batch_value, &cli_batch);
    checks.check(
        "sdk_batch_vs_cli_batch_equal",
        sdk_vs_cli["equal"] == Value::Bool(true),
    );

    // Run the same requests through JSONL and reassemble.
    let mut jsonl_input = String::new();
    for request in requests {
        jsonl_input.push_str(&serde_json::to_string(request).unwrap_or_default());
        jsonl_input.push('\n');
    }
    let jsonl_run = exec_cli(cli, &["jsonl"], jsonl_input.as_bytes());
    checks.eq_exit("cli_jsonl_exit_code", jsonl_run.exit_code, 0);
    checks.record(
        "cli_jsonl_stderr_empty",
        jsonl_run.stderr.trim().is_empty(),
        format!("stderr={:?}", jsonl_run.stderr),
    );
    let jsonl = parse_jsonl_stdout(&jsonl_run.stdout);
    checks.record(
        "cli_jsonl_every_line_parses_as_json",
        jsonl.line_errors == 0,
        format!(
            "raw_lines={}, parsed_events={}, line_errors={}",
            jsonl.raw_lines.len(),
            jsonl.events.len(),
            jsonl.line_errors
        ),
    );
    let expected_events = requests.len() * 3;
    checks.record(
        "cli_jsonl_event_count_is_3_per_request",
        jsonl.events.len() == expected_events,
        format!("expected {expected_events}, got {}", jsonl.events.len()),
    );
    let mut lifecycle_ok = jsonl.events.len() == expected_events;
    for (index, request) in requests.iter().enumerate() {
        let start = index * 3;
        if start + 3 > jsonl.events.len() {
            break;
        }
        let id = request["request"]["request_id"].as_str();
        lifecycle_ok &= check_event_group(
            &jsonl.events[start..start + 3],
            true,
            id,
            checks,
            &format!("jsonl_request_{index}_"),
        );
    }
    checks.check("jsonl_all_lifecycles_ok", lifecycle_ok);

    let reassembled_result = reassemble_jsonl(&jsonl_run.stdout);
    let reassembled_ok = reassembled_result
        .as_ref()
        .map(|responses| responses.len() == requests.len())
        .unwrap_or(false);
    checks.record(
        "jsonl_reassemble_ok",
        reassembled_ok,
        reassemble_status(&reassembled_result).to_string(),
    );
    let jsonl_responses = reassembled_result.clone().unwrap_or_default();
    let jsonl_responses_value = if reassembled_ok {
        Value::Array(jsonl_responses.clone())
    } else {
        Value::Null
    };

    let batch_responses = cli_batch.get("responses").cloned().unwrap_or(Value::Null);
    let mut comparison = Map::new();
    comparison.insert("sdk_batch_vs_cli_batch".to_string(), sdk_vs_cli.clone());
    let sdk_responses_vs_jsonl = compare_values(
        sdk_batch_value.get("responses").unwrap_or(&Value::Null),
        &jsonl_responses_value,
    );
    let cli_responses_vs_jsonl = compare_values(&batch_responses, &jsonl_responses_value);
    if require_jsonl_equal_to_batch {
        comparison.insert(
            "sdk_batch_responses_vs_jsonl_reassembled".to_string(),
            sdk_responses_vs_jsonl.clone(),
        );
        comparison.insert(
            "cli_batch_responses_vs_jsonl_reassembled".to_string(),
            cli_responses_vs_jsonl.clone(),
        );
        checks.check(
            "sdk_batch_responses_vs_jsonl_reassembled_equal",
            sdk_responses_vs_jsonl["equal"] == Value::Bool(true),
        );
        checks.check(
            "cli_batch_responses_vs_jsonl_reassembled_equal",
            cli_responses_vs_jsonl["equal"] == Value::Bool(true),
        );
    }

    let all_equal = if require_jsonl_equal_to_batch {
        sdk_vs_cli["equal"] == Value::Bool(true)
            && sdk_responses_vs_jsonl["equal"] == Value::Bool(true)
            && cli_responses_vs_jsonl["equal"] == Value::Bool(true)
            && reassembled_ok
            && lifecycle_ok
    } else {
        sdk_vs_cli["equal"] == Value::Bool(true) && reassembled_ok && lifecycle_ok
    };

    json!({
        "kind": "case",
        "case": name,
        "request_ids": request_ids,
        "sdk": sdk_batch_value,
        "cli_json": cli_batch,
        "batch_id_echo": {
            "requested": batch_id,
            "echoed": at(&echo_value, "/batch_id").clone(),
            "responses_equal_to_main_run": echo_responses_match
        },
        "cli_jsonl_reassembled": jsonl_responses_value,
        "cli_jsonl_reassembly": reassemble_status(&reassembled_result),
        "cli_jsonl_raw_stdout": Value::Array(jsonl.events),
        "raw_jsonl": Value::Array(jsonl.raw_lines.iter().map(|line| Value::String(line.clone())).collect()),
        "exit_codes": {
            "cli_json": batch_run.exit_code,
            "cli_jsonl": jsonl_run.exit_code
        },
        "comparison": Value::Object(comparison),
        "all_equal": all_equal,
    })
}

// ---------------------------------------------------------------------------
// Case runners
// ---------------------------------------------------------------------------

fn capabilities_case(cli: &Path, reporter: &mut Reporter) {
    let mut checks = Checks::new();
    let run = exec_cli(cli, &["capabilities"], b"");
    checks.eq_exit("cli_capabilities_exit_code", run.exit_code, 0);
    let (cli_caps, purity) = parse_single_json(&run.stdout);
    checks.record("cli_capabilities_stdout_is_single_json_object", purity, "");
    checks.record(
        "cli_capabilities_stderr_empty",
        run.stderr.trim().is_empty(),
        format!("stderr={:?}", run.stderr),
    );
    let limitations = at(&cli_caps, "/limitations")
        .as_object()
        .cloned()
        .unwrap_or_default();
    checks.record(
        "capabilities_limitations_map_present_and_nonempty",
        !limitations.is_empty()
            && limitations
                .values()
                .all(|v| v.as_str().map(|t| !t.trim().is_empty()).unwrap_or(false)),
        format!("keys={:?}", limitations.keys().collect::<Vec<_>>()),
    );
    let modes = at(&cli_caps, "/modes")
        .as_array()
        .cloned()
        .unwrap_or_default();
    let quick_description = modes
        .iter()
        .find(|mode| mode["id"] == "quick")
        .and_then(|mode| mode["description"].as_str())
        .unwrap_or("")
        .to_string();
    checks.record(
        "capabilities_quick_mode_description_qualified",
        quick_description.to_ascii_lowercase().contains("metadata"),
        format!("description={quick_description:?}"),
    );
    let locating = at(&cli_caps, "/locating")
        .as_object()
        .cloned()
        .unwrap_or_default();
    checks.record(
        "capabilities_locating_descriptions_nonempty",
        !locating.is_empty()
            && locating
                .values()
                .all(|v| v.as_str().map(|t| !t.trim().is_empty()).unwrap_or(false)),
        "",
    );
    let limit_units = at(&cli_caps, "/limits/units")
        .as_object()
        .cloned()
        .unwrap_or_default();
    checks.record(
        "capabilities_limits_units_qualified",
        [
            "read_bytes",
            "decode_item_bytes",
            "return_bytes",
            "max_changes",
            "time_ms",
        ]
        .iter()
        .all(|key| {
            limit_units
                .get(*key)
                .and_then(Value::as_str)
                .map(|text| !text.trim().is_empty())
                .unwrap_or(false)
        }) && at(&cli_caps, "/limits/zero_means_zero_allowance") == &Value::Bool(true),
        "",
    );
    let sdk_caps = to_json!(diff_sdk::capabilities());
    let comparison = compare_values(&sdk_caps, &cli_caps);
    checks.check(
        "sdk_capabilities_vs_cli_capabilities_equal",
        comparison["equal"] == Value::Bool(true),
    );

    let pretty = exec_cli(cli, &["capabilities", "--pretty"], b"");
    checks.eq_exit("cli_capabilities_pretty_exit_code", pretty.exit_code, 0);
    let (pretty_value, pretty_purity) = parse_single_json(&pretty.stdout);
    checks.record(
        "cli_capabilities_pretty_stdout_is_single_json_object",
        pretty_purity,
        "",
    );
    checks.record(
        "cli_capabilities_pretty_stderr_empty",
        pretty.stderr.trim().is_empty(),
        format!("stderr={:?}", pretty.stderr),
    );
    checks.record(
        "cli_capabilities_pretty_equals_compact",
        pretty_value == cli_caps,
        "",
    );
    checks.record(
        "cli_capabilities_pretty_spans_lines",
        pretty.stdout.trim().contains('\n'),
        "",
    );

    let directory_available = cfg!(feature = "directory");
    checks.record(
        "directory_feature_matches_build",
        at(&cli_caps, "/features/directory_inputs") == &json!(directory_available),
        format!(
            "features.directory_inputs={}",
            at(&cli_caps, "/features/directory_inputs")
        ),
    );
    checks.eq_str(
        "capabilities_schema_version",
        at(&cli_caps, "/schema_version"),
        "diff-engine/1",
    );
    checks.eq_str(
        "capabilities_protocol_version",
        at(&cli_caps, "/protocol_version"),
        "diff-sdk/1",
    );
    let formats = at(&cli_caps, "/formats")
        .as_array()
        .cloned()
        .unwrap_or_default();
    let local_directory_format = formats
        .iter()
        .find(|entry| entry["id"] == "local_directory")
        .cloned()
        .unwrap_or(Value::Null);
    if directory_available {
        checks.record(
            "local_directory_format_available",
            at(&local_directory_format, "/available") == &Value::Bool(true),
            format!("format entry={local_directory_format}"),
        );
    } else {
        checks.record(
            "local_directory_format_available_false",
            at(&local_directory_format, "/available") == &Value::Bool(false),
            format!("format entry={local_directory_format}"),
        );
        let reason = at(&cli_caps, "/unavailable_reasons/local_directory")
            .as_str()
            .map(str::to_string);
        checks.record(
            "local_directory_unavailable_reason_present",
            reason.as_deref().map(|r| !r.is_empty()).unwrap_or(false),
            format!("unavailable_reasons.local_directory={reason:?}"),
        );
        let format_reason = at(&local_directory_format, "/unavailable_reason")
            .as_str()
            .map(str::to_string);
        checks.record(
            "local_directory_format_unavailable_reason_present",
            format_reason
                .as_deref()
                .map(|r| !r.is_empty())
                .unwrap_or(false),
            format!("format.unavailable_reason={format_reason:?}"),
        );
    }

    let record = json!({
        "kind": "case",
        "case": "capabilities",
        "request_ids": [],
        "sdk": sdk_caps,
        "cli_json": cli_caps,
        "cli_jsonl_reassembled": Value::Null,
        "cli_jsonl_raw_stdout": [],
        "raw_jsonl": [],
        "exit_codes": {"cli_json": run.exit_code, "cli_jsonl": Value::Null},
        "comparison": {"sdk_vs_cli_json": comparison},
        "all_equal": true,
    });
    // Recompute all_equal from the comparison itself.
    let mut record = record;
    record["all_equal"] =
        Value::Bool(record["comparison"]["sdk_vs_cli_json"]["equal"] == Value::Bool(true));
    reporter.finish_case("capabilities", record, checks);
}

fn text_cases(cli: &Path, reporter: &mut Reporter) {
    // Text semantic change.
    let mut checks = Checks::new();
    let request = text_request("wire-text", "alpha\nbeta\n", "alpha\ngamma\n");
    let mut record = single_request_case(
        cli,
        "text_semantic_change",
        &request,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_str("status_completed", at(&response, "/status"), "completed");
    checks.eq_str("format_text", at(&response, "/format"), "text");
    checks.eq_str("outcome_kind_pair", at(&response, "/outcome/kind"), "pair");
    checks.eq_str(
        "bytes_verdict_different",
        at(&response, "/outcome/result/bytes/verdict"),
        "different",
    );
    checks.eq_str(
        "bytes_basis_bytewise",
        at(&response, "/outcome/result/bytes/basis"),
        "bytewise",
    );
    checks.eq_str(
        "semantic_verdict_different",
        at(&response, "/outcome/result/semantic/verdict"),
        "different",
    );
    checks.eq_str(
        "semantic_basis_text_rules",
        at(&response, "/outcome/result/semantic/basis"),
        "text_rules",
    );
    checks.eq_str(
        "adapter_version_text_rules_1",
        at(&response, "/outcome/result/adapter_version"),
        "text-rules/1",
    );
    let left_rev = at(&response, "/outcome/result/left/revision").clone();
    let right_rev = at(&response, "/outcome/result/right/revision").clone();
    checks.check(
        "revisions_present_and_different",
        left_rev
            .as_str()
            .map(|r| r.starts_with("blake3:"))
            .unwrap_or(false)
            && left_rev != right_rev,
    );
    checks.check(
        "response_read_only_true",
        response["read_only"] == Value::Bool(true) && response["applicable"] == Value::Bool(false),
    );
    reporter.finish_case("text_semantic_change", std::mem::take(&mut record), checks);

    // Bytes exact comparison.
    let mut checks = Checks::new();
    let request = bytes_request("wire-bytes", "000102ff", "000102fe");
    let mut record = single_request_case(
        cli,
        "bytes_exact",
        &request,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_str("status_completed", at(&response, "/status"), "completed");
    checks.eq_str("format_bytes", at(&response, "/format"), "bytes");
    checks.eq_str(
        "bytes_verdict_different",
        at(&response, "/outcome/result/bytes/verdict"),
        "different",
    );
    checks.eq_str(
        "bytes_basis_bytewise",
        at(&response, "/outcome/result/bytes/basis"),
        "bytewise",
    );
    checks.eq_str("mode_exact", at(&response, "/outcome/result/mode"), "exact");
    checks.eq_str(
        "semantic_verdict_unknown",
        at(&response, "/outcome/result/semantic/verdict"),
        "unknown",
    );
    checks.record(
        "located_change_present",
        at(&response, "/outcome/result/changes")
            .as_array()
            .map(|changes| !changes.is_empty())
            .unwrap_or(false),
        "",
    );
    reporter.finish_case("bytes_exact", std::mem::take(&mut record), checks);

    // Same-size, same-mtime files with different contents: must not be same.
    let mut checks = Checks::new();
    let dir = TempDir::new("same-meta");
    let left_bytes = b"same-length-AAA\n";
    let right_bytes = b"same-length-BBB\n";
    dir.write("left.txt", left_bytes);
    dir.write("right.txt", right_bytes);
    let mtime = UNIX_EPOCH + Duration::from_secs(MTIME_SECONDS);
    let mut mtime_set_ok = true;
    for name in ["left.txt", "right.txt"] {
        let path = dir.path().join(name);
        match std::fs::OpenOptions::new().write(true).open(&path) {
            Ok(file) => {
                if let Err(err) = file.set_modified(mtime) {
                    mtime_set_ok = false;
                    eprintln!("warning: set_modified failed for {}: {err}", path.display());
                }
            }
            Err(err) => {
                mtime_set_ok = false;
                eprintln!("warning: open failed for {}: {err}", path.display());
            }
        }
    }
    let left_meta = std::fs::metadata(dir.path().join("left.txt")).ok();
    let right_meta = std::fs::metadata(dir.path().join("right.txt")).ok();
    let disk_left_len = left_meta.as_ref().map(|meta| meta.len()).unwrap_or(0);
    let disk_right_len = right_meta.as_ref().map(|meta| meta.len()).unwrap_or(0);
    let disk_left_mtime = left_meta.as_ref().and_then(|meta| meta.modified().ok());
    let disk_right_mtime = right_meta.as_ref().and_then(|meta| meta.modified().ok());
    let disk_mtime_equal = disk_left_mtime.is_some()
        && disk_right_mtime.is_some()
        && disk_left_mtime == disk_right_mtime;
    let disk_mtimes_near_fixed = disk_left_mtime
        .and_then(|actual| {
            actual
                .duration_since(mtime)
                .ok()
                .or_else(|| mtime.duration_since(actual).ok())
        })
        .map(|delta| delta <= Duration::from_secs(2))
        .unwrap_or(false);
    checks.record("disk_mtime_set_succeeded", mtime_set_ok, "");
    checks.record(
        "disk_files_have_equal_size_16",
        disk_left_len == 16 && disk_right_len == 16,
        format!("left={disk_left_len}, right={disk_right_len}"),
    );
    checks.record(
        "disk_files_have_equal_mtime",
        disk_mtime_equal,
        format!("left={disk_left_mtime:?}, right={disk_right_mtime:?}"),
    );
    checks.record(
        "disk_mtime_matches_fixed_1700000000",
        disk_mtimes_near_fixed,
        format!("disk_left_mtime={disk_left_mtime:?}"),
    );
    let mut request = text_request("wire-files-meta", "placeholder", "placeholder");
    request["input"] = json!({
        "kind": "files",
        "left_path": dir.path().join("left.txt").to_string_lossy(),
        "right_path": dir.path().join("right.txt").to_string_lossy()
    });
    let mut record = single_request_case(
        cli,
        "files_same_size_same_mtime_different",
        &request,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_str("status_completed", at(&response, "/status"), "completed");
    checks.eq_str(
        "bytes_verdict_different",
        at(&response, "/outcome/result/bytes/verdict"),
        "different",
    );
    checks.eq_str(
        "semantic_verdict_different",
        at(&response, "/outcome/result/semantic/verdict"),
        "different",
    );
    checks.eq_i64(
        "left_size_16",
        at(&response, "/outcome/result/left/size_bytes"),
        16,
    );
    checks.eq_i64(
        "right_size_16",
        at(&response, "/outcome/result/right/size_bytes"),
        16,
    );
    // Files input reads bytes via std::fs::read and reports resolved size and
    // revision; declared mtime stays null (metadata equality is proven on disk
    // above and must never turn different bytes into `same`).
    checks.check(
        "result_files_metadata_mtime_not_declared",
        at(&response, "/outcome/result/left/modified_unix_seconds").is_null()
            && at(&response, "/outcome/result/right/modified_unix_seconds").is_null(),
    );
    let left_rev = at(&response, "/outcome/result/left/revision").clone();
    let right_rev = at(&response, "/outcome/result/right/revision").clone();
    checks.check(
        "revisions_present_and_different",
        left_rev.as_str().is_some() && right_rev.as_str().is_some() && left_rev != right_rev,
    );
    reporter.finish_case(
        "files_same_size_same_mtime_different",
        std::mem::take(&mut record),
        checks,
    );
}

fn csv_cases(cli: &Path, reporter: &mut Reporter) {
    let cases: [(&str, &str, &str, &str, &str, &str); 3] = [
        (
            "csv_within",
            "wire-within",
            "utf8",
            WITHIN_RHS,
            "10.04",
            "equivalent",
        ),
        (
            "csv_boundary",
            "wire-boundary",
            "hex",
            BOUNDARY_RHS,
            "10.05",
            "equivalent",
        ),
        (
            "csv_outside",
            "wire-outside",
            "utf8",
            OUTSIDE_RHS,
            "10.06",
            "different",
        ),
    ];
    for (case_name, id, encoding, rhs, right_value, verdict) in cases {
        let mut checks = Checks::new();
        let request = csv_request(id, encoding, REVIEW_LHS, rhs);
        let mut record = single_request_case(
            cli,
            case_name,
            &request,
            &SingleExpect {
                compare_exit: 0,
                jsonl_exit: 0,
                framing_ok: true,
                reassemble_ok: true,
            },
            &mut checks,
        );
        let response = record["cli_json"].clone();
        let expected_importance = if verdict == "equivalent" {
            "minor"
        } else {
            "major"
        };
        checks.eq_str("status_completed", at(&response, "/status"), "completed");
        checks.eq_str("format_csv", at(&response, "/format"), "csv");
        checks.eq_str(
            "semantic_verdict",
            at(&response, "/outcome/result/semantic/verdict"),
            verdict,
        );
        checks.eq_str(
            "semantic_basis_csv_cells",
            at(&response, "/outcome/result/semantic/basis"),
            "csv_cells",
        );
        checks.eq_str(
            "adapter_version_csv_table_1",
            at(&response, "/outcome/result/adapter_version"),
            "csv-table/1",
        );
        checks.eq_str(
            "profile_id_csv_score",
            at(&response, "/outcome/result/profile_id"),
            "csv-score",
        );
        checks.eq_i64(
            "change_count_1",
            &json!(at(&response, "/outcome/result/changes")
                .as_array()
                .map(|changes| changes.len())
                .unwrap_or(0)),
            1,
        );
        checks.eq_str(
            "change_row_key_1",
            at(&response, "/outcome/result/changes/0/row_key"),
            "1",
        );
        checks.eq_str(
            "change_column_score",
            at(&response, "/outcome/result/changes/0/column"),
            "score",
        );
        checks.eq_str(
            "change_left_value_10_00",
            at(&response, "/outcome/result/changes/0/left_value"),
            "10.00",
        );
        checks.eq_str(
            "change_right_value",
            at(&response, "/outcome/result/changes/0/right_value"),
            right_value,
        );
        checks.eq_str(
            "change_importance",
            at(&response, "/outcome/result/changes/0/importance"),
            expected_importance,
        );
        checks.eq_i64(
            "change_left_record_1",
            at(&response, "/outcome/result/changes/0/left_record"),
            1,
        );
        checks.eq_i64(
            "change_right_record_2",
            at(&response, "/outcome/result/changes/0/right_record"),
            2,
        );
        checks.eq_i64(
            "change_left_span_start_11",
            at(&response, "/outcome/result/changes/0/left/span/start"),
            11,
        );
        checks.eq_i64(
            "change_left_span_end_16",
            at(&response, "/outcome/result/changes/0/left/span/end"),
            16,
        );
        checks.eq_i64(
            "change_right_span_start_19",
            at(&response, "/outcome/result/changes/0/right/span/start"),
            19,
        );
        checks.eq_i64(
            "change_right_span_end_24",
            at(&response, "/outcome/result/changes/0/right/span/end"),
            24,
        );
        checks.eq_i64(
            "right_size_25",
            at(&response, "/outcome/result/right/size_bytes"),
            25,
        );
        reporter.finish_case(case_name, std::mem::take(&mut record), checks);
    }
}

fn empty_and_same_cases(cli: &Path, reporter: &mut Reporter) {
    let mut checks = Checks::new();
    let request = text_request("wire-empty", "", "");
    let mut record = single_request_case(
        cli,
        "empty_same",
        &request,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_str("status_completed", at(&response, "/status"), "completed");
    checks.eq_str(
        "bytes_verdict_same",
        at(&response, "/outcome/result/bytes/verdict"),
        "same",
    );
    checks.eq_str(
        "semantic_verdict_equivalent",
        at(&response, "/outcome/result/semantic/verdict"),
        "equivalent",
    );
    checks.record(
        "empty_changes",
        at(&response, "/outcome/result/changes")
            .as_array()
            .map(|changes| changes.is_empty())
            .unwrap_or(false),
        "",
    );
    reporter.finish_case("empty_same", std::mem::take(&mut record), checks);

    let mut checks = Checks::new();
    let request = text_request("wire-same", "identical\n", "identical\n");
    let mut record = single_request_case(
        cli,
        "same_text",
        &request,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_str("status_completed", at(&response, "/status"), "completed");
    checks.eq_str(
        "bytes_verdict_same",
        at(&response, "/outcome/result/bytes/verdict"),
        "same",
    );
    checks.eq_str(
        "semantic_verdict_equivalent",
        at(&response, "/outcome/result/semantic/verdict"),
        "equivalent",
    );
    reporter.finish_case("same_text", std::mem::take(&mut record), checks);
}

fn error_cases(cli: &Path, reporter: &mut Reporter) {
    // Unsupported format is a framing-valid request: exit 0, structured error.
    let mut checks = Checks::new();
    let request = unsupported_request("wire-unsupported");
    let mut record = single_request_case(
        cli,
        "unsupported_format",
        &request,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_str("status_failed", at(&response, "/status"), "failed");
    checks.eq_str(
        "outcome_kind_error",
        at(&response, "/outcome/kind"),
        "error",
    );
    checks.eq_str(
        "error_code_unsupported_format",
        at(&response, "/outcome/error/code"),
        "unsupported_format",
    );
    checks.eq_str(
        "error_format_yaml",
        at(&response, "/outcome/error/format"),
        "yaml",
    );
    checks.record(
        "response_read_only_true",
        response["read_only"] == Value::Bool(true) && response["applicable"] == Value::Bool(false),
        "",
    );
    reporter.finish_case("unsupported_format", std::mem::take(&mut record), checks);

    // Real missing file read failure.
    let mut checks = Checks::new();
    let temp = TempDir::new("read-failure");
    let request = missing_file_request("wire-missing", &temp);
    let mut record = single_request_case(
        cli,
        "read_failure",
        &request,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_str("status_failed", at(&response, "/status"), "failed");
    checks.eq_str(
        "outcome_kind_error",
        at(&response, "/outcome/kind"),
        "error",
    );
    checks.eq_str(
        "error_code_read_error",
        at(&response, "/outcome/error/code"),
        "read_error",
    );
    checks.record(
        "error_path_present",
        at(&response, "/outcome/error/path")
            .as_str()
            .map(|path| path.ends_with("does-not-exist-left.txt"))
            .unwrap_or(false),
        format!("path={}", at(&response, "/outcome/error/path")),
    );
    checks.eq_str(
        "error_side_left",
        at(&response, "/outcome/error/side"),
        "left",
    );
    reporter.finish_case("read_failure", std::mem::take(&mut record), checks);

    // Old schema version (draft-1) is rejected as invalid_request.
    let mut checks = Checks::new();
    let request = old_schema_request("wire-old");
    let mut record = single_request_case(
        cli,
        "old_schema",
        &request,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_str("status_failed", at(&response, "/status"), "failed");
    checks.eq_str(
        "outcome_kind_error",
        at(&response, "/outcome/kind"),
        "error",
    );
    checks.eq_str(
        "error_code_invalid_request",
        at(&response, "/outcome/error/code"),
        "invalid_request",
    );
    checks.eq_str(
        "request_id_preserved",
        at(&response, "/request_id"),
        "wire-old",
    );
    reporter.finish_case("old_schema", std::mem::take(&mut record), checks);

    // Unknown fields are ignored and do not change defined fields.
    let mut checks = Checks::new();
    let clean = text_request("wire-unknown", "one\n", "two\n");
    let messy = with_unknown_fields(clean.clone());
    let mut record = single_request_case(
        cli,
        "unknown_fields",
        &messy,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_str("status_completed", at(&response, "/status"), "completed");
    let clean_response = sdk_compare(&clean).unwrap_or(Value::Null);
    checks.eq_value(
        "unknown_fields_response_equals_clean_response",
        &response,
        &clean_response,
    );
    reporter.finish_case("unknown_fields", std::mem::take(&mut record), checks);
}

fn malformed_json_case(cli: &Path, reporter: &mut Reporter) {
    let mut checks = Checks::new();
    let malformed = "{not valid json";
    let compare_run = exec_cli(cli, &["compare"], malformed.as_bytes());
    checks.eq_exit("cli_compare_exit_code", compare_run.exit_code, 1);
    let (cli_json, purity) = parse_single_json(&compare_run.stdout);
    checks.record("cli_compare_stdout_is_single_json_object", purity, "");
    checks.eq_str("cli_json_status_failed", at(&cli_json, "/status"), "failed");
    checks.eq_str(
        "cli_json_outcome_kind_error",
        at(&cli_json, "/outcome/kind"),
        "error",
    );
    checks.record(
        "cli_json_request_id_null",
        cli_json["request_id"].is_null(),
        format!("request_id={}", cli_json["request_id"]),
    );
    let compare_code = at(&cli_json, "/outcome/error/code")
        .as_str()
        .unwrap_or("")
        .to_string();
    checks.record(
        "cli_json_error_code_is_invalid_json",
        compare_code == "invalid_json",
        format!("code={compare_code}"),
    );
    checks.check(
        "cli_json_read_only_true_applicable_false",
        cli_json["read_only"] == Value::Bool(true) && cli_json["applicable"] == Value::Bool(false),
    );

    let jsonl_input = format!("{malformed}\n");
    let jsonl_run = exec_cli(cli, &["jsonl"], jsonl_input.as_bytes());
    checks.eq_exit("cli_jsonl_exit_code", jsonl_run.exit_code, 1);
    let jsonl = parse_jsonl_stdout(&jsonl_run.stdout);
    checks.record(
        "cli_jsonl_every_line_parses_as_json",
        jsonl.line_errors == 0 && jsonl.raw_lines.len() == 3,
        format!(
            "raw_lines={}, parsed_events={}, line_errors={}",
            jsonl.raw_lines.len(),
            jsonl.events.len(),
            jsonl.line_errors
        ),
    );
    let lifecycle_ok = check_event_group(&jsonl.events, false, None, &mut checks, "jsonl_");
    checks.record(
        "jsonl_started_request_id_null_format_null",
        jsonl
            .events
            .first()
            .map(|started| started["request_id"].is_null() && started["format"].is_null())
            .unwrap_or(false),
        "",
    );
    let item_response = jsonl
        .events
        .get(1)
        .map(|item| item["response"].clone())
        .unwrap_or(Value::Null);
    let jsonl_code = at(&item_response, "/outcome/error/code")
        .as_str()
        .unwrap_or("")
        .to_string();
    checks.record(
        "jsonl_item_response_error_code_is_invalid_json",
        jsonl_code == "invalid_json",
        format!("code={jsonl_code}"),
    );
    let cli_vs_item = compare_values(&cli_json, &item_response);
    checks.check(
        "cli_compare_response_vs_jsonl_item_response_equal",
        cli_vs_item["equal"] == Value::Bool(true),
    );

    // A framing-invalid line must never reassemble to a successful compare
    // result: the SDK either rejects the stream (invalid_request /
    // incomplete_stream) or yields only the structured error response whose
    // status is `failed`.
    let reassembled_result = reassemble_jsonl(&jsonl_run.stdout);
    let reassembled_value = reassembled_result
        .as_ref()
        .ok()
        .and_then(|responses| responses.first().cloned())
        .unwrap_or(Value::Null);
    let reassemble_never_success = match &reassembled_result {
        Err(_) => false,
        Ok(responses) => {
            responses.len() == 1
                && responses[0]["status"] == "failed"
                && responses[0]["outcome"]["kind"] == "error"
                && responses[0]["outcome"]["error"]["code"] == "invalid_json"
        }
    };
    checks.record(
        "jsonl_reassemble_never_yields_success_for_framing_invalid_stream",
        reassemble_never_success,
        reassemble_status(&reassembled_result).to_string(),
    );

    let mut comparison = Map::new();
    comparison.insert(
        "cli_json_vs_cli_jsonl_item_response".to_string(),
        cli_vs_item.clone(),
    );
    let record = json!({
        "kind": "case",
        "case": "malformed_json",
        "request_ids": [],
        "sdk": Value::Null,
        "cli_json": cli_json,
        "cli_jsonl_reassembled": if reassembled_value.is_null() { Value::Null } else { reassembled_value },
        "cli_jsonl_reassembly": reassemble_status(&reassembled_result),
        "cli_jsonl_raw_stdout": Value::Array(jsonl.events),
        "raw_jsonl": Value::Array(jsonl.raw_lines.iter().map(|line| Value::String(line.clone())).collect()),
        "exit_codes": {"cli_json": compare_run.exit_code, "cli_jsonl": jsonl_run.exit_code},
        "comparison": Value::Object(comparison),
        "all_equal": cli_vs_item["equal"] == Value::Bool(true) && lifecycle_ok,
        "note": "no direct SDK request exists for malformed JSON; SDK is null and the CLI error protocol is asserted",
    });
    reporter.finish_case("malformed_json", record, checks);
}

fn batch_cases(cli: &Path, reporter: &mut Reporter) {
    // Mixed batch: text, CSV, unsupported XML, real missing file.
    let temp = TempDir::new("batch-mixed");
    let mixed_requests = vec![
        text_request("wire-batch-text", "alpha\nbeta\n", "alpha\ngamma\n"),
        csv_request("wire-batch-csv", "utf8", REVIEW_LHS, BOUNDARY_RHS),
        unsupported_request("wire-batch-unsupported"),
        missing_file_request("wire-batch-missing", &temp),
    ];
    let mut checks = Checks::new();
    let record = batch_case(
        cli,
        "batch_mixed",
        "wire-batch-1",
        &mixed_requests,
        true,
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_str(
        "schema_version",
        at(&response, "/schema_version"),
        "diff-engine/1",
    );
    checks.eq_str(
        "batch_id_echoed_by_cli",
        at(&record, "/batch_id_echo/echoed"),
        "wire-batch-1",
    );
    checks.check(
        "batch_id_echo_keeps_responses_equal",
        at(&record, "/batch_id_echo/responses_equal_to_main_run") == &Value::Bool(true),
    );
    checks.eq_i64("total_4", at(&response, "/total"), 4);
    checks.eq_i64("succeeded_2", at(&response, "/succeeded"), 2);
    checks.eq_i64("failed_2", at(&response, "/failed"), 2);
    checks.eq_str(
        "response_0_id",
        at(&response, "/responses/0/request_id"),
        "wire-batch-text",
    );
    checks.eq_str(
        "response_1_id",
        at(&response, "/responses/1/request_id"),
        "wire-batch-csv",
    );
    checks.eq_str(
        "response_2_id",
        at(&response, "/responses/2/request_id"),
        "wire-batch-unsupported",
    );
    checks.eq_str(
        "response_3_id",
        at(&response, "/responses/3/request_id"),
        "wire-batch-missing",
    );
    checks.eq_str(
        "response_0_status_completed",
        at(&response, "/responses/0/status"),
        "completed",
    );
    checks.eq_str(
        "response_1_semantic_equivalent",
        at(&response, "/responses/1/outcome/result/semantic/verdict"),
        "equivalent",
    );
    checks.eq_str(
        "response_1_importance_minor",
        at(
            &response,
            "/responses/1/outcome/result/changes/0/importance",
        ),
        "minor",
    );
    checks.eq_str(
        "response_2_error_unsupported_format",
        at(&response, "/responses/2/outcome/error/code"),
        "unsupported_format",
    );
    checks.eq_str(
        "response_3_error_read_error",
        at(&response, "/responses/3/outcome/error/code"),
        "read_error",
    );
    reporter.finish_case("batch_mixed", record, checks);

    // Duplicate request IDs: all duplicates flagged, unique items still run.
    let dup_requests = vec![
        text_request("wire-dup", "alpha\n", "beta\n"),
        text_request("wire-unique-1", "alpha\n", "alpha\n"),
        csv_request("wire-dup", "utf8", REVIEW_LHS, WITHIN_RHS),
        bytes_request("wire-unique-2", "0102", "0102"),
    ];
    let mut checks = Checks::new();
    let record = batch_case(
        cli,
        "duplicate_ids_batch",
        "wire-dup-batch",
        &dup_requests,
        false,
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_i64("batch_total_4", at(&response, "/total"), 4);
    checks.eq_i64("batch_succeeded_2", at(&response, "/succeeded"), 2);
    checks.eq_i64("batch_failed_2", at(&response, "/failed"), 2);
    for index in [0usize, 2] {
        checks.eq_str(
            &format!("batch_response_{index}_duplicate_code"),
            at(&response, &format!("/responses/{index}/outcome/error/code")),
            "duplicate_request_id",
        );
        checks.eq_str(
            &format!("batch_response_{index}_field_request_id"),
            at(
                &response,
                &format!("/responses/{index}/outcome/error/field"),
            ),
            "request_id",
        );
        checks.eq_str(
            &format!("batch_response_{index}_status_failed"),
            at(&response, &format!("/responses/{index}/status")),
            "failed",
        );
    }
    checks.eq_str(
        "batch_unique_1_completed",
        at(&response, "/responses/1/status"),
        "completed",
    );
    checks.eq_str(
        "batch_unique_2_completed",
        at(&response, "/responses/3/status"),
        "completed",
    );
    // JSONL duplicate semantics: first occurrence runs, later occurrence is rejected.
    let jsonl_responses = record["cli_jsonl_reassembled"].clone();
    checks.eq_str(
        "jsonl_first_dup_completed",
        at(&jsonl_responses, "/0/status"),
        "completed",
    );
    checks.eq_str(
        "jsonl_second_dup_error",
        at(&jsonl_responses, "/2/outcome/error/code"),
        "duplicate_request_id",
    );
    checks.eq_str(
        "jsonl_second_dup_field_request_id",
        at(&jsonl_responses, "/2/outcome/error/field"),
        "request_id",
    );
    checks.eq_str(
        "jsonl_unique_1_completed",
        at(&jsonl_responses, "/1/status"),
        "completed",
    );
    checks.eq_str(
        "jsonl_unique_2_completed",
        at(&jsonl_responses, "/3/status"),
        "completed",
    );
    let mut record = record;
    record["note"] = json!(
        "batch flags every duplicate id; the JSONL stream executes the first occurrence and rejects later duplicates (protocol section 5), so cli_jsonl_reassembled intentionally differs from cli_json.responses"
    );
    reporter.finish_case("duplicate_ids_batch", record, checks);
}

#[cfg(feature = "directory")]
fn directory_cases(cli: &Path, reporter: &mut Reporter) {
    // Complete directory run with the three fixed CSV samples.
    let mut checks = Checks::new();
    let left = TempDir::new("dir-left");
    let right = TempDir::new("dir-right");
    for (name, rhs) in [
        ("boundary.csv", BOUNDARY_RHS),
        ("outside.csv", OUTSIDE_RHS),
        ("within.csv", WITHIN_RHS),
    ] {
        left.write(name, REVIEW_LHS.as_bytes());
        right.write(name, rhs.as_bytes());
    }
    let request = directory_request("wire-dir", left.path(), right.path(), true);
    let mut record = single_request_case(
        cli,
        "directory_complete",
        &request,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_str("status_completed", at(&response, "/status"), "completed");
    checks.eq_str(
        "format_local_directory",
        at(&response, "/format"),
        "local_directory",
    );
    checks.eq_str(
        "outcome_kind_directory",
        at(&response, "/outcome/kind"),
        "directory",
    );
    checks.eq_str(
        "report_state_complete",
        at(&response, "/outcome/report/state"),
        "complete",
    );
    checks.check(
        "report_results_valid_true",
        at(&response, "/outcome/report/results_valid") == &Value::Bool(true),
    );
    checks.eq_str(
        "report_adapter_version_dir_local_1",
        at(&response, "/outcome/report/adapter_version"),
        "dir-local/1",
    );
    let entries = at(&response, "/outcome/report/entries")
        .as_array()
        .cloned()
        .unwrap_or_default();
    checks.eq_i64("report_entry_count_3", &json!(entries.len()), 3);
    let find = |rel: &str| {
        entries
            .iter()
            .find(|entry| entry["rel"] == rel)
            .cloned()
            .unwrap_or(Value::Null)
    };
    let within = find("within.csv");
    let boundary = find("boundary.csv");
    let outside = find("outside.csv");
    checks.eq_str(
        "within_semantic_equivalent",
        at(&within, "/outcome/result/semantic/verdict"),
        "equivalent",
    );
    checks.eq_str(
        "within_importance_minor",
        at(&within, "/outcome/result/changes/0/importance"),
        "minor",
    );
    checks.eq_str(
        "boundary_semantic_equivalent",
        at(&boundary, "/outcome/result/semantic/verdict"),
        "equivalent",
    );
    checks.eq_str(
        "boundary_importance_minor",
        at(&boundary, "/outcome/result/changes/0/importance"),
        "minor",
    );
    checks.eq_str(
        "outside_semantic_different",
        at(&outside, "/outcome/result/semantic/verdict"),
        "different",
    );
    checks.eq_str(
        "outside_importance_major",
        at(&outside, "/outcome/result/changes/0/importance"),
        "major",
    );
    checks.eq_i64(
        "within_left_span_start_11",
        at(&within, "/outcome/result/changes/0/left/span/start"),
        11,
    );
    checks.eq_i64(
        "within_right_span_end_24",
        at(&within, "/outcome/result/changes/0/right/span/end"),
        24,
    );
    checks.check(
        "response_read_only_true",
        response["read_only"] == Value::Bool(true) && response["applicable"] == Value::Bool(false),
    );
    reporter.finish_case("directory_complete", std::mem::take(&mut record), checks);

    // Partial directory run: one-sided orphan plus type conflict (AUD-031:
    // clean orphan alone is Complete; type conflict yields genuine Partial).
    let mut checks = Checks::new();
    let pleft = TempDir::new("dir-partial-left");
    let pright = TempDir::new("dir-partial-right");
    pleft.write("a.txt", b"hello\n");
    pleft.write("orphan.txt", b"only on left\n");
    pleft.write("type-conflict", b"file\n");
    pright.write("a.txt", b"hello world\n");
    std::fs::create_dir_all(pright.path().join("type-conflict")).expect("create conflict dir");
    let request = directory_request("wire-dir-partial", pleft.path(), pright.path(), false);
    let mut record = single_request_case(
        cli,
        "directory_partial",
        &request,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_str("status_partial", at(&response, "/status"), "partial");
    checks.eq_str(
        "outcome_kind_directory",
        at(&response, "/outcome/kind"),
        "directory",
    );
    checks.eq_str(
        "report_state_partial",
        at(&response, "/outcome/report/state"),
        "partial",
    );
    checks.check(
        "report_results_valid_true",
        at(&response, "/outcome/report/results_valid") == &Value::Bool(true),
    );
    let entries = at(&response, "/outcome/report/entries")
        .as_array()
        .cloned()
        .unwrap_or_default();
    let orphan = entries
        .iter()
        .find(|entry| entry["rel"] == "orphan.txt")
        .cloned()
        .unwrap_or(Value::Null);
    checks.eq_str(
        "orphan_outcome_left_only",
        at(&orphan, "/outcome/kind"),
        "left_only",
    );
    let a_txt = entries
        .iter()
        .find(|entry| entry["rel"] == "a.txt")
        .cloned()
        .unwrap_or(Value::Null);
    checks.eq_str(
        "a_txt_semantic_different",
        at(&a_txt, "/outcome/result/semantic/verdict"),
        "different",
    );
    reporter.finish_case("directory_partial", std::mem::take(&mut record), checks);
}

fn jsonl_mixed_case(cli: &Path, reporter: &mut Reporter) {
    let mut checks = Checks::new();
    let temp = TempDir::new("jsonl-mixed");
    enum MixedLine {
        Blank,
        Request(&'static str, Value),
        Malformed(&'static str),
    }
    let lines = vec![
        MixedLine::Request(
            "text",
            text_request("wire-mixed-text", "alpha\nbeta\n", "alpha\ngamma\n"),
        ),
        MixedLine::Blank,
        MixedLine::Request(
            "csv",
            csv_request("wire-mixed-csv", "utf8", REVIEW_LHS, WITHIN_RHS),
        ),
        MixedLine::Request("unsupported", unsupported_request("wire-mixed-unsupported")),
        MixedLine::Request("missing", missing_file_request("wire-mixed-missing", &temp)),
        MixedLine::Request(
            "dup_first",
            text_request("wire-mixed-dup", "alpha\n", "beta\n"),
        ),
        MixedLine::Request(
            "dup_second",
            csv_request("wire-mixed-dup", "utf8", REVIEW_LHS, OUTSIDE_RHS),
        ),
        MixedLine::Malformed("{broken json line"),
        MixedLine::Request(
            "after_malformed",
            text_request("wire-mixed-after", "x\n", "y\n"),
        ),
    ];

    let mut input = String::new();
    let mut groups: Vec<Option<(&'static str, &Value)>> = Vec::new();
    for line in &lines {
        match line {
            MixedLine::Blank => input.push('\n'),
            MixedLine::Request(key, value) => {
                input.push_str(&serde_json::to_string(value).unwrap_or_default());
                input.push('\n');
                groups.push(Some((*key, value)));
            }
            MixedLine::Malformed(text) => {
                input.push_str(text);
                input.push('\n');
                groups.push(None);
            }
        }
    }

    let run = exec_cli(cli, &["jsonl"], input.as_bytes());
    checks.eq_exit("cli_jsonl_exit_code", run.exit_code, 1);
    let jsonl = parse_jsonl_stdout(&run.stdout);
    checks.record(
        "cli_jsonl_every_line_parses_as_json",
        jsonl.line_errors == 0,
        format!(
            "raw_lines={}, parsed_events={}, line_errors={}",
            jsonl.raw_lines.len(),
            jsonl.events.len(),
            jsonl.line_errors
        ),
    );
    checks.record(
        "cli_jsonl_event_count_is_3_per_nonblank_line",
        jsonl.events.len() == groups.len() * 3,
        format!("expected {}, got {}", groups.len() * 3, jsonl.events.len()),
    );

    let mut sdk_values: Vec<Value> = Vec::new();
    let mut item_responses: Vec<Value> = Vec::new();
    let mut expected_stream_responses: Vec<Value> = Vec::new();
    let mut valid_raw_lines: Vec<String> = Vec::new();
    let mut duplicate_second_index: Option<usize> = None;
    let mut all_lifecycles_ok = jsonl.events.len() == groups.len() * 3;

    for (index, group_spec) in groups.iter().enumerate() {
        let start = index * 3;
        if start + 3 > jsonl.events.len() {
            all_lifecycles_ok = false;
            continue;
        }
        let group = &jsonl.events[start..start + 3];
        let prefix = format!("line_{index}_");
        match group_spec {
            None => {
                let ok = check_event_group(group, false, None, &mut checks, &prefix);
                all_lifecycles_ok &= ok;
                let item_response = &group[1]["response"];
                let code = at(item_response, "/outcome/error/code")
                    .as_str()
                    .unwrap_or("");
                checks.record(
                    &format!("{prefix}malformed_error_code_invalid_json"),
                    code == "invalid_json",
                    format!("code={code}"),
                );
                checks.record(
                    &format!("{prefix}malformed_request_id_null"),
                    group[0]["request_id"].is_null() && item_response["request_id"].is_null(),
                    "",
                );
            }
            Some((key, request)) => {
                let id = request["request"]["request_id"].as_str();
                let ok = check_event_group(group, true, id, &mut checks, &prefix);
                all_lifecycles_ok &= ok;
                let item_response = group[1]["response"].clone();
                let standalone = sdk_compare(request).unwrap_or(Value::Null);
                sdk_values.push(standalone.clone());
                if *key == "dup_second" {
                    duplicate_second_index = Some(item_responses.len());
                    checks.eq_str(
                        &format!("{prefix}duplicate_second_error_code"),
                        at(&item_response, "/outcome/error/code"),
                        "duplicate_request_id",
                    );
                    checks.eq_str(
                        &format!("{prefix}duplicate_second_field"),
                        at(&item_response, "/outcome/error/field"),
                        "request_id",
                    );
                    expected_stream_responses.push(item_response.clone());
                } else {
                    let comparison = compare_values(&standalone, &item_response);
                    checks.check(
                        &format!("{prefix}item_response_equals_direct_sdk"),
                        comparison["equal"] == Value::Bool(true),
                    );
                    expected_stream_responses.push(standalone);
                }
                item_responses.push(item_response);
                for raw in &jsonl.raw_lines[start..start + 3] {
                    valid_raw_lines.push(raw.clone());
                }
            }
        }
    }
    checks.check("jsonl_all_lifecycles_ok", all_lifecycles_ok);

    let valid_jsonl_text = if valid_raw_lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", valid_raw_lines.join("\n"))
    };
    let reassembled_result = reassemble_jsonl(&valid_jsonl_text);
    let reassembled = reassembled_result.clone().unwrap_or_default();
    checks.record(
        "jsonl_valid_subset_reassembles",
        reassembled_result
            .as_ref()
            .map(|responses| responses.len() == expected_stream_responses.len())
            .unwrap_or(false),
        reassemble_status(&reassembled_result).to_string(),
    );
    // Compare reassembled responses against expected (SDK for normal lines,
    // stream duplicate error for the second duplicate occurrence).
    let filtered_sdk: Vec<Value> = sdk_values
        .iter()
        .enumerate()
        .filter(|(index, _)| Some(*index) != duplicate_second_index)
        .map(|(_, value)| value.clone())
        .collect();
    let filtered_items: Vec<Value> = item_responses
        .iter()
        .enumerate()
        .filter(|(index, _)| Some(*index) != duplicate_second_index)
        .map(|(_, value)| value.clone())
        .collect();
    let items_vs_sdk = compare_values(&Value::Array(filtered_items), &Value::Array(filtered_sdk));
    let reassembled_vs_expected = compare_values(
        &Value::Array(reassembled.clone()),
        &Value::Array(expected_stream_responses),
    );
    checks.check(
        "valid_item_responses_vs_direct_sdk_equal",
        items_vs_sdk["equal"] == Value::Bool(true),
    );
    checks.check(
        "reassembled_vs_expected_valid_responses_equal",
        reassembled_vs_expected["equal"] == Value::Bool(true),
    );

    let mut comparison = Map::new();
    comparison.insert(
        "valid_item_responses_vs_direct_sdk_excluding_stream_duplicate".to_string(),
        items_vs_sdk.clone(),
    );
    comparison.insert(
        "reassembled_vs_expected_valid_responses".to_string(),
        reassembled_vs_expected.clone(),
    );
    let all_equal = items_vs_sdk["equal"] == Value::Bool(true)
        && reassembled_vs_expected["equal"] == Value::Bool(true)
        && all_lifecycles_ok
        && jsonl.events.len() == groups.len() * 3;

    let record = json!({
        "kind": "case",
        "case": "jsonl_mixed_stream",
        "request_ids": ["wire-mixed-text", "wire-mixed-csv", "wire-mixed-unsupported", "wire-mixed-missing", "wire-mixed-dup", "wire-mixed-after"],
        "sdk": Value::Array(sdk_values),
        "cli_json": Value::Null,
        "cli_jsonl_reassembled": Value::Array(reassembled),
        "cli_jsonl_reassembly": reassemble_status(&reassembled_result),
        "cli_jsonl_raw_stdout": Value::Array(jsonl.events),
        "raw_jsonl": Value::Array(jsonl.raw_lines.iter().map(|line| Value::String(line.clone())).collect()),
        "exit_codes": {"cli_json": Value::Null, "cli_jsonl": run.exit_code},
        "comparison": Value::Object(comparison),
        "all_equal": all_equal,
        "note": "malformed line emits a framing_ok=false started/item/finished lifecycle (module-level sdk is null for that line); valid lines continue afterwards; sdk is the standalone direct SDK response per valid request line, including the duplicate's standalone success, while the stream rejects the later duplicate",
    });
    reporter.finish_case("jsonl_mixed_stream", record, checks);
}

fn jsonl_incomplete_stream_case(cli: &Path, reporter: &mut Reporter) {
    let mut checks = Checks::new();
    let request = text_request("wire-incomplete", "alpha\nbeta\n", "alpha\ngamma\n");
    let sdk_value = sdk_compare(&request).unwrap_or(Value::Null);
    let request_bytes = serde_json::to_vec(&request).unwrap_or_default();
    let compare_run = exec_cli(cli, &["compare"], &request_bytes);
    checks.eq_exit("cli_compare_exit_code", compare_run.exit_code, 0);
    let (cli_json, purity) = parse_single_json(&compare_run.stdout);
    checks.record("cli_compare_stdout_is_single_json_object", purity, "");
    let sdk_vs_cli = compare_values(&sdk_value, &cli_json);
    checks.check(
        "sdk_vs_cli_json_equal",
        sdk_vs_cli["equal"] == Value::Bool(true),
    );

    let line = serde_json::to_string(&request).unwrap_or_default();
    let jsonl_run = exec_cli(cli, &["jsonl"], format!("{line}\n").as_bytes());
    checks.eq_exit("cli_jsonl_exit_code", jsonl_run.exit_code, 0);
    let jsonl = parse_jsonl_stdout(&jsonl_run.stdout);
    checks.record(
        "cli_jsonl_every_line_parses_as_json",
        jsonl.line_errors == 0 && jsonl.raw_lines.len() == 3,
        format!("raw_lines={}", jsonl.raw_lines.len()),
    );
    let lifecycle_ok = check_event_group(
        &jsonl.events,
        true,
        Some("wire-incomplete"),
        &mut checks,
        "full_stream_",
    );
    let full_result = reassemble_jsonl(&jsonl_run.stdout);
    let full_reassembled = full_result.clone().unwrap_or_default();
    checks.record(
        "full_stream_reassembles_to_one_response",
        full_reassembled.len() == 1,
        reassemble_status(&full_result).to_string(),
    );
    let sdk_vs_full_jsonl = compare_values(
        &sdk_value,
        &full_reassembled.first().cloned().unwrap_or(Value::Null),
    );
    checks.check(
        "sdk_vs_full_jsonl_reassembled_equal",
        sdk_vs_full_jsonl["equal"] == Value::Bool(true),
    );

    // Drop the last `finished` line and check the incomplete stream.
    let truncated_lines: Vec<String> = jsonl
        .raw_lines
        .iter()
        .take(jsonl.raw_lines.len().saturating_sub(1))
        .cloned()
        .collect();
    checks.record(
        "truncated_stream_keeps_started_and_item_lines",
        truncated_lines.len() == 2,
        format!("kept {} raw lines", truncated_lines.len()),
    );
    let mut truncated_all_parse = !truncated_lines.is_empty();
    for raw in &truncated_lines {
        match serde_json::from_str::<Value>(raw) {
            Ok(value) => {
                if !value["event"].is_string() {
                    truncated_all_parse = false;
                }
            }
            Err(_) => truncated_all_parse = false,
        }
    }
    checks.record(
        "truncated_stream_lines_remain_individually_valid_json",
        truncated_all_parse,
        "",
    );
    let truncated_text = format!("{}\n", truncated_lines.join("\n"));
    let truncated_result = reassemble_jsonl(&truncated_text);
    let truncated_error_code = match &truncated_result {
        Err(error) => error["code"].as_str().unwrap_or("").to_string(),
        Ok(_) => String::new(),
    };
    checks.record(
        "truncated_stream_reassemble_fails_incomplete_stream",
        truncated_error_code == "incomplete_stream",
        reassemble_status(&truncated_result).to_string(),
    );

    let mut comparison = Map::new();
    comparison.insert("sdk_vs_cli_json".to_string(), sdk_vs_cli.clone());
    comparison.insert(
        "sdk_vs_full_jsonl_reassembled".to_string(),
        sdk_vs_full_jsonl.clone(),
    );
    let all_equal = sdk_vs_cli["equal"] == Value::Bool(true)
        && sdk_vs_full_jsonl["equal"] == Value::Bool(true)
        && lifecycle_ok;
    let record = json!({
        "kind": "case",
        "case": "jsonl_incomplete_stream",
        "request_ids": ["wire-incomplete"],
        "sdk": sdk_value,
        "cli_json": cli_json,
        "cli_jsonl_reassembled": full_reassembled.first().cloned().unwrap_or(Value::Null),
        "cli_jsonl_reassembly": reassemble_status(&full_result),
        "cli_jsonl_truncated_reassembly": reassemble_status(&truncated_result),
        "cli_jsonl_raw_stdout": Value::Array(jsonl.events),
        "raw_jsonl": Value::Array(jsonl.raw_lines.iter().map(|line| Value::String(line.clone())).collect()),
        "truncated_raw_jsonl": Value::Array(truncated_lines.into_iter().map(Value::String).collect()),
        "exit_codes": {"cli_json": compare_run.exit_code, "cli_jsonl": jsonl_run.exit_code},
        "comparison": Value::Object(comparison),
        "all_equal": all_equal,
    });
    reporter.finish_case("jsonl_incomplete_stream", record, checks);
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

fn toolchain_version() -> String {
    Command::new("rustc")
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

fn field_ids(directory_feature: bool) -> Vec<&'static str> {
    let mut ids = vec![
        "F01", "F02", "F03", "F04", "F05", "F06", "F07", "F08", "F09", "F10", "F11", "F12", "F13",
        "F14",
    ];
    if directory_feature {
        ids.push("F15");
    }
    ids.push("F16");
    ids
}

/// Per-build field coverage matrix. Only cases actually emitted by the
/// current feature build are referenced: directory-only cases are included
/// only when the `directory` feature is compiled in, and F15 (DirectoryReport
/// fields) is absent from the no-default-features matrix because no
/// DirectoryReport is produced in that build.
fn field_matrix(directory_feature: bool) -> Value {
    let mut matrix = Map::new();
    matrix.insert(
        "F01".to_string(),
        json!({"fields": ["schema_version", "request_id", "scope"], "cases": ["text_semantic_change", "bytes_exact", "csv_within", "old_schema", "jsonl_schema_invalid_then_same_id"]}),
    );
    let f02_cases: Vec<&str> = if directory_feature {
        vec![
            "text_semantic_change",
            "csv_within",
            "bytes_exact",
            "directory_complete",
            "unsupported_format",
        ]
    } else {
        vec![
            "text_semantic_change",
            "csv_within",
            "bytes_exact",
            "unsupported_format",
        ]
    };
    matrix.insert(
        "F02".to_string(),
        json!({"fields": ["format"], "cases": f02_cases}),
    );
    matrix.insert(
        "F03".to_string(),
        json!({"fields": ["status", "outcome.kind", "result.state"], "cases": ["text_semantic_change", "decode_fallback_partial", "decode_fallback_disabled", "invalid_rule", "ambiguous_key", "limit_exceeded"]}),
    );
    let f04_cases: Vec<&str> = if directory_feature {
        vec![
            "text_semantic_change",
            "directory_complete",
            "directory_preflight_read_only_false",
            "empty_same",
        ]
    } else {
        vec!["text_semantic_change", "empty_same"]
    };
    matrix.insert(
        "F04".to_string(),
        json!({"fields": ["read_only", "applicable"], "cases": f04_cases}),
    );
    let f05_cases: Vec<&str> = if directory_feature {
        vec![
            "text_semantic_change",
            "files_same_size_same_mtime_different",
            "csv_within",
            "directory_complete",
        ]
    } else {
        vec![
            "text_semantic_change",
            "files_same_size_same_mtime_different",
            "csv_within",
        ]
    };
    matrix.insert(
        "F05".to_string(),
        json!({"fields": ["left/right.locator", "revision", "size_bytes", "modified_unix_seconds"], "cases": f05_cases}),
    );
    let f06_cases: Vec<&str> = if directory_feature {
        vec![
            "text_semantic_change",
            "csv_within",
            "profile_rule_revision",
            "directory_complete",
        ]
    } else {
        vec![
            "text_semantic_change",
            "csv_within",
            "profile_rule_revision",
        ]
    };
    matrix.insert(
        "F06".to_string(),
        json!({"fields": ["profile_id", "rule_revision", "adapter_version"], "cases": f06_cases}),
    );
    matrix.insert(
        "F07".to_string(),
        json!({"fields": ["bytes.verdict", "bytes.basis", "bytes.coverage"], "cases": ["text_semantic_change", "bytes_exact", "decode_fallback_partial", "limit_exceeded", "quick_metadata_coverage_none"]}),
    );
    matrix.insert(
        "F08".to_string(),
        json!({"fields": ["semantic.verdict", "semantic.basis", "semantic.coverage"], "cases": ["text_semantic_change", "csv_within", "csv_boundary", "csv_outside", "decode_fallback_partial", "invalid_rule", "ambiguous_key"]}),
    );
    matrix.insert(
        "F09".to_string(),
        json!({"fields": ["coverage.state", "coverage.bytes", "coverage.semantic", "coverage.reason", "fallback_reason"], "cases": ["text_semantic_change", "quick_metadata_coverage_none", "decode_fallback_partial", "decode_fallback_disabled", "invalid_rule", "limit_exceeded"]}),
    );
    matrix.insert(
        "F10".to_string(),
        json!({"fields": ["changes.kind", "importance", "left/right.span", "row_key", "column", "left/right_value", "left/right_record", "order"], "cases": ["csv_within", "csv_boundary", "csv_outside", "text_semantic_change", "limits_max_changes_1", "limits_max_changes_2"]}),
    );
    matrix.insert(
        "F11".to_string(),
        json!({"fields": ["changes_truncated", "has_more", "total_changes", "limits_applied"], "cases": ["limits_max_changes_1", "limits_max_changes_2", "limits_max_changes_0", "limits_return_bytes_small"]}),
    );
    matrix.insert(
        "F12".to_string(),
        json!({"fields": ["result.errors[].code/message/side/span/limit", "outcome.error.code/message/format/path/field"], "cases": ["unsupported_format", "read_failure", "decode_fallback_partial", "invalid_rule", "ambiguous_key", "limit_exceeded", "old_schema"]}),
    );
    matrix.insert(
        "F13".to_string(),
        json!({"fields": ["event", "started/item/finished", "item_index", "item_count", "status", "error_count", "framing_ok"], "cases": ["jsonl_mixed_stream", "jsonl_schema_invalid_then_same_id", "jsonl_crlf_and_final_line", "jsonl_incomplete_stream", "jsonl_interrupted_streams", "decode_fallback_partial"]}),
    );
    let f14_cases: Vec<&str> = if directory_feature {
        vec![
            "batch_mixed",
            "duplicate_ids_batch",
            "batch_empty",
            "batch_id_validation",
            "batch_malformed_item_duplicate_collision",
            "batch_malformed_items_same_id",
            "empty_request_id_not_duplicate",
            "batch_directory_pair",
        ]
    } else {
        vec![
            "batch_mixed",
            "duplicate_ids_batch",
            "batch_empty",
            "batch_id_validation",
            "batch_malformed_item_duplicate_collision",
            "batch_malformed_items_same_id",
            "empty_request_id_not_duplicate",
        ]
    };
    matrix.insert(
        "F14".to_string(),
        json!({"fields": ["batch total/succeeded/failed", "responses order", "batch_id", "errors[].field"], "cases": f14_cases}),
    );
    if directory_feature {
        matrix.insert(
            "F15".to_string(),
            json!({"fields": ["report.state", "results_valid", "read_only", "entries", "snapshots", "adapter_calls", "semantic_skip", "content_hash_skipped"], "cases": ["directory_complete", "directory_partial", "directory_preflight_read_only_false", "directory_semantic_threshold_zero", "directory_quick_skip"]}),
        );
        matrix.insert(
            "F16".to_string(),
            json!({"fields": ["capabilities formats[].available", "unavailable_reason", "unavailable_reasons", "limitations", "features.directory_inputs", "read_only flags"], "cases": ["capabilities"]}),
        );
    } else {
        matrix.insert(
            "F16".to_string(),
            json!({"fields": ["capabilities formats[].available", "unavailable_reason", "unavailable_reasons", "limitations", "features.directory_inputs", "read_only flags"], "cases": ["capabilities", "directory_feature_off"]}),
        );
    }
    Value::Object(matrix)
}

/// Validate that `field_matrix` references only case names actually emitted
/// in this run, that every field entry lists at least one case, and that the
/// `fields_checked` list matches the matrix keys. Returns the list of errors
/// and the number of referenced case entries.
fn validate_field_matrix(
    matrix: &Value,
    emitted_case_names: &[String],
    fields_checked: &[&str],
) -> (Vec<String>, usize) {
    let mut errors = Vec::new();
    let mut referenced = 0usize;
    let Some(map) = matrix.as_object() else {
        return (vec!["field_matrix is not a JSON object".to_string()], 0);
    };
    for (field, spec) in map {
        let cases = spec
            .get("cases")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if cases.is_empty() {
            errors.push(format!("{field}: no cases listed"));
        }
        for case in cases {
            referenced += 1;
            match case.as_str() {
                Some(name) if emitted_case_names.iter().any(|emitted| emitted == name) => {}
                Some(name) => errors.push(format!("{field}: case `{name}` was not emitted")),
                None => errors.push(format!("{field}: non-string case entry")),
            }
        }
    }
    let matrix_keys: Vec<&str> = map.keys().map(String::as_str).collect();
    if matrix_keys != fields_checked {
        errors.push(format!(
            "fields_checked {:?} does not match field_matrix keys {:?}",
            fields_checked, matrix_keys
        ));
    }
    (errors, referenced)
}

fn main() {
    let binary = match resolve_cli_binary() {
        Ok(binary) => binary,
        Err(message) => {
            eprintln!("wire_evidence: {message}");
            std::process::exit(1);
        }
    };
    let cli = &binary.path;
    let fields_checked = field_ids(binary.directory_feature);
    let run_id = std::env::var("DIFF_ENGINE_RUN_ID")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "r3-01".to_string());
    let command = std::env::var("DIFF_ENGINE_EVIDENCE_COMMAND")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| {
            "cargo run --locked --offline -p diff-cli --example wire_evidence".to_string()
        });

    let header = json!({
        "kind": "header",
        "schema": "diff-engine.g2.1.wire/v1",
        "gate": "G2.1",
        "run_id": run_id,
        "task": "T10",
        "case": "V10",
        "product": "diff-engine",
        "toolchain": toolchain_version(),
        "command": command,
        "directory_feature": binary.directory_feature,
        "build_command": binary.build_command,
        "build_performed": binary.build_performed,
        "cli_binary_sha256": binary.sha256,
        "nondeterministic_fields_excluded": [],
        "normalization_policy": {
            "normalized_fields": [],
            "protocol_fields_excluded": [],
            "fixture_roots": "fixture directories are deterministic workspace paths target/evidence_r3/tmp-fixtures/<label>, cleaned and recreated for each run",
            "snapshot_mtimes": "fixture files are written with pinned mtime 1700000000 (nanos 0) where the OS allows; snapshot mtime_unix_seconds/mtime_nanos are emitted unchanged as numbers",
            "note": "no post-processing normalization is applied to emitted evidence: protocol objects, raw_jsonl line strings and parsed event objects are emitted exactly as produced by the CLI/SDK"
        },
        "fields_checked": fields_checked.clone(),
    });
    println!(
        "{}",
        serde_json::to_string(&header).unwrap_or_else(|_| "{}".to_string())
    );

    let mut reporter = Reporter::new();
    capabilities_case(cli, &mut reporter);
    text_cases(cli, &mut reporter);
    profile_rule_revision_case(cli, &mut reporter);
    csv_cases(cli, &mut reporter);
    empty_and_same_cases(cli, &mut reporter);
    quick_metadata_coverage_none_case(cli, &mut reporter);
    decode_fallback_cases(cli, &mut reporter);
    kernel_failure_cases(cli, &mut reporter);
    limits_truncation_cases(cli, &mut reporter);
    error_cases(cli, &mut reporter);
    old_schema_precedence_case(cli, &mut reporter);
    legacy_request_cases(cli, &mut reporter);
    legacy_result_case(cli, &mut reporter);
    malformed_json_case(cli, &mut reporter);
    jsonl_schema_invalid_then_same_id_case(cli, &mut reporter);
    batch_cases(cli, &mut reporter);
    batch_validation_cases(cli, &mut reporter);
    #[cfg(feature = "directory")]
    directory_cases(cli, &mut reporter);
    #[cfg(feature = "directory")]
    directory_extended_cases(cli, &mut reporter);
    #[cfg(not(feature = "directory"))]
    directory_feature_off_case(cli, &mut reporter);
    jsonl_mixed_case(cli, &mut reporter);
    jsonl_line_endings_case(cli, &mut reporter);
    jsonl_incomplete_stream_case(cli, &mut reporter);
    jsonl_interrupted_streams_case(cli, &mut reporter);
    repeat_determinism_case(cli, &mut reporter);

    let matrix = field_matrix(binary.directory_feature);
    let (matrix_errors, referenced_case_count) =
        validate_field_matrix(&matrix, &reporter.case_names, &fields_checked);
    let matrix_ok = matrix_errors.is_empty();
    for error in &matrix_errors {
        reporter.record_synthetic_failure(format!("field_matrix: {error}"));
    }

    let all_passed = reporter.assertions_failed == 0 && reporter.failures.is_empty();
    let summary = json!({
        "kind": "summary",
        "schema": "diff-engine.g2.1.wire/v1",
        "gate": "G2.1",
        "run_id": run_id,
        "task": "T10",
        "case": "V10",
        "directory_feature": binary.directory_feature,
        "cases": reporter.cases,
        "assertions_total": reporter.assertions_total,
        "assertions_passed": reporter.assertions_passed,
        "assertions_failed": reporter.assertions_failed,
        "all_passed": all_passed,
        "all_assertions_passed": all_passed,
        "failures": reporter.failures,
        "fields_checked": fields_checked,
        "field_matrix": matrix,
        "field_matrix_validation": {
            "ok": matrix_ok,
            "emitted_case_count": reporter.case_names.len(),
            "referenced_case_count": referenced_case_count,
            "errors": matrix_errors,
        },
    });
    println!(
        "{}",
        serde_json::to_string(&summary).unwrap_or_else(|_| "{}".to_string())
    );
    if !all_passed {
        eprintln!(
            "wire_evidence: {} assertion(s) failed",
            reporter.assertions_failed
        );
        std::process::exit(1);
    }
}

// ---------------------------------------------------------------------------
// Extended contract-change cases (G2.1 review round)
// ---------------------------------------------------------------------------

fn make_limits(read_bytes: u64, return_bytes: u64, max_changes: u64) -> Value {
    json!({
        "read_bytes": read_bytes,
        "decode_item_bytes": 4_194_304u64,
        "return_bytes": return_bytes,
        "max_changes": max_changes,
        "time_ms": 60_000u64
    })
}

fn text_with_limits(id: &str, left: &str, right: &str, limits: Value) -> Value {
    let mut request = text_request(id, left, right);
    request["request"]["limits"] = limits;
    request
}

fn decode_fallback_request(id: &str, allow: bool) -> Value {
    let mut request = text_request(id, "placeholder", "placeholder");
    request["input"] = inline_input(("hex", "ff"), ("hex", "fe"));
    request["request"]["fallbacks"] = json!({"allow_byte_fallback_on_decode_error": allow});
    request
}

fn profile_rule_revision_case(cli: &Path, reporter: &mut Reporter) {
    let mut checks = Checks::new();
    let mut request = text_request("wire-profile", "Alpha\nbeta\n", "alpha\nbeta\n");
    request["request"]["profile"] = json!({"id": "custom/text-profile", "rule_revision": "rev-7"});
    request["request"]["rules"]["text"] = json!({"ignore_case": true, "ignore_line_endings": true});
    let mut record = single_request_case(
        cli,
        "profile_rule_revision",
        &request,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_str("request_id", at(&response, "/request_id"), "wire-profile");
    checks.eq_str(
        "result_profile_id",
        at(&response, "/outcome/result/profile_id"),
        "custom/text-profile",
    );
    checks.eq_str(
        "result_rule_revision",
        at(&response, "/outcome/result/rule_revision"),
        "rev-7",
    );
    checks.eq_str(
        "adapter_version_text_rules_1",
        at(&response, "/outcome/result/adapter_version"),
        "text-rules/1",
    );
    checks.eq_str(
        "bytes_verdict_different",
        at(&response, "/outcome/result/bytes/verdict"),
        "different",
    );
    checks.eq_str(
        "semantic_verdict_equivalent_under_ignore_case",
        at(&response, "/outcome/result/semantic/verdict"),
        "equivalent",
    );
    record["note"] = json!("custom profile id/rule_revision echoed; ignore_case rule changes the semantic verdict while bytes stay different");
    reporter.finish_case("profile_rule_revision", record, checks);
}

fn quick_metadata_coverage_none_case(cli: &Path, reporter: &mut Reporter) {
    let mut checks = Checks::new();
    let request = json!({
        "format": "bytes",
        "request": {
            "schema_version": "diff-engine/1",
            "request_id": "wire-quick",
            "scope": "demo.bin",
            "left": {"locator": "left/demo.bin", "size_bytes": 5, "modified_unix_seconds": 1_700_000_000i64},
            "right": {"locator": "right/demo.bin", "size_bytes": 5, "modified_unix_seconds": 1_700_000_000i64},
            "mode": "quick",
            "profile": {"id": "bytes/quick", "rule_revision": "1"},
            "rules": {"text": {}},
            "limits": make_limits(67_108_864, 4_194_304, 10_000)
        },
        "input": inline_input(("utf8", "AAAAA"), ("utf8", "BBBBB"))
    });
    let mut record = single_request_case(
        cli,
        "quick_metadata_coverage_none",
        &request,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_str("status_completed", at(&response, "/status"), "completed");
    checks.eq_str("mode_quick", at(&response, "/outcome/result/mode"), "quick");
    checks.eq_str(
        "metadata_verdict_metadata_match",
        at(&response, "/outcome/result/metadata/verdict"),
        "metadata_match",
    );
    checks.eq_str(
        "bytes_verdict_unknown",
        at(&response, "/outcome/result/bytes/verdict"),
        "unknown",
    );
    checks.eq_str(
        "bytes_basis_metadata",
        at(&response, "/outcome/result/bytes/basis"),
        "metadata",
    );
    checks.eq_str(
        "bytes_coverage_none",
        at(&response, "/outcome/result/bytes/coverage"),
        "none",
    );
    checks.eq_str(
        "semantic_verdict_unknown",
        at(&response, "/outcome/result/semantic/verdict"),
        "unknown",
    );
    checks.eq_str(
        "coverage_state_none",
        at(&response, "/outcome/result/coverage/state"),
        "none",
    );
    checks.eq_str(
        "coverage_reason_quick_metadata_only",
        at(&response, "/outcome/result/coverage/reason"),
        "quick_metadata_only",
    );
    checks.check(
        "metadata_match_never_promoted_to_same",
        at(&response, "/outcome/result/bytes/verdict") != "same"
            && at(&response, "/outcome/result/semantic/verdict") != "equivalent",
    );
    record["note"] = json!("quick metadata match reports bytes unknown/none coverage; content is never read and never claimed equal");
    reporter.finish_case("quick_metadata_coverage_none", record, checks);
}

fn decode_fallback_cases(cli: &Path, reporter: &mut Reporter) {
    let mut checks = Checks::new();
    let allowed = decode_fallback_request("wire-decode-allow", true);
    let mut record = single_request_case(
        cli,
        "decode_fallback_partial",
        &allowed,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_str("status_partial", at(&response, "/status"), "partial");
    checks.eq_str("outcome_kind_pair", at(&response, "/outcome/kind"), "pair");
    checks.eq_str(
        "result_state_completed",
        at(&response, "/outcome/result/state"),
        "completed",
    );
    checks.eq_str(
        "bytes_verdict_different",
        at(&response, "/outcome/result/bytes/verdict"),
        "different",
    );
    checks.eq_str(
        "bytes_basis_bytewise",
        at(&response, "/outcome/result/bytes/basis"),
        "bytewise",
    );
    checks.eq_str(
        "semantic_verdict_unknown",
        at(&response, "/outcome/result/semantic/verdict"),
        "unknown",
    );
    checks.eq_str(
        "semantic_basis_none",
        at(&response, "/outcome/result/semantic/basis"),
        "none",
    );
    checks.eq_str(
        "coverage_state_partial",
        at(&response, "/outcome/result/coverage/state"),
        "partial",
    );
    checks.eq_str(
        "coverage_bytes_complete",
        at(&response, "/outcome/result/coverage/bytes"),
        "complete",
    );
    checks.eq_str(
        "coverage_semantic_none",
        at(&response, "/outcome/result/coverage/semantic"),
        "none",
    );
    checks.eq_str(
        "coverage_reason_decode_error",
        at(&response, "/outcome/result/coverage/reason"),
        "decode_error",
    );
    checks.eq_str(
        "fallback_reason_decode_error",
        at(&response, "/outcome/result/fallback_reason"),
        "decode_error",
    );
    let errors = at(&response, "/outcome/result/errors")
        .as_array()
        .cloned()
        .unwrap_or_default();
    checks.record(
        "result_errors_present_decode_error",
        !errors.is_empty() && errors[0]["code"] == "decode_error",
        format!("errors={errors:?}"),
    );
    checks.eq_i64(
        "jsonl_partial_error_count_is_zero",
        at(&record, "/cli_jsonl_raw_stdout/2/error_count"),
        0,
    );
    checks.eq_str(
        "jsonl_partial_status_partial",
        at(&record, "/cli_jsonl_raw_stdout/2/status"),
        "partial",
    );
    record["note"] = json!("partial status with non-empty result.errors keeps error_count=0 because status is not failed and outcome is not error");
    reporter.finish_case("decode_fallback_partial", record, checks);

    let mut checks = Checks::new();
    let disabled = decode_fallback_request("wire-decode-deny", false);
    let mut record = single_request_case(
        cli,
        "decode_fallback_disabled",
        &disabled,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_str("status_failed", at(&response, "/status"), "failed");
    checks.eq_str("outcome_kind_pair", at(&response, "/outcome/kind"), "pair");
    checks.eq_str(
        "result_state_failed",
        at(&response, "/outcome/result/state"),
        "failed",
    );
    checks.eq_str(
        "bytes_verdict_different",
        at(&response, "/outcome/result/bytes/verdict"),
        "different",
    );
    checks.eq_str(
        "semantic_verdict_unknown",
        at(&response, "/outcome/result/semantic/verdict"),
        "unknown",
    );
    checks.eq_str(
        "coverage_state_partial",
        at(&response, "/outcome/result/coverage/state"),
        "partial",
    );
    checks.eq_str(
        "coverage_reason_decode_error",
        at(&response, "/outcome/result/coverage/reason"),
        "decode_error",
    );
    checks.record(
        "fallback_reason_absent",
        at(&response, "/outcome/result/fallback_reason").is_null(),
        "",
    );
    let errors = at(&response, "/outcome/result/errors")
        .as_array()
        .cloned()
        .unwrap_or_default();
    checks.record(
        "result_errors_present_decode_error",
        !errors.is_empty() && errors[0]["code"] == "decode_error",
        format!("errors={errors:?}"),
    );
    checks.eq_i64(
        "jsonl_failed_error_count_is_one",
        at(&record, "/cli_jsonl_raw_stdout/2/error_count"),
        1,
    );
    checks.eq_str(
        "jsonl_failed_status_failed",
        at(&record, "/cli_jsonl_raw_stdout/2/status"),
        "failed",
    );
    record["note"] =
        json!("disabled decode fallback fails the request; error_count=1 because status is failed");
    reporter.finish_case("decode_fallback_disabled", record, checks);
}

fn kernel_failure_cases(cli: &Path, reporter: &mut Reporter) {
    // invalid_rule
    let mut checks = Checks::new();
    let mut invalid_rule = text_request("wire-invalid-rule", "a\n", "b\n");
    invalid_rule["request"]["rules"]["text"] = json!({
        "replacements": [{"pattern": "(", "replacement": "x"}]
    });
    let mut record = single_request_case(
        cli,
        "invalid_rule",
        &invalid_rule,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_str("status_failed", at(&response, "/status"), "failed");
    checks.eq_str("outcome_kind_pair", at(&response, "/outcome/kind"), "pair");
    checks.eq_str(
        "result_state_failed",
        at(&response, "/outcome/result/state"),
        "failed",
    );
    checks.eq_str(
        "error_code_invalid_rule",
        at(&response, "/outcome/result/errors/0/code"),
        "invalid_rule",
    );
    checks.eq_str(
        "coverage_state_partial",
        at(&response, "/outcome/result/coverage/state"),
        "partial",
    );
    checks.eq_str(
        "coverage_reason_invalid_rule",
        at(&response, "/outcome/result/coverage/reason"),
        "invalid_rule",
    );
    checks.eq_str(
        "semantic_verdict_unknown",
        at(&response, "/outcome/result/semantic/verdict"),
        "unknown",
    );
    checks.eq_i64(
        "jsonl_error_count_is_one",
        at(&record, "/cli_jsonl_raw_stdout/2/error_count"),
        1,
    );
    reporter.finish_case("invalid_rule", std::mem::take(&mut record), checks);

    // ambiguous_key
    let mut checks = Checks::new();
    let ambiguous = csv_request(
        "wire-ambiguous-key",
        "utf8",
        "id,score\n1,10.00\n1,11.00\n",
        "id,score\n1,10.00\n",
    );
    let mut record = single_request_case(
        cli,
        "ambiguous_key",
        &ambiguous,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_str("status_failed", at(&response, "/status"), "failed");
    checks.eq_str("outcome_kind_pair", at(&response, "/outcome/kind"), "pair");
    checks.eq_str(
        "result_state_failed",
        at(&response, "/outcome/result/state"),
        "failed",
    );
    checks.eq_str(
        "error_code_ambiguous_key",
        at(&response, "/outcome/result/errors/0/code"),
        "ambiguous_key",
    );
    checks.eq_str(
        "coverage_state_partial",
        at(&response, "/outcome/result/coverage/state"),
        "partial",
    );
    checks.eq_str(
        "coverage_reason_ambiguous_key",
        at(&response, "/outcome/result/coverage/reason"),
        "ambiguous_key",
    );
    checks.eq_str(
        "semantic_verdict_unknown",
        at(&response, "/outcome/result/semantic/verdict"),
        "unknown",
    );
    checks.eq_i64(
        "jsonl_error_count_is_one",
        at(&record, "/cli_jsonl_raw_stdout/2/error_count"),
        1,
    );
    reporter.finish_case("ambiguous_key", std::mem::take(&mut record), checks);

    // limit_exceeded (read_bytes = 0 zero allowance)
    let mut checks = Checks::new();
    let limited = text_with_limits(
        "wire-limit-exceeded",
        "alpha\n",
        "beta\n",
        make_limits(0, 4_194_304, 10_000),
    );
    let mut record = single_request_case(
        cli,
        "limit_exceeded",
        &limited,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_str("status_failed", at(&response, "/status"), "failed");
    checks.eq_str("outcome_kind_pair", at(&response, "/outcome/kind"), "pair");
    checks.eq_str(
        "result_state_failed",
        at(&response, "/outcome/result/state"),
        "failed",
    );
    checks.eq_str(
        "error_code_limit_exceeded",
        at(&response, "/outcome/result/errors/0/code"),
        "limit_exceeded",
    );
    checks.eq_str(
        "error_limit_read_bytes",
        at(&response, "/outcome/result/errors/0/limit"),
        "read_bytes",
    );
    checks.eq_str(
        "coverage_state_none",
        at(&response, "/outcome/result/coverage/state"),
        "none",
    );
    checks.eq_str(
        "coverage_reason_limit_exceeded",
        at(&response, "/outcome/result/coverage/reason"),
        "limit_exceeded",
    );
    checks.eq_str(
        "bytes_verdict_unknown",
        at(&response, "/outcome/result/bytes/verdict"),
        "unknown",
    );
    checks.eq_i64(
        "limits_applied_read_bytes_zero",
        at(&response, "/outcome/result/limits_applied/read_bytes"),
        0,
    );
    checks.eq_i64(
        "jsonl_error_count_is_one",
        at(&record, "/cli_jsonl_raw_stdout/2/error_count"),
        1,
    );
    reporter.finish_case("limit_exceeded", std::mem::take(&mut record), checks);
}

fn limits_truncation_cases(cli: &Path, reporter: &mut Reporter) {
    let left = "a\nkeep\nb\nkeep\nc\n";
    let right = "x\nkeep\ny\nkeep\nz\n";

    let mut checks = Checks::new();
    let mc1 = text_with_limits(
        "wire-lim-mc1",
        left,
        right,
        make_limits(67_108_864, 4_194_304, 1),
    );
    let mut record = single_request_case(
        cli,
        "limits_max_changes_1",
        &mc1,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_str("status_completed", at(&response, "/status"), "completed");
    checks.eq_str(
        "result_state_completed",
        at(&response, "/outcome/result/state"),
        "completed",
    );
    checks.eq_str(
        "coverage_complete",
        at(&response, "/outcome/result/coverage/state"),
        "complete",
    );
    checks.eq_i64(
        "changes_len_1",
        &json!(at(&response, "/outcome/result/changes")
            .as_array()
            .map(|a| a.len())
            .unwrap_or(0)),
        1,
    );
    checks.eq_i64(
        "first_change_left_start_0",
        at(&response, "/outcome/result/changes/0/left/span/start"),
        0,
    );
    checks.eq_i64(
        "first_change_left_end_2",
        at(&response, "/outcome/result/changes/0/left/span/end"),
        2,
    );
    checks.eq_bool(
        "changes_truncated_true",
        at(&response, "/outcome/result/changes_truncated"),
        true,
    );
    checks.eq_bool(
        "has_more_true",
        at(&response, "/outcome/result/has_more"),
        true,
    );
    checks.eq_i64(
        "total_changes_3",
        at(&response, "/outcome/result/total_changes"),
        3,
    );
    checks.eq_i64(
        "limits_applied_max_changes_1",
        at(&response, "/outcome/result/limits_applied/max_changes"),
        1,
    );
    checks.record(
        "result_errors_empty",
        at(&response, "/outcome/result/errors")
            .as_array()
            .map(|a| a.is_empty())
            .unwrap_or(false),
        "",
    );
    checks.eq_i64(
        "jsonl_error_count_zero",
        at(&record, "/cli_jsonl_raw_stdout/2/error_count"),
        0,
    );
    reporter.finish_case("limits_max_changes_1", std::mem::take(&mut record), checks);

    let mut checks = Checks::new();
    let mc2 = text_with_limits(
        "wire-lim-mc2",
        left,
        right,
        make_limits(67_108_864, 4_194_304, 2),
    );
    let mut record = single_request_case(
        cli,
        "limits_max_changes_2",
        &mc2,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_i64(
        "changes_len_2",
        &json!(at(&response, "/outcome/result/changes")
            .as_array()
            .map(|a| a.len())
            .unwrap_or(0)),
        2,
    );
    checks.eq_i64(
        "first_change_left_start_0",
        at(&response, "/outcome/result/changes/0/left/span/start"),
        0,
    );
    checks.eq_i64(
        "second_change_left_start_7",
        at(&response, "/outcome/result/changes/1/left/span/start"),
        7,
    );
    checks.record(
        "change_order_increasing",
        at(&response, "/outcome/result/changes/0/left/span/start").as_u64()
            < at(&response, "/outcome/result/changes/1/left/span/start").as_u64(),
        "",
    );
    checks.eq_bool(
        "changes_truncated_true",
        at(&response, "/outcome/result/changes_truncated"),
        true,
    );
    checks.eq_bool(
        "has_more_true",
        at(&response, "/outcome/result/has_more"),
        true,
    );
    checks.eq_i64(
        "total_changes_3",
        at(&response, "/outcome/result/total_changes"),
        3,
    );
    checks.eq_i64(
        "limits_applied_max_changes_2",
        at(&response, "/outcome/result/limits_applied/max_changes"),
        2,
    );
    checks.eq_str("status_completed", at(&response, "/status"), "completed");
    reporter.finish_case("limits_max_changes_2", std::mem::take(&mut record), checks);

    let mut checks = Checks::new();
    let mc0 = text_with_limits(
        "wire-lim-mc0",
        left,
        right,
        make_limits(67_108_864, 4_194_304, 0),
    );
    let mut record = single_request_case(
        cli,
        "limits_max_changes_0",
        &mc0,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.record(
        "changes_empty",
        at(&response, "/outcome/result/changes")
            .as_array()
            .map(|a| a.is_empty())
            .unwrap_or(false),
        "",
    );
    checks.eq_bool(
        "changes_truncated_true",
        at(&response, "/outcome/result/changes_truncated"),
        true,
    );
    checks.eq_bool(
        "has_more_true",
        at(&response, "/outcome/result/has_more"),
        true,
    );
    checks.eq_i64(
        "total_changes_3",
        at(&response, "/outcome/result/total_changes"),
        3,
    );
    checks.eq_i64(
        "limits_applied_max_changes_0",
        at(&response, "/outcome/result/limits_applied/max_changes"),
        0,
    );
    checks.eq_str("status_completed", at(&response, "/status"), "completed");
    reporter.finish_case("limits_max_changes_0", std::mem::take(&mut record), checks);

    let mut checks = Checks::new();
    let rb = text_with_limits(
        "wire-lim-rb",
        left,
        right,
        make_limits(67_108_864, 1, 10_000),
    );
    let mut record = single_request_case(
        cli,
        "limits_return_bytes_small",
        &rb,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.record(
        "changes_empty",
        at(&response, "/outcome/result/changes")
            .as_array()
            .map(|a| a.is_empty())
            .unwrap_or(false),
        "",
    );
    checks.eq_bool(
        "changes_truncated_true",
        at(&response, "/outcome/result/changes_truncated"),
        true,
    );
    checks.eq_bool(
        "has_more_true",
        at(&response, "/outcome/result/has_more"),
        true,
    );
    checks.eq_i64(
        "total_changes_3",
        at(&response, "/outcome/result/total_changes"),
        3,
    );
    checks.eq_i64(
        "limits_applied_return_bytes_1",
        at(&response, "/outcome/result/limits_applied/return_bytes"),
        1,
    );
    checks.eq_str("status_completed", at(&response, "/status"), "completed");
    reporter.finish_case(
        "limits_return_bytes_small",
        std::mem::take(&mut record),
        checks,
    );
}

fn old_schema_precedence_case(cli: &Path, reporter: &mut Reporter) {
    let mut checks = Checks::new();
    let mut request = unsupported_request("wire-old-xml");
    request["request"]["schema_version"] = json!("draft-1");
    let mut record = single_request_case(
        cli,
        "old_schema_precedence",
        &request,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_str(
        "request_id_preserved",
        at(&response, "/request_id"),
        "wire-old-xml",
    );
    checks.eq_str("format_preserved", at(&response, "/format"), "yaml");
    checks.eq_str("status_failed", at(&response, "/status"), "failed");
    checks.eq_str(
        "outcome_kind_error",
        at(&response, "/outcome/kind"),
        "error",
    );
    checks.eq_str(
        "error_code_invalid_request_not_unsupported_format",
        at(&response, "/outcome/error/code"),
        "invalid_request",
    );
    checks.eq_bool(
        "jsonl_framing_ok_true",
        at(&record, "/cli_jsonl_raw_stdout/2/framing_ok"),
        true,
    );
    checks.eq_i64(
        "jsonl_error_count_1",
        at(&record, "/cli_jsonl_raw_stdout/2/error_count"),
        1,
    );
    record["note"] = json!("draft-1 schema takes precedence over the explicit unknown format yaml; framing stays valid and exit code is 0");
    reporter.finish_case("old_schema_precedence", record, checks);
}

fn legacy_request_cases(cli: &Path, reporter: &mut Reporter) {
    // Legacy text request omitting options/fallbacks and optional rule fields.
    let full_text = text_request("wire-legacy-text", "alpha\nbeta\n", "alpha\ngamma\n");
    let mut legacy_text = full_text.clone();
    legacy_text["request"]
        .as_object_mut()
        .expect("request object")
        .remove("options");
    legacy_text["request"]
        .as_object_mut()
        .expect("request object")
        .remove("fallbacks");
    legacy_text["request"]["rules"]["text"] = json!({"ignore_case": false});
    let mut checks = Checks::new();
    let mut record = single_request_case(
        cli,
        "legacy_text_request_missing_optional_fields",
        &legacy_text,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_str("status_completed", at(&response, "/status"), "completed");
    let full_text_response = sdk_compare(&full_text).unwrap_or(Value::Null);
    checks.eq_value(
        "response_equals_full_default_request",
        &response,
        &full_text_response,
    );
    record["note"] = json!("diff-engine/1 legacy request without options/fallbacks/optional text rule fields deserializes via serde defaults and matches the explicit default request");
    reporter.finish_case(
        "legacy_text_request_missing_optional_fields",
        record,
        checks,
    );

    // Legacy CSV request omitting options/fallbacks, text rules and optional csv rule fields.
    let full_csv = csv_request("wire-legacy-csv", "utf8", REVIEW_LHS, WITHIN_RHS);
    let mut legacy_csv = full_csv.clone();
    legacy_csv["request"]
        .as_object_mut()
        .expect("request object")
        .remove("options");
    legacy_csv["request"]
        .as_object_mut()
        .expect("request object")
        .remove("fallbacks");
    legacy_csv["request"]["rules"] = json!({
        "csv": {"key": "id", "column": "score", "absolute_tolerance": "0.05"}
    });
    let mut checks = Checks::new();
    let record = single_request_case(
        cli,
        "legacy_csv_request_missing_optional_fields",
        &legacy_csv,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_str("status_completed", at(&response, "/status"), "completed");
    let full_csv_response = sdk_compare(&full_csv).unwrap_or(Value::Null);
    checks.eq_value(
        "response_equals_full_default_request",
        &response,
        &full_csv_response,
    );
    checks.eq_str(
        "semantic_verdict_equivalent",
        at(&response, "/outcome/result/semantic/verdict"),
        "equivalent",
    );
    checks.eq_str(
        "change_importance_minor",
        at(&response, "/outcome/result/changes/0/importance"),
        "minor",
    );
    reporter.finish_case("legacy_csv_request_missing_optional_fields", record, checks);
}

fn legacy_result_case(cli: &Path, reporter: &mut Reporter) {
    let request = csv_request(
        "wire-legacy-result",
        "utf8",
        "id,score\n1,10.00\n",
        "id,score\n1,ten\n",
    );
    let mut checks = Checks::new();
    let mut record = single_request_case(
        cli,
        "legacy_compare_result_missing_optional_fields",
        &request,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let result_value = at(&record, "/cli_json/outcome/result").clone();
    let type_fallbacks_present = result_value["type_fallbacks"]
        .as_array()
        .map(|items| !items.is_empty())
        .unwrap_or(false);
    checks.record(
        "fixture_has_type_fallbacks",
        type_fallbacks_present,
        format!("type_fallbacks={}", result_value["type_fallbacks"]),
    );
    checks.record(
        "fixture_has_semantic_adapter_invoked_true",
        result_value["semantic_adapter_invoked"] == Value::Bool(true),
        format!("value={}", result_value["semantic_adapter_invoked"]),
    );
    let mut legacy_result = result_value.clone();
    if let Some(object) = legacy_result.as_object_mut() {
        object.remove("type_fallbacks");
        object.remove("semantic_adapter_invoked");
    }
    checks.record(
        "legacy_fields_removed",
        legacy_result.get("type_fallbacks").is_none()
            && legacy_result.get("semantic_adapter_invoked").is_none(),
        "",
    );
    let parsed: Result<diff_sdk::CompareResult, _> = serde_json::from_value(legacy_result.clone());
    let (deser_ok, validate_ok, verdict_ok) = match parsed {
        Ok(result) => (
            true,
            result.validate().is_ok(),
            result.semantic.verdict == diff_sdk::SemanticVerdict::Different,
        ),
        Err(_) => (false, false, false),
    };
    checks.record("legacy_compare_result_deserializes", deser_ok, "");
    checks.record("legacy_compare_result_validates", validate_ok, "");
    checks.record(
        "legacy_semantic_verdict_preserved_different",
        verdict_ok,
        "",
    );
    record["legacy_result_without_optional_fields"] = legacy_result;
    record["legacy_fields_valid"] = json!({"deserialized": deser_ok, "validated": validate_ok, "verdict_preserved": verdict_ok});
    record["note"] = json!("old CompareResult JSON without type_fallbacks/semantic_adapter_invoked deserializes with serde defaults and passes validate()");
    reporter.finish_case(
        "legacy_compare_result_missing_optional_fields",
        record,
        checks,
    );
}

fn jsonl_schema_invalid_then_same_id_case(cli: &Path, reporter: &mut Reporter) {
    let mut checks = Checks::new();
    let invalid_line = r#"{"format":"text","request":{"schema_version":"diff-engine/1","request_id":"reuse-id","scope":"s","left":{"locator":"l"},"right":{"locator":"r"},"mode":"semantic","profile":{"id":"text/default","rule_revision":"1"},"rules":{"text":{}},"limits":{"read_bytes":67108864,"decode_item_bytes":4194304,"return_bytes":4194304,"max_changes":10000,"time_ms":60000}}}"#;
    let valid = text_request("reuse-id", "alpha\nbeta\n", "alpha\ngamma\n");
    let input = format!(
        "{}\n{}\n",
        invalid_line,
        serde_json::to_string(&valid).unwrap_or_default()
    );
    let run = exec_cli(cli, &["jsonl"], input.as_bytes());
    checks.eq_exit("cli_jsonl_exit_code", run.exit_code, 1);
    checks.record(
        "cli_jsonl_stderr_empty",
        run.stderr.trim().is_empty(),
        format!("stderr={:?}", run.stderr),
    );
    let jsonl = parse_jsonl_stdout(&run.stdout);
    checks.record(
        "cli_jsonl_every_line_parses_as_json",
        jsonl.line_errors == 0 && jsonl.raw_lines.len() == 6,
        format!(
            "raw_lines={}, line_errors={}",
            jsonl.raw_lines.len(),
            jsonl.line_errors
        ),
    );
    checks.record(
        "cli_jsonl_event_count_is_6",
        jsonl.events.len() == 6,
        format!("events={}", jsonl.events.len()),
    );
    let first_group_ok = if jsonl.events.len() >= 3 {
        check_event_group(
            &jsonl.events[0..3],
            false,
            Some("reuse-id"),
            &mut checks,
            "line_0_",
        )
    } else {
        false
    };
    let invalid_response = jsonl
        .events
        .get(1)
        .map(|item| item["response"].clone())
        .unwrap_or(Value::Null);
    checks.eq_str(
        "invalid_started_format_text",
        at(
            &jsonl.events.first().cloned().unwrap_or(Value::Null),
            "/format",
        ),
        "text",
    );
    checks.eq_str(
        "invalid_response_request_id",
        at(&invalid_response, "/request_id"),
        "reuse-id",
    );
    checks.eq_str(
        "invalid_response_format",
        at(&invalid_response, "/format"),
        "text",
    );
    checks.eq_str(
        "invalid_response_status_failed",
        at(&invalid_response, "/status"),
        "failed",
    );
    checks.eq_str(
        "invalid_response_code_invalid_request",
        at(&invalid_response, "/outcome/error/code"),
        "invalid_request",
    );
    let second_group_ok = if jsonl.events.len() >= 6 {
        check_event_group(
            &jsonl.events[3..6],
            true,
            Some("reuse-id"),
            &mut checks,
            "line_1_",
        )
    } else {
        false
    };
    let valid_response = jsonl
        .events
        .get(4)
        .map(|item| item["response"].clone())
        .unwrap_or(Value::Null);
    let sdk_valid = sdk_compare(&valid).unwrap_or(Value::Null);
    checks.eq_value(
        "valid_same_id_line_executes_and_equals_sdk",
        &valid_response,
        &sdk_valid,
    );
    checks.eq_str(
        "valid_same_id_status_completed",
        at(&valid_response, "/status"),
        "completed",
    );
    checks.eq_str(
        "valid_same_id_outcome_pair",
        at(&valid_response, "/outcome/kind"),
        "pair",
    );
    checks.record(
        "valid_same_id_not_duplicate_request_id",
        outcome_error_code_of(&valid_response) != Some("duplicate_request_id"),
        "",
    );
    checks.record(
        "valid_same_id_error_count_zero",
        at(
            &jsonl.events.get(5).cloned().unwrap_or(Value::Null),
            "/error_count",
        ) == &json!(0),
        "",
    );

    // Full stream reassembles; the framing-false invalid_request error response
    // is preserved as an error (never a successful compare result).
    let full_result = reassemble_jsonl(&run.stdout);
    let full_responses = full_result.clone().unwrap_or_default();
    checks.record(
        "full_stream_reassembles_including_error_lifecycle",
        full_responses.len() == 2,
        reassemble_status(&full_result).to_string(),
    );
    checks.eq_value(
        "reassembled_first_is_invalid_error_response",
        &full_responses.first().cloned().unwrap_or(Value::Null),
        &invalid_response,
    );
    checks.eq_value(
        "reassembled_second_is_valid_same_id_response",
        &full_responses.get(1).cloned().unwrap_or(Value::Null),
        &sdk_valid,
    );
    let valid_subset = format!("{}\n", jsonl.raw_lines[3..6].join("\n"));
    let subset_result = reassemble_jsonl(&valid_subset);
    checks.record(
        "valid_subset_reassembles_to_one_same_id_response",
        subset_result
            .as_ref()
            .map(|responses| responses.len() == 1 && responses[0] == sdk_valid)
            .unwrap_or(false),
        reassemble_status(&subset_result).to_string(),
    );

    let compare_run = exec_cli(cli, &["compare"], invalid_line.as_bytes());
    checks.eq_exit(
        "cli_compare_invalid_line_exit_code",
        compare_run.exit_code,
        1,
    );
    let (compare_value, compare_purity) = parse_single_json(&compare_run.stdout);
    checks.record("cli_compare_invalid_line_single_json", compare_purity, "");
    checks.eq_value(
        "cli_compare_invalid_line_equals_jsonl_item_response",
        &compare_value,
        &invalid_response,
    );

    let mut comparison = Map::new();
    comparison.insert(
        "valid_same_id_response_vs_sdk".to_string(),
        compare_values(&valid_response, &sdk_valid),
    );
    let expected_reassembled = Value::Array(vec![invalid_response.clone(), sdk_valid.clone()]);
    let reassembled_vs_expected =
        compare_values(&Value::Array(full_responses.clone()), &expected_reassembled);
    comparison.insert(
        "reassembled_vs_expected".to_string(),
        reassembled_vs_expected.clone(),
    );
    let all_equal = first_group_ok
        && second_group_ok
        && reassembled_vs_expected["equal"] == Value::Bool(true)
        && valid_response == sdk_valid;
    let record = json!({
        "kind": "case",
        "case": "jsonl_schema_invalid_then_same_id",
        "request_ids": ["reuse-id", "reuse-id"],
        "sdk": sdk_valid,
        "cli_json": compare_value,
        "cli_jsonl_reassembled": Value::Array(full_responses),
        "cli_jsonl_reassembly": reassemble_status(&full_result),
        "cli_jsonl_raw_stdout": Value::Array(jsonl.events),
        "raw_jsonl": Value::Array(jsonl.raw_lines.iter().map(|line| Value::String(line.clone())).collect()),
        "exit_codes": {"cli_json": compare_run.exit_code, "cli_jsonl": run.exit_code},
        "comparison": Value::Object(comparison),
        "all_equal": all_equal,
        "note": "schema-invalid line preserves extractable raw request_id/format in a framing_ok=false invalid_request lifecycle but does not claim the id; the later valid request with the same id executes normally",
    });
    reporter.finish_case("jsonl_schema_invalid_then_same_id", record, checks);
}

fn outcome_error_code_of(response: &Value) -> Option<&str> {
    if response["outcome"]["kind"] == "error" {
        response["outcome"]["error"]["code"].as_str()
    } else {
        None
    }
}

fn batch_validation_cases(cli: &Path, reporter: &mut Reporter) {
    // (a) batch_id type validation: non-string/non-null is an envelope error.
    let mut checks = Checks::new();
    let item = text_request("wire-bid-item", "alpha\n", "beta\n");
    let mut attempts = Map::new();
    for (label, bad) in [
        ("number", json!(123)),
        ("bool", json!(true)),
        ("array", json!([])),
        ("object", json!({"id": "x"})),
    ] {
        let batch = json!({
            "schema_version": "diff-engine/1",
            "batch_id": bad,
            "requests": [item.clone()]
        });
        let run = exec_cli(
            cli,
            &["batch"],
            &serde_json::to_vec(&batch).unwrap_or_default(),
        );
        let (value, purity) = parse_single_json(&run.stdout);
        let code = at(&value, "/errors/0/code")
            .as_str()
            .unwrap_or("")
            .to_string();
        let field = at(&value, "/errors/0/field")
            .as_str()
            .unwrap_or("")
            .to_string();
        let responses_len = at(&value, "/responses")
            .as_array()
            .map(|a| a.len())
            .unwrap_or(999);
        let batch_id_absent_or_null = value.get("batch_id").map(|id| id.is_null()).unwrap_or(true);
        checks.eq_exit(&format!("batch_id_{label}_exit_code"), run.exit_code, 1);
        checks.record(&format!("batch_id_{label}_stdout_single_json"), purity, "");
        checks.record(
            &format!("batch_id_{label}_stderr_empty"),
            run.stderr.trim().is_empty(),
            format!("stderr={:?}", run.stderr),
        );
        checks.eq_str(
            &format!("batch_id_{label}_error_code"),
            &json!(code),
            "invalid_request",
        );
        checks.eq_str(
            &format!("batch_id_{label}_error_field"),
            &json!(field),
            "batch_id",
        );
        checks.eq_i64(
            &format!("batch_id_{label}_responses_empty"),
            &json!(responses_len),
            0,
        );
        checks.check(
            &format!("batch_id_{label}_response_batch_id_absent"),
            batch_id_absent_or_null,
        );
        checks.eq_i64(
            &format!("batch_id_{label}_total_0"),
            at(&value, "/total"),
            0,
        );
        attempts.insert(
            label.to_string(),
            json!({
                "batch_id_value": batch["batch_id"],
                "exit_code": run.exit_code,
                "error_code": code,
                "error_field": field,
                "responses_len": responses_len,
                "total": value["total"],
                "batch_id_absent_or_null": batch_id_absent_or_null
            }),
        );
    }
    let null_batch = json!({
        "schema_version": "diff-engine/1",
        "batch_id": null,
        "requests": [item.clone()]
    });
    let null_run = exec_cli(
        cli,
        &["batch"],
        &serde_json::to_vec(&null_batch).unwrap_or_default(),
    );
    checks.eq_exit("batch_id_null_exit_code", null_run.exit_code, 0);
    checks.record(
        "batch_id_null_stderr_empty",
        null_run.stderr.trim().is_empty(),
        format!("stderr={:?}", null_run.stderr),
    );
    let (null_value, null_purity) = parse_single_json(&null_run.stdout);
    checks.record("batch_id_null_stdout_single_json", null_purity, "");
    let null_id_ok = null_value
        .get("batch_id")
        .map(|id| id.is_null())
        .unwrap_or(true);
    checks.record("batch_id_null_accepted_absent_or_null", null_id_ok, "");
    checks.eq_i64("batch_id_null_total_1", at(&null_value, "/total"), 1);
    checks.eq_i64(
        "batch_id_null_succeeded_1",
        at(&null_value, "/succeeded"),
        1,
    );
    let sdk_item = sdk_compare(&item).unwrap_or(Value::Null);
    checks.eq_value(
        "batch_id_null_response_equals_sdk",
        at(&null_value, "/responses/0"),
        &sdk_item,
    );
    checks.record(
        "batch_id_null_no_batch_errors",
        at(&null_value, "/errors")
            .as_array()
            .map(|a| a.is_empty())
            .unwrap_or(true),
        "",
    );
    attempts.insert(
        "null".to_string(),
        json!({
            "batch_id_value": null,
            "exit_code": null_run.exit_code,
            "total": null_value["total"],
            "succeeded": null_value["succeeded"],
            "batch_id_absent_or_null": null_id_ok,
            "response_equals_sdk": at(&null_value, "/responses/0") == &sdk_item
        }),
    );
    let null_cmp = compare_values(at(&null_value, "/responses/0"), &sdk_item);
    let record = json!({
        "kind": "case",
        "case": "batch_id_validation",
        "request_ids": ["wire-bid-item"],
        "sdk": sdk_item,
        "cli_json": null_value,
        "cli_jsonl_reassembled": Value::Null,
        "cli_jsonl_raw_stdout": [],
        "raw_jsonl": [],
        "exit_codes": {"cli_json": null_run.exit_code, "cli_jsonl": Value::Null},
        "attempts": Value::Object(attempts),
        "comparison": {"batch_id_null_response_vs_sdk": null_cmp},
        "all_equal": null_id_ok && at(&null_value, "/responses/0") == &sdk_item,
        "note": "number/bool/array/object batch_id values are envelope errors (invalid_request field=batch_id, responses=[], exit 1); null and absent batch_id are accepted",
    });
    reporter.finish_case("batch_id_validation", record, checks);

    // (b) malformed batch item raw-id collision leaves valid item executing.
    let mut checks = Checks::new();
    let valid_collide = text_request("collide", "alpha\n", "beta\n");
    let malformed_collide = json!({
        "format": "csv",
        "request": {"schema_version": "diff-engine/1", "request_id": "collide"}
    });
    let valid_other = text_request("other", "alpha\n", "alpha\n");
    let malformed_other = json!({
        "format": "text",
        "request": {"schema_version": "diff-engine/1", "request_id": "other"}
    });
    let batch = json!({
        "schema_version": "diff-engine/1",
        "batch_id": "collide-batch",
        "requests": [
            valid_collide.clone(),
            malformed_collide,
            valid_other.clone(),
            malformed_other
        ]
    });
    let run = exec_cli(
        cli,
        &["batch"],
        &serde_json::to_vec(&batch).unwrap_or_default(),
    );
    checks.eq_exit("cli_batch_exit_code", run.exit_code, 0);
    checks.record(
        "cli_batch_stderr_empty",
        run.stderr.trim().is_empty(),
        format!("stderr={:?}", run.stderr),
    );
    let (value, purity) = parse_single_json(&run.stdout);
    checks.record("cli_batch_stdout_single_json", purity, "");
    checks.eq_i64("total_4", at(&value, "/total"), 4);
    checks.eq_i64("succeeded_2", at(&value, "/succeeded"), 2);
    checks.eq_i64("failed_2", at(&value, "/failed"), 2);
    let sdk_collide = sdk_compare(&valid_collide).unwrap_or(Value::Null);
    let sdk_other = sdk_compare(&valid_other).unwrap_or(Value::Null);
    checks.eq_value(
        "response_0_valid_collide_completed",
        at(&value, "/responses/0"),
        &sdk_collide,
    );
    checks.eq_str(
        "response_0_status_completed",
        at(&value, "/responses/0/status"),
        "completed",
    );
    checks.eq_str(
        "response_2_valid_other_completed",
        at(&value, "/responses/2/status"),
        "completed",
    );
    checks.eq_value(
        "response_2_other_equals_sdk",
        at(&value, "/responses/2"),
        &sdk_other,
    );
    checks.eq_str(
        "response_1_request_id_preserved",
        at(&value, "/responses/1/request_id"),
        "collide",
    );
    checks.eq_str(
        "response_1_format_preserved",
        at(&value, "/responses/1/format"),
        "csv",
    );
    checks.eq_str(
        "response_1_code_invalid_request",
        at(&value, "/responses/1/outcome/error/code"),
        "invalid_request",
    );
    checks.eq_str(
        "response_3_request_id_preserved",
        at(&value, "/responses/3/request_id"),
        "other",
    );
    checks.eq_str(
        "response_3_format_preserved",
        at(&value, "/responses/3/format"),
        "text",
    );
    checks.eq_str(
        "response_3_code_invalid_request",
        at(&value, "/responses/3/outcome/error/code"),
        "invalid_request",
    );
    let mut no_duplicate_code = true;
    for response in at(&value, "/responses")
        .as_array()
        .cloned()
        .unwrap_or_default()
    {
        if outcome_error_code_of(&response) == Some("duplicate_request_id") {
            no_duplicate_code = false;
        }
    }
    checks.record(
        "no_duplicate_request_id_from_malformed_items",
        no_duplicate_code,
        "",
    );
    let expected_valid = json!([sdk_collide, sdk_other]);
    let valid_views = json!([at(&value, "/responses/0"), at(&value, "/responses/2")]);
    let valid_cmp = compare_values(&valid_views, &expected_valid);
    checks.check(
        "valid_items_equal_direct_sdk",
        valid_cmp["equal"] == Value::Bool(true),
    );
    let record = json!({
        "kind": "case",
        "case": "batch_malformed_item_duplicate_collision",
        "request_ids": ["collide", "collide", "other", "other"],
        "sdk": expected_valid,
        "cli_json": value,
        "cli_jsonl_reassembled": Value::Null,
        "cli_jsonl_raw_stdout": [],
        "raw_jsonl": [],
        "exit_codes": {"cli_json": run.exit_code, "cli_jsonl": Value::Null},
        "comparison": {"valid_items_vs_sdk": valid_cmp},
        "all_equal": valid_cmp["equal"] == Value::Bool(true) && no_duplicate_code,
        "note": "malformed items produce invalid_request placeholders preserving extractable raw id/format and never participate in duplicate-id detection for valid items",
    });
    reporter.finish_case("batch_malformed_item_duplicate_collision", record, checks);

    // (b2) two malformed items sharing the SAME request_id produce two
    // invalid_request placeholders in order and never reserve the id, so a
    // valid item carrying the same id still executes.
    let mut checks = Checks::new();
    let malformed_same_first = json!({
        "format": "csv",
        "request": {"schema_version": "diff-engine/1", "request_id": "same-id"}
    });
    let malformed_same_second = json!({
        "format": "text",
        "request": {"schema_version": "diff-engine/1", "request_id": "same-id"}
    });
    let valid_same_id = text_request("same-id", "alpha\n", "beta\n");
    let sdk_valid_same_id = sdk_compare(&valid_same_id).unwrap_or(Value::Null);
    let batch_same = json!({
        "schema_version": "diff-engine/1",
        "batch_id": "same-id-batch",
        "requests": [
            malformed_same_first,
            malformed_same_second,
            valid_same_id.clone()
        ]
    });
    let run = exec_cli(
        cli,
        &["batch"],
        &serde_json::to_vec(&batch_same).unwrap_or_default(),
    );
    checks.eq_exit("cli_batch_exit_code", run.exit_code, 0);
    checks.record(
        "cli_batch_stderr_empty",
        run.stderr.trim().is_empty(),
        format!("stderr={:?}", run.stderr),
    );
    let (value, purity) = parse_single_json(&run.stdout);
    checks.record("cli_batch_stdout_single_json", purity, "");
    checks.eq_i64("total_3", at(&value, "/total"), 3);
    checks.eq_i64("succeeded_1", at(&value, "/succeeded"), 1);
    checks.eq_i64("failed_2", at(&value, "/failed"), 2);
    checks.eq_str(
        "response_0_request_id_preserved",
        at(&value, "/responses/0/request_id"),
        "same-id",
    );
    checks.eq_str(
        "response_0_format_preserved",
        at(&value, "/responses/0/format"),
        "csv",
    );
    checks.eq_str(
        "response_0_status_failed",
        at(&value, "/responses/0/status"),
        "failed",
    );
    checks.eq_str(
        "response_0_outcome_kind_error",
        at(&value, "/responses/0/outcome/kind"),
        "error",
    );
    checks.eq_str(
        "response_0_code_invalid_request",
        at(&value, "/responses/0/outcome/error/code"),
        "invalid_request",
    );
    checks.eq_str(
        "response_1_request_id_preserved",
        at(&value, "/responses/1/request_id"),
        "same-id",
    );
    checks.eq_str(
        "response_1_format_preserved",
        at(&value, "/responses/1/format"),
        "text",
    );
    checks.eq_str(
        "response_1_status_failed",
        at(&value, "/responses/1/status"),
        "failed",
    );
    checks.eq_str(
        "response_1_outcome_kind_error",
        at(&value, "/responses/1/outcome/kind"),
        "error",
    );
    checks.eq_str(
        "response_1_code_invalid_request",
        at(&value, "/responses/1/outcome/error/code"),
        "invalid_request",
    );
    let mut no_duplicate_code = true;
    for response in at(&value, "/responses")
        .as_array()
        .cloned()
        .unwrap_or_default()
    {
        if outcome_error_code_of(&response) == Some("duplicate_request_id") {
            no_duplicate_code = false;
        }
    }
    checks.record(
        "no_duplicate_request_id_for_duplicate_malformed_items",
        no_duplicate_code,
        "",
    );
    checks.eq_value(
        "response_2_valid_same_id_equals_sdk",
        at(&value, "/responses/2"),
        &sdk_valid_same_id,
    );
    checks.eq_str(
        "response_2_status_completed",
        at(&value, "/responses/2/status"),
        "completed",
    );
    let valid_cmp = compare_values(at(&value, "/responses/2"), &sdk_valid_same_id);
    let record = json!({
        "kind": "case",
        "case": "batch_malformed_items_same_id",
        "request_ids": ["same-id", "same-id", "same-id"],
        "sdk": sdk_valid_same_id,
        "cli_json": value,
        "cli_jsonl_reassembled": Value::Null,
        "cli_jsonl_raw_stdout": [],
        "raw_jsonl": [],
        "exit_codes": {"cli_json": run.exit_code, "cli_jsonl": Value::Null},
        "comparison": {"valid_item_vs_sdk": valid_cmp},
        "all_equal": valid_cmp["equal"] == Value::Bool(true) && no_duplicate_code,
        "note": "two malformed items sharing one request_id yield two ordered invalid_request placeholders (preserving per-item format) with no duplicate_request_id; malformed items do not reserve the id, so a valid item with the same id executes normally",
    });
    reporter.finish_case("batch_malformed_items_same_id", record, checks);

    // (c) empty-string request_id is not a duplicate (batch and JSONL).
    let mut checks = Checks::new();
    let empty_id = text_request("", "alpha\n", "beta\n");
    let direct_empty = sdk_compare(&empty_id).unwrap_or(Value::Null);
    checks.eq_str(
        "direct_status_failed",
        at(&direct_empty, "/status"),
        "failed",
    );
    checks.eq_str(
        "direct_code_invalid_request",
        at(&direct_empty, "/outcome/error/code"),
        "invalid_request",
    );
    let batch_empty_id = json!({
        "schema_version": "diff-engine/1",
        "requests": [empty_id.clone(), empty_id.clone()]
    });
    let batch_run = exec_cli(
        cli,
        &["batch"],
        &serde_json::to_vec(&batch_empty_id).unwrap_or_default(),
    );
    checks.eq_exit("cli_batch_exit_code", batch_run.exit_code, 0);
    let (batch_value, batch_purity) = parse_single_json(&batch_run.stdout);
    checks.record("cli_batch_stdout_single_json", batch_purity, "");
    checks.eq_i64("batch_total_2", at(&batch_value, "/total"), 2);
    checks.eq_i64("batch_succeeded_0", at(&batch_value, "/succeeded"), 0);
    checks.eq_i64("batch_failed_2", at(&batch_value, "/failed"), 2);
    let mut batch_codes_ok = true;
    for index in 0..2 {
        if at(&batch_value, &format!("/responses/{index}")) != &direct_empty {
            batch_codes_ok = false;
        }
        if outcome_error_code_of(at(&batch_value, &format!("/responses/{index}")))
            != Some("invalid_request")
        {
            batch_codes_ok = false;
        }
    }
    checks.record(
        "batch_both_empty_id_responses_invalid_request_equal_sdk",
        batch_codes_ok,
        "",
    );
    let line = serde_json::to_string(&empty_id).unwrap_or_default();
    let jsonl_input = format!("{line}\n{line}\n");
    let jsonl_run = exec_cli(cli, &["jsonl"], jsonl_input.as_bytes());
    checks.eq_exit("cli_jsonl_exit_code", jsonl_run.exit_code, 0);
    checks.record(
        "cli_jsonl_stderr_empty",
        jsonl_run.stderr.trim().is_empty(),
        format!("stderr={:?}", jsonl_run.stderr),
    );
    let jsonl = parse_jsonl_stdout(&jsonl_run.stdout);
    checks.record("cli_jsonl_all_lines_parse", jsonl.line_errors == 0, "");
    let mut jsonl_ok = jsonl.events.len() == 6;
    for group in jsonl.events.chunks(3) {
        jsonl_ok &= check_event_group(group, true, None, &mut checks, "jsonl_empty_id_");
        if group.get(1).map(|item| &item["response"]) != Some(&direct_empty) {
            jsonl_ok = false;
        }
    }
    checks.record(
        "jsonl_both_empty_id_responses_invalid_request",
        jsonl_ok,
        "",
    );
    let reassembled = reassemble_jsonl(&jsonl_run.stdout);
    let reassembled_values = reassembled.clone().unwrap_or_default();
    let expected_pair = json!([direct_empty.clone(), direct_empty.clone()]);
    checks.record(
        "jsonl_reassembles_two_invalid_request_responses",
        reassembled_values == vec![direct_empty.clone(), direct_empty.clone()],
        reassemble_status(&reassembled).to_string(),
    );
    let batch_cmp = compare_values(at(&batch_value, "/responses"), &expected_pair);
    let jsonl_cmp = compare_values(&Value::Array(reassembled_values.clone()), &expected_pair);
    let record = json!({
        "kind": "case",
        "case": "empty_request_id_not_duplicate",
        "request_ids": ["", ""],
        "sdk": direct_empty,
        "cli_json": batch_value,
        "cli_jsonl_reassembled": Value::Array(reassembled_values.clone()),
        "cli_jsonl_reassembly": reassemble_status(&reassembled),
        "cli_jsonl_raw_stdout": Value::Array(jsonl.events.clone()),
        "raw_jsonl": Value::Array(jsonl.raw_lines.iter().map(|line| Value::String(line.clone())).collect()),
        "exit_codes": {"cli_json": batch_run.exit_code, "cli_jsonl": jsonl_run.exit_code},
        "comparison": {
            "batch_responses_vs_sdk": batch_cmp,
            "jsonl_reassembled_vs_sdk": jsonl_cmp
        },
        "all_equal": batch_codes_ok && jsonl_ok && reassembled_values.len() == 2
            && batch_cmp["equal"] == Value::Bool(true)
            && jsonl_cmp["equal"] == Value::Bool(true),
        "note": "empty-string request_id items are never treated as duplicates; each runs and fails with request-level invalid_request",
    });
    reporter.finish_case("empty_request_id_not_duplicate", record, checks);

    // (d) empty batch is valid with zero totals.
    let mut checks = Checks::new();
    let empty_batch = json!({"schema_version": "diff-engine/1", "requests": []});
    let run = exec_cli(
        cli,
        &["batch"],
        &serde_json::to_vec(&empty_batch).unwrap_or_default(),
    );
    checks.eq_exit("cli_batch_exit_code", run.exit_code, 0);
    checks.record(
        "cli_batch_stderr_empty",
        run.stderr.trim().is_empty(),
        format!("stderr={:?}", run.stderr),
    );
    let (value, purity) = parse_single_json(&run.stdout);
    checks.record("cli_batch_stdout_single_json", purity, "");
    let direct_empty_batch = sdk_batch(&[]).unwrap_or(Value::Null);
    checks.eq_i64("total_0", at(&value, "/total"), 0);
    checks.eq_i64("succeeded_0", at(&value, "/succeeded"), 0);
    checks.eq_i64("failed_0", at(&value, "/failed"), 0);
    checks.record(
        "responses_empty",
        at(&value, "/responses")
            .as_array()
            .map(|a| a.is_empty())
            .unwrap_or(false),
        "",
    );
    checks.record(
        "errors_empty_or_absent",
        value
            .get("errors")
            .map(|errors| errors.as_array().map(|a| a.is_empty()).unwrap_or(true))
            .unwrap_or(true),
        "",
    );
    let cmp = compare_values(&value, &direct_empty_batch);
    checks.check(
        "equals_direct_sdk_empty_batch",
        cmp["equal"] == Value::Bool(true),
    );
    let record = json!({
        "kind": "case",
        "case": "batch_empty",
        "request_ids": [],
        "sdk": direct_empty_batch,
        "cli_json": value,
        "cli_jsonl_reassembled": Value::Null,
        "cli_jsonl_raw_stdout": [],
        "raw_jsonl": [],
        "exit_codes": {"cli_json": run.exit_code, "cli_jsonl": Value::Null},
        "comparison": {"sdk_vs_cli_json": cmp},
        "all_equal": cmp["equal"] == Value::Bool(true),
    });
    reporter.finish_case("batch_empty", record, checks);
}

#[cfg(feature = "directory")]
fn directory_extended_cases(cli: &Path, reporter: &mut Reporter) {
    // Directory complete + partial through a multi-item batch and JSONL.
    let left = TempDir::new("ext-dir-left");
    let right = TempDir::new("ext-dir-right");
    for (name, rhs) in [
        ("boundary.csv", BOUNDARY_RHS),
        ("outside.csv", OUTSIDE_RHS),
        ("within.csv", WITHIN_RHS),
    ] {
        left.write(name, REVIEW_LHS.as_bytes());
        right.write(name, rhs.as_bytes());
    }
    let complete = directory_request("wire-bdir-complete", left.path(), right.path(), true);
    let oleft = TempDir::new("ext-orphan-left");
    let oright = TempDir::new("ext-orphan-right");
    oleft.write("a.txt", b"hello\n");
    oleft.write("orphan.txt", b"only left\n");
    oleft.write("type-conflict", b"file\n");
    oright.write("a.txt", b"hello world\n");
    std::fs::create_dir_all(oright.path().join("type-conflict")).expect("create conflict dir");
    let partial = directory_request("wire-bdir-partial", oleft.path(), oright.path(), false);
    let text = text_request("wire-bdir-text", "alpha\n", "beta\n");
    let requests = vec![complete.clone(), partial.clone(), text.clone()];
    let mut checks = Checks::new();
    let record = batch_case(
        cli,
        "batch_directory_pair",
        "wire-bdir-batch",
        &requests,
        true,
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_i64("total_3", at(&response, "/total"), 3);
    checks.eq_i64("succeeded_3", at(&response, "/succeeded"), 3);
    checks.eq_i64("failed_0", at(&response, "/failed"), 0);
    checks.eq_str(
        "response_0_status_completed",
        at(&response, "/responses/0/status"),
        "completed",
    );
    checks.eq_str(
        "response_0_outcome_directory",
        at(&response, "/responses/0/outcome/kind"),
        "directory",
    );
    checks.eq_str(
        "response_0_report_complete",
        at(&response, "/responses/0/outcome/report/state"),
        "complete",
    );
    checks.eq_str(
        "response_1_status_partial",
        at(&response, "/responses/1/status"),
        "partial",
    );
    checks.eq_str(
        "response_1_outcome_directory",
        at(&response, "/responses/1/outcome/kind"),
        "directory",
    );
    checks.eq_str(
        "response_1_report_partial",
        at(&response, "/responses/1/outcome/report/state"),
        "partial",
    );
    checks.eq_bool(
        "response_1_results_valid_true",
        at(&response, "/responses/1/outcome/report/results_valid"),
        true,
    );
    checks.eq_str(
        "response_2_status_completed",
        at(&response, "/responses/2/status"),
        "completed",
    );
    reporter.finish_case("batch_directory_pair", record, checks);

    // Preflight read_bytes=1: snapshot content hashing skipped and report read_only=false.
    let mut checks = Checks::new();
    let pre_left = TempDir::new("ext-preflight-left");
    let pre_right = TempDir::new("ext-preflight-right");
    pre_left.write("a.txt", b"hello\n");
    pre_right.write("a.txt", b"hello world\n");
    let mut preflight = directory_request(
        "wire-bdir-preflight",
        pre_left.path(),
        pre_right.path(),
        false,
    );
    preflight["request"]["limits"] = make_limits(1, 4_194_304, 10_000);
    let mut record = single_request_case(
        cli,
        "directory_preflight_read_only_false",
        &preflight,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_bool("response_read_only_true", at(&response, "/read_only"), true);
    checks.eq_bool(
        "response_applicable_false",
        at(&response, "/applicable"),
        false,
    );
    checks.eq_str("status_partial", at(&response, "/status"), "partial");
    checks.eq_str(
        "outcome_kind_directory",
        at(&response, "/outcome/kind"),
        "directory",
    );
    checks.eq_str(
        "report_state_partial",
        at(&response, "/outcome/report/state"),
        "partial",
    );
    checks.eq_bool(
        "report_results_valid_true",
        at(&response, "/outcome/report/results_valid"),
        true,
    );
    checks.eq_bool(
        "report_read_only_false",
        at(&response, "/outcome/report/read_only"),
        false,
    );
    let mut all_snapshots_skipped = true;
    for snapshot_key in ["left_before", "right_before", "left_after", "right_after"] {
        let any_skipped = at(
            &response,
            &format!("/outcome/report/{snapshot_key}/entries"),
        )
        .as_array()
        .map(|entries| {
            entries
                .iter()
                .any(|entry| entry["content_hash_skipped"] == true)
        })
        .unwrap_or(false);
        if !any_skipped {
            all_snapshots_skipped = false;
        }
    }
    checks.record(
        "all_snapshots_record_content_hash_skipped",
        all_snapshots_skipped,
        "",
    );
    checks.eq_str(
        "pair_entry_error_limit_exceeded",
        at(
            &response,
            "/outcome/report/entries/0/outcome/result/errors/0/code",
        ),
        "limit_exceeded",
    );
    record["note"] = json!("limits.read_bytes=1 preflight skips snapshot content hashing: report.read_only=false and content_hash_skipped=true while the SDK response keeps read_only=true/applicable=false");
    reporter.finish_case("directory_preflight_read_only_false", record, checks);

    // semantic_threshold_bytes = 0 skips the semantic adapter for every pair.
    let mut checks = Checks::new();
    let tleft = TempDir::new("ext-threshold-left");
    let tright = TempDir::new("ext-threshold-right");
    tleft.write("a.txt", b"hello\n");
    tright.write("a.txt", b"hello world\n");
    let mut threshold =
        directory_request("wire-bdir-threshold0", tleft.path(), tright.path(), false);
    threshold["input"]["semantic_threshold_bytes"] = json!(0);
    let mut record = single_request_case(
        cli,
        "directory_semantic_threshold_zero",
        &threshold,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_str("status_partial", at(&response, "/status"), "partial");
    checks.eq_str(
        "report_state_partial",
        at(&response, "/outcome/report/state"),
        "partial",
    );
    checks.eq_bool(
        "report_results_valid_true",
        at(&response, "/outcome/report/results_valid"),
        true,
    );
    checks.eq_bool(
        "report_read_only_true",
        at(&response, "/outcome/report/read_only"),
        true,
    );
    checks.eq_str(
        "semantic_skip_kind_threshold_exceeded",
        at(
            &response,
            "/outcome/report/entries/0/outcome/semantic_skip/kind",
        ),
        "threshold_exceeded",
    );
    checks.eq_i64(
        "semantic_skip_threshold_bytes_0",
        at(
            &response,
            "/outcome/report/entries/0/outcome/semantic_skip/threshold_bytes",
        ),
        0,
    );
    checks.eq_str(
        "entry_semantic_verdict_unknown",
        at(
            &response,
            "/outcome/report/entries/0/outcome/result/semantic/verdict",
        ),
        "unknown",
    );
    checks.eq_str(
        "entry_semantic_coverage_none",
        at(
            &response,
            "/outcome/report/entries/0/outcome/result/semantic/coverage",
        ),
        "none",
    );
    checks.eq_str(
        "entry_coverage_reason_semantic_threshold_exceeded",
        at(
            &response,
            "/outcome/report/entries/0/outcome/result/coverage/reason",
        ),
        "semantic_threshold_exceeded",
    );
    reporter.finish_case(
        "directory_semantic_threshold_zero",
        std::mem::take(&mut record),
        checks,
    );

    // quick_skip_on_metadata_match with equal size + equal pinned mtime.
    let mut checks = Checks::new();
    let qleft = TempDir::new("ext-quickskip-left");
    let qright = TempDir::new("ext-quickskip-right");
    qleft.write("a.txt", b"AAAA\n");
    qright.write("a.txt", b"BBBB\n");
    let mut quick = directory_request("wire-bdir-quickskip", qleft.path(), qright.path(), false);
    quick["input"]["quick_skip_on_metadata_match"] = json!(true);
    let mut record = single_request_case(
        cli,
        "directory_quick_skip",
        &quick,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_str("status_partial", at(&response, "/status"), "partial");
    checks.eq_str(
        "report_state_partial",
        at(&response, "/outcome/report/state"),
        "partial",
    );
    checks.eq_bool(
        "report_results_valid_true",
        at(&response, "/outcome/report/results_valid"),
        true,
    );
    checks.eq_str(
        "semantic_skip_kind_quick_metadata_match",
        at(
            &response,
            "/outcome/report/entries/0/outcome/semantic_skip/kind",
        ),
        "quick_metadata_match",
    );
    checks.eq_str(
        "entry_result_mode_quick",
        at(&response, "/outcome/report/entries/0/outcome/result/mode"),
        "quick",
    );
    checks.eq_str(
        "entry_metadata_verdict_metadata_match",
        at(
            &response,
            "/outcome/report/entries/0/outcome/result/metadata/verdict",
        ),
        "metadata_match",
    );
    checks.eq_str(
        "entry_bytes_verdict_unknown",
        at(
            &response,
            "/outcome/report/entries/0/outcome/result/bytes/verdict",
        ),
        "unknown",
    );
    checks.check(
        "quick_skip_never_claims_same_or_equivalent",
        at(
            &response,
            "/outcome/report/entries/0/outcome/result/bytes/verdict",
        ) != "same"
            && at(
                &response,
                "/outcome/report/entries/0/outcome/result/semantic/verdict",
            ) != "equivalent",
    );
    reporter.finish_case("directory_quick_skip", std::mem::take(&mut record), checks);
}

#[cfg(not(feature = "directory"))]
fn directory_feature_off_case(cli: &Path, reporter: &mut Reporter) {
    let mut checks = Checks::new();
    let caps_run = exec_cli(cli, &["capabilities"], b"");
    checks.eq_exit("capabilities_exit_code", caps_run.exit_code, 0);
    let (caps, purity) = parse_single_json(&caps_run.stdout);
    checks.record("capabilities_stdout_single_json", purity, "");
    checks.eq_bool(
        "features_directory_inputs_false",
        at(&caps, "/features/directory_inputs"),
        false,
    );
    let formats = at(&caps, "/formats")
        .as_array()
        .cloned()
        .unwrap_or_default();
    let dir_format = formats
        .iter()
        .find(|entry| entry["id"] == "local_directory")
        .cloned()
        .unwrap_or(Value::Null);
    checks.eq_bool(
        "local_directory_format_available_false",
        at(&dir_format, "/available"),
        false,
    );
    let reason = at(&caps, "/unavailable_reasons/local_directory")
        .as_str()
        .map(str::to_string);
    checks.record(
        "local_directory_unavailable_reason_nonempty",
        reason
            .as_deref()
            .map(|r| !r.trim().is_empty())
            .unwrap_or(false),
        format!("reason={reason:?}"),
    );
    let format_reason = at(&dir_format, "/unavailable_reason")
        .as_str()
        .map(str::to_string);
    checks.record(
        "local_directory_format_unavailable_reason_nonempty",
        format_reason
            .as_deref()
            .map(|r| !r.trim().is_empty())
            .unwrap_or(false),
        format!("format_reason={format_reason:?}"),
    );
    let limitations = at(&caps, "/limitations")
        .as_object()
        .cloned()
        .unwrap_or_default();
    checks.record("limitations_present_nonempty", !limitations.is_empty(), "");

    let left = TempDir::new("nofeat-dir-left");
    let right = TempDir::new("nofeat-dir-right");
    left.write("a.txt", b"hello\n");
    right.write("a.txt", b"hello world\n");
    let request = directory_request("wire-nofeat-dir", left.path(), right.path(), false);
    let mut record = single_request_case(
        cli,
        "directory_feature_off",
        &request,
        &SingleExpect {
            compare_exit: 0,
            jsonl_exit: 0,
            framing_ok: true,
            reassemble_ok: true,
        },
        &mut checks,
    );
    let response = record["cli_json"].clone();
    checks.eq_str(
        "request_id_preserved",
        at(&response, "/request_id"),
        "wire-nofeat-dir",
    );
    checks.eq_str("status_failed", at(&response, "/status"), "failed");
    checks.eq_str(
        "outcome_kind_error",
        at(&response, "/outcome/kind"),
        "error",
    );
    checks.eq_str(
        "error_code_unsupported_format",
        at(&response, "/outcome/error/code"),
        "unsupported_format",
    );
    checks.eq_str(
        "error_format_local_directory",
        at(&response, "/outcome/error/format"),
        "local_directory",
    );
    checks.check(
        "jsonl_framing_ok_true",
        at(&record, "/cli_jsonl_raw_stdout/2/framing_ok") == &Value::Bool(true),
    );
    record["note"] = json!("directory feature disabled: capabilities advertise unavailable, directory request returns structured unsupported_format with exit 0");
    record["capabilities"] = caps;
    reporter.finish_case("directory_feature_off", record, checks);
}

fn jsonl_line_endings_case(cli: &Path, reporter: &mut Reporter) {
    let mut checks = Checks::new();
    let first = text_request("wire-crlf-1", "alpha\n", "beta\n");
    let second = text_request("wire-crlf-2", "gamma\n", "delta\n");
    let third = text_request("wire-mixed-3", "one\n", "two\n");
    let sdk_first = sdk_compare(&first).unwrap_or(Value::Null);
    let sdk_second = sdk_compare(&second).unwrap_or(Value::Null);
    let sdk_third = sdk_compare(&third).unwrap_or(Value::Null);

    // CRLF-separated valid lines.
    let crlf_input = format!(
        "{}\r\n{}\r\n",
        serde_json::to_string(&first).unwrap_or_default(),
        serde_json::to_string(&second).unwrap_or_default()
    );
    let crlf_run = exec_cli(cli, &["jsonl"], crlf_input.as_bytes());
    checks.eq_exit("crlf_exit_code", crlf_run.exit_code, 0);
    checks.record("crlf_stderr_empty", crlf_run.stderr.trim().is_empty(), "");
    let crlf_out = parse_jsonl_stdout(&crlf_run.stdout);
    checks.record("crlf_lines_parse", crlf_out.line_errors == 0, "");
    checks.record("crlf_event_count_6", crlf_out.events.len() == 6, "");
    let crlf_lifecycle_ok = crlf_out.events.len() == 6
        && check_event_group(
            &crlf_out.events[0..3],
            true,
            Some("wire-crlf-1"),
            &mut checks,
            "crlf_0_",
        )
        && check_event_group(
            &crlf_out.events[3..6],
            true,
            Some("wire-crlf-2"),
            &mut checks,
            "crlf_1_",
        );
    let crlf_reassembled = reassemble_jsonl(&crlf_run.stdout);
    checks.record(
        "crlf_reassembles_to_sdk_responses",
        crlf_reassembled
            .as_ref()
            .map(|v| v == &vec![sdk_first.clone(), sdk_second.clone()])
            .unwrap_or(false),
        reassemble_status(&crlf_reassembled).to_string(),
    );

    // Mixed CRLF/LF, blank CRLF line, and final valid line without trailing newline.
    let mixed_input = format!(
        "{}\r\n\r\n{}\n   \r\n{}",
        serde_json::to_string(&first).unwrap_or_default(),
        serde_json::to_string(&second).unwrap_or_default(),
        serde_json::to_string(&third).unwrap_or_default()
    );
    let mixed_run = exec_cli(cli, &["jsonl"], mixed_input.as_bytes());
    checks.eq_exit("mixed_exit_code", mixed_run.exit_code, 0);
    checks.record("mixed_stderr_empty", mixed_run.stderr.trim().is_empty(), "");
    let mixed_out = parse_jsonl_stdout(&mixed_run.stdout);
    checks.record("mixed_lines_parse", mixed_out.line_errors == 0, "");
    checks.record(
        "mixed_event_count_9",
        mixed_out.events.len() == 9,
        "blank CRLF lines are ignored",
    );
    let mixed_lifecycle_ok = mixed_out.events.len() == 9
        && check_event_group(
            &mixed_out.events[0..3],
            true,
            Some("wire-crlf-1"),
            &mut checks,
            "mixed_0_",
        )
        && check_event_group(
            &mixed_out.events[3..6],
            true,
            Some("wire-crlf-2"),
            &mut checks,
            "mixed_1_",
        )
        && check_event_group(
            &mixed_out.events[6..9],
            true,
            Some("wire-mixed-3"),
            &mut checks,
            "mixed_2_",
        );
    let mixed_reassembled = reassemble_jsonl(&mixed_run.stdout);
    let expected_mixed = vec![sdk_first.clone(), sdk_second.clone(), sdk_third.clone()];
    let mixed_values = mixed_reassembled.clone().unwrap_or_default();
    let mixed_cmp = compare_values(
        &Value::Array(mixed_values.clone()),
        &Value::Array(expected_mixed.clone()),
    );
    checks.record(
        "mixed_reassembles_including_final_line_without_newline",
        mixed_cmp["equal"] == Value::Bool(true),
        reassemble_status(&mixed_reassembled).to_string(),
    );

    // Invalid final line without trailing newline.
    let bad_final_input = format!(
        "{}\n{{broken with no trailing newline",
        serde_json::to_string(&first).unwrap_or_default()
    );
    let bad_run = exec_cli(cli, &["jsonl"], bad_final_input.as_bytes());
    checks.eq_exit("bad_final_exit_code", bad_run.exit_code, 1);
    checks.record(
        "bad_final_stderr_empty",
        bad_run.stderr.trim().is_empty(),
        "",
    );
    let bad_out = parse_jsonl_stdout(&bad_run.stdout);
    checks.record(
        "bad_final_lines_parse",
        bad_out.line_errors == 0 && bad_out.events.len() == 6,
        "",
    );
    let bad_lifecycle_ok = bad_out.events.len() == 6
        && check_event_group(
            &bad_out.events[0..3],
            true,
            Some("wire-crlf-1"),
            &mut checks,
            "bad_final_0_",
        )
        && check_event_group(
            &bad_out.events[3..6],
            false,
            None,
            &mut checks,
            "bad_final_1_",
        );
    checks.eq_str(
        "bad_final_error_code_invalid_json",
        at(
            &bad_out.events.get(4).cloned().unwrap_or(Value::Null),
            "/response/outcome/error/code",
        ),
        "invalid_json",
    );

    // Blank-only input without trailing newline (spaces, tabs, CRLF-only).
    let mut blank_ok = true;
    for (label, bytes) in [
        ("spaces", &b"   "[..]),
        ("tabs", &b"\t \t"[..]),
        ("crlf_only", &b"\r\n\r\n"[..]),
    ] {
        let run = exec_cli(cli, &["jsonl"], bytes);
        if run.exit_code != Some(0)
            || !run.stdout.trim().is_empty()
            || !run.stderr.trim().is_empty()
        {
            blank_ok = false;
            checks.record(
                &format!("blank_only_{label}_exit0_empty_stdout"),
                false,
                format!(
                    "exit={:?} stdout={:?} stderr={:?}",
                    run.exit_code, run.stdout, run.stderr
                ),
            );
        }
    }
    checks.record("blank_only_inputs_exit0_no_events", blank_ok, "");

    let all_equal = crlf_lifecycle_ok
        && mixed_lifecycle_ok
        && bad_lifecycle_ok
        && mixed_cmp["equal"] == Value::Bool(true)
        && blank_ok;
    let record = json!({
        "kind": "case",
        "case": "jsonl_crlf_and_final_line",
        "request_ids": ["wire-crlf-1", "wire-crlf-2", "wire-mixed-3"],
        "sdk": Value::Array(expected_mixed),
        "cli_json": Value::Null,
        "cli_jsonl_reassembled": Value::Array(mixed_values),
        "cli_jsonl_reassembly": reassemble_status(&mixed_reassembled),
        "cli_jsonl_raw_stdout": Value::Array(mixed_out.events),
        "raw_jsonl": Value::Array(mixed_out.raw_lines.iter().map(|line| Value::String(line.clone())).collect()),
        "crlf_raw_jsonl": Value::Array(crlf_out.raw_lines.iter().map(|line| Value::String(line.clone())).collect()),
        "bad_final_raw_jsonl": Value::Array(bad_out.raw_lines.iter().map(|line| Value::String(line.clone())).collect()),
        "exit_codes": {"cli_json": Value::Null, "cli_jsonl": mixed_run.exit_code, "crlf": crlf_run.exit_code, "bad_final": bad_run.exit_code},
        "comparison": {"mixed_reassembled_vs_sdk": mixed_cmp},
        "all_equal": all_equal,
        "note": "CRLF and mixed CRLF/LF lines, blank CRLF lines, valid final line without newline, invalid final line without newline, and blank-only input without newline",
    });
    reporter.finish_case("jsonl_crlf_and_final_line", record, checks);
}

fn tamper_line(line: &str, mutate: impl FnOnce(&mut Value)) -> String {
    let mut value: Value = serde_json::from_str(line).unwrap_or(Value::Null);
    mutate(&mut value);
    serde_json::to_string(&value).unwrap_or_default()
}

fn reassemble_lines(lines: &[String]) -> Result<Vec<Value>, Value> {
    let text = if lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", lines.join("\n"))
    };
    reassemble_jsonl(&text)
}

fn interrupted_variant(
    name: &str,
    lines: &[String],
    expected_codes: &[&str],
    checks: &mut Checks,
    results: &mut Map<String, Value>,
) {
    let result = reassemble_lines(lines);
    let (rejected, code) = match &result {
        Err(error) => {
            let code = error["code"].as_str().unwrap_or("").to_string();
            (true, code)
        }
        Ok(_) => (false, String::new()),
    };
    let code_ok = expected_codes.contains(&code.as_str());
    checks.record(
        &format!("variant_{name}_rejected"),
        rejected,
        reassemble_status(&result).to_string(),
    );
    checks.record(
        &format!("variant_{name}_error_code"),
        code_ok,
        format!("expected one of {expected_codes:?}, got {code:?}"),
    );
    results.insert(
        name.to_string(),
        json!({"rejected": rejected, "error_code": code, "result": reassemble_status(&result)}),
    );
}

fn jsonl_interrupted_streams_case(cli: &Path, reporter: &mut Reporter) {
    let mut checks = Checks::new();
    let first = text_request("wire-int-1", "alpha\n", "beta\n");
    let second = text_request("wire-int-2", "gamma\n", "delta\n");
    let sdk_first = sdk_compare(&first).unwrap_or(Value::Null);
    let sdk_second = sdk_compare(&second).unwrap_or(Value::Null);
    let input = format!(
        "{}\n{}\n",
        serde_json::to_string(&first).unwrap_or_default(),
        serde_json::to_string(&second).unwrap_or_default()
    );
    let run = exec_cli(cli, &["jsonl"], input.as_bytes());
    checks.eq_exit("cli_jsonl_exit_code", run.exit_code, 0);
    let jsonl = parse_jsonl_stdout(&run.stdout);
    checks.record(
        "base_stream_six_lines_parse",
        jsonl.line_errors == 0 && jsonl.raw_lines.len() == 6,
        format!(
            "raw_lines={}, line_errors={}",
            jsonl.raw_lines.len(),
            jsonl.line_errors
        ),
    );
    let base_result = reassemble_jsonl(&run.stdout);
    let base_reassembled = base_result.clone().unwrap_or_default();
    let expected = Value::Array(vec![sdk_first.clone(), sdk_second.clone()]);
    let base_cmp = compare_values(&Value::Array(base_reassembled.clone()), &expected);
    checks.record(
        "base_stream_reassembles_to_sdk_responses",
        base_cmp["equal"] == Value::Bool(true),
        reassemble_status(&base_result).to_string(),
    );

    let raw = &jsonl.raw_lines;
    let mut results = Map::new();

    // Missing finished on the last group.
    interrupted_variant(
        "missing_finished",
        &raw[..5],
        &["incomplete_stream"],
        &mut checks,
        &mut results,
    );

    // Missing item line in the first group.
    let mut without_item = raw.clone();
    without_item.remove(1);
    interrupted_variant(
        "missing_item",
        &without_item,
        &["incomplete_stream", "invalid_request"],
        &mut checks,
        &mut results,
    );

    // Duplicate finished line.
    let mut duplicate_finished = raw.clone();
    duplicate_finished.push(raw[2].clone());
    interrupted_variant(
        "duplicate_finished",
        &duplicate_finished,
        &["invalid_request", "incomplete_stream"],
        &mut checks,
        &mut results,
    );

    // Missing started (drop first line).
    interrupted_variant(
        "missing_started",
        &raw[1..],
        &["invalid_request"],
        &mut checks,
        &mut results,
    );

    // Status mismatch: finished.status tampered to cancelled while item completed.
    let mut status_mismatch = raw.clone();
    status_mismatch[2] = tamper_line(&raw[2], |value| {
        value["status"] = json!("cancelled");
    });
    interrupted_variant(
        "status_mismatch",
        &status_mismatch,
        &["invalid_request"],
        &mut checks,
        &mut results,
    );

    // Unknown event type line.
    let mut unknown_event = raw.clone();
    unknown_event.insert(
        0,
        json!({"event": "bogus", "schema_version": "diff-engine/1"}).to_string(),
    );
    interrupted_variant(
        "unknown_event",
        &unknown_event,
        &["invalid_request"],
        &mut checks,
        &mut results,
    );

    // Tampered envelope: schema_version on started.
    let mut tampered_schema = raw.clone();
    tampered_schema[0] = tamper_line(&raw[0], |value| {
        value["schema_version"] = json!("diff-engine/0");
    });
    interrupted_variant(
        "tampered_schema_version",
        &tampered_schema,
        &["invalid_request"],
        &mut checks,
        &mut results,
    );

    // Tampered envelope: request_id mismatch on finished.
    let mut tampered_request_id = raw.clone();
    tampered_request_id[2] = tamper_line(&raw[2], |value| {
        value["request_id"] = json!("wire-int-1-tampered");
    });
    interrupted_variant(
        "tampered_request_id",
        &tampered_request_id,
        &["invalid_request"],
        &mut checks,
        &mut results,
    );

    // Tampered envelope: format mismatch between started and item response.
    let mut tampered_format = raw.clone();
    tampered_format[0] = tamper_line(&raw[0], |value| {
        value["format"] = json!("csv");
    });
    interrupted_variant(
        "tampered_format",
        &tampered_format,
        &["invalid_request"],
        &mut checks,
        &mut results,
    );

    // Tampered finished error_count (0 -> 1 for a completed response).
    let mut tampered_error_count = raw.clone();
    tampered_error_count[2] = tamper_line(&raw[2], |value| {
        value["error_count"] = json!(1);
    });
    interrupted_variant(
        "tampered_error_count",
        &tampered_error_count,
        &["invalid_request"],
        &mut checks,
        &mut results,
    );

    // Tampered framing_ok=true -> false for a completed (non-error) response.
    let mut tampered_framing = raw.clone();
    tampered_framing[2] = tamper_line(&raw[2], |value| {
        value["framing_ok"] = json!(false);
    });
    interrupted_variant(
        "tampered_framing_ok_false_for_success",
        &tampered_framing,
        &["invalid_request"],
        &mut checks,
        &mut results,
    );

    // Interleaved events between two requests.
    let interleaved = vec![
        raw[0].clone(),
        raw[3].clone(),
        raw[1].clone(),
        raw[2].clone(),
        raw[4].clone(),
        raw[5].clone(),
    ];
    interrupted_variant(
        "interleaved_events",
        &interleaved,
        &["incomplete_stream", "invalid_request"],
        &mut checks,
        &mut results,
    );

    // Tampered item_index.
    let mut tampered_item_index = raw.clone();
    tampered_item_index[1] = tamper_line(&raw[1], |value| {
        value["item_index"] = json!(1);
    });
    interrupted_variant(
        "tampered_item_index",
        &tampered_item_index,
        &["invalid_request"],
        &mut checks,
        &mut results,
    );

    // Tampered item response status vs finished status (item changed).
    let mut tampered_item_status = raw.clone();
    tampered_item_status[1] = tamper_line(&raw[1], |value| {
        value["response"]["status"] = json!("failed");
    });
    interrupted_variant(
        "tampered_item_status",
        &tampered_item_status,
        &["invalid_request"],
        &mut checks,
        &mut results,
    );

    let variants_all_rejected = results
        .values()
        .all(|entry| entry["rejected"] == Value::Bool(true));
    checks.record("all_tampered_variants_rejected", variants_all_rejected, "");

    let record = json!({
        "kind": "case",
        "case": "jsonl_interrupted_streams",
        "request_ids": ["wire-int-1", "wire-int-2"],
        "sdk": expected,
        "cli_json": Value::Null,
        "cli_jsonl_reassembled": Value::Array(base_reassembled),
        "cli_jsonl_reassembly": reassemble_status(&base_result),
        "cli_jsonl_raw_stdout": Value::Array(jsonl.events),
        "raw_jsonl": Value::Array(raw.iter().map(|line| Value::String(line.clone())).collect()),
        "variant_results": Value::Object(results),
        "exit_codes": {"cli_json": Value::Null, "cli_jsonl": run.exit_code},
        "comparison": {"base_reassembled_vs_sdk": base_cmp},
        "all_equal": base_cmp["equal"] == Value::Bool(true) && variants_all_rejected,
        "note": "reassembly negatives derived from real CLI JSONL output: missing finished/item/started, duplicate finished, status/schema/request_id/format/error_count/framing_ok/item_index/status tampering, unknown event, interleaved events",
    });
    reporter.finish_case("jsonl_interrupted_streams", record, checks);
}

fn repeat_determinism_case(cli: &Path, reporter: &mut Reporter) {
    let mut checks = Checks::new();
    #[cfg_attr(not(feature = "directory"), allow(unused_mut))]
    let mut items: Vec<(&'static str, Value)> = vec![
        (
            "text",
            text_request("wire-rep-text", "alpha\nbeta\n", "alpha\ngamma\n"),
        ),
        (
            "csv_within",
            csv_request("wire-rep-csv-within", "utf8", REVIEW_LHS, WITHIN_RHS),
        ),
        (
            "csv_boundary",
            csv_request("wire-rep-csv-boundary", "utf8", REVIEW_LHS, BOUNDARY_RHS),
        ),
        (
            "csv_outside",
            csv_request("wire-rep-csv-outside", "utf8", REVIEW_LHS, OUTSIDE_RHS),
        ),
        ("unsupported", unsupported_request("wire-rep-unsupported")),
    ];
    // Keep the directory fixtures alive until the end of the case so the
    // repeated directory request runs against real, non-empty roots.
    #[cfg(feature = "directory")]
    let _directory_fixtures = {
        let left = TempDir::new("rep-dir-left");
        let right = TempDir::new("rep-dir-right");
        for (name, rhs) in [
            ("within.csv", WITHIN_RHS),
            ("boundary.csv", BOUNDARY_RHS),
            ("outside.csv", OUTSIDE_RHS),
        ] {
            left.write(name, REVIEW_LHS.as_bytes());
            right.write(name, rhs.as_bytes());
        }
        items.push((
            "directory",
            directory_request("wire-rep-dir", left.path(), right.path(), true),
        ));
        (left, right)
    };
    let request_ids: Vec<String> = items
        .iter()
        .filter_map(|(_, request)| {
            request["request"]["request_id"]
                .as_str()
                .map(str::to_string)
        })
        .collect();
    let requests: Vec<Value> = items.iter().map(|(_, request)| request.clone()).collect();

    let mut sdk_values = Vec::new();
    let mut compare_values_list = Vec::new();
    let mut sdk_stable = true;
    let mut compare_stable = true;
    let mut jsonl_single_stable = true;
    let mut compare_matches_sdk = true;
    let mut jsonl_matches_sdk = true;
    let mut unstable_sdk: Vec<&str> = Vec::new();
    let mut unstable_compare: Vec<&str> = Vec::new();
    let mut unstable_jsonl: Vec<&str> = Vec::new();

    for (label, request) in &items {
        let sdk_a = sdk_compare(request).unwrap_or(Value::Null);
        let sdk_b = sdk_compare(request).unwrap_or(Value::Null);
        if sdk_a != sdk_b {
            sdk_stable = false;
            unstable_sdk.push(label);
        }
        let bytes = serde_json::to_vec(request).unwrap_or_default();
        let c1 = exec_cli(cli, &["compare"], &bytes);
        let c2 = exec_cli(cli, &["compare"], &bytes);
        if c1.exit_code != Some(0) || c2.exit_code != Some(0) || c1.stdout != c2.stdout {
            compare_stable = false;
            unstable_compare.push(label);
        }
        let (c_value, purity) = parse_single_json(&c1.stdout);
        if !purity || c_value != sdk_a {
            compare_matches_sdk = false;
        }
        compare_values_list.push(c_value);

        let line = format!("{}\n", serde_json::to_string(request).unwrap_or_default());
        let j1 = exec_cli(cli, &["jsonl"], line.as_bytes());
        let j2 = exec_cli(cli, &["jsonl"], line.as_bytes());
        if j1.exit_code != Some(0) || j2.exit_code != Some(0) || j1.stdout != j2.stdout {
            jsonl_single_stable = false;
            unstable_jsonl.push(label);
        }
        let reassembled = reassemble_jsonl(&j1.stdout);
        if !reassembled
            .as_ref()
            .map(|v| v.len() == 1 && v[0] == sdk_a)
            .unwrap_or(false)
        {
            jsonl_matches_sdk = false;
        }

        // Validate each repeated request produced its expected (successful
        // where applicable) outcome before equality checks are compared.
        match *label {
            "text" => {
                checks.eq_str("text_status_completed", at(&sdk_a, "/status"), "completed");
                checks.eq_str(
                    "text_outcome_kind_pair",
                    at(&sdk_a, "/outcome/kind"),
                    "pair",
                );
            }
            "csv_within" => {
                checks.eq_str(
                    "csv_within_status_completed",
                    at(&sdk_a, "/status"),
                    "completed",
                );
                checks.eq_str(
                    "csv_within_verdict_equivalent",
                    at(&sdk_a, "/outcome/result/semantic/verdict"),
                    "equivalent",
                );
            }
            "csv_boundary" => {
                checks.eq_str(
                    "csv_boundary_status_completed",
                    at(&sdk_a, "/status"),
                    "completed",
                );
                checks.eq_str(
                    "csv_boundary_verdict_equivalent",
                    at(&sdk_a, "/outcome/result/semantic/verdict"),
                    "equivalent",
                );
            }
            "csv_outside" => {
                checks.eq_str(
                    "csv_outside_status_completed",
                    at(&sdk_a, "/status"),
                    "completed",
                );
                checks.eq_str(
                    "csv_outside_verdict_different",
                    at(&sdk_a, "/outcome/result/semantic/verdict"),
                    "different",
                );
            }
            "unsupported" => {
                checks.eq_str("unsupported_status_failed", at(&sdk_a, "/status"), "failed");
                checks.eq_str(
                    "unsupported_outcome_kind_error",
                    at(&sdk_a, "/outcome/kind"),
                    "error",
                );
                checks.eq_str(
                    "unsupported_error_code_unsupported_format",
                    at(&sdk_a, "/outcome/error/code"),
                    "unsupported_format",
                );
            }
            "directory" => {
                checks.eq_str(
                    "directory_status_completed",
                    at(&sdk_a, "/status"),
                    "completed",
                );
                checks.eq_str(
                    "directory_outcome_kind_directory",
                    at(&sdk_a, "/outcome/kind"),
                    "directory",
                );
                checks.eq_str(
                    "directory_report_state_complete",
                    at(&sdk_a, "/outcome/report/state"),
                    "complete",
                );
                checks.eq_bool(
                    "directory_report_results_valid_true",
                    at(&sdk_a, "/outcome/report/results_valid"),
                    true,
                );
                let entries = at(&sdk_a, "/outcome/report/entries")
                    .as_array()
                    .cloned()
                    .unwrap_or_default();
                checks.record(
                    "directory_report_entries_nonempty",
                    !entries.is_empty(),
                    format!("entries={}", entries.len()),
                );
                checks.eq_i64("directory_report_entry_count_3", &json!(entries.len()), 3);
                let mut rels: Vec<String> = entries
                    .iter()
                    .filter_map(|entry| entry["rel"].as_str().map(str::to_string))
                    .collect();
                rels.sort();
                checks.eq_value(
                    "directory_report_entry_rels",
                    &json!(rels),
                    &json!(["boundary.csv", "outside.csv", "within.csv"]),
                );
            }
            _ => {}
        }
        sdk_values.push(sdk_a);
    }

    let batch_json = json!({
        "schema_version": "diff-engine/1",
        "requests": requests
    });
    let batch_bytes = serde_json::to_vec(&batch_json).unwrap_or_default();
    let b1 = exec_cli(cli, &["batch"], &batch_bytes);
    let b2 = exec_cli(cli, &["batch"], &batch_bytes);
    let batch_stable = b1.exit_code == Some(0)
        && b2.exit_code == Some(0)
        && b1.stdout == b2.stdout
        && b1.stderr.trim().is_empty()
        && b2.stderr.trim().is_empty();
    let (batch_value, batch_purity) = parse_single_json(&b1.stdout);
    let batch_responses = at(&batch_value, "/responses").clone();
    let sdk_batch_value = sdk_batch(&requests).unwrap_or(Value::Null);
    let batch_vs_sdk = compare_values(&batch_value, &sdk_batch_value);

    let mut jsonl_all_input = String::new();
    for request in &requests {
        jsonl_all_input.push_str(&serde_json::to_string(request).unwrap_or_default());
        jsonl_all_input.push('\n');
    }
    let j1 = exec_cli(cli, &["jsonl"], jsonl_all_input.as_bytes());
    let j2 = exec_cli(cli, &["jsonl"], jsonl_all_input.as_bytes());
    let jsonl_all_stable = j1.exit_code == Some(0)
        && j2.exit_code == Some(0)
        && j1.stdout == j2.stdout
        && j1.stderr.trim().is_empty()
        && j2.stderr.trim().is_empty();
    let jsonl_out = parse_jsonl_stdout(&j1.stdout);
    let jsonl_reassembled = reassemble_jsonl(&j1.stdout);
    let jsonl_responses = jsonl_reassembled.clone().unwrap_or_default();
    let jsonl_vs_batch = compare_values(&Value::Array(jsonl_responses.clone()), &batch_responses);

    checks.record(
        "direct_sdk_compare_twice_equal",
        sdk_stable,
        unstable_sdk.join(","),
    );
    checks.record(
        "cli_compare_twice_byte_identical",
        compare_stable,
        unstable_compare.join(","),
    );
    checks.record("cli_compare_matches_sdk", compare_matches_sdk, "");
    checks.record(
        "cli_jsonl_single_twice_byte_identical",
        jsonl_single_stable,
        unstable_jsonl.join(","),
    );
    checks.record("cli_jsonl_single_reassembles_to_sdk", jsonl_matches_sdk, "");
    checks.record("cli_batch_twice_byte_identical", batch_stable, "");
    checks.record(
        "cli_batch_stdout_purity_stderr_empty",
        batch_purity && batch_stable,
        "",
    );
    checks.check(
        "cli_batch_vs_sdk_batch_equal",
        batch_vs_sdk["equal"] == Value::Bool(true),
    );
    checks.record(
        "cli_jsonl_batch_twice_byte_identical",
        jsonl_all_stable && jsonl_out.line_errors == 0,
        format!("line_errors={}", jsonl_out.line_errors),
    );
    checks.check(
        "jsonl_reassembled_vs_batch_responses_equal",
        jsonl_vs_batch["equal"] == Value::Bool(true),
    );

    let sdk_vs_cli_list = compare_values(
        &Value::Array(sdk_values.clone()),
        &Value::Array(compare_values_list.clone()),
    );
    checks.check(
        "cli_compare_list_vs_sdk_list_equal",
        sdk_vs_cli_list["equal"] == Value::Bool(true),
    );
    let all_equal = sdk_stable
        && compare_stable
        && compare_matches_sdk
        && jsonl_single_stable
        && jsonl_matches_sdk
        && batch_stable
        && batch_vs_sdk["equal"] == Value::Bool(true)
        && jsonl_all_stable
        && jsonl_vs_batch["equal"] == Value::Bool(true)
        && sdk_vs_cli_list["equal"] == Value::Bool(true);
    let note = if cfg!(feature = "directory") {
        "same fixed requests (text, CSV within/boundary/outside, unsupported, and a live directory comparison) repeated through direct SDK compare twice and CLI compare/batch/jsonl twice; outputs are byte-identical and the directory result is completed/complete with 3 entries"
    } else {
        "same fixed requests (text, CSV within/boundary/outside, unsupported) repeated through direct SDK compare twice and CLI compare/batch/jsonl twice; outputs are byte-identical; directory feature disabled so no directory request is included"
    };
    let record = json!({
        "kind": "case",
        "case": "repeat_determinism",
        "request_ids": request_ids,
        "sdk": Value::Array(sdk_values.clone()),
        "cli_json": Value::Array(compare_values_list.clone()),
        "cli_batch": batch_value,
        "cli_jsonl_reassembled": Value::Array(jsonl_responses),
        "cli_jsonl_reassembly": reassemble_status(&jsonl_reassembled),
        "cli_jsonl_raw_stdout": Value::Array(jsonl_out.events),
        "raw_jsonl": Value::Array(jsonl_out.raw_lines.iter().map(|line| Value::String(line.clone())).collect()),
        "exit_codes": {"cli_json": 0, "cli_jsonl": j1.exit_code, "cli_batch": b1.exit_code},
        "comparison": {
            "sdk_vs_cli_json": sdk_vs_cli_list,
            "sdk_batch_vs_cli_batch": batch_vs_sdk,
            "jsonl_reassembled_vs_batch_responses": jsonl_vs_batch
        },
        "all_equal": all_equal,
        "note": note,
    });
    reporter.finish_case("repeat_determinism", record, checks);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEST_FILE: AtomicU64 = AtomicU64::new(0);

    const DEFAULT_BUILD_COMMAND: &str = "cargo build --locked --offline -p diff-cli";
    const NODEFAULT_BUILD_COMMAND: &str =
        "cargo build --locked --offline -p diff-cli --no-default-features";

    struct TestFile {
        path: PathBuf,
    }

    impl TestFile {
        fn new(label: &str, bytes: &[u8]) -> Self {
            let id = NEXT_TEST_FILE.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "wire-evidence-unit-{label}-{}-{id}.bin",
                std::process::id()
            ));
            std::fs::write(&path, bytes).expect("write test binary");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    #[test]
    fn check_advertised_features_accepts_matching_values() {
        assert_eq!(check_advertised_features(Some(true), true), Ok(()));
        assert_eq!(check_advertised_features(Some(false), false), Ok(()));
    }

    #[test]
    fn check_advertised_features_rejects_mismatched_values() {
        let reason = check_advertised_features(Some(false), true).unwrap_err();
        assert_eq!(
            reason,
            "advertises features.directory_inputs=Some(false) but this example was compiled with directory=true"
        );
        let reverse = check_advertised_features(Some(true), false).unwrap_err();
        assert_eq!(
            reverse,
            "advertises features.directory_inputs=Some(true) but this example was compiled with directory=false"
        );
        let absent = check_advertised_features(None, true).unwrap_err();
        assert_eq!(
            absent,
            "advertises features.directory_inputs=None but this example was compiled with directory=true"
        );
    }

    #[test]
    fn missing_override_path_reports_exact_diagnostic_without_building() {
        let id = NEXT_TEST_FILE.fetch_add(1, Ordering::SeqCst);
        let missing = std::env::temp_dir().join(format!(
            "wire-evidence-missing-override-{}-{id}.exe",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&missing);
        assert!(!missing.exists(), "missing fixture must not exist");
        let error = resolve_cli_binary_with(
            Some(missing.to_string_lossy().into_owned()),
            true,
            DEFAULT_BUILD_COMMAND,
            || -> Result<PathBuf, String> {
                panic!("build must not run when the override path is missing")
            },
            |_| -> Result<Option<bool>, String> {
                panic!("probe must not run when the override path is missing")
            },
        )
        .unwrap_err();
        assert_eq!(
            error,
            format!(
                "DIFF_ENGINE_CLI_BIN points to a missing file: {}",
                missing.display()
            )
        );
    }

    #[test]
    fn resolve_mismatched_override_reports_exact_stale_binary_diagnostic() {
        let file = TestFile::new("mismatch-dir", b"stale-nodefault-cli");
        let error = resolve_cli_binary_with(
            Some(file.path().to_string_lossy().into_owned()),
            true,
            DEFAULT_BUILD_COMMAND,
            || -> Result<PathBuf, String> { panic!("build must not run for an override") },
            |path| {
                assert_eq!(path, file.path());
                Ok(Some(false))
            },
        )
        .unwrap_err();
        let expected = format!(
            "CLI binary {} advertises features.directory_inputs=Some(false) but this example was compiled with directory=true; rebuild the CLI with `{DEFAULT_BUILD_COMMAND}` or set DIFF_ENGINE_CLI_BIN to a matching binary",
            file.path().display()
        );
        assert_eq!(error, expected);
        assert_eq!(
            feature_mismatch_diagnostic(file.path(), Some(false), true, DEFAULT_BUILD_COMMAND),
            expected
        );

        let reverse_file = TestFile::new("mismatch-nodefault", b"stale-default-cli");
        let reverse_error = resolve_cli_binary_with(
            Some(reverse_file.path().to_string_lossy().into_owned()),
            false,
            NODEFAULT_BUILD_COMMAND,
            || -> Result<PathBuf, String> { panic!("build must not run for an override") },
            |path| {
                assert_eq!(path, reverse_file.path());
                Ok(Some(true))
            },
        )
        .unwrap_err();
        let reverse_expected = format!(
            "CLI binary {} advertises features.directory_inputs=Some(true) but this example was compiled with directory=false; rebuild the CLI with `{NODEFAULT_BUILD_COMMAND}` or set DIFF_ENGINE_CLI_BIN to a matching binary",
            reverse_file.path().display()
        );
        assert_eq!(reverse_error, reverse_expected);

        let absent_error = resolve_cli_binary_with(
            Some(reverse_file.path().to_string_lossy().into_owned()),
            true,
            DEFAULT_BUILD_COMMAND,
            || -> Result<PathBuf, String> { panic!("build must not run for an override") },
            |_| Ok(None),
        )
        .unwrap_err();
        assert_eq!(
            absent_error,
            format!(
                "CLI binary {} advertises features.directory_inputs=None but this example was compiled with directory=true; rebuild the CLI with `{DEFAULT_BUILD_COMMAND}` or set DIFF_ENGINE_CLI_BIN to a matching binary",
                reverse_file.path().display()
            )
        );
    }

    #[test]
    fn resolve_matching_override_succeeds_without_building() {
        let bytes = b"matching-cli-binary";
        let file = TestFile::new("matching", bytes);
        let binary = resolve_cli_binary_with(
            Some(format!("  {}  ", file.path().to_string_lossy())),
            true,
            DEFAULT_BUILD_COMMAND,
            || -> Result<PathBuf, String> { panic!("build must not run for a matching override") },
            |path| {
                assert_eq!(path, file.path());
                Ok(Some(true))
            },
        )
        .expect("matching override must resolve");
        assert_eq!(binary.path, file.path());
        assert_eq!(binary.sha256, sha256_hex(bytes));
        assert!(!binary.build_performed);
        assert!(binary.directory_feature);
        assert_eq!(binary.build_command, DEFAULT_BUILD_COMMAND);
    }

    #[test]
    fn resolve_auto_build_path_sets_build_performed_and_propagates_failures() {
        let file = TestFile::new("auto-built", b"auto-built-cli");
        let build_path = file.path().to_path_buf();
        let built = resolve_cli_binary_with(
            None,
            false,
            NODEFAULT_BUILD_COMMAND,
            || Ok(build_path.clone()),
            |path| {
                assert_eq!(path, build_path.as_path());
                Ok(Some(false))
            },
        )
        .expect("auto-built matching binary must resolve");
        assert!(built.build_performed);
        assert!(!built.directory_feature);
        assert_eq!(built.sha256, sha256_hex(b"auto-built-cli"));

        let failed = resolve_cli_binary_with(
            None,
            true,
            DEFAULT_BUILD_COMMAND,
            || Err("simulated cargo build failure".to_string()),
            |_| -> Result<Option<bool>, String> {
                panic!("probe must not run when the build fails")
            },
        )
        .unwrap_err();
        assert_eq!(failed, "simulated cargo build failure");

        let mismatched = resolve_cli_binary_with(
            None,
            true,
            DEFAULT_BUILD_COMMAND,
            || Ok(build_path.clone()),
            |_| Ok(Some(false)),
        )
        .unwrap_err();
        assert_eq!(
            mismatched,
            format!(
                "CLI binary {} advertises features.directory_inputs=Some(false) but this example was compiled with directory=true; rebuild the CLI with `{DEFAULT_BUILD_COMMAND}` or set DIFF_ENGINE_CLI_BIN to a matching binary",
                build_path.display()
            )
        );
    }
}
