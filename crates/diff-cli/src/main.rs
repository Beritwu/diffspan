//! `diff-cli`: lightweight JSON/JSONL protocol front-end for `diff-sdk`.
//!
//! The CLI only handles argument parsing, standard input/output framing and
//! serialization; all comparison and protocol decisions come from `diff-sdk`.
//! Standard output carries protocol messages only (or help/version text for
//! `--help`/`--version`); all diagnostics go to standard error.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod private_ops;

use std::io::{BufRead, Read, Write};
use std::process::ExitCode;

use diff_sdk::job::{session_framing_error, JobConfig, JobSession};
use diff_sdk::wire::{JsonlSession, LineOutcome, WireEvent};
use diff_sdk::{
    error_response, BatchResponse, CompareResponse, SdkError, SdkErrorCode, SCHEMA_VERSION,
};

const USAGE: &str = "\
USAGE:
    diff-cli capabilities [--pretty]
    diff-cli compare [--pretty]
    diff-cli batch [--pretty]
    diff-cli facts [--pretty]
    diff-cli verify-facts [--pretty]
    diff-cli local-op [--pretty]
    diff-cli private-op [--pretty]
    diff-cli jsonl
    diff-cli session
    diff-cli run [options] -- <cmd> [args...]
    diff-cli vault <init|set|list|delete|open> [options]
    diff-cli --open <file.dsvault|.ds> [options]
    diff-cli --help | -h
    diff-cli --version | -V

COMMANDS:
    capabilities    Print the JSON Capabilities document (does not read stdin)
    compare         Read one JSON SdkRequest from stdin, print one CompareResponse
    batch           Read one JSON BatchRequest from stdin, print one BatchResponse
    facts           Read one JSON SdkRequest from stdin, run compare and emit a ChangeFactsEnvelope
    verify-facts    Read one JSON {envelope, mode, left_utf8, right_utf8, rule_utf8} from stdin, emit ReplayVerdict
    local-op        Read one JSON LocalOpRequest from stdin and execute read-only SDK local operation
    private-op      Read one JSON private operation request from stdin and execute read-only SDK operation
    jsonl           Read JSONL SdkRequests from stdin, print started/item/finished events
    session         Read JSONL diff-sdk/2 job commands (job.create/next_page/job.status/cancel/release), print one JSON reply line per command; jobs live only in this process session.
    vault/open      Manage the encrypted secret vault or open a .dsvault edit session (see `--open`/`vault --help`)

OPTIONS:
    --pretty        Pretty-print the single JSON document (capabilities/compare/batch)
    --help, -h      Show this help text
    --version, -V   Show version text

EXIT CODES:
    0   Valid protocol response (per-request errors stay in the protocol payload)
    1   JSON/framing/IO error (a protocol error message is still written to stdout)
    2   Usage error (unknown command or argument; nothing is written to stdout)
";

/// Hard upper bound on one stdin document. Input larger than this is rejected
/// with a structured protocol error instead of being buffered into memory
/// until the process runs out of RAM.
const MAX_CLI_INPUT_BYTES: u64 = 256 * 1024 * 1024;

/// Hard upper bound on one stdin line for the line-oriented `jsonl` and
/// `session` commands (16 MiB). A larger line is drained and reported as a
/// structured framing error instead of being buffered without limit.
const MAX_STDIN_LINE_BYTES: usize = 16 * 1024 * 1024;

/// Protocol message emitted for a stdin line over the line size limit.
const STDIN_LINE_LIMIT_MESSAGE: &str = "stdin line exceeds maximum size limit";

fn usage_error(message: &str) -> ExitCode {
    eprintln!("diff-cli: {message}");
    eprint!("{USAGE}");
    ExitCode::from(2)
}

// On Unix, Rust's Stdout treats EBADF as a successful write, including
// when redirected to a read-only file. Write through a duplicate so the
// CLI can report the error without taking ownership of the original fd.
#[cfg(unix)]
fn protocol_stdout() -> Option<impl Write> {
    use std::os::fd::AsFd;

    match std::io::stdout().as_fd().try_clone_to_owned() {
        Ok(fd) => Some(std::io::LineWriter::new(std::fs::File::from(fd))),
        Err(error) => {
            eprintln!("diff-cli: failed to open stdout: {error}");
            None
        }
    }
}

#[cfg(not(unix))]
fn protocol_stdout() -> Option<impl Write> {
    Some(std::io::stdout().lock())
}

fn write_stdout(text: &str) -> bool {
    let Some(mut stdout) = protocol_stdout() else {
        return false;
    };
    match stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Ok(()) => true,
        Err(error) => {
            eprintln!("diff-cli: failed to write stdout: {error}");
            false
        }
    }
}

fn emit_encoded(encoded: Result<String, serde_json::Error>) -> bool {
    match encoded {
        Ok(text) => write_stdout(&format!("{text}\n")),
        Err(error) => {
            eprintln!("diff-cli: failed to serialize protocol response: {error}");
            false
        }
    }
}

fn parse_pretty_flags(args: &[String]) -> Option<bool> {
    match args {
        [] => Some(false),
        [flag] if flag == "--pretty" => Some(true),
        _ => None,
    }
}

fn read_stdin_bytes() -> std::io::Result<Vec<u8>> {
    let mut buffer = Vec::new();
    // Read one byte past the cap so an oversized document is detectable;
    // the extra byte bounds memory at MAX_CLI_INPUT_BYTES + 1.
    let read = std::io::stdin()
        .lock()
        .take(MAX_CLI_INPUT_BYTES + 1)
        .read_to_end(&mut buffer)?;
    if read as u64 > MAX_CLI_INPUT_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            InputLimit,
        ));
    }
    Ok(buffer)
}

fn invalid_utf8_response(error: &std::str::Utf8Error) -> CompareResponse {
    error_response(
        None,
        None,
        SdkError::new(
            SdkErrorCode::InvalidJson,
            format!("stdin is not valid UTF-8: {error}"),
        ),
    )
}

/// Structured `limit_exceeded` response for stdin over the CLI input cap.
fn stdin_limit_response(error: &std::io::Error) -> CompareResponse {
    error_response(
        None,
        None,
        SdkError::new(
            SdkErrorCode::LimitExceeded,
            format!("failed to read stdin: {error}"),
        )
        .with_field("stdin"),
    )
}

/// Batch-level `limit_exceeded` envelope for stdin over the CLI input cap.
fn stdin_limit_batch_response(error: &std::io::Error) -> BatchResponse {
    BatchResponse {
        schema_version: SCHEMA_VERSION.to_string(),
        batch_id: None,
        total: 0,
        succeeded: 0,
        failed: 0,
        responses: Vec::new(),
        errors: vec![SdkError::new(
            SdkErrorCode::LimitExceeded,
            format!("failed to read stdin: {error}"),
        )
        .with_field("stdin")],
    }
}

fn invalid_utf8_batch_response(error: &std::str::Utf8Error) -> BatchResponse {
    BatchResponse {
        schema_version: SCHEMA_VERSION.to_string(),
        batch_id: None,
        total: 0,
        succeeded: 0,
        failed: 0,
        responses: Vec::new(),
        errors: vec![SdkError::new(
            SdkErrorCode::InvalidJson,
            format!("stdin is not valid UTF-8: {error}"),
        )],
    }
}

fn io_error_response(error: &std::io::Error) -> CompareResponse {
    error_response(
        None,
        None,
        SdkError::new(
            SdkErrorCode::InvalidJson,
            format!("failed to read stdin: {error}"),
        ),
    )
}

fn io_error_batch_response(error: &std::io::Error) -> BatchResponse {
    BatchResponse {
        schema_version: SCHEMA_VERSION.to_string(),
        batch_id: None,
        total: 0,
        succeeded: 0,
        failed: 0,
        responses: Vec::new(),
        errors: vec![SdkError::new(
            SdkErrorCode::InvalidJson,
            format!("failed to read stdin: {error}"),
        )],
    }
}

/// True when `error` is the bounded-stdin over-limit signal from
/// [`read_stdin_bytes`], which must be reported as `limit_exceeded` rather
/// than a generic stdin read failure.
fn is_input_limit_error(error: &std::io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|source| source.downcast_ref::<InputLimit>().is_some())
}

/// Marker carried as the `io::Error` payload for stdin over the cap.
#[derive(Debug)]
struct InputLimit;

impl std::fmt::Display for InputLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "stdin exceeds the {MAX_CLI_INPUT_BYTES}-byte input limit"
        )
    }
}

impl std::error::Error for InputLimit {}

/// Marker carried as the `io::Error` payload for a stdin line over the bound.
#[derive(Debug)]
struct LineLimit;

impl std::fmt::Display for LineLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(STDIN_LINE_LIMIT_MESSAGE)
    }
}

impl std::error::Error for LineLimit {}

/// True when `error` is the bounded-line over-limit signal from
/// [`read_until_newline_bounded`].
fn is_line_limit_error(error: &std::io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|source| source.downcast_ref::<LineLimit>().is_some())
}

/// Read one line (through `b'\n'`, or EOF) into `buffer` with a hard cap.
///
/// Memory stays bounded by `max_bytes`: once the line exceeds `max_bytes`,
/// the remaining bytes are drained through the next `b'\n'` or EOF without
/// being appended, so the caller can report the oversized line and keep
/// reading following lines cleanly. On success the return value is the
/// number of bytes read into `buffer` (including the trailing `b'\n'`, when
/// present). On overflow returns an [`std::io::ErrorKind::InvalidData`]
/// error whose payload is [`LineLimit`]; `buffer` then holds only a capped
/// prefix of the line and must not be used as content.
fn read_until_newline_bounded<R: BufRead>(
    reader: &mut R,
    buffer: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<usize> {
    buffer.clear();
    let mut total = 0usize;
    let mut exceeded = false;

    loop {
        let (chunk_len, found_newline) = {
            let available = match reader.fill_buf() {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            if available.is_empty() {
                break;
            }
            let newline = available.iter().position(|&byte| byte == b'\n');
            let chunk_len = newline.map_or(available.len(), |index| index + 1);
            if !exceeded {
                let remaining = max_bytes.saturating_sub(total);
                if chunk_len > remaining {
                    buffer.extend_from_slice(&available[..remaining]);
                    exceeded = true;
                } else {
                    buffer.extend_from_slice(&available[..chunk_len]);
                    total += chunk_len;
                }
            }
            (chunk_len, newline.is_some())
        };
        reader.consume(chunk_len);
        if found_newline {
            break;
        }
    }

    if exceeded {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            LineLimit,
        ));
    }
    Ok(total)
}

/// Build the three-event framing-error lifecycle for input that cannot be
/// decoded as UTF-8 JSON (malformed bytes or an empty stdin document).
fn invalid_framing_line(message: String) -> LineOutcome {
    let response = error_response(
        None,
        None,
        SdkError::new(SdkErrorCode::InvalidJson, message),
    );
    let schema_version = response.schema_version.clone();
    let events = vec![
        WireEvent::Started {
            schema_version: schema_version.clone(),
            request_id: None,
            format: None,
        },
        WireEvent::Item {
            schema_version: schema_version.clone(),
            request_id: None,
            item_index: 0,
            response: response.clone(),
        },
        WireEvent::Finished {
            schema_version,
            request_id: None,
            status: response.status,
            item_count: 1,
            error_count: 1,
            framing_ok: false,
        },
    ];
    LineOutcome {
        events,
        framing_ok: false,
    }
}

fn run_capabilities(pretty: bool) -> ExitCode {
    let capabilities = diff_sdk::capabilities();
    let encoded = if pretty {
        serde_json::to_string_pretty(&capabilities)
    } else {
        serde_json::to_string(&capabilities)
    };
    if emit_encoded(encoded) {
        ExitCode::from(0)
    } else {
        ExitCode::from(1)
    }
}

fn run_compare(pretty: bool) -> ExitCode {
    let (response, framing_ok) = match read_stdin_bytes() {
        Ok(bytes) => match std::str::from_utf8(&bytes) {
            Ok(text) => {
                let decoded = diff_sdk::wire::compare_json(text);
                (decoded.value, decoded.framing_ok)
            }
            Err(error) => (invalid_utf8_response(&error), false),
        },
        Err(error) if is_input_limit_error(&error) => (stdin_limit_response(&error), false),
        Err(error) => (io_error_response(&error), false),
    };
    let encoded = if pretty {
        serde_json::to_string_pretty(&response)
    } else {
        serde_json::to_string(&response)
    };
    if !emit_encoded(encoded) {
        return ExitCode::from(1);
    }
    ExitCode::from(if framing_ok { 0 } else { 1 })
}

fn run_batch(pretty: bool) -> ExitCode {
    let (response, framing_ok) = match read_stdin_bytes() {
        Ok(bytes) => match std::str::from_utf8(&bytes) {
            Ok(text) => {
                let decoded = diff_sdk::wire::batch_json(text);
                (decoded.value, decoded.framing_ok)
            }
            Err(error) => (invalid_utf8_batch_response(&error), false),
        },
        Err(error) if is_input_limit_error(&error) => (stdin_limit_batch_response(&error), false),
        Err(error) => (io_error_batch_response(&error), false),
    };
    let encoded = if pretty {
        serde_json::to_string_pretty(&response)
    } else {
        serde_json::to_string(&response)
    };
    if !emit_encoded(encoded) {
        return ExitCode::from(1);
    }
    ExitCode::from(if framing_ok { 0 } else { 1 })
}

/// Hard upper bound on one local file read while producing change facts.
/// Matches the bounded stdin document cap so `facts` can never buffer an
/// arbitrarily large file into memory.
const MAX_FACTS_FILE_BYTES: u64 = MAX_CLI_INPUT_BYTES;

/// Read `reader` into memory with a hard byte cap, reading one byte past the
/// cap so overflow is detectable while memory stays bounded at `max_bytes + 1`.
fn read_reader_bounded<R: Read>(reader: R, label: &str, max_bytes: u64) -> Result<Vec<u8>, String> {
    let mut limited = reader.take(max_bytes.saturating_add(1));
    let mut buffer = Vec::new();
    limited
        .read_to_end(&mut buffer)
        .map_err(|error| format!("failed to read {label}: {error}"))?;
    if buffer.len() as u64 > max_bytes {
        return Err(format!("{label} exceeds the {max_bytes}-byte input limit"));
    }
    Ok(buffer)
}

/// Open and read one local input file under `max_bytes`, failing closed on
/// open/read errors and oversized files instead of substituting empty bytes.
fn read_input_file(path: &str, field: &str, max_bytes: u64) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path)
        .map_err(|error| format!("failed to read {field} `{path}`: {error}"))?;
    read_reader_bounded(file, &format!("{field} `{path}`"), max_bytes)
}

/// Emit a structured `{ "error": ... }` document for `facts` and return the
/// protocol error exit code.
fn facts_error_exit(message: &str) -> ExitCode {
    let err = serde_json::json!({ "error": message });
    let _ = emit_encoded(serde_json::to_string(&err));
    ExitCode::from(1)
}

fn run_facts(pretty: bool) -> ExitCode {
    let raw = match read_stdin_bytes() {
        Ok(bytes) => bytes,
        Err(error) => {
            let err = serde_json::json!({ "error": format!("failed to read stdin: {error}") });
            let _ = emit_encoded(serde_json::to_string(&err));
            return ExitCode::from(1);
        }
    };
    let text = match std::str::from_utf8(&raw) {
        Ok(s) => s,
        Err(error) => {
            let err = serde_json::json!({ "error": format!("stdin is not valid UTF-8: {error}") });
            let _ = emit_encoded(serde_json::to_string(&err));
            return ExitCode::from(1);
        }
    };
    let sdk_req: diff_sdk::SdkRequest = match serde_json::from_str(text) {
        Ok(req) => req,
        Err(error) => {
            let err = serde_json::json!({ "error": format!("invalid SdkRequest JSON: {error}") });
            let _ = emit_encoded(serde_json::to_string(&err));
            return ExitCode::from(1);
        }
    };
    let (left_bytes, right_bytes) = match &sdk_req.input {
        diff_sdk::CompareInput::Inline { left, right } => {
            let left_bytes = match left.decode() {
                Ok(bytes) => bytes,
                Err(error) => {
                    return facts_error_exit(&format!(
                        "failed to decode left inline input: {} ({})",
                        error.message, error.code
                    ));
                }
            };
            let right_bytes = match right.decode() {
                Ok(bytes) => bytes,
                Err(error) => {
                    return facts_error_exit(&format!(
                        "failed to decode right inline input: {} ({})",
                        error.message, error.code
                    ));
                }
            };
            (left_bytes, right_bytes)
        }
        diff_sdk::CompareInput::Files {
            left_path,
            right_path,
        } => {
            let left_bytes = match read_input_file(left_path, "left_path", MAX_FACTS_FILE_BYTES) {
                Ok(bytes) => bytes,
                Err(message) => return facts_error_exit(&message),
            };
            let right_bytes = match read_input_file(right_path, "right_path", MAX_FACTS_FILE_BYTES)
            {
                Ok(bytes) => bytes,
                Err(message) => return facts_error_exit(&message),
            };
            (left_bytes, right_bytes)
        }
        diff_sdk::CompareInput::LocalDirectory { .. } => (Vec::new(), Vec::new()),
    };
    let rule_bytes = serde_json::to_vec(&sdk_req.request.rules).unwrap_or_default();
    let response = diff_sdk::compare(&sdk_req);
    let envelope = match diff_sdk::change_facts::facts_from_compare_response(
        &response,
        &left_bytes,
        &right_bytes,
        &rule_bytes,
    ) {
        Ok(env) => env,
        Err(msg) => {
            let err = serde_json::json!({ "error": msg });
            let _ = emit_encoded(serde_json::to_string(&err));
            return ExitCode::from(1);
        }
    };
    let encoded = if pretty {
        serde_json::to_string_pretty(&envelope)
    } else {
        serde_json::to_string(&envelope)
    };
    if emit_encoded(encoded) {
        ExitCode::from(0)
    } else {
        ExitCode::from(1)
    }
}

#[cfg(feature = "cli-legacy")]
fn run_local_op(pretty: bool) -> ExitCode {
    let raw = match read_stdin_bytes() {
        Ok(bytes) => bytes,
        Err(error) if is_input_limit_error(&error) => {
            let err = serde_json::json!({
                "ok": false,
                "read_only": true,
                "applicable": false,
                "op": "",
                "error": SdkError::new(SdkErrorCode::LimitExceeded, format!("failed to read stdin: {error}")).with_field("stdin")
            });
            let _ = emit_encoded(serde_json::to_string(&err));
            return ExitCode::from(1);
        }
        Err(error) => {
            let err = serde_json::json!({
                "ok": false,
                "read_only": true,
                "applicable": false,
                "op": "",
                "error": { "code": "invalid_json", "message": format!("failed to read stdin: {error}") }
            });
            let _ = emit_encoded(serde_json::to_string(&err));
            return ExitCode::from(1);
        }
    };
    let text = match std::str::from_utf8(&raw) {
        Ok(s) => s,
        Err(error) => {
            let err = serde_json::json!({
                "ok": false,
                "read_only": true,
                "applicable": false,
                "op": "",
                "error": { "code": "invalid_json", "message": format!("stdin is not valid UTF-8: {error}") }
            });
            let _ = emit_encoded(serde_json::to_string(&err));
            return ExitCode::from(1);
        }
    };
    let req: diff_sdk::local_ops::LocalOpRequest = match serde_json::from_str(text) {
        Ok(r) => r,
        Err(error) => {
            let err = serde_json::json!({
                "ok": false,
                "read_only": true,
                "applicable": false,
                "op": "",
                "error": { "code": "invalid_json", "message": format!("invalid LocalOpRequest JSON: {error}") }
            });
            let _ = emit_encoded(serde_json::to_string(&err));
            return ExitCode::from(1);
        }
    };
    let resp = diff_sdk::local_ops::execute_local_op(&req);
    let encoded = if pretty {
        serde_json::to_string_pretty(&resp)
    } else {
        serde_json::to_string(&resp)
    };
    if emit_encoded(encoded) {
        ExitCode::from(0)
    } else {
        ExitCode::from(1)
    }
}

#[cfg(not(feature = "cli-legacy"))]
fn run_local_op(_pretty: bool) -> ExitCode {
    let err = serde_json::json!({
        "ok": false,
        "read_only": true,
        "applicable": false,
        "op": "",
        "error": {
            "code": "unsupported_format",
            "message": "local-op is disabled in default build (enable feature cli-legacy)"
        }
    });
    let _ = emit_encoded(serde_json::to_string(&err));
    ExitCode::from(1)
}

fn run_private_op(pretty: bool) -> ExitCode {
    if !pretty {
        return private_ops::execute_private_op_from_stdio();
    }
    let raw = match read_stdin_bytes() {
        Ok(bytes) => bytes,
        Err(error) => {
            let code_name = if is_input_limit_error(&error) {
                "limit_exceeded"
            } else {
                "invalid_json"
            };
            let err = serde_json::json!({
                "ok": false,
                "read_only": true,
                "applicable": false,
                "op": "",
                "result": serde_json::Value::Null,
                "error": { "code": code_name, "message": format!("failed to read stdin: {error}") }
            });
            let _ = emit_encoded(serde_json::to_string_pretty(&err));
            return ExitCode::from(1);
        }
    };
    let text = match std::str::from_utf8(&raw) {
        Ok(s) => s,
        Err(error) => {
            let err = serde_json::json!({
                "ok": false,
                "read_only": true,
                "applicable": false,
                "op": "",
                "result": serde_json::Value::Null,
                "error": { "code": "invalid_json", "message": format!("stdin is not valid UTF-8: {error}") }
            });
            let _ = emit_encoded(serde_json::to_string_pretty(&err));
            return ExitCode::from(1);
        }
    };
    let (resp, code) = private_ops::execute_private_op_json(text);
    if emit_encoded(serde_json::to_string_pretty(&resp)) {
        ExitCode::from(u8::try_from(code).unwrap_or(1))
    } else {
        ExitCode::from(1)
    }
}

fn run_verify_facts(pretty: bool) -> ExitCode {
    let raw = match read_stdin_bytes() {
        Ok(bytes) => bytes,
        Err(error) => {
            let err = serde_json::json!({ "error": format!("failed to read stdin: {error}") });
            let _ = emit_encoded(serde_json::to_string(&err));
            return ExitCode::from(1);
        }
    };
    let text = match std::str::from_utf8(&raw) {
        Ok(s) => s,
        Err(error) => {
            let err = serde_json::json!({ "error": format!("stdin is not valid UTF-8: {error}") });
            let _ = emit_encoded(serde_json::to_string(&err));
            return ExitCode::from(1);
        }
    };
    let raw_val: serde_json::Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(error) => {
            let err = serde_json::json!({ "error": format!("invalid verify-facts JSON: {error}") });
            let _ = emit_encoded(serde_json::to_string(&err));
            return ExitCode::from(1);
        }
    };
    let envelope: diff_sdk::change_facts::ChangeFactsEnvelope =
        match serde_json::from_value(raw_val["envelope"].clone()) {
            Ok(v) => v,
            Err(error) => {
                let err = serde_json::json!({ "error": format!("invalid envelope: {error}") });
                let _ = emit_encoded(serde_json::to_string(&err));
                return ExitCode::from(1);
            }
        };
    let mode: diff_sdk::change_facts::ReplayMode =
        match serde_json::from_value(raw_val["mode"].clone()) {
            Ok(v) => v,
            Err(error) => {
                let err = serde_json::json!({ "error": format!("invalid replay mode: {error}") });
                let _ = emit_encoded(serde_json::to_string(&err));
                return ExitCode::from(1);
            }
        };
    let left_utf8 = raw_val.get("left_utf8").and_then(|v| v.as_str());
    let right_utf8 = raw_val.get("right_utf8").and_then(|v| v.as_str());
    let rule_utf8 = raw_val.get("rule_utf8").and_then(|v| v.as_str());
    let verdict = diff_sdk::change_facts::verify_facts_replay(
        &envelope,
        mode,
        left_utf8.map(str::as_bytes),
        right_utf8.map(str::as_bytes),
        rule_utf8.map(str::as_bytes),
    );
    let encoded = if pretty {
        serde_json::to_string_pretty(&verdict)
    } else {
        serde_json::to_string(&verdict)
    };
    if emit_encoded(encoded) {
        ExitCode::from(0)
    } else {
        ExitCode::from(1)
    }
}

fn emit_events<W: Write>(out: &mut W, events: &[WireEvent]) -> bool {
    for event in events {
        let encoded = match serde_json::to_string(event) {
            Ok(text) => text,
            Err(error) => {
                eprintln!("diff-cli: failed to serialize wire event: {error}");
                return false;
            }
        };
        if let Err(error) = writeln!(out, "{encoded}") {
            eprintln!("diff-cli: failed to write stdout: {error}");
            return false;
        }
    }
    if let Err(error) = out.flush() {
        eprintln!("diff-cli: failed to flush stdout: {error}");
        return false;
    }
    true
}

fn run_jsonl() -> ExitCode {
    let stdin = std::io::stdin();
    let mut reader = std::io::BufReader::new(stdin.lock());
    let Some(mut out) = protocol_stdout() else {
        return ExitCode::from(1);
    };
    run_jsonl_stream(&mut reader, &mut out, MAX_STDIN_LINE_BYTES)
}

fn run_jsonl_stream<R: BufRead, W: Write>(
    reader: &mut R,
    out: &mut W,
    max_line_bytes: usize,
) -> ExitCode {
    let mut session = JsonlSession::new();
    let mut buffer: Vec<u8> = Vec::new();
    let mut total_bytes: usize = 0;
    let mut framing_error = false;

    loop {
        match read_until_newline_bounded(reader, &mut buffer, max_line_bytes) {
            Ok(0) => break,
            Ok(read) => total_bytes += read,
            Err(error) if is_line_limit_error(&error) => {
                framing_error = true;
                // An oversized line consumed stdin bytes even though none of
                // them were buffered; keep the zero-byte-stdin check quiet.
                total_bytes = total_bytes.max(1);
                let outcome = invalid_framing_line(STDIN_LINE_LIMIT_MESSAGE.to_string());
                if !emit_events(&mut *out, &outcome.events) {
                    return ExitCode::from(1);
                }
                continue;
            }
            Err(error) => {
                eprintln!("diff-cli: failed to read stdin: {error}");
                let outcome = invalid_framing_line(format!("failed to read stdin: {error}"));
                let _ = emit_events(&mut *out, &outcome.events);
                return ExitCode::from(1);
            }
        }

        let mut end = buffer.len();
        while end > 0 && (buffer[end - 1] == b'\n' || buffer[end - 1] == b'\r') {
            end -= 1;
        }
        let slice = &buffer[..end];
        if slice.is_empty() || slice.iter().all(|byte| byte.is_ascii_whitespace()) {
            continue;
        }
        let outcome = match std::str::from_utf8(slice) {
            Ok(line) => session.process_line(line),
            Err(error) => invalid_framing_line(format!("stdin line is not valid UTF-8: {error}")),
        };
        if !outcome.framing_ok {
            framing_error = true;
        }
        if !emit_events(&mut *out, &outcome.events) {
            return ExitCode::from(1);
        }
    }

    // Zero-byte stdin is an invalid (empty) document, not an empty stream.
    if total_bytes == 0 {
        let outcome =
            invalid_framing_line("empty input; expected JSONL SdkRequest lines".to_string());
        if !emit_events(&mut *out, &outcome.events) {
            return ExitCode::from(1);
        }
        return ExitCode::from(1);
    }

    ExitCode::from(if framing_error { 1 } else { 0 })
}

fn run_session() -> ExitCode {
    let mut session = match JobSession::new(JobConfig::default()) {
        Ok(session) => session,
        Err(error) => {
            let line = session_framing_error(
                None,
                None,
                &format!("failed to start job session: {}", error.message),
            );
            if !write_stdout(&format!("{line}\n")) {
                return ExitCode::from(1);
            }
            return ExitCode::from(1);
        }
    };

    let stdin = std::io::stdin();
    let mut reader = std::io::BufReader::new(stdin.lock());
    let Some(mut out) = protocol_stdout() else {
        return ExitCode::from(1);
    };
    run_session_stream(&mut session, &mut reader, &mut out, MAX_STDIN_LINE_BYTES)
}

fn run_session_stream<R: BufRead, W: Write>(
    session: &mut JobSession,
    reader: &mut R,
    out: &mut W,
    max_line_bytes: usize,
) -> ExitCode {
    let mut buffer: Vec<u8> = Vec::new();
    let mut total_bytes: usize = 0;
    let mut framing_error = false;

    loop {
        match read_until_newline_bounded(reader, &mut buffer, max_line_bytes) {
            Ok(0) => break,
            Ok(read) => total_bytes += read,
            Err(error) if is_line_limit_error(&error) => {
                framing_error = true;
                // An oversized line consumed stdin bytes even though none of
                // them were buffered; keep the zero-byte-stdin check quiet.
                total_bytes = total_bytes.max(1);
                let line = session_framing_error(None, None, STDIN_LINE_LIMIT_MESSAGE);
                if let Err(write_error) = writeln!(out, "{line}").and_then(|()| out.flush()) {
                    eprintln!("diff-cli: failed to write stdout: {write_error}");
                    return ExitCode::from(1);
                }
                continue;
            }
            Err(error) => {
                eprintln!("diff-cli: failed to read stdin: {error}");
                let line = session_framing_error(
                    None,
                    None,
                    &format!("failed to read session input: {error}"),
                );
                let _ = writeln!(out, "{line}").and_then(|()| out.flush());
                session.finish();
                return ExitCode::from(1);
            }
        }

        let mut end = buffer.len();
        while end > 0 && (buffer[end - 1] == b'\n' || buffer[end - 1] == b'\r') {
            end -= 1;
        }
        let slice = &buffer[..end];
        if slice.is_empty() || slice.iter().all(|byte| byte.is_ascii_whitespace()) {
            continue;
        }

        let (reply, framing_ok) = match std::str::from_utf8(slice) {
            Ok(line) => session.process_line(line),
            Err(error) => {
                let message = format!("stdin line is not valid UTF-8: {error}");
                (session_framing_error(None, None, &message), false)
            }
        };
        if !framing_ok {
            framing_error = true;
        }
        if !reply.is_empty() {
            if let Err(error) = writeln!(out, "{reply}").and_then(|()| out.flush()) {
                eprintln!("diff-cli: failed to write stdout: {error}");
                return ExitCode::from(1);
            }
        }
    }

    session.finish();

    // Zero-byte stdin is an invalid (empty) document, not an empty stream.
    if total_bytes == 0 {
        let line = session_framing_error(
            None,
            None,
            "empty input; expected JSONL diff-sdk/2 commands",
        );
        if let Err(error) = writeln!(out, "{line}").and_then(|()| out.flush()) {
            eprintln!("diff-cli: failed to write stdout: {error}");
            return ExitCode::from(1);
        }
        return ExitCode::from(1);
    }

    ExitCode::from(if framing_error { 1 } else { 0 })
}

fn help_text() -> String {
    format!("diff-cli {}\n\n{USAGE}", env!("CARGO_PKG_VERSION"))
}

fn version_text() -> String {
    format!(
        "diff-cli {} (diff-sdk {}, protocol {})",
        env!("CARGO_PKG_VERSION"),
        diff_sdk::SDK_VERSION,
        diff_sdk::PROTOCOL_VERSION
    )
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = args.first() else {
        return usage_error("missing command");
    };
    let rest = &args[1..];

    match command.as_str() {
        "--help" | "-h" if rest.is_empty() => {
            if write_stdout(&help_text()) {
                ExitCode::from(0)
            } else {
                ExitCode::from(1)
            }
        }
        "--version" | "-V" if rest.is_empty() => {
            if write_stdout(&format!("{}\n", version_text())) {
                ExitCode::from(0)
            } else {
                ExitCode::from(1)
            }
        }
        "capabilities" => match parse_pretty_flags(rest) {
            Some(pretty) => run_capabilities(pretty),
            None => usage_error("unknown argument for `capabilities` (expected optional --pretty)"),
        },
        "compare" => match parse_pretty_flags(rest) {
            Some(pretty) => run_compare(pretty),
            None => usage_error("unknown argument for `compare` (expected optional --pretty)"),
        },
        "batch" => match parse_pretty_flags(rest) {
            Some(pretty) => run_batch(pretty),
            None => usage_error("unknown argument for `batch` (expected optional --pretty)"),
        },
        "facts" => match parse_pretty_flags(rest) {
            Some(pretty) => run_facts(pretty),
            None => usage_error("unknown argument for `facts` (expected optional --pretty)"),
        },
        "verify-facts" => match parse_pretty_flags(rest) {
            Some(pretty) => run_verify_facts(pretty),
            None => usage_error("unknown argument for `verify-facts` (expected optional --pretty)"),
        },
        "local-op" => match parse_pretty_flags(rest) {
            Some(pretty) => run_local_op(pretty),
            None => usage_error("unknown argument for `local-op` (expected optional --pretty)"),
        },
        "private-op" => match parse_pretty_flags(rest) {
            Some(pretty) => run_private_op(pretty),
            None => usage_error("unknown argument for `private-op` (expected optional --pretty)"),
        },
        "jsonl" => {
            if rest.is_empty() {
                run_jsonl()
            } else {
                usage_error("`jsonl` does not accept arguments")
            }
        }
        "session" => {
            if rest.is_empty() {
                run_session()
            } else {
                usage_error("`session` does not accept arguments")
            }
        }
        "run" | "vault" => diff_cli::vault_cli::run_subcommand(command.as_str(), rest),
        "--open" => diff_cli::vault_cli::run_subcommand("open", rest),
        other if other.starts_with('-') => usage_error(&format!("unknown flag `{other}`")),
        other => usage_error(&format!("unknown command `{other}`")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn facts_file_reads_fail_closed_on_missing_and_oversized_inputs() {
        let missing_path =
            std::env::temp_dir().join(format!("diff-cli-facts-missing-{}.txt", std::process::id()));
        let message = read_input_file(
            missing_path.to_str().expect("temp path is UTF-8"),
            "left_path",
            MAX_FACTS_FILE_BYTES,
        )
        .expect_err("missing file must fail closed");
        assert!(message.contains("left_path"), "message: {message}");
        assert!(message.contains("failed to read"), "message: {message}");

        // Bounded reader: exactly the limit succeeds, one byte past fails.
        let exactly = read_reader_bounded(std::io::Cursor::new(vec![b'a'; 16]), "left_path", 16)
            .expect("at-limit input is accepted");
        assert_eq!(exactly.len(), 16);
        let over = read_reader_bounded(std::io::Cursor::new(vec![b'a'; 17]), "left_path", 16)
            .expect_err("oversized input must fail closed");
        assert!(over.contains("exceeds"), "message: {over}");

        // Real file read over a small limit reports the field and limit.
        let oversized_path = std::env::temp_dir().join(format!(
            "diff-cli-facts-oversized-{}.txt",
            std::process::id()
        ));
        std::fs::write(&oversized_path, vec![b'b'; 64]).expect("write temp file");
        let message = read_input_file(
            oversized_path.to_str().expect("temp path is UTF-8"),
            "right_path",
            32,
        )
        .expect_err("oversized file must fail closed");
        let _ = std::fs::remove_file(&oversized_path);
        assert!(message.contains("right_path"), "message: {message}");
        assert!(message.contains("exceeds"), "message: {message}");
    }

    fn same_text_request_line(id: &str) -> String {
        let request = diff_sdk::SdkRequest {
            format: None,
            request: diff_sdk::CompareRequest::new(
                id,
                "demo.txt",
                diff_sdk::CompareMode::Semantic,
                diff_sdk::SourceInput::new("left/demo.txt"),
                diff_sdk::SourceInput::new("right/demo.txt"),
            ),
            input: diff_sdk::CompareInput::Inline {
                left: diff_sdk::ByteInput::utf8("alpha\n"),
                right: diff_sdk::ByteInput::utf8("alpha\n"),
            },
        };
        serde_json::to_string(&request).expect("serialize test request")
    }

    fn parse_protocol_lines(out: &[u8]) -> Vec<serde_json::Value> {
        String::from_utf8(out.to_vec())
            .expect("protocol stdout must be UTF-8")
            .lines()
            .map(|line| serde_json::from_str(line).expect("protocol line must be JSON"))
            .collect()
    }

    #[test]
    fn bounded_line_reader_reads_lines_and_rejects_oversized_line_without_full_buffering() {
        let oversized = "x".repeat(4096);
        let input = format!("{{\"ok\":1}}\n{oversized}\n{{\"ok\":2}}\n");
        let mut reader = std::io::BufReader::new(std::io::Cursor::new(input.into_bytes()));
        let mut buffer = Vec::new();
        const CAP: usize = 64;

        let read = read_until_newline_bounded(&mut reader, &mut buffer, CAP)
            .expect("normal line must be read");
        assert_eq!(read, 9);
        assert_eq!(buffer, b"{\"ok\":1}\n");

        let error = read_until_newline_bounded(&mut reader, &mut buffer, CAP)
            .expect_err("oversized line must fail");
        assert!(is_line_limit_error(&error));
        assert_eq!(error.to_string(), STDIN_LINE_LIMIT_MESSAGE);
        assert_eq!(
            buffer.len(),
            CAP,
            "only a capped prefix may be buffered, never the whole line"
        );

        // The oversized line was drained through its newline, so the next
        // line still frames cleanly.
        let read = read_until_newline_bounded(&mut reader, &mut buffer, CAP)
            .expect("line after oversized line must be read");
        assert_eq!(read, 9);
        assert_eq!(buffer, b"{\"ok\":2}\n");
    }

    #[test]
    fn jsonl_stream_processes_multiple_valid_lines() {
        let first = same_text_request_line("stream-first");
        let second = same_text_request_line("stream-second");
        let input = format!("{first}\n\n{second}\n");
        let mut reader = std::io::BufReader::new(std::io::Cursor::new(input.into_bytes()));
        let mut out = Vec::new();

        let code = run_jsonl_stream(&mut reader, &mut out, MAX_STDIN_LINE_BYTES);
        assert_eq!(code, ExitCode::from(0));

        let events = parse_protocol_lines(&out);
        assert_eq!(events.len(), 6, "one lifecycle per non-blank line");
        for (group, request_id) in events.chunks(3).zip(["stream-first", "stream-second"]) {
            assert_eq!(group[0]["event"], "started");
            assert_eq!(group[1]["event"], "item");
            assert_eq!(group[2]["event"], "finished");
            assert_eq!(group[1]["item_index"], 0);
            assert_eq!(group[2]["framing_ok"], true);
            assert_eq!(group[1]["response"]["request_id"], request_id);
            assert_eq!(group[1]["response"]["status"], "completed");
        }
    }

    #[test]
    fn jsonl_stream_reports_oversized_line_and_continues() {
        let first = same_text_request_line("stream-before");
        let last = same_text_request_line("stream-after");
        let cap = first.len().max(last.len()) + 16;
        let oversized = format!("{{\"{}\":0}}", "x".repeat(cap + 1024));
        let input = format!("{first}\n{oversized}\n{last}\n");
        let mut reader = std::io::BufReader::new(std::io::Cursor::new(input.into_bytes()));
        let mut out = Vec::new();

        let code = run_jsonl_stream(&mut reader, &mut out, cap);
        assert_eq!(code, ExitCode::from(1));

        let events = parse_protocol_lines(&out);
        assert_eq!(events.len(), 9, "valid/oversized/valid lifecycles");
        assert_eq!(events[2]["framing_ok"], true);
        assert_eq!(events[1]["response"]["request_id"], "stream-before");

        let framing = &events[3..6];
        assert_eq!(framing[0]["event"], "started");
        assert_eq!(framing[1]["event"], "item");
        assert_eq!(framing[2]["event"], "finished");
        assert_eq!(framing[2]["framing_ok"], false);
        assert_eq!(framing[1]["response"]["status"], "failed");
        assert_eq!(framing[1]["response"]["outcome"]["kind"], "error");
        assert_eq!(
            framing[1]["response"]["outcome"]["error"]["code"],
            "invalid_json"
        );
        assert_eq!(
            framing[1]["response"]["outcome"]["error"]["message"],
            STDIN_LINE_LIMIT_MESSAGE
        );

        assert_eq!(events[8]["framing_ok"], true);
        assert_eq!(events[7]["response"]["request_id"], "stream-after");
    }

    #[test]
    fn session_stream_reports_oversized_line_and_exits_one() {
        let mut session = JobSession::new(JobConfig::default()).expect("job session");
        let oversized = "x".repeat(2048);
        let mut reader = std::io::BufReader::new(std::io::Cursor::new(oversized.into_bytes()));
        let mut out = Vec::new();

        let code = run_session_stream(&mut session, &mut reader, &mut out, 128);
        assert_eq!(code, ExitCode::from(1));

        let replies = parse_protocol_lines(&out);
        assert_eq!(replies.len(), 1);
        let reply = &replies[0];
        assert_eq!(reply["protocol_version"], diff_sdk::JOB_PROTOCOL_VERSION);
        assert_eq!(reply["framing_ok"], false);
        assert_eq!(reply["ok"], false);
        assert_eq!(reply["error"]["code"], "invalid_json");
        assert_eq!(reply["error"]["message"], STDIN_LINE_LIMIT_MESSAGE);
    }
}
