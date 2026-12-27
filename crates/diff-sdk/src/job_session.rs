//! `diff-cli session` JSONL command framing and dispatch for `diff-sdk/2`.
//!
//! Each non-blank input line is one JSON command envelope:
//!
//! ```json
//! {"protocol_version":"diff-sdk/2","schema_version":"diff-engine/1",
//!  "op":"job.create","command_id":"create-1", ...op fields...}
//! ```
//!
//! Supported operations are `job.create`, `job.status`, `next_page`,
//! `cancel` and `release`. Every non-blank line yields exactly one compact
//! JSON reply line. Envelope/framing problems (invalid JSON, wrong or
//! missing versions, unknown ops, wrong field types) are reported with
//! `framing_ok = false` and error code `invalid_json` or `invalid_request`;
//! runtime/domain errors keep `framing_ok = true` with `ok = false` and the
//! serialized [`crate::types::SdkError`].

use serde::Deserialize;
use serde_json::{json, Value};

use crate::page::PageRequest;
use crate::types::{SdkError, SdkErrorCode, SdkRequest};

use super::{JobConfig, JobOptions, JobRuntime, JOB_PROTOCOL_VERSION};

/// Schema version of the `diff-engine/1` request/response envelope.
const SESSION_SCHEMA_VERSION: &str = "diff-engine/1";

/// Build a compact JSON framing-error reply line with code `invalid_json`.
///
/// The CLI uses this for non-UTF-8 lines, empty stdin and session startup
/// failures where no parsed command envelope exists.
pub fn session_framing_error(op: Option<&str>, command_id: Option<&str>, message: &str) -> String {
    let error = SdkError::new(SdkErrorCode::InvalidJson, message);
    json!({
        "protocol_version": JOB_PROTOCOL_VERSION,
        "schema_version": SESSION_SCHEMA_VERSION,
        "command_id": command_id,
        "op": op,
        "framing_ok": false,
        "ok": false,
        "error": error,
    })
    .to_string()
}

/// Build a compact JSON framing-error reply line with code `invalid_request`.
fn framing_invalid_request(
    op: Option<&str>,
    command_id: Option<&str>,
    message: impl Into<String>,
) -> String {
    let error = SdkError::new(SdkErrorCode::InvalidRequest, message);
    json!({
        "protocol_version": JOB_PROTOCOL_VERSION,
        "schema_version": SESSION_SCHEMA_VERSION,
        "command_id": command_id,
        "op": op,
        "framing_ok": false,
        "ok": false,
        "error": error,
    })
    .to_string()
}

/// Build a compact JSON success reply line.
fn success_envelope<T: serde::Serialize>(
    op: &str,
    command_id: Option<&str>,
    job_id: Option<&str>,
    data: &T,
) -> String {
    json!({
        "protocol_version": JOB_PROTOCOL_VERSION,
        "schema_version": SESSION_SCHEMA_VERSION,
        "command_id": command_id,
        "op": op,
        "framing_ok": true,
        "ok": true,
        "job_id": job_id,
        "data": data,
    })
    .to_string()
}

/// Build a compact JSON domain-error reply line (`framing_ok = true`).
fn error_envelope(
    op: &str,
    command_id: Option<&str>,
    job_id: Option<&str>,
    error: &SdkError,
) -> String {
    json!({
        "protocol_version": JOB_PROTOCOL_VERSION,
        "schema_version": SESSION_SCHEMA_VERSION,
        "command_id": command_id,
        "op": op,
        "framing_ok": true,
        "ok": false,
        "job_id": job_id,
        "error": error,
    })
    .to_string()
}

#[derive(Deserialize)]
struct CreatePayload {
    request: SdkRequest,
    #[serde(default)]
    options: JobOptions,
}

#[derive(Deserialize)]
struct JobIdPayload {
    job_id: String,
}

#[derive(Deserialize)]
struct CancelPayload {
    job_id: String,
    #[serde(default)]
    wait_ms: Option<u64>,
}

/// Process-local JSONL job session (`diff-sdk/2`).
///
/// Holds one [`JobRuntime`] for the lifetime of the CLI `session` subcommand.
/// Jobs live only in this process and are shut down when [`JobSession::finish`]
/// is called.
pub struct JobSession {
    runtime: JobRuntime,
    config: JobConfig,
}

impl JobSession {
    /// Create a new session runtime from `config`.
    pub fn new(config: JobConfig) -> Result<Self, SdkError> {
        let runtime = JobRuntime::new(config.clone())?;
        Ok(Self { runtime, config })
    }

    /// Process one input line; returns `(reply_json_line, framing_ok)`.
    ///
    /// Blank or whitespace-only lines return `("", true)` and produce no
    /// reply. Invalid JSON yields `invalid_json`; envelope/version/op/field
    /// type problems yield `invalid_request`; both set `framing_ok = false`.
    /// Valid commands (including domain errors) set `framing_ok = true`.
    pub fn process_line(&mut self, line: &str) -> (String, bool) {
        if line.trim().is_empty() {
            return (String::new(), true);
        }

        let value: Value = match serde_json::from_str(line) {
            Ok(value) => value,
            Err(error) => {
                return (
                    session_framing_error(None, None, &format!("invalid JSON: {error}")),
                    false,
                );
            }
        };

        let Some(object) = value.as_object() else {
            return (
                framing_invalid_request(None, None, "command line must be a JSON object"),
                false,
            );
        };

        // Extract op/command_id for echoing even when framing later fails.
        let op_extracted = match object.get("op") {
            Some(Value::String(op)) => Some(op.clone()),
            _ => None,
        };
        let command_id = match object.get("command_id") {
            None | Some(Value::Null) => None,
            Some(Value::String(id)) => Some(id.clone()),
            Some(_) => {
                return (
                    framing_invalid_request(
                        op_extracted.as_deref(),
                        None,
                        "command_id must be a string or null",
                    ),
                    false,
                );
            }
        };

        let Some(op) = op_extracted.as_deref() else {
            return (
                framing_invalid_request(
                    None,
                    command_id.as_deref(),
                    "missing required string field `op`",
                ),
                false,
            );
        };
        let command_id = command_id.as_deref();

        match object.get("protocol_version") {
            Some(Value::String(version)) if version.as_str() == JOB_PROTOCOL_VERSION => {}
            Some(Value::String(version)) => {
                return (
                    framing_invalid_request(
                        Some(op),
                        command_id,
                        format!(
                            "unsupported protocol_version `{version}` (expected `{JOB_PROTOCOL_VERSION}`)"
                        ),
                    ),
                    false,
                );
            }
            Some(_) => {
                return (
                    framing_invalid_request(
                        Some(op),
                        command_id,
                        "protocol_version must be a string",
                    ),
                    false,
                );
            }
            None => {
                return (
                    framing_invalid_request(
                        Some(op),
                        command_id,
                        "missing required field `protocol_version`",
                    ),
                    false,
                );
            }
        }

        match object.get("schema_version") {
            Some(Value::String(version)) if version.as_str() == SESSION_SCHEMA_VERSION => {}
            Some(Value::String(version)) => {
                return (
                    framing_invalid_request(
                        Some(op),
                        command_id,
                        format!(
                            "unsupported schema_version `{version}` (expected `{SESSION_SCHEMA_VERSION}`)"
                        ),
                    ),
                    false,
                );
            }
            Some(_) => {
                return (
                    framing_invalid_request(
                        Some(op),
                        command_id,
                        "schema_version must be a string",
                    ),
                    false,
                );
            }
            None => {
                return (
                    framing_invalid_request(
                        Some(op),
                        command_id,
                        "missing required field `schema_version`",
                    ),
                    false,
                );
            }
        }

        match op {
            "job.create" => {
                let payload: CreatePayload = match serde_json::from_value(value) {
                    Ok(payload) => payload,
                    Err(error) => {
                        return (
                            framing_invalid_request(
                                Some(op),
                                command_id,
                                format!("invalid job.create fields: {error}"),
                            ),
                            false,
                        );
                    }
                };
                if payload.options.stream.is_some() {
                    let error = SdkError::new(
                        SdkErrorCode::InvalidRequest,
                        "JobSession does not expose a JobStream receiver; omit options.stream and use next_page/status",
                    )
                    .with_field("options.stream");
                    return (
                        error_envelope("job.create", command_id, None, &error),
                        true,
                    );
                }
                match self.runtime.submit(payload.request, payload.options) {
                    Ok(handle) => {
                        let submitted_id = handle.id().to_string();
                        match handle.status() {
                            Ok(status) => {
                                let job_id = status.job_id.clone();
                                (
                                    success_envelope("job.create", command_id, Some(&job_id), &status),
                                    true,
                                )
                            }
                            Err(error) => (
                                error_envelope(
                                    "job.create",
                                    command_id,
                                    Some(&submitted_id),
                                    &error,
                                ),
                                true,
                            ),
                        }
                    }
                    Err(error) => (
                        error_envelope("job.create", command_id, None, &error),
                        true,
                    ),
                }
            }
            "job.status" => {
                let payload: JobIdPayload = match serde_json::from_value(value) {
                    Ok(payload) => payload,
                    Err(error) => {
                        return (
                            framing_invalid_request(
                                Some(op),
                                command_id,
                                format!("invalid job.status fields: {error}"),
                            ),
                            false,
                        );
                    }
                };
                match self.runtime.status(&payload.job_id) {
                    Ok(status) => {
                        let job_id = status.job_id.clone();
                        (
                            success_envelope("job.status", command_id, Some(&job_id), &status),
                            true,
                        )
                    }
                    Err(error) => (
                        error_envelope(
                            "job.status",
                            command_id,
                            Some(&payload.job_id),
                            &error,
                        ),
                        true,
                    ),
                }
            }
            "next_page" => {
                let request: PageRequest = match serde_json::from_value(value) {
                    Ok(request) => request,
                    Err(error) => {
                        return (
                            framing_invalid_request(
                                Some(op),
                                command_id,
                                format!("invalid next_page fields: {error}"),
                            ),
                            false,
                        );
                    }
                };
                match self.runtime.next_page(&request) {
                    Ok(page) => {
                        let job_id = page.job_id.clone();
                        (
                            success_envelope("next_page", command_id, Some(&job_id), &page),
                            true,
                        )
                    }
                    Err(error) => (
                        error_envelope(
                            "next_page",
                            command_id,
                            Some(&request.job_id),
                            &error,
                        ),
                        true,
                    ),
                }
            }
            "cancel" => {
                let payload: CancelPayload = match serde_json::from_value(value) {
                    Ok(payload) => payload,
                    Err(error) => {
                        return (
                            framing_invalid_request(
                                Some(op),
                                command_id,
                                format!("invalid cancel fields: {error}"),
                            ),
                            false,
                        );
                    }
                };
                let wait_ms = payload
                    .wait_ms
                    .unwrap_or(self.config.default_cancel_wait_ms);
                match self.runtime.cancel(&payload.job_id, wait_ms) {
                    Ok(receipt) => {
                        let job_id = receipt.job_id.clone();
                        (
                            success_envelope("cancel", command_id, Some(&job_id), &receipt),
                            true,
                        )
                    }
                    Err(error) => (
                        error_envelope("cancel", command_id, Some(&payload.job_id), &error),
                        true,
                    ),
                }
            }
            "release" => {
                let payload: JobIdPayload = match serde_json::from_value(value) {
                    Ok(payload) => payload,
                    Err(error) => {
                        return (
                            framing_invalid_request(
                                Some(op),
                                command_id,
                                format!("invalid release fields: {error}"),
                            ),
                            false,
                        );
                    }
                };
                match self.runtime.release(&payload.job_id) {
                    Ok(receipt) => {
                        let job_id = receipt.job_id.clone();
                        (
                            success_envelope("release", command_id, Some(&job_id), &receipt),
                            true,
                        )
                    }
                    Err(error) => (
                        error_envelope("release", command_id, Some(&payload.job_id), &error),
                        true,
                    ),
                }
            }
            other => (
                framing_invalid_request(
                    Some(other),
                    command_id,
                    format!(
                        "unsupported op `{other}` (expected job.create, job.status, next_page, cancel or release)"
                    ),
                ),
                false,
            ),
        }
    }

    /// Shut down the session runtime, cancelling and joining remaining jobs.
    pub fn finish(&mut self) {
        let runtime = self.runtime.clone();
        let _ = runtime.shutdown();
    }
}
