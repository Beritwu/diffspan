//! `.env.ds` parsing/resolution and real-time child-process output scrubbing.
//! Placeholders (`{{DS_SECRET:KEY}}`, `ds-vault://KEY`) resolve only in memory;
//! [`run_scrubbed_command`] streams scrubbed stdout/stderr as `[MASKED:<KEY>]`.
#![forbid(unsafe_code)]
#![warn(missing_docs)]
pub use crate::secret_vault_store::{
    SecretVault, VaultError, VaultKdfParams, VaultKeyProvider, MASTER_KEY_FILE_NAME,
    VAULT_FILE_NAME,
};
use std::fmt;
use std::io::{BufReader, Read, Write};
use std::process::{Command, Stdio};
use zeroize::Zeroize;
pub use zeroize::Zeroizing;
const CHUNK_SIZE: usize = 32 * 1024;
const DS_SECRET_OPEN: &str = "{{DS_SECRET:";
const DS_VAULT_PREFIX: &str = "ds-vault://";

/// A secret-scrubbing rule mapping a raw secret value to a key label.
#[derive(Clone)]
pub struct ScrubRule {
    /// Key name (or env var name for composite values) shown in the mask.
    pub key_name: String,
    /// Raw secret value replaced with `[MASKED:<key_name>]`.
    pub secret: Zeroizing<String>,
}
impl fmt::Debug for ScrubRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScrubRule")
            .field("key_name", &self.key_name)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Builds scrub rules for every non-empty vault secret, longest-secret-first.
pub fn scrub_rules_from_vault(vault: &SecretVault) -> Vec<ScrubRule> {
    let mut rules: Vec<ScrubRule> = vault
        .iter_secrets()
        .into_iter()
        .filter(|(_, s)| !s.is_empty())
        .map(|(key_name, secret)| ScrubRule { key_name, secret })
        .collect();
    sort_scrub_rules(&mut rules);
    rules
}

/// Resolved `.env.ds` environment variables and associated scrub rules.
pub struct EnvDsResolution {
    /// Resolved `(env_var, value)` pairs in file order.
    pub env_vars: Vec<(String, Zeroizing<String>)>,
    /// Scrub rules covering all vault secrets plus resolved composite values.
    pub scrub_rules: Vec<ScrubRule>,
}
impl fmt::Debug for EnvDsResolution {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let vars: Vec<(&str, &str)> = self
            .env_vars
            .iter()
            .map(|(k, _)| (k.as_str(), "[REDACTED]"))
            .collect();
        f.debug_struct("EnvDsResolution")
            .field("env_vars", &vars)
            .field("scrub_rules", &self.scrub_rules)
            .finish()
    }
}
impl Drop for EnvDsResolution {
    fn drop(&mut self) {
        for (_, value) in self.env_vars.iter_mut() {
            value.zeroize();
        }
        self.env_vars.clear();
        for rule in self.scrub_rules.iter_mut() {
            rule.secret.zeroize();
        }
        self.scrub_rules.clear();
    }
}

/// Parses `.env.ds` text into `(env_var, raw_value)` assignments.
/// Skips blank lines and `#` comments, strips optional `export `, removes matching
/// outer `"`/`'` quotes from the trimmed value, and rejects malformed lines.
pub fn parse_env_ds_assignments(content: &str) -> Result<Vec<(String, String)>, VaultError> {
    let mut out = Vec::new();
    for (i, raw_line) in content.lines().enumerate() {
        let line_no = i + 1;
        let mut line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("export ") {
            line = rest.trim_start();
        }
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            return Err(VaultError::ParseError(format!(
                "line {line_no}: expected KEY=VALUE assignment"
            )));
        };
        let env_var = raw_key.trim();
        if !is_valid_env_var(env_var) {
            return Err(VaultError::ParseError(format!(
                "line {line_no}: invalid environment variable name"
            )));
        }
        out.push((
            env_var.to_owned(),
            strip_matching_quotes(raw_val.trim()).to_owned(),
        ));
    }
    Ok(out)
}

/// Resolves `.env.ds` placeholders against `vault` purely in memory.
/// Missing keys yield [`VaultError::MissingSecret`]; malformed placeholders yield [`VaultError::ParseError`].
pub fn resolve_env_ds(content: &str, vault: &SecretVault) -> Result<EnvDsResolution, VaultError> {
    let assignments = parse_env_ds_assignments(content)?;
    let mut env_vars: Vec<(String, Zeroizing<String>)> = Vec::with_capacity(assignments.len());
    let mut composite = Vec::new();
    for (env_var, mut raw_value) in assignments {
        let (resolved, referenced) = resolve_value(&raw_value, vault)?;
        raw_value.zeroize();
        if referenced && !resolved.is_empty() {
            composite.push(ScrubRule {
                key_name: env_var.clone(),
                secret: Zeroizing::new(resolved.as_str().to_owned()),
            });
        }
        env_vars.push((env_var, resolved));
    }
    let mut scrub_rules = scrub_rules_from_vault(vault);
    for rule in composite {
        if !scrub_rules
            .iter()
            .any(|r| r.secret.as_str() == rule.secret.as_str())
        {
            scrub_rules.push(rule);
        }
    }
    sort_scrub_rules(&mut scrub_rules);
    Ok(EnvDsResolution {
        env_vars,
        scrub_rules,
    })
}

/// Replaces secret occurrences in `input` with `[MASKED:<key_name>]`.
/// Single left-to-right pass picking the longest match at each position; empty secrets
/// are skipped and emitted markers are never re-scanned.
pub fn scrub_text(input: &str, rules: &[ScrubRule]) -> String {
    let mut ordered: Vec<&ScrubRule> = rules.iter().filter(|r| !r.secret.is_empty()).collect();
    ordered.sort_by(|a, b| {
        b.secret
            .len()
            .cmp(&a.secret.len())
            .then_with(|| a.key_name.cmp(&b.key_name))
    });
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    while cursor < input.len() {
        let rest = &input[cursor..];
        if let Some(rule) = ordered.iter().find(|r| rest.starts_with(r.secret.as_str())) {
            out.push_str("[MASKED:");
            out.push_str(&rule.key_name);
            out.push(']');
            cursor += rule.secret.len();
        } else {
            let ch = rest.chars().next().expect("non-empty rest");
            out.push(ch);
            cursor += ch.len_utf8();
        }
    }
    out
}

/// Options describing one scrubbed child-process invocation.
pub struct ScrubbedCommandOptions<'a> {
    /// Executable name or path to spawn.
    pub program: &'a str,
    /// Command-line arguments passed to the child.
    pub args: &'a [String],
    /// Optional working directory for the child process.
    pub working_dir: Option<&'a std::path::Path>,
    /// Explicit environment variables applied to the child.
    pub env_vars: &'a [(String, zeroize::Zeroizing<String>)],
    /// Environment variable names removed from the inherited environment.
    pub env_removals: &'a [String],
    /// Secret scrub rules applied to child stdout and stderr.
    pub scrub_rules: &'a [ScrubRule],
}

/// Runs a child process streaming scrubbed stdout/stderr to both sinks.
/// Returns the exit code (`status.code().unwrap_or(1)`); rejects empty `program`.
pub fn run_scrubbed_command<W1: std::io::Write + Send, W2: std::io::Write + Send>(
    program: &str,
    args: &[String],
    working_dir: Option<&std::path::Path>,
    env_vars: &[(String, zeroize::Zeroizing<String>)],
    scrub_rules: &[ScrubRule],
    stdout_sink: &mut W1,
    stderr_sink: &mut W2,
) -> Result<i32, VaultError> {
    run_scrubbed_command_with_options(
        &ScrubbedCommandOptions {
            program,
            args,
            working_dir,
            env_vars,
            env_removals: &[],
            scrub_rules,
        },
        stdout_sink,
        stderr_sink,
    )
}

/// Runs a child process described by `options`, streaming scrubbed stdout/stderr
/// to both sinks. `DIFFSPAN_VAULT_PASSPHRASE` and every non-empty entry in
/// `env_removals` are removed from the inherited environment before `env_vars`
/// is applied. Returns the exit code (`status.code().unwrap_or(1)`); rejects
/// empty `program`.
pub fn run_scrubbed_command_with_options<W1: std::io::Write + Send, W2: std::io::Write + Send>(
    options: &ScrubbedCommandOptions<'_>,
    stdout_sink: &mut W1,
    stderr_sink: &mut W2,
) -> Result<i32, VaultError> {
    if options.program.trim().is_empty() {
        return Err(VaultError::SpawnFailed(
            "program must not be empty".to_owned(),
        ));
    }
    let mut cmd = Command::new(options.program);
    cmd.args(options.args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // Prevent GUI hosts (`windows_subsystem = "windows"`) from flashing a
        // Windows Terminal / conhost window (`0x800700e8`) when spawning CLI tools.
        cmd.creation_flags(0x0800_0000);
    }
    if let Some(dir) = options.working_dir {
        cmd.current_dir(dir);
    }
    cmd.env_remove("DIFFSPAN_VAULT_PASSPHRASE");
    for name in options.env_removals {
        if !name.trim().is_empty() {
            cmd.env_remove(name);
        }
    }
    for (key, value) in options.env_vars {
        cmd.env(key, value.as_str());
    }
    let mut child = cmd.spawn().map_err(|e| {
        VaultError::SpawnFailed(crate::agent_context_guard::redact_host_paths(&format!(
            "{}: {e}",
            options.program
        )))
    })?;
    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(VaultError::IoError(
            "child output pipe unavailable".to_owned(),
        ));
    };
    let max_secret_len = options
        .scrub_rules
        .iter()
        .map(|r| r.secret.len())
        .max()
        .unwrap_or(0);
    let scrub_rules = options.scrub_rules;
    let (out_sink, err_sink) = (&mut *stdout_sink, &mut *stderr_sink);
    let (out_res, err_res) = std::thread::scope(|scope| {
        let out = scope.spawn(move || {
            stream_scrubbed(stdout, out_sink, scrub_rules, max_secret_len, "stdout")
        });
        let err = scope.spawn(move || {
            stream_scrubbed(stderr, err_sink, scrub_rules, max_secret_len, "stderr")
        });
        (out.join(), err.join())
    });
    let status = child.wait().map_err(|e| {
        VaultError::IoError(crate::agent_context_guard::redact_host_paths(&format!(
            "wait child process: {e}"
        )))
    })?;
    join_stream(out_res, "stdout")?;
    join_stream(err_res, "stderr")?;
    Ok(status.code().unwrap_or(1))
}

/// Compatibility wrapper around [`run_scrubbed_command_with_options`] that
/// adds explicit environment removals.
#[allow(clippy::too_many_arguments)]
pub fn run_scrubbed_command_with_env_removals<
    W1: std::io::Write + Send,
    W2: std::io::Write + Send,
>(
    program: &str,
    args: &[String],
    working_dir: Option<&std::path::Path>,
    env_vars: &[(String, zeroize::Zeroizing<String>)],
    env_removals: &[String],
    scrub_rules: &[ScrubRule],
    stdout_sink: &mut W1,
    stderr_sink: &mut W2,
) -> Result<i32, VaultError> {
    run_scrubbed_command_with_options(
        &ScrubbedCommandOptions {
            program,
            args,
            working_dir,
            env_vars,
            env_removals,
            scrub_rules,
        },
        stdout_sink,
        stderr_sink,
    )
}

fn sort_scrub_rules(rules: &mut [ScrubRule]) {
    rules.sort_by(|a, b| {
        b.secret
            .len()
            .cmp(&a.secret.len())
            .then_with(|| a.key_name.cmp(&b.key_name))
    });
}
fn is_valid_env_var(name: &str) -> bool {
    let mut bytes = name.bytes();
    matches!(bytes.next(), Some(b) if b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}
fn strip_matching_quotes(value: &str) -> &str {
    let bytes = value.as_bytes();
    if bytes.len() >= 2 && matches!(bytes[0], b'"' | b'\'') && bytes[bytes.len() - 1] == bytes[0] {
        return &value[1..value.len() - 1];
    }
    value
}
fn validate_secret_key(key: &str) -> Result<(), VaultError> {
    if key.is_empty() {
        return Err(VaultError::ParseError(
            "empty secret key in placeholder".to_owned(),
        ));
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(VaultError::ParseError(
            "invalid secret key in placeholder".to_owned(),
        ));
    }
    Ok(())
}
fn lookup_secret(vault: &SecretVault, key: &str) -> Result<Zeroizing<String>, VaultError> {
    vault
        .get_secret(key)
        .ok_or_else(|| VaultError::MissingSecret(key.to_owned()))
}

fn resolve_value(
    value: &str,
    vault: &SecretVault,
) -> Result<(Zeroizing<String>, bool), VaultError> {
    let (mut out, mut rest, mut referenced) = (
        Zeroizing::new(String::with_capacity(value.len())),
        value,
        false,
    );
    loop {
        let (pos, is_brace) = match (rest.find(DS_SECRET_OPEN), rest.find(DS_VAULT_PREFIX)) {
            (None, None) => {
                out.push_str(rest);
                return Ok((out, referenced));
            }
            (Some(b), None) => (b, true),
            (None, Some(u)) => (u, false),
            (Some(b), Some(u)) if b <= u => (b, true),
            (Some(_), Some(u)) => (u, false),
        };
        out.push_str(&rest[..pos]);
        referenced = true;
        if is_brace {
            let body = &rest[pos + DS_SECRET_OPEN.len()..];
            let end = body.find("}}").ok_or_else(|| {
                VaultError::ParseError("unclosed {{DS_SECRET: placeholder".to_owned())
            })?;
            validate_secret_key(&body[..end])?;
            out.push_str(lookup_secret(vault, &body[..end])?.as_str());
            rest = &body[end + 2..];
        } else {
            let body = &rest[pos + DS_VAULT_PREFIX.len()..];
            let len = body
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'.' | b'-'))
                .count();
            if len == 0 {
                return Err(VaultError::ParseError(
                    "bare ds-vault:// reference without a key".to_owned(),
                ));
            }
            out.push_str(lookup_secret(vault, &body[..len])?.as_str());
            rest = &body[len..];
        }
    }
}

fn join_stream(
    result: std::thread::Result<Result<(), VaultError>>,
    label: &str,
) -> Result<(), VaultError> {
    result.unwrap_or_else(|_| {
        Err(VaultError::IoError(format!(
            "{label} scrubber thread panicked"
        )))
    })
}

fn stream_scrubbed<R: Read, W: Write>(
    reader: R,
    sink: &mut W,
    rules: &[ScrubRule],
    max_secret_len: usize,
    label: &str,
) -> Result<(), VaultError> {
    let (mut reader, mut chunk) = (
        BufReader::with_capacity(CHUNK_SIZE, reader),
        Zeroizing::new(vec![0u8; CHUNK_SIZE]),
    );
    let mut carry: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    loop {
        let read = reader.read(chunk.as_mut_slice()).map_err(|e| {
            VaultError::IoError(crate::agent_context_guard::redact_host_paths(&format!(
                "read child {label}: {e}"
            )))
        })?;
        if read == 0 {
            break;
        }
        carry.extend_from_slice(&chunk.as_slice()[..read]);
        let emit_len = safe_emit_len(carry.as_slice(), max_secret_len, rules);
        if emit_len > 0 {
            let tail = carry.split_off(emit_len);
            let prefix = Zeroizing::new(std::mem::replace(&mut *carry, tail));
            emit_scrubbed(prefix.as_slice(), rules, sink, label)?;
        }
    }
    if !carry.is_empty() {
        emit_scrubbed(carry.as_slice(), rules, sink, label)?;
    } else {
        sink.flush().map_err(|e| {
            VaultError::IoError(crate::agent_context_guard::redact_host_paths(&format!(
                "flush child {label} sink: {e}"
            )))
        })?;
    }
    Ok(())
}

fn safe_emit_len(buffer: &[u8], max_secret_len: usize, rules: &[ScrubRule]) -> usize {
    if max_secret_len == 0 || buffer.is_empty() {
        return buffer.len();
    }
    let search_start = buffer
        .len()
        .saturating_sub(max_secret_len.saturating_sub(1));
    let mut end = buffer.len();
    for q in search_start..buffer.len() {
        let suffix = &buffer[q..];
        if rules
            .iter()
            .any(|r| suffix.len() < r.secret.len() && r.secret.as_bytes().starts_with(suffix))
        {
            end = q;
            break;
        }
    }
    loop {
        if end == 0 {
            return 0;
        }
        let mut straddle: Option<usize> = None;
        for rule in rules {
            let secret = rule.secret.as_bytes();
            if secret.len() < 2 || secret.len() > buffer.len() {
                continue;
            }
            let min_start = end.saturating_sub(secret.len() - 1);
            let max_start = (end - 1).min(buffer.len() - secret.len());
            if min_start <= max_start {
                for p in min_start..=max_start {
                    if p + secret.len() > end && &buffer[p..p + secret.len()] == secret {
                        straddle = Some(straddle.map_or(p, |s| s.min(p)));
                        break;
                    }
                }
            }
        }
        if let Some(p) = straddle {
            end = p;
            continue;
        }
        if end < buffer.len() && (buffer[end] & 0xC0) == 0x80 {
            end -= 1;
            continue;
        }
        return end;
    }
}

fn emit_scrubbed<W: Write>(
    bytes: &[u8],
    rules: &[ScrubRule],
    sink: &mut W,
    label: &str,
) -> Result<(), VaultError> {
    let mut text = Zeroizing::new(String::from_utf8_lossy(bytes).into_owned());
    let scrubbed = Zeroizing::new(scrub_text(text.as_str(), rules));
    sink.write_all(scrubbed.as_bytes()).map_err(|e| {
        VaultError::IoError(crate::agent_context_guard::redact_host_paths(&format!(
            "write child {label} sink: {e}"
        )))
    })?;
    sink.flush().map_err(|e| {
        VaultError::IoError(crate::agent_context_guard::redact_host_paths(&format!(
            "flush child {label} sink: {e}"
        )))
    })?;
    text.zeroize();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn inherited_var() -> Option<String> {
        const CANDIDATES: &[&str] = &[
            "USERPROFILE",
            "HOME",
            "COMPUTERNAME",
            "USERDOMAIN",
            "LOGNAME",
            "USER",
            "HOSTNAME",
            "SHELL",
        ];
        let mut selected = None;
        for name in CANDIDATES {
            if std::env::var_os(*name)
                .map(|value| !value.is_empty())
                .unwrap_or(false)
            {
                selected = Some((*name).to_owned());
                break;
            }
        }
        selected
    }

    #[test]
    fn env_removals_strips_inherited_variable() {
        let Some(var) = inherited_var() else {
            return;
        };
        let inherited = std::env::var(&var).unwrap_or_default();
        let (program, args) = if cfg!(windows) {
            (
                "cmd".to_owned(),
                vec![
                    "/c".to_owned(),
                    format!("if defined {var} (echo VAL=%{var}%) else (echo VAL=)"),
                ],
            )
        } else {
            (
                "sh".to_owned(),
                vec![
                    "-c".to_owned(),
                    format!("printf \"VAL=%s\\n\" \"${{{var}:-}}\""),
                ],
            )
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let options = ScrubbedCommandOptions {
            program: &program,
            args: &args,
            working_dir: None,
            env_vars: &[],
            env_removals: std::slice::from_ref(&var),
            scrub_rules: &[],
        };
        let code = run_scrubbed_command_with_options(&options, &mut stdout, &mut stderr)
            .expect("child should spawn");
        assert_eq!(code, 0);
        let text = String::from_utf8_lossy(&stdout).into_owned();
        assert!(
            text.lines().any(|line| line.trim() == "VAL="),
            "expected stripped variable to print `VAL=`, got {text:?}"
        );
        if !inherited.is_empty() {
            assert!(
                !text.contains(&inherited),
                "inherited value leaked into child output: {text:?}"
            );
        }
    }

    #[test]
    fn explicit_env_var_overrides_removal_and_scrubs_output() {
        let var = "DIFFSPAN_P73_TEST_VAR".to_owned();
        let secret = format!("{}_{}_{}", "sec", "p73", "override_99");
        let env_vars = vec![(var.clone(), Zeroizing::new(secret.clone()))];
        let env_removals = vec![var.clone()];
        let scrub_rules = vec![ScrubRule {
            key_name: "TEST_VAR".to_owned(),
            secret: Zeroizing::new(secret.clone()),
        }];
        let (program, args) = if cfg!(windows) {
            (
                "cmd".to_owned(),
                vec!["/c".to_owned(), format!("echo VAL=%{var}%")],
            )
        } else {
            (
                "sh".to_owned(),
                vec![
                    "-c".to_owned(),
                    format!("printf \"VAL=%s\\n\" \"${{{var}:-}}\""),
                ],
            )
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let options = ScrubbedCommandOptions {
            program: &program,
            args: &args,
            working_dir: None,
            env_vars: &env_vars,
            env_removals: &env_removals,
            scrub_rules: &scrub_rules,
        };
        let code = run_scrubbed_command_with_options(&options, &mut stdout, &mut stderr)
            .expect("child should spawn");
        assert_eq!(code, 0);
        let text = String::from_utf8_lossy(&stdout).into_owned();
        assert!(
            text.contains("VAL=[MASKED:TEST_VAR]"),
            "expected masked value in output, got {text:?}"
        );
        assert!(
            !text.contains(&secret),
            "raw secret leaked into child output: {text:?}"
        );
    }

    #[test]
    fn spawn_failed_redacts_host_home_path() {
        let home = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from);
        let Some(home) = home else {
            return;
        };
        let home_text = home.to_string_lossy().into_owned();
        if home_text.is_empty() {
            return;
        }
        let missing_binary = home.join("diffspan-p73-missing-binary-does-not-exist");
        let missing_text = missing_binary.to_string_lossy().into_owned();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let error =
            run_scrubbed_command(&missing_text, &[], None, &[], &[], &mut stdout, &mut stderr)
                .expect_err("spawn of a missing binary must fail");
        let message = error.to_string();
        assert!(
            !message.contains(&home_text),
            "error displayed raw home path: {message}"
        );
    }
}
