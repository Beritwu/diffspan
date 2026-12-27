//! `diffspan vault`, `diffspan open`, and `diffspan run` subcommands backed by
//! `diff_sdk::secret_vault` and `diff_sdk::dsvault_container`.
//!
//! Vault secrets are decrypted and resolved only in memory. Secret values are
//! never echoed, written to disk, or included in JSON summaries. Edit-session
//! plaintext is extracted only into a private temporary directory and is always
//! wiped before the command returns.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant, SystemTime};

use diff_sdk::dsvault_container::{
    begin_encrypted_edit_session, finalize_encrypted_edit_session, is_office_lock_file_name,
    monitor_edit_session_until_closed, DsvaultCryptoConfig, DsvaultError, EditMonitorSummary,
    EncryptedEditSession,
};
use diff_sdk::secret_vault::{
    resolve_env_ds, run_scrubbed_command, scrub_rules_from_vault, EnvDsResolution, ScrubRule,
    SecretVault, VaultError, VaultKdfParams, VaultKeyProvider, MASTER_KEY_FILE_NAME,
    VAULT_FILE_NAME,
};

const DEFAULT_VAULT_DIR: &str = ".diffspan/vault";
const DEFAULT_ENV_DS: &str = ".env.ds";
const DEFAULT_DSVAULT_TEMP_DIR: &str = "diffspan-dsvault-temp";
const DEFAULT_DSVAULT_LEDGER_DIR: &str = "diffspan-dsvault-ledger";
const DEFAULT_POLL_MS: u64 = 50;
const DEFAULT_IDLE_GRACE_MS: u64 = 150;
const PASSPHRASE_ENV: &str = "DIFFSPAN_VAULT_PASSPHRASE";
const OS_KEYRING_SERVICE: &str = "diffspan-vault";
const OS_KEYRING_ACCOUNT: &str = "default";
const EXIT_FAILURE: u8 = 1;
const EXIT_USAGE: u8 = 2;

const VAULT_USAGE: &str = "\
diffspan vault <init|set|list|delete|open> [options]

COMMANDS:
  init                     Create a new encrypted vault
  set <KEY> <VALUE>        Store a secret (also --value <VALUE> or --value-env <ENV>)
  list                     List secret key names (never values)
  delete <KEY>             Delete a secret
  open <file.dsvault|.ds>  Open an encrypted .dsvault edit session (see `vault open --help`)

OPTIONS:
  --vault-dir <dir>        Vault directory (default: .diffspan/vault)
  --passphrase <pw>        Derive the vault key from a passphrase
  --passphrase-env <ENV>   Read the passphrase from environment variable ENV
  --key-file <path>        Use a 64-hex master key file
  --os-keyring             Use the OS keyring (Windows only)
  --kdf-fast               Use low-cost KDF parameters (tests only)
  --json                   Print a machine-readable JSON summary
  --help, -h               Show this help

When no key-source flag is given, DIFFSPAN_VAULT_PASSPHRASE is used if set.

`diffspan --open <file.dsvault|.ds> [options]` is an alias for
`diffspan vault open <file.dsvault|.ds> [options]`.";

const OPEN_USAGE: &str = "\
diffspan --open <file.dsvault|.ds> [options]
diffspan vault open <file.dsvault|.ds> [options]

Decrypt a .dsvault container into a private temporary session, monitor Office
`~$` lock files (or an external editor), then atomically re-seal changes and
securely wipe every temporary artifact before exiting.

OPTIONS:
  --passphrase <pw>        Use this .dsvault passphrase directly
  --passphrase-env <ENV>   Read the .dsvault passphrase from environment variable ENV
  --key-file <path>        Read a 64-hex master key file and use its text as the
                           .dsvault passphrase
  --vault-dir <dir>        Use <dir>/master.key as the .dsvault passphrase, or with
                           --os-keyring --secret-key <KEY> read that vault secret
  --secret-key <KEY>       With --os-keyring and --vault-dir, read secret KEY from the
                           secret vault and use its value as the .dsvault passphrase
  --os-keyring             Use the OS keyring as the secret-vault key source
                           (requires --vault-dir and --secret-key <KEY>)
  --temp-dir <dir>         Parent directory for private edit sessions
  --ledger-dir <dir>       Directory for the crash-recovery session ledger
  --kdf-fast               Use low-cost KDF parameters when re-sealing (tests only)
  --poll-ms <ms>           Lock/file poll interval (default: 50)
  --idle-grace-ms <ms>     Stable-content grace period after lock release (default: 150)
  --timeout-secs <n>       Optional maximum wait before timing out
  --wait-for-lock          Wait for Office `~$` lock appearance and release (default)
  --no-wait-for-lock       Do not wait for Office lock release
  --editor <program>       Spawn <program> with the decrypted file path and wait for
                           editor exit and lock release (unless --no-wait-for-lock)
  --ready-file <path>      Write a {\"temp_path\", \"session_dir\"} JSON file as soon as
                           the decrypted temporary file exists
  --json                   Print a machine-readable JSON receipt (no plaintext)
  --help, -h               Show this help

Choose at most one key source. When no key source is given,
DIFFSPAN_VAULT_PASSPHRASE is used if set.

The decrypted file is always wiped even when monitoring fails or times out.";

const RUN_USAGE: &str = "\
diffspan run [options] -- <cmd> [args...]

OPTIONS:
  --vault-dir <dir>        Vault directory (default: .diffspan/vault)
  --env-ds <path>          Resolve this .env.ds file (default: .env.ds when present)
  --passphrase <pw>        Derive the vault key from a passphrase
  --passphrase-env <ENV>   Read the passphrase from environment variable ENV
  --key-file <path>        Use a 64-hex master key file
  --os-keyring             Use the OS keyring (Windows only)
  --cwd <dir>              Working directory for the child process
  --help, -h               Show this help

Resolved values are injected into the child environment in memory only and are
scrubbed from its stdout/stderr as [MASKED:<KEY>].";

type CliResult<T> = Result<T, CliError>;

#[derive(Debug)]
enum CliError {
    Usage(String),
    Runtime(String),
}

fn usage(message: impl Into<String>) -> CliError {
    CliError::Usage(message.into())
}

fn runtime(message: impl Into<String>) -> CliError {
    CliError::Runtime(message.into())
}

fn vault_runtime(error: VaultError) -> CliError {
    CliError::Runtime(error.to_string())
}

/// Run a `vault`, `open`, or `run` subcommand against the process environment.
///
/// `args` contains the arguments after the subcommand token. Returns exit code
/// `2` for usage errors, the child's exact exit code for `run`, `0` on vault
/// or edit-session success, and `1` on runtime or authentication failures.
pub fn run_subcommand(subcommand: &str, args: &[String]) -> ExitCode {
    let result = match subcommand {
        "vault" => run_vault_command(args),
        "open" => run_open_command(args),
        "run" => run_run_command(args),
        other => Err(usage(format!("unknown subcommand `{other}`"))),
    };
    match result {
        Ok(code) => code,
        Err(error) => {
            let (code, message) = match error {
                CliError::Usage(message) => (EXIT_USAGE, message),
                CliError::Runtime(message) => (EXIT_FAILURE, message),
            };
            eprintln!("diffspan {subcommand}: {message}");
            ExitCode::from(code)
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum KeySource {
    Passphrase,
    PassphraseEnv,
    KeyFile,
    OsKeyring,
}

#[derive(Default)]
struct KeyOptions {
    vault_dir: Option<PathBuf>,
    passphrase: Option<String>,
    passphrase_env: Option<String>,
    key_file: Option<PathBuf>,
    os_keyring: bool,
    source: Option<KeySource>,
}

impl KeyOptions {
    fn vault_dir(&self) -> PathBuf {
        match &self.vault_dir {
            Some(dir) => dir.clone(),
            None => PathBuf::from(DEFAULT_VAULT_DIR),
        }
    }

    fn has_explicit_source(&self) -> bool {
        self.source.is_some()
    }
}

fn mark_source(key: &mut KeyOptions, source: KeySource) -> CliResult<()> {
    match key.source {
        Some(existing) if existing != source => Err(usage(
            "conflicting vault key options: choose one of --passphrase, --passphrase-env, --key-file, --os-keyring",
        )),
        _ => {
            key.source = Some(source);
            Ok(())
        }
    }
}

fn build_provider(key: &mut KeyOptions) -> CliResult<VaultKeyProvider> {
    if let Some(passphrase) = key.passphrase.take() {
        if passphrase.is_empty() {
            return Err(usage("`--passphrase` must not be empty"));
        }
        return Ok(VaultKeyProvider::Passphrase(passphrase.into()));
    }
    if let Some(env_name) = key.passphrase_env.take() {
        let value = read_env_required(&env_name, "--passphrase-env")?;
        return Ok(VaultKeyProvider::Passphrase(value.into()));
    }
    if let Some(path) = key.key_file.take() {
        return Ok(VaultKeyProvider::FileKey(path));
    }
    if key.os_keyring {
        return Ok(VaultKeyProvider::OsKeyring {
            service: OS_KEYRING_SERVICE.to_owned(),
            account: OS_KEYRING_ACCOUNT.to_owned(),
        });
    }
    match std::env::var(PASSPHRASE_ENV) {
        Ok(value) if !value.is_empty() => Ok(VaultKeyProvider::Passphrase(value.into())),
        Ok(_) => Err(usage(format!(
            "environment variable {PASSPHRASE_ENV} is empty; pass a vault key source flag"
        ))),
        Err(_) => Err(usage(format!(
            "no vault key source: use --passphrase, --passphrase-env, --key-file, --os-keyring, or {PASSPHRASE_ENV}"
        ))),
    }
}

fn read_env_required(name: &str, flag: &str) -> CliResult<String> {
    match std::env::var(name) {
        Ok(value) if !value.is_empty() => Ok(value),
        Ok(_) => Err(usage(format!(
            "environment variable {name} (from `{flag}`) is empty"
        ))),
        Err(_) => Err(usage(format!(
            "environment variable {name} (from `{flag}`) is not set"
        ))),
    }
}

fn take_value(args: &[String], index: &mut usize, flag: &str) -> CliResult<String> {
    *index += 1;
    args.get(*index)
        .cloned()
        .ok_or_else(|| usage(format!("missing value for `{flag}`")))
}

fn require_non_empty(value: &str, flag: &str) -> CliResult<String> {
    if value.trim().is_empty() {
        Err(usage(format!("`{flag}` must not be empty")))
    } else {
        Ok(value.to_owned())
    }
}

fn print_json(value: &serde_json::Value) {
    println!("{value}");
}

struct VaultOptions {
    key: KeyOptions,
    kdf_fast: bool,
    json: bool,
}

enum VaultCommand {
    Help,
    Init(VaultOptions),
    Set {
        opts: VaultOptions,
        key: String,
        value: String,
    },
    List(VaultOptions),
    Delete {
        opts: VaultOptions,
        key: String,
    },
}

fn parse_vault(args: &[String]) -> CliResult<VaultCommand> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(usage(
            "missing vault subcommand (expected init, set, list, or delete)",
        ));
    };
    if matches!(sub, "--help" | "-h") {
        return Ok(VaultCommand::Help);
    }
    if !matches!(sub, "init" | "set" | "list" | "delete") {
        return Err(usage(format!(
            "unknown vault subcommand `{sub}` (expected init, set, list, or delete)"
        )));
    }
    let mut opts = VaultOptions {
        key: KeyOptions::default(),
        kdf_fast: false,
        json: false,
    };
    let mut positionals: Vec<String> = Vec::new();
    let mut value_opt: Option<String> = None;
    let mut value_env: Option<String> = None;
    let mut help = false;
    let mut after_separator = false;
    let mut index = 1;
    while index < args.len() {
        if after_separator {
            positionals.push(args[index].clone());
            index += 1;
            continue;
        }
        let arg = args[index].as_str();
        match arg {
            "--" => after_separator = true,
            "--help" | "-h" => {
                help = true;
                break;
            }
            "--vault-dir" => {
                let value = take_value(args, &mut index, arg)?;
                opts.key.vault_dir = Some(PathBuf::from(require_non_empty(&value, arg)?));
            }
            "--passphrase" => {
                mark_source(&mut opts.key, KeySource::Passphrase)?;
                let value = take_value(args, &mut index, arg)?;
                if value.is_empty() {
                    return Err(usage("`--passphrase` must not be empty"));
                }
                opts.key.passphrase = Some(value);
            }
            "--passphrase-env" => {
                mark_source(&mut opts.key, KeySource::PassphraseEnv)?;
                let value = take_value(args, &mut index, arg)?;
                opts.key.passphrase_env = Some(require_non_empty(&value, arg)?);
            }
            "--key-file" => {
                mark_source(&mut opts.key, KeySource::KeyFile)?;
                let value = take_value(args, &mut index, arg)?;
                opts.key.key_file = Some(PathBuf::from(require_non_empty(&value, arg)?));
            }
            "--os-keyring" => {
                mark_source(&mut opts.key, KeySource::OsKeyring)?;
                opts.key.os_keyring = true;
            }
            "--kdf-fast" => opts.kdf_fast = true,
            "--json" => opts.json = true,
            "--value" if sub == "set" => {
                if value_opt.is_some() || value_env.is_some() {
                    return Err(usage("choose only one of `--value` and `--value-env`"));
                }
                value_opt = Some(take_value(args, &mut index, arg)?);
            }
            "--value-env" if sub == "set" => {
                if value_opt.is_some() || value_env.is_some() {
                    return Err(usage("choose only one of `--value` and `--value-env`"));
                }
                let value = take_value(args, &mut index, arg)?;
                value_env = Some(require_non_empty(&value, arg)?);
            }
            other if other.starts_with('-') => {
                return Err(usage(format!("unknown option `{other}` for `vault {sub}`")));
            }
            other => positionals.push(other.to_owned()),
        }
        index += 1;
    }
    if help {
        return Ok(VaultCommand::Help);
    }
    match sub {
        "init" => {
            if !positionals.is_empty() {
                return Err(usage("`vault init` takes no positional arguments"));
            }
            Ok(VaultCommand::Init(opts))
        }
        "list" => {
            if !positionals.is_empty() {
                return Err(usage("`vault list` takes no positional arguments"));
            }
            Ok(VaultCommand::List(opts))
        }
        "set" => {
            if positionals.is_empty() {
                return Err(usage("`vault set` requires a secret key"));
            }
            let key = positionals.remove(0);
            let value = match (value_opt, value_env) {
                (Some(_), Some(_)) => {
                    return Err(usage("choose only one of `--value` and `--value-env`"));
                }
                (Some(value), None) => {
                    if !positionals.is_empty() {
                        return Err(usage("unexpected positional argument after `--value`"));
                    }
                    value
                }
                (None, Some(env_name)) => {
                    if !positionals.is_empty() {
                        return Err(usage("unexpected positional argument after `--value-env`"));
                    }
                    read_env_required(&env_name, "--value-env")?
                }
                (None, None) => match positionals.len() {
                    0 => {
                        return Err(usage(
                            "`vault set` requires a value (`<VALUE>`, `--value <VALUE>`, or `--value-env <ENV>`)",
                        ));
                    }
                    1 => positionals.remove(0),
                    _ => return Err(usage("too many positional arguments for `vault set`")),
                },
            };
            Ok(VaultCommand::Set { opts, key, value })
        }
        "delete" => {
            if positionals.len() != 1 {
                return Err(usage("`vault delete` requires exactly one `<KEY>`"));
            }
            Ok(VaultCommand::Delete {
                opts,
                key: positionals.remove(0),
            })
        }
        _ => unreachable!("subcommand validated above"),
    }
}

fn run_vault_command(args: &[String]) -> CliResult<ExitCode> {
    if args.first().map(String::as_str) == Some("open") {
        return run_open_command(&args[1..]);
    }
    match parse_vault(args)? {
        VaultCommand::Help => {
            println!("{VAULT_USAGE}");
            Ok(ExitCode::SUCCESS)
        }
        VaultCommand::Init(mut opts) => {
            let provider = build_provider(&mut opts.key)?;
            let vault_dir = opts.key.vault_dir();
            let kdf = if opts.kdf_fast {
                VaultKdfParams::fast_for_tests()
            } else {
                VaultKdfParams::default()
            };
            SecretVault::init(&vault_dir, &provider, kdf).map_err(vault_runtime)?;
            if opts.json {
                print_json(&serde_json::json!({
                    "status": "ok",
                    "operation": "init",
                    "vault_dir": vault_dir.display().to_string(),
                }));
            } else {
                println!("initialized vault at {}", vault_dir.display());
            }
            Ok(ExitCode::SUCCESS)
        }
        VaultCommand::Set {
            mut opts,
            key,
            value,
        } => {
            let provider = build_provider(&mut opts.key)?;
            let vault_dir = opts.key.vault_dir();
            let mut vault = SecretVault::open(&vault_dir, &provider).map_err(vault_runtime)?;
            vault
                .set_secret(&key, &value, &provider)
                .map_err(vault_runtime)?;
            if opts.json {
                print_json(&serde_json::json!({
                    "status": "ok",
                    "operation": "set",
                    "key": key.as_str(),
                }));
            } else {
                println!("stored secret {key}");
            }
            Ok(ExitCode::SUCCESS)
        }
        VaultCommand::List(mut opts) => {
            let provider = build_provider(&mut opts.key)?;
            let vault_dir = opts.key.vault_dir();
            let vault = SecretVault::open(&vault_dir, &provider).map_err(vault_runtime)?;
            let keys = vault.list_keys();
            if opts.json {
                print_json(&serde_json::json!({
                    "status": "ok",
                    "operation": "list",
                    "keys": &keys,
                }));
            } else {
                for key in &keys {
                    println!("{key}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        VaultCommand::Delete { mut opts, key } => {
            let provider = build_provider(&mut opts.key)?;
            let vault_dir = opts.key.vault_dir();
            let mut vault = SecretVault::open(&vault_dir, &provider).map_err(vault_runtime)?;
            let deleted = vault
                .delete_secret(&key, &provider)
                .map_err(vault_runtime)?;
            if opts.json {
                print_json(&serde_json::json!({
                    "status": "ok",
                    "operation": "delete",
                    "key": key.as_str(),
                    "deleted": deleted,
                }));
            } else if deleted {
                println!("deleted {key}");
            } else {
                println!("secret not found: {key}");
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

struct RunOptions {
    key: KeyOptions,
    env_ds: Option<PathBuf>,
    cwd: Option<PathBuf>,
    program: String,
    child_args: Vec<String>,
}

fn parse_run(args: &[String]) -> CliResult<Option<RunOptions>> {
    let mut key = KeyOptions::default();
    let mut env_ds: Option<PathBuf> = None;
    let mut cwd: Option<PathBuf> = None;
    let mut index = 0;
    let mut saw_separator = false;
    while index < args.len() {
        let arg = args[index].as_str();
        if arg == "--" {
            saw_separator = true;
            index += 1;
            break;
        }
        match arg {
            "--help" | "-h" => {
                println!("{RUN_USAGE}");
                return Ok(None);
            }
            "--vault-dir" => {
                let value = take_value(args, &mut index, arg)?;
                key.vault_dir = Some(PathBuf::from(require_non_empty(&value, arg)?));
            }
            "--env-ds" => {
                let value = take_value(args, &mut index, arg)?;
                env_ds = Some(PathBuf::from(require_non_empty(&value, arg)?));
            }
            "--passphrase" => {
                mark_source(&mut key, KeySource::Passphrase)?;
                let value = take_value(args, &mut index, arg)?;
                if value.is_empty() {
                    return Err(usage("`--passphrase` must not be empty"));
                }
                key.passphrase = Some(value);
            }
            "--passphrase-env" => {
                mark_source(&mut key, KeySource::PassphraseEnv)?;
                let value = take_value(args, &mut index, arg)?;
                key.passphrase_env = Some(require_non_empty(&value, arg)?);
            }
            "--key-file" => {
                mark_source(&mut key, KeySource::KeyFile)?;
                let value = take_value(args, &mut index, arg)?;
                key.key_file = Some(PathBuf::from(require_non_empty(&value, arg)?));
            }
            "--os-keyring" => {
                mark_source(&mut key, KeySource::OsKeyring)?;
                key.os_keyring = true;
            }
            "--cwd" => {
                let value = take_value(args, &mut index, arg)?;
                cwd = Some(PathBuf::from(require_non_empty(&value, arg)?));
            }
            other if other.starts_with('-') => {
                return Err(usage(format!("unknown option `{other}` for `run`")));
            }
            other => {
                return Err(usage(format!(
                    "unexpected argument `{other}` before `--`; use `diffspan run [options] -- <cmd> [args...]`"
                )));
            }
        }
        index += 1;
    }
    if !saw_separator {
        return Err(usage(
            "missing `--` before the command (use `diffspan run [options] -- <cmd> [args...]`)",
        ));
    }
    let Some(first) = args.get(index) else {
        return Err(usage("missing command after `--`"));
    };
    if first.is_empty() {
        return Err(usage("command after `--` must not be empty"));
    }
    Ok(Some(RunOptions {
        key,
        env_ds,
        cwd,
        program: first.clone(),
        child_args: args[index + 1..].to_vec(),
    }))
}

fn run_run_command(args: &[String]) -> CliResult<ExitCode> {
    let Some(mut options) = parse_run(args)? else {
        return Ok(ExitCode::SUCCESS);
    };
    let env_ds_path = match options.env_ds.take() {
        Some(path) => {
            if !path.is_file() {
                return Err(usage(format!(
                    "--env-ds file not found: {}",
                    path.display()
                )));
            }
            Some(path)
        }
        None => {
            let default = PathBuf::from(DEFAULT_ENV_DS);
            if default.is_file() {
                Some(default)
            } else {
                None
            }
        }
    };
    let vault_dir = options.key.vault_dir();
    let vault_file = vault_dir.join(VAULT_FILE_NAME);
    let vault_exists = fs::symlink_metadata(&vault_file).is_ok();
    let fallback_env_set = std::env::var(PASSPHRASE_ENV)
        .map(|value| !value.is_empty())
        .unwrap_or(false);
    let need_vault = env_ds_path.is_some()
        || options.key.has_explicit_source()
        || (fallback_env_set && vault_exists);

    let mut resolution: Option<EnvDsResolution> = None;
    let mut vault_rules: Vec<ScrubRule> = Vec::new();
    if need_vault {
        let provider = build_provider(&mut options.key)?;
        let vault = SecretVault::open(&vault_dir, &provider).map_err(vault_runtime)?;
        if let Some(path) = &env_ds_path {
            let content = fs::read_to_string(path)
                .map_err(|error| runtime(format!("read {}: {error}", path.display())))?;
            let resolved = resolve_env_ds(&content, &vault).map_err(vault_runtime)?;
            drop(content);
            resolution = Some(resolved);
        } else {
            vault_rules = scrub_rules_from_vault(&vault);
        }
    }
    let env_vars = resolution
        .as_ref()
        .map(|resolved| resolved.env_vars.as_slice())
        .unwrap_or(&[]);
    let scrub_rules: &[ScrubRule] = match &resolution {
        Some(resolved) => resolved.scrub_rules.as_slice(),
        None => vault_rules.as_slice(),
    };

    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    let code = run_scrubbed_command(
        &options.program,
        &options.child_args,
        options.cwd.as_deref(),
        env_vars,
        scrub_rules,
        &mut stdout,
        &mut stderr,
    )
    .map_err(|error| runtime(format!("run `{}`: {error}", options.program)))?;
    if code == 0 {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(u8::try_from(code).unwrap_or(1).max(1)))
    }
}

fn dsvault_runtime(error: DsvaultError) -> CliError {
    CliError::Runtime(error.to_string())
}

fn set_option<T>(slot: &mut Option<T>, value: T, flag: &str) -> CliResult<()> {
    if slot.is_some() {
        return Err(usage(format!("`{flag}` was specified more than once")));
    }
    *slot = Some(value);
    Ok(())
}

fn parse_u64_flag(raw: &str, flag: &str) -> CliResult<u64> {
    raw.parse::<u64>().map_err(|_| {
        usage(format!(
            "invalid value `{raw}` for `{flag}` (expected a non-negative integer)"
        ))
    })
}

struct OpenKeyOptions {
    passphrase: Option<String>,
    passphrase_env: Option<String>,
    key_file: Option<PathBuf>,
    os_keyring: bool,
    vault_dir: Option<PathBuf>,
    secret_key: Option<String>,
}

struct OpenOptions {
    vault_path: PathBuf,
    key: OpenKeyOptions,
    temp_dir: Option<PathBuf>,
    ledger_dir: Option<PathBuf>,
    kdf_fast: bool,
    poll_ms: u64,
    idle_grace_ms: u64,
    timeout_secs: Option<u64>,
    wait_for_lock: bool,
    editor: Option<String>,
    ready_file: Option<PathBuf>,
    json: bool,
}

fn parse_open(args: &[String]) -> CliResult<Option<OpenOptions>> {
    let mut key = OpenKeyOptions {
        passphrase: None,
        passphrase_env: None,
        key_file: None,
        os_keyring: false,
        vault_dir: None,
        secret_key: None,
    };
    let mut vault_path: Option<String> = None;
    let mut temp_dir: Option<PathBuf> = None;
    let mut ledger_dir: Option<PathBuf> = None;
    let mut kdf_fast = false;
    let mut poll_ms = DEFAULT_POLL_MS;
    let mut idle_grace_ms = DEFAULT_IDLE_GRACE_MS;
    let mut timeout_secs: Option<u64> = None;
    let mut wait_for_lock = true;
    let mut wait_flag: Option<bool> = None;
    let mut editor: Option<String> = None;
    let mut ready_file: Option<PathBuf> = None;
    let mut json = false;
    let mut saw_poll = false;
    let mut saw_idle_grace = false;
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        match arg {
            "--help" | "-h" => {
                println!("{OPEN_USAGE}");
                return Ok(None);
            }
            "--passphrase" => {
                let value = take_value(args, &mut index, arg)?;
                if value.is_empty() {
                    return Err(usage("`--passphrase` must not be empty"));
                }
                set_option(&mut key.passphrase, value, arg)?;
            }
            "--passphrase-env" => {
                let value = take_value(args, &mut index, arg)?;
                let value = require_non_empty(&value, arg)?;
                set_option(&mut key.passphrase_env, value, arg)?;
            }
            "--key-file" => {
                let value = take_value(args, &mut index, arg)?;
                let path = PathBuf::from(require_non_empty(&value, arg)?);
                set_option(&mut key.key_file, path, arg)?;
            }
            "--os-keyring" => {
                if key.os_keyring {
                    return Err(usage("`--os-keyring` was specified more than once"));
                }
                key.os_keyring = true;
            }
            "--vault-dir" => {
                let value = take_value(args, &mut index, arg)?;
                let path = PathBuf::from(require_non_empty(&value, arg)?);
                set_option(&mut key.vault_dir, path, arg)?;
            }
            "--secret-key" => {
                let value = take_value(args, &mut index, arg)?;
                let value = require_non_empty(&value, arg)?;
                set_option(&mut key.secret_key, value, arg)?;
            }
            "--temp-dir" => {
                let value = take_value(args, &mut index, arg)?;
                let path = PathBuf::from(require_non_empty(&value, arg)?);
                set_option(&mut temp_dir, path, arg)?;
            }
            "--ledger-dir" => {
                let value = take_value(args, &mut index, arg)?;
                let path = PathBuf::from(require_non_empty(&value, arg)?);
                set_option(&mut ledger_dir, path, arg)?;
            }
            "--kdf-fast" => kdf_fast = true,
            "--poll-ms" => {
                if saw_poll {
                    return Err(usage("`--poll-ms` was specified more than once"));
                }
                let value = take_value(args, &mut index, arg)?;
                let parsed = parse_u64_flag(&value, arg)?;
                if parsed == 0 {
                    return Err(usage("`--poll-ms` must be at least 1"));
                }
                poll_ms = parsed;
                saw_poll = true;
            }
            "--idle-grace-ms" => {
                if saw_idle_grace {
                    return Err(usage("`--idle-grace-ms` was specified more than once"));
                }
                let value = take_value(args, &mut index, arg)?;
                idle_grace_ms = parse_u64_flag(&value, arg)?;
                saw_idle_grace = true;
            }
            "--timeout-secs" => {
                let value = take_value(args, &mut index, arg)?;
                let parsed = parse_u64_flag(&value, arg)?;
                if parsed == 0 {
                    return Err(usage("`--timeout-secs` must be at least 1"));
                }
                set_option(&mut timeout_secs, parsed, arg)?;
            }
            "--wait-for-lock" => {
                if wait_flag == Some(false) {
                    return Err(usage(
                        "`--wait-for-lock` conflicts with `--no-wait-for-lock`",
                    ));
                }
                wait_flag = Some(true);
                wait_for_lock = true;
            }
            "--no-wait-for-lock" => {
                if wait_flag == Some(true) {
                    return Err(usage(
                        "`--no-wait-for-lock` conflicts with `--wait-for-lock`",
                    ));
                }
                wait_flag = Some(false);
                wait_for_lock = false;
            }
            "--editor" => {
                let value = take_value(args, &mut index, arg)?;
                let value = require_non_empty(&value, arg)?;
                set_option(&mut editor, value, arg)?;
            }
            "--ready-file" => {
                let value = take_value(args, &mut index, arg)?;
                let path = PathBuf::from(require_non_empty(&value, arg)?);
                if path.file_name().is_none() {
                    return Err(usage("`--ready-file` must include a file name"));
                }
                set_option(&mut ready_file, path, arg)?;
            }
            "--json" => json = true,
            other if other.starts_with('-') && other != "-" => {
                return Err(usage(format!("unknown option `{other}` for `open`")));
            }
            other => {
                if vault_path.is_some() {
                    return Err(usage(
                        "`open` accepts exactly one `<file.dsvault|.ds>` path",
                    ));
                }
                vault_path = Some(require_non_empty(other, "<file.dsvault|.ds>")?);
            }
        }
        index += 1;
    }
    let Some(vault_path) = vault_path else {
        return Err(usage("`open` requires a `<file.dsvault|.ds>` path"));
    };
    Ok(Some(OpenOptions {
        vault_path: PathBuf::from(vault_path),
        key,
        temp_dir,
        ledger_dir,
        kdf_fast,
        poll_ms,
        idle_grace_ms,
        timeout_secs,
        wait_for_lock,
        editor,
        ready_file,
        json,
    }))
}

fn read_master_key_text(path: &Path, flag: &str) -> CliResult<String> {
    let raw = fs::read_to_string(path)
        .map_err(|error| runtime(format!("read {flag} {}: {error}", path.display())))?;
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(runtime(format!(
            "{flag} {} must contain a 64-hex-character master key",
            path.display()
        )));
    }
    Ok(trimmed.to_owned())
}

fn resolve_open_passphrase(key: &OpenKeyOptions) -> CliResult<String> {
    if key.secret_key.is_some() {
        if !key.os_keyring {
            return Err(usage(
                "`--secret-key` for `open` requires `--os-keyring` and `--vault-dir`",
            ));
        }
        if key.passphrase.is_some() || key.passphrase_env.is_some() || key.key_file.is_some() {
            return Err(usage(
                "conflicting vault key options for `open`: choose one of --os-keyring, --passphrase, --passphrase-env, --key-file, or --vault-dir",
            ));
        }
        let Some(vault_dir) = &key.vault_dir else {
            return Err(usage("`--secret-key` requires `--vault-dir`"));
        };
        let provider = VaultKeyProvider::OsKeyring {
            service: OS_KEYRING_SERVICE.to_owned(),
            account: OS_KEYRING_ACCOUNT.to_owned(),
        };
        let vault = SecretVault::open(vault_dir, &provider).map_err(vault_runtime)?;
        let secret_key = key.secret_key.as_deref().unwrap_or_default();
        let secret = vault.get_secret(secret_key).ok_or_else(|| {
            runtime(format!(
                "secret `{secret_key}` not found in vault {}",
                vault_dir.display()
            ))
        })?;
        return Ok(secret.as_str().to_owned());
    }
    if key.os_keyring {
        return Err(usage(
            "`--os-keyring` for `open` requires `--secret-key <KEY>` with `--vault-dir`; otherwise use --passphrase, --passphrase-env, --key-file, --vault-dir, or DIFFSPAN_VAULT_PASSPHRASE",
        ));
    }
    let direct_sources = [
        key.passphrase.is_some(),
        key.passphrase_env.is_some(),
        key.key_file.is_some(),
        key.vault_dir.is_some(),
    ]
    .into_iter()
    .filter(|present| *present)
    .count();
    if direct_sources > 1 {
        return Err(usage(
            "conflicting vault key options for `open`: choose one of --passphrase, --passphrase-env, --key-file, --vault-dir, or --os-keyring --secret-key",
        ));
    }
    if let Some(passphrase) = &key.passphrase {
        if passphrase.is_empty() {
            return Err(usage("`--passphrase` must not be empty"));
        }
        return Ok(passphrase.clone());
    }
    if let Some(env_name) = &key.passphrase_env {
        return read_env_required(env_name, "--passphrase-env");
    }
    if let Some(path) = &key.key_file {
        return read_master_key_text(path, "--key-file");
    }
    if let Some(dir) = &key.vault_dir {
        let path = dir.join(MASTER_KEY_FILE_NAME);
        return read_master_key_text(&path, "--vault-dir master key");
    }
    match std::env::var(PASSPHRASE_ENV) {
        Ok(value) if !value.is_empty() => Ok(value),
        Ok(_) => Err(usage(format!(
            "environment variable {PASSPHRASE_ENV} is empty; pass a vault key source flag"
        ))),
        Err(_) => Err(usage(format!(
            "no vault key source: use --passphrase, --passphrase-env, --key-file, --vault-dir, --os-keyring --secret-key, or {PASSPHRASE_ENV}"
        ))),
    }
}

fn file_signature(path: &Path) -> Option<(u64, Option<SystemTime>)> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    Some((meta.len(), meta.modified().ok()))
}

struct SettledWatcher {
    path: PathBuf,
    idle_grace: Duration,
    initial: Option<(u64, Option<SystemTime>)>,
    last: Option<(u64, Option<SystemTime>)>,
    changed: bool,
    quiet_since: Option<Instant>,
}

impl SettledWatcher {
    fn new(path: PathBuf, idle_grace: Duration) -> Self {
        let initial = file_signature(&path);
        Self {
            path,
            idle_grace,
            initial,
            last: initial,
            changed: false,
            quiet_since: None,
        }
    }

    fn should_stop(&mut self) -> bool {
        let current = file_signature(&self.path);
        if current != self.last {
            self.last = current;
            if current.is_some() && current != self.initial {
                self.changed = true;
            }
            self.quiet_since = None;
            return false;
        }
        if !self.changed || current.is_none() {
            return false;
        }
        match self.quiet_since {
            None => {
                self.quiet_since = Some(Instant::now());
                false
            }
            Some(since) => since.elapsed() >= self.idle_grace,
        }
    }
}

fn plaintext_file_name(session: &EncryptedEditSession) -> String {
    session
        .plaintext_path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn directory_has_office_lock(session_dir: &Path, target_file_name: &str) -> bool {
    let Ok(entries) = fs::read_dir(session_dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        entry
            .file_name()
            .to_str()
            .is_some_and(|name| is_office_lock_file_name(name, target_file_name))
    })
}

fn monitor_open_session(
    session: &EncryptedEditSession,
    opts: &OpenOptions,
) -> CliResult<EditMonitorSummary> {
    let poll_interval = Duration::from_millis(opts.poll_ms);
    let idle_grace = Duration::from_millis(opts.idle_grace_ms);
    let max_wait = opts.timeout_secs.map(Duration::from_secs);
    if let Some(program) = &opts.editor {
        let mut child = Command::new(program.as_str())
            .arg(&session.plaintext_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|error| runtime(format!("failed to spawn editor `{program}`: {error}")))?;
        let target_name = plaintext_file_name(session);
        let session_dir = session.session_dir.clone();
        let wait_for_lock = opts.wait_for_lock;
        let monitor_result = {
            let mut exited = false;
            let result = monitor_edit_session_until_closed(
                session,
                poll_interval,
                idle_grace,
                max_wait,
                || {
                    if !exited {
                        match child.try_wait() {
                            Ok(Some(_)) | Err(_) => exited = true,
                            Ok(None) => return false,
                        }
                    }
                    if !wait_for_lock {
                        return true;
                    }
                    !directory_has_office_lock(&session_dir, &target_name)
                },
            );
            if child.try_wait().ok().flatten().is_none() {
                let _ = child.kill();
                let _ = child.wait();
            }
            result
        };
        monitor_result.map_err(dsvault_runtime)
    } else {
        let result = if opts.wait_for_lock {
            monitor_edit_session_until_closed(session, poll_interval, idle_grace, max_wait, || {
                false
            })
        } else {
            let mut watcher = SettledWatcher::new(session.plaintext_path.clone(), idle_grace);
            monitor_edit_session_until_closed(
                session,
                poll_interval,
                idle_grace,
                max_wait,
                move || watcher.should_stop(),
            )
        };
        result.map_err(dsvault_runtime)
    }
}

fn write_ready_file(path: &Path, session: &EncryptedEditSession) -> CliResult<()> {
    let payload = serde_json::json!({
        "temp_path": session.plaintext_path.display().to_string(),
        "session_dir": session.session_dir.display().to_string(),
    });
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).map_err(|error| {
            runtime(format!(
                "create ready-file directory {}: {error}",
                parent.display()
            ))
        })?;
    }
    let file_name = path
        .file_name()
        .ok_or_else(|| usage("`--ready-file` must include a file name"))?;
    let mut tmp_name = file_name.to_os_string();
    tmp_name.push(format!(".{}.tmp", std::process::id()));
    let tmp_path = path.with_file_name(tmp_name);
    fs::write(&tmp_path, format!("{payload}\n"))
        .map_err(|error| runtime(format!("write ready file {}: {error}", tmp_path.display())))?;
    if fs::symlink_metadata(path).is_ok() {
        let _ = fs::remove_file(path);
    }
    fs::rename(&tmp_path, path).map_err(|error| {
        let _ = fs::remove_file(&tmp_path);
        runtime(format!("finalize ready file {}: {error}", path.display()))
    })?;
    Ok(())
}

fn cli_error_text(error: &CliError) -> &str {
    match error {
        CliError::Usage(message) | CliError::Runtime(message) => message,
    }
}

fn finish_open_session(
    session: EncryptedEditSession,
    opts: &OpenOptions,
) -> CliResult<serde_json::Value> {
    let vault_display = session.vault_path.display().to_string();
    let mut ready_error: Option<CliError> = None;
    if let Some(ready_path) = &opts.ready_file {
        ready_error = write_ready_file(ready_path, &session).err();
    }
    let mut monitor_summary = EditMonitorSummary {
        saw_office_lock: false,
        lock_released: false,
        save_events: 0,
        content_changed: false,
    };
    let mut monitor_error: Option<CliError> = None;
    if ready_error.is_none() {
        match monitor_open_session(&session, opts) {
            Ok(summary) => monitor_summary = summary,
            Err(error) => monitor_error = Some(error),
        }
    }
    let reencrypt = monitor_summary.content_changed;
    let commit = finalize_encrypted_edit_session(session, reencrypt);
    let monitor_error = monitor_error.or(ready_error);
    match (monitor_error, commit) {
        (None, Ok(report)) => Ok(serde_json::json!({
            "status": "ok",
            "operation": "open",
            "vault_path": vault_display,
            "reencrypted": report.reencrypted,
            "saw_office_lock": monitor_summary.saw_office_lock,
            "lock_released": monitor_summary.lock_released,
            "save_events": monitor_summary.save_events,
            "content_changed": monitor_summary.content_changed,
            "bytes_len": report.bytes_len,
            "digest": report.updated_digest,
        })),
        (Some(error), Ok(_)) => Err(error),
        (None, Err(error)) => Err(dsvault_runtime(error)),
        (Some(error), Err(commit_error)) => Err(runtime(format!(
            "{}; finalize failed: {commit_error}",
            cli_error_text(&error)
        ))),
    }
}

fn run_open_command(args: &[String]) -> CliResult<ExitCode> {
    let Some(opts) = parse_open(args)? else {
        return Ok(ExitCode::SUCCESS);
    };
    let passphrase = resolve_open_passphrase(&opts.key)?;
    let config = if opts.kdf_fast {
        DsvaultCryptoConfig::fast_for_tests()
    } else {
        DsvaultCryptoConfig::default()
    };
    let temp_root = opts
        .temp_dir
        .clone()
        .unwrap_or_else(|| std::env::temp_dir().join(DEFAULT_DSVAULT_TEMP_DIR));
    let ledger_dir = opts
        .ledger_dir
        .clone()
        .unwrap_or_else(|| std::env::temp_dir().join(DEFAULT_DSVAULT_LEDGER_DIR));
    let session = begin_encrypted_edit_session(
        &opts.vault_path,
        &temp_root,
        &ledger_dir,
        &passphrase,
        config,
    )
    .map_err(dsvault_runtime)?;
    drop(passphrase);
    let receipt = finish_open_session(session, &opts)?;
    if opts.json {
        print_json(&receipt);
    } else {
        let vault_path = receipt
            .get("vault_path")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        let reencrypted = receipt
            .get("reencrypted")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let saw_office_lock = receipt
            .get("saw_office_lock")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let lock_released = receipt
            .get("lock_released")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let save_events = receipt
            .get("save_events")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let content_changed = receipt
            .get("content_changed")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        println!(
            "closed edit session for {vault_path} (reencrypted={reencrypted}, \
             saw_office_lock={saw_office_lock}, lock_released={lock_released}, \
             save_events={save_events}, content_changed={content_changed})"
        );
    }
    Ok(ExitCode::SUCCESS)
}
