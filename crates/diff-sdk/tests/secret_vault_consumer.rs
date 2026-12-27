//! Consumer-side integration tests for DiffSpan's real Key Vault crypto,
//! `.env.ds` placeholder resolution, and subprocess output scrubbing.
//!
//! These tests use only real on-disk vaults and real child processes; no mocks
//! or stubs are involved. All temporary state lives under the OS temp directory
//! and is removed on drop.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use diff_sdk::secret_vault::{
    parse_env_ds_assignments, resolve_env_ds, run_scrubbed_command, scrub_text, SecretVault,
    VaultError, VaultKdfParams, VaultKeyProvider, MASTER_KEY_FILE_NAME, VAULT_FILE_NAME,
};
use zeroize::Zeroizing;

/// Minimal real temporary directory with deterministic cleanup.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after unix epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "diffspan-secret-vault-{label}-{}-{id}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn get_secret_value(vault: &SecretVault, key: &str) -> String {
    vault
        .get_secret(key)
        .unwrap_or_else(|| panic!("secret {key:?} must exist"))
        .as_str()
        .to_owned()
}

fn contains_bytes(haystack: &[u8], needle: &str) -> bool {
    let needle = needle.as_bytes();
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn sorted_dir_entries(dir: &Path) -> Vec<String> {
    let mut entries: Vec<String> = fs::read_dir(dir)
        .expect("read directory")
        .map(|entry| {
            entry
                .expect("read dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    entries.sort();
    entries
}

#[test]
fn vault_passphrase_and_file_key_lifecycle_and_tamper_rejection() {
    let kdf = VaultKdfParams::fast_for_tests();

    // --- Passphrase (Argon2id) vault lifecycle ---
    let pass_dir = TempDir::new("vault-passphrase");
    let passphrase =
        VaultKeyProvider::Passphrase(Zeroizing::new("correct-horse-battery-staple".to_owned()));
    let mut vault =
        SecretVault::init(pass_dir.path(), &passphrase, kdf).expect("init passphrase vault");
    assert!(pass_dir.path().join(VAULT_FILE_NAME).is_file());
    assert!(matches!(
        SecretVault::init(pass_dir.path(), &passphrase, kdf),
        Err(VaultError::AlreadyInitialized(_))
    ));

    let secrets = [
        ("zeta_key", "zeta-secret-value-9999"),
        ("alpha_key", "alpha-secret-value-1111"),
        ("middle_key", "middle-secret-value-5555"),
    ];
    for &(key, value) in &secrets {
        vault
            .set_secret(key, value, &passphrase)
            .expect("set_secret");
    }
    assert_eq!(
        vault.list_keys(),
        vec![
            "alpha_key".to_owned(),
            "middle_key".to_owned(),
            "zeta_key".to_owned()
        ]
    );
    for &(key, value) in &secrets {
        assert_eq!(get_secret_value(&vault, key), value);
    }

    let vault_path = pass_dir.path().join(VAULT_FILE_NAME);
    let raw_vault = fs::read(&vault_path).expect("read vault.dskv");
    assert!(
        raw_vault.len() > 67,
        "vault should contain header plus ciphertext"
    );
    for &(_, value) in &secrets {
        assert!(
            !contains_bytes(&raw_vault, value),
            "plaintext secret {value:?} leaked into vault.dskv"
        );
    }
    drop(vault);

    let mut reopened =
        SecretVault::open(pass_dir.path(), &passphrase).expect("open with passphrase");
    assert_eq!(
        reopened.list_keys(),
        vec![
            "alpha_key".to_owned(),
            "middle_key".to_owned(),
            "zeta_key".to_owned()
        ]
    );
    assert_eq!(
        get_secret_value(&reopened, "alpha_key"),
        "alpha-secret-value-1111"
    );

    assert!(reopened
        .delete_secret("middle_key", &passphrase)
        .expect("delete existing secret"));
    assert!(!reopened
        .delete_secret("middle_key", &passphrase)
        .expect("delete absent secret"));
    assert_eq!(
        reopened.list_keys(),
        vec!["alpha_key".to_owned(), "zeta_key".to_owned()]
    );
    assert!(reopened.get_secret("middle_key").is_none());
    drop(reopened);

    let after_delete =
        SecretVault::open(pass_dir.path(), &passphrase).expect("reopen after delete");
    assert_eq!(
        after_delete.list_keys(),
        vec!["alpha_key".to_owned(), "zeta_key".to_owned()]
    );
    assert!(after_delete.get_secret("middle_key").is_none());
    drop(after_delete);

    // Wrong passphrase is rejected as an authentication failure.
    let wrong_passphrase =
        VaultKeyProvider::Passphrase(Zeroizing::new("incorrect-passphrase".to_owned()));
    assert!(matches!(
        SecretVault::open(pass_dir.path(), &wrong_passphrase),
        Err(VaultError::AuthenticationFailed)
    ));

    // Provider mode mismatch: passphrase vault opened with FileKey.
    assert!(matches!(
        SecretVault::open(
            pass_dir.path(),
            &VaultKeyProvider::FileKey(pass_dir.path().join(MASTER_KEY_FILE_NAME))
        ),
        Err(VaultError::AuthenticationFailed)
    ));

    // Bit-flipping a header byte (salt at offset 23) must fail authentication.
    let mut tampered = fs::read(&vault_path).expect("read vault for tamper test");
    tampered[23] ^= 0x01;
    fs::write(&vault_path, &tampered).expect("write tampered vault.dskv");
    assert!(matches!(
        SecretVault::open(pass_dir.path(), &passphrase),
        Err(VaultError::AuthenticationFailed)
    ));

    // --- FileKey (master.key) vault lifecycle ---
    let file_dir = TempDir::new("vault-file-key");
    let master_key_path = file_dir.path().join(MASTER_KEY_FILE_NAME);
    let file_provider = VaultKeyProvider::FileKey(master_key_path.clone());
    let mut file_vault =
        SecretVault::init(file_dir.path(), &file_provider, kdf).expect("init file-key vault");
    let master_text = fs::read_to_string(&master_key_path).expect("master.key created");
    assert_eq!(
        master_text.trim().len(),
        64,
        "master.key should hold 64 hex characters"
    );
    assert!(master_text.trim().bytes().all(|b| b.is_ascii_hexdigit()));
    file_vault
        .set_secret("file_beta", "file-secret-beta-2222", &file_provider)
        .expect("set file_beta");
    file_vault
        .set_secret("file_alpha", "file-secret-alpha-1111", &file_provider)
        .expect("set file_alpha");
    assert_eq!(
        file_vault.list_keys(),
        vec!["file_alpha".to_owned(), "file_beta".to_owned()]
    );
    let file_raw =
        fs::read(file_dir.path().join(VAULT_FILE_NAME)).expect("read file-key vault.dskv");
    for value in ["file-secret-alpha-1111", "file-secret-beta-2222"] {
        assert!(
            !contains_bytes(&file_raw, value),
            "plaintext secret {value:?} leaked into file-key vault.dskv"
        );
    }
    drop(file_vault);

    let mut reopened_file =
        SecretVault::open(file_dir.path(), &file_provider).expect("open file-key vault");
    assert_eq!(
        get_secret_value(&reopened_file, "file_beta"),
        "file-secret-beta-2222"
    );
    assert!(reopened_file
        .delete_secret("file_beta", &file_provider)
        .expect("delete file_beta"));
    assert_eq!(reopened_file.list_keys(), vec!["file_alpha".to_owned()]);
    drop(reopened_file);

    // Provider mode mismatch in the other direction: FileKey vault opened with a passphrase.
    let any_passphrase = VaultKeyProvider::Passphrase(Zeroizing::new("any-passphrase".to_owned()));
    assert!(matches!(
        SecretVault::open(file_dir.path(), &any_passphrase),
        Err(VaultError::AuthenticationFailed)
    ));

    // Header bit-flip is rejected for the FileKey vault too.
    let file_vault_path = file_dir.path().join(VAULT_FILE_NAME);
    let mut tampered_file =
        fs::read(&file_vault_path).expect("read file-key vault for tamper test");
    tampered_file[23] ^= 0x01;
    fs::write(&file_vault_path, &tampered_file).expect("write tampered file-key vault.dskv");
    assert!(matches!(
        SecretVault::open(file_dir.path(), &file_provider),
        Err(VaultError::AuthenticationFailed)
    ));
}

#[test]
fn env_ds_placeholder_resolution_and_longest_first_scrubbing() {
    let dir = TempDir::new("vault-env-ds");
    let provider =
        VaultKeyProvider::Passphrase(Zeroizing::new("env-ds-test-passphrase".to_owned()));
    let mut vault = SecretVault::init(dir.path(), &provider, VaultKdfParams::fast_for_tests())
        .expect("init vault");

    let prod_api = "sk-prod-api-9f3c7a1e";
    let db_pass = "db-passw0rd-42";
    let short = "shared-prefix-123";
    let longer = "shared-prefix-123_suffix";
    vault
        .set_secret("prod_api", prod_api, &provider)
        .expect("set prod_api");
    vault
        .set_secret("db_pass", db_pass, &provider)
        .expect("set db_pass");
    vault
        .set_secret("short", short, &provider)
        .expect("set short");
    vault
        .set_secret("longer", longer, &provider)
        .expect("set longer");

    let content = r#"# local secrets, never written to .env

export API_KEY={{DS_SECRET:prod_api}}
DB_URL="postgres://u:{{DS_SECRET:db_pass}}@host"
SHORT_TOK=ds-vault://short
LONGER_TOK=ds-vault://longer
PLAIN=8080
"#;

    assert_eq!(
        parse_env_ds_assignments(content).expect("parse .env.ds"),
        vec![
            ("API_KEY".to_owned(), "{{DS_SECRET:prod_api}}".to_owned()),
            (
                "DB_URL".to_owned(),
                "postgres://u:{{DS_SECRET:db_pass}}@host".to_owned()
            ),
            ("SHORT_TOK".to_owned(), "ds-vault://short".to_owned()),
            ("LONGER_TOK".to_owned(), "ds-vault://longer".to_owned()),
            ("PLAIN".to_owned(), "8080".to_owned()),
        ]
    );

    let entries_before = sorted_dir_entries(dir.path());
    assert_eq!(entries_before, vec![VAULT_FILE_NAME.to_owned()]);

    let resolution = resolve_env_ds(content, &vault).expect("resolve .env.ds");

    let entries_after = sorted_dir_entries(dir.path());
    assert_eq!(
        entries_after, entries_before,
        "resolve_env_ds must not create any files on disk"
    );
    assert!(
        !dir.path().join(".env").exists(),
        "resolve_env_ds must not write a .env file"
    );

    let expected_env = [
        ("API_KEY", prod_api),
        ("DB_URL", "postgres://u:db-passw0rd-42@host"),
        ("SHORT_TOK", short),
        ("LONGER_TOK", longer),
        ("PLAIN", "8080"),
    ];
    assert_eq!(resolution.env_vars.len(), expected_env.len());
    for ((name, value), (expected_name, expected_value)) in
        resolution.env_vars.iter().zip(expected_env.iter().copied())
    {
        assert_eq!(name.as_str(), expected_name);
        assert_eq!(value.as_str(), expected_value);
    }

    assert!(
        resolution
            .scrub_rules
            .iter()
            .any(|rule| rule.key_name.as_str() == "DB_URL"
                && rule.secret.as_str() == "postgres://u:db-passw0rd-42@host"),
        "composite DB_URL value should have its own scrub rule"
    );
    assert!(
        resolution
            .scrub_rules
            .iter()
            .any(|rule| rule.key_name.as_str() == "longer"),
        "longer vault secret should have a scrub rule"
    );
    assert_eq!(
        resolution
            .scrub_rules
            .iter()
            .filter(|rule| rule.secret.as_str() == prod_api)
            .count(),
        1,
        "identical composite and vault secret rules must be deduplicated"
    );

    // Missing references fail with MissingSecret for both placeholder syntaxes.
    assert_eq!(
        resolve_env_ds("MISSING={{DS_SECRET:absent_key}}", &vault).unwrap_err(),
        VaultError::MissingSecret("absent_key".to_owned())
    );
    assert_eq!(
        resolve_env_ds("MISSING=ds-vault://absent_uri", &vault).unwrap_err(),
        VaultError::MissingSecret("absent_uri".to_owned())
    );

    // Malformed syntax fails with ParseError.
    for malformed in [
        "NOT_AN_ASSIGNMENT",
        "9BAD_NAME=ok",
        "UNCLOSED={{DS_SECRET:prod_api",
        "EMPTY_REF=ds-vault://",
        "BAD_KEY={{DS_SECRET:bad key}}",
    ] {
        let result = resolve_env_ds(malformed, &vault);
        assert!(
            matches!(&result, Err(VaultError::ParseError(_))),
            "expected ParseError for {malformed:?}, got {result:?}"
        );
    }

    // Longest-first scrubbing: `longer` starts with `short` and must mask as
    // `[MASKED:longer]`, never leaving a partial `[MASKED:short]_suffix` leak.
    let text = format!(
        "long={longer} short={short} api={prod_api} url=postgres://u:{db_pass}@host pass={db_pass} plain=8080"
    );
    let scrubbed = scrub_text(&text, &resolution.scrub_rules);
    assert_eq!(
        scrubbed,
        "long=[MASKED:longer] short=[MASKED:short] api=[MASKED:prod_api] url=[MASKED:DB_URL] pass=[MASKED:db_pass] plain=8080"
    );
    assert!(
        !scrubbed.contains("[MASKED:short]_suffix"),
        "longer secret leaked a partial mask: {scrubbed:?}"
    );
    assert!(!scrubbed.contains(longer));
    assert!(!scrubbed.contains(short));
    assert!(!scrubbed.contains(db_pass));
    assert!(!scrubbed.contains(prod_api));
}

#[test]
fn real_subprocess_receives_injected_secret_and_masks_stdout_stderr() {
    let dir = TempDir::new("vault-subprocess");
    let provider =
        VaultKeyProvider::Passphrase(Zeroizing::new("subprocess-test-passphrase".to_owned()));
    let mut vault = SecretVault::init(dir.path(), &provider, VaultKdfParams::fast_for_tests())
        .expect("init vault");

    let stdout_secret = "subprocess-stdout-secret-314159";
    let stderr_secret = "subprocess-stderr-secret-271828";
    vault
        .set_secret("child_one", stdout_secret, &provider)
        .expect("set child_one");
    vault
        .set_secret("child_two", stderr_secret, &provider)
        .expect("set child_two");

    let content = "CHILD_ONE={{DS_SECRET:child_one}}\nCHILD_TWO={{DS_SECRET:child_two}}\n";
    let resolution = resolve_env_ds(content, &vault).expect("resolve .env.ds");
    assert_eq!(resolution.env_vars.len(), 2);

    #[cfg(windows)]
    let (program, args) = {
        // `cmd /c` re-parses its arguments, so inline compound commands with
        // `&`/`(...)` are corrupted by Rust's argv quoting. Write a real batch
        // script and pass only its path to `cmd /c`.
        let script_path = dir.path().join("child.cmd");
        let script_body = concat!(
            "@echo off\r\n",
            "if not \"%CHILD_ONE%\"==\"subprocess-stdout-secret-314159\" exit /b 99\r\n",
            "if not \"%CHILD_TWO%\"==\"subprocess-stderr-secret-271828\" exit /b 98\r\n",
            "echo ENV_OK\r\n",
            "echo %CHILD_ONE%\r\n",
            "echo %CHILD_TWO% 1>&2\r\n",
            "exit /b 7\r\n",
        );
        fs::write(&script_path, script_body).expect("write Windows child.cmd script");
        let script_arg = script_path.to_string_lossy().into_owned();
        ("cmd", vec!["/c".to_owned(), script_arg])
    };
    #[cfg(not(windows))]
    let (program, args) = {
        let script = format!(
            "if [ \"$CHILD_ONE\" != \"{stdout_secret}\" ] || [ \"$CHILD_TWO\" != \"{stderr_secret}\" ]; then echo ENV_MISMATCH >&2; exit 99; fi; printf 'ENV_OK\\n'; printf '%s\\n' \"$CHILD_ONE\"; printf '%s\\n' \"$CHILD_TWO\" 1>&2; exit 7"
        );
        ("sh", vec!["-c".to_owned(), script])
    };

    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let result = run_scrubbed_command(
        program,
        &args,
        Some(dir.path()),
        &resolution.env_vars,
        &resolution.scrub_rules,
        &mut stdout_buf,
        &mut stderr_buf,
    );
    let stdout = String::from_utf8_lossy(&stdout_buf).into_owned();
    let stderr = String::from_utf8_lossy(&stderr_buf).into_owned();
    let exit_code = result.unwrap_or_else(|err| {
        panic!("run_scrubbed_command failed: {err}; stdout={stdout:?}; stderr={stderr:?}")
    });
    assert_eq!(
        exit_code, 7,
        "expected child exit code 7; stdout={stdout:?}; stderr={stderr:?}"
    );

    let stdout_lines: Vec<&str> = stdout.lines().map(str::trim).collect();
    let stderr_lines: Vec<&str> = stderr.lines().map(str::trim).collect();
    assert!(
        stdout_lines.contains(&"ENV_OK"),
        "child must confirm injected env values; stdout={stdout:?}"
    );
    assert!(
        stdout_lines.contains(&"[MASKED:child_one]"),
        "stdout secret not masked; stdout={stdout:?}"
    );
    assert!(
        stderr_lines.contains(&"[MASKED:child_two]"),
        "stderr secret not masked; stderr={stderr:?}"
    );
    for raw in [stdout_secret, stderr_secret] {
        assert!(
            !stdout.contains(raw),
            "raw secret {raw:?} leaked to stdout: {stdout:?}"
        );
        assert!(
            !stderr.contains(raw),
            "raw secret {raw:?} leaked to stderr: {stderr:?}"
        );
    }
}
