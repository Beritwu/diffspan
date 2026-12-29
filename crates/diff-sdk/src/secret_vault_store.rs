//! Encrypted local Key Vault (`vault.dskv`) for DiffSpan.
//!
//! Secrets use XChaCha20-Poly1305 under an Argon2id key (passphrase) or a
//! SHA-256 subkey (file / OS-keyring master key). The full binary header is
//! AEAD associated data; writes use a symlink-checked sibling `.tmp` file,
//! `fsync`, and atomic rename.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
#[cfg(not(any(windows, target_os = "macos")))]
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, Generate, Payload};
use chacha20poly1305::{Key, KeyInit, XChaCha20Poly1305, XNonce};
#[cfg(any(windows, target_os = "macos"))]
use keyring::Entry;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

/// File name of the encrypted vault inside a vault directory.
pub const VAULT_FILE_NAME: &str = "vault.dskv";
/// File name of the optional 64-hex-character master key file.
pub const MASTER_KEY_FILE_NAME: &str = "master.key";

const MAGIC: &[u8; 8] = b"DSKEYV01";
const VERSION: u16 = 1;
const HEADER_LEN: usize = 67;
const TAG_LEN: usize = 16;
const MODE_PASSPHRASE: u8 = 1;
const MODE_MASTER: u8 = 2;
const MAX_M_COST_KIB: u32 = 1_048_576;
const MAX_T_COST: u32 = 16;
const MAX_P_COST: u32 = 16;
const INSECURE_KEYFILE_ENV: &str = "DIFFSPAN_ALLOW_INSECURE_KEYFILE";
const KEYRING_FALLBACK_DIR_ENV: &str = "DIFFSPAN_KEYRING_FALLBACK_DIR";

static VAULT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

type Key32 = Zeroizing<[u8; 32]>;

/// Errors returned by local vault operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultError {
    /// A vault file already exists at the given path.
    AlreadyInitialized(PathBuf),
    /// The vault file (or required key file) was not found at the given path.
    NotInitialized(PathBuf),
    /// A secret key name failed validation.
    InvalidKeyName(String),
    /// The header, master key text, or decrypted payload could not be parsed.
    ParseError(String),
    /// The requested secret is not present in the vault.
    MissingSecret(String),
    /// Authentication or decryption failed, including header tampering.
    AuthenticationFailed,
    /// A cryptographic parameter or encryption operation failed.
    CryptoError(String),
    /// An operating-system keyring operation failed or is unsupported.
    KeyringError(String),
    /// A symbolic link was found where a regular file or directory is required.
    SymlinkRefused(PathBuf),
    /// An external key-provider process could not be spawned.
    SpawnFailed(String),
    /// A filesystem operation failed.
    IoError(String),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::AlreadyInitialized(p) => format!("vault already initialized: {}", p.display()),
            Self::NotInitialized(p) => format!("vault not initialized: {}", p.display()),
            Self::InvalidKeyName(k) => format!("invalid secret key name: {k}"),
            Self::ParseError(m) => format!("vault parse error: {m}"),
            Self::MissingSecret(k) => format!("secret not found: {k}"),
            Self::AuthenticationFailed => "vault authentication failed".to_owned(),
            Self::CryptoError(m) => format!("vault crypto error: {m}"),
            Self::KeyringError(m) => format!("vault keyring error: {m}"),
            Self::SymlinkRefused(p) => format!("refusing symbolic link: {}", p.display()),
            Self::SpawnFailed(m) => format!("vault key provider spawn failed: {m}"),
            Self::IoError(m) => format!("vault I/O error: {m}"),
        };
        f.write_str(&crate::agent_context_guard::redact_host_paths(&message))
    }
}
impl std::error::Error for VaultError {}

/// Argon2id cost parameters stored in the vault header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultKdfParams {
    /// Memory cost in KiB (minimum 8; maximum 1 GiB).
    pub m_cost_kib: u32,
    /// Iteration count (minimum 1; maximum 16).
    pub t_cost: u32,
    /// Parallelism lanes (minimum 1; maximum 16).
    pub p_cost: u32,
}
impl Default for VaultKdfParams {
    fn default() -> Self {
        Self {
            m_cost_kib: 19 * 1024,
            t_cost: 2,
            p_cost: 1,
        }
    }
}
impl VaultKdfParams {
    /// Returns low-cost parameters intended only for tests.
    pub fn fast_for_tests() -> Self {
        Self {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        }
    }
    fn validate(&self) -> Result<(), &'static str> {
        if self.m_cost_kib < 8 {
            return Err("m_cost_kib must be at least 8");
        }
        if self.m_cost_kib > MAX_M_COST_KIB {
            return Err("m_cost_kib exceeds supported maximum");
        }
        if self.t_cost == 0 || self.t_cost > MAX_T_COST {
            return Err("t_cost must be within 1..=16");
        }
        if self.p_cost == 0 || self.p_cost > MAX_P_COST {
            return Err("p_cost must be within 1..=16");
        }
        Ok(())
    }
}

/// Source of the 32-byte vault encryption key.
pub enum VaultKeyProvider {
    /// Derive the key from a passphrase with Argon2id and the header salt.
    Passphrase(Zeroizing<String>),
    /// Read or create a 64-hex CSPRNG master key file at this path.
    FileKey(PathBuf),
    /// Store or load the 64-hex master key in the OS keyring (Windows
    /// Credential Manager or macOS Keychain via `keyring`; Linux via
    /// `secret-tool`, with an explicit insecure keyfile fallback opt-in).
    OsKeyring {
        /// Keyring service name.
        service: String,
        /// Keyring account name.
        account: String,
    },
}
impl fmt::Debug for VaultKeyProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Passphrase(_) => f.write_str("Passphrase([REDACTED])"),
            Self::FileKey(p) => f.debug_tuple("FileKey").field(p).finish(),
            Self::OsKeyring { service, account } => f
                .debug_struct("OsKeyring")
                .field("service", service)
                .field("account", account)
                .finish(),
        }
    }
}

/// An unlocked encrypted secret vault backed by a local vault file.
pub struct SecretVault {
    vault_path: PathBuf,
    kdf_params: VaultKdfParams,
    entries: BTreeMap<String, String>,
    last_disk_revision: Option<crate::ContentRevision>,
}
impl Drop for SecretVault {
    fn drop(&mut self) {
        for value in self.entries.values_mut() {
            value.zeroize();
        }
        self.entries.clear();
    }
}
impl SecretVault {
    /// Creates a new empty vault in `vault_dir`, failing if one already exists.
    pub fn init(
        vault_dir: &Path,
        provider: &VaultKeyProvider,
        kdf: VaultKdfParams,
    ) -> Result<Self, VaultError> {
        prepare_dir(vault_dir, true)?;
        let vault_path = vault_dir.join(VAULT_FILE_NAME);
        if refuse_symlink(&vault_path)? {
            return Err(VaultError::AlreadyInitialized(vault_path));
        }
        let mut vault = Self {
            vault_path,
            kdf_params: kdf,
            entries: BTreeMap::new(),
            last_disk_revision: None,
        };
        vault.save(provider, true)?;
        Ok(vault)
    }
    /// Opens and authenticates an existing vault in `vault_dir`.
    pub fn open(vault_dir: &Path, provider: &VaultKeyProvider) -> Result<Self, VaultError> {
        prepare_dir(vault_dir, false)?;
        cleanup_orphan_vault_tmps(vault_dir);
        let vault_path = vault_dir.join(VAULT_FILE_NAME);
        match fs::symlink_metadata(&vault_path) {
            Ok(m) if m.file_type().is_symlink() || is_reparse_point(&m) => {
                return Err(VaultError::SymlinkRefused(vault_path))
            }
            Ok(m) if !m.is_file() => {
                return Err(VaultError::ParseError(format!(
                    "not a regular file: {}",
                    crate::agent_context_guard::redact_host_paths(
                        &vault_path.display().to_string()
                    )
                )))
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(VaultError::NotInitialized(vault_path))
            }
            Err(e) => return Err(io_err(&vault_path, e)),
        }
        let data = fs::read(&vault_path).map_err(|e| io_err(&vault_path, e))?;
        let revision = crate::ContentRevision::of_bytes(&data);
        let (parsed, entries) = decrypt_vault_bytes(&data, provider)?;
        Ok(Self {
            vault_path,
            kdf_params: parsed.kdf,
            entries,
            last_disk_revision: Some(revision),
        })
    }
    /// Validates `key`, stores `value`, and atomically rewrites the vault.
    pub fn set_secret(
        &mut self,
        key: &str,
        value: &str,
        provider: &VaultKeyProvider,
    ) -> Result<(), VaultError> {
        validate_key_name(key)?;
        let mut previous = self.entries.insert(key.to_owned(), value.to_owned());
        if let Err(e) = self.save(provider, false) {
            if let Some(mut new_value) = self.entries.remove(key) {
                new_value.zeroize();
            }
            if let Some(old_value) = previous.take() {
                self.entries.insert(key.to_owned(), old_value);
            }
            return Err(e);
        }
        if let Some(mut old_value) = previous {
            old_value.zeroize();
        }
        Ok(())
    }
    /// Returns a zeroizing copy of the secret stored under `key`, if present.
    pub fn get_secret(&self, key: &str) -> Option<Zeroizing<String>> {
        self.entries
            .get(key)
            .map(|value| Zeroizing::new(value.clone()))
    }
    /// Removes `key` if present, rewrites the vault, and reports whether it existed.
    pub fn delete_secret(
        &mut self,
        key: &str,
        provider: &VaultKeyProvider,
    ) -> Result<bool, VaultError> {
        let Some(mut old_value) = self.entries.remove(key) else {
            return Ok(false);
        };
        if let Err(e) = self.save(provider, false) {
            self.entries.insert(key.to_owned(), old_value);
            return Err(e);
        }
        old_value.zeroize();
        Ok(true)
    }
    /// Returns all secret key names in sorted order without exposing values.
    pub fn list_keys(&self) -> Vec<String> {
        self.entries.keys().cloned().collect()
    }
    /// Returns all key/value pairs in sorted key order, each value zeroizing on drop.
    pub fn iter_secrets(&self) -> Vec<(String, Zeroizing<String>)> {
        self.entries
            .iter()
            .map(|(k, v)| (k.clone(), Zeroizing::new(v.clone())))
            .collect()
    }
    /// Re-encrypts the vault under `new_provider` and `new_kdf` atomically.
    ///
    /// The new ciphertext is written to a unique staged file, read back and
    /// decrypted for verification, and only then atomically replaces the
    /// existing vault file. Any validation, staging, or verification failure
    /// leaves the existing vault file and KDF parameters untouched.
    pub fn rotate_key(
        &mut self,
        new_provider: &VaultKeyProvider,
        new_kdf: VaultKdfParams,
    ) -> Result<(), VaultError> {
        self.rotate_key_checked(None, new_provider, new_kdf, false)
    }
    /// Re-encrypts the vault under `new_provider` and `new_kdf` atomically,
    /// rejecting equivalent key providers (when `current_provider` is given),
    /// silent KDF parameter downgrades (unless `allow_kdf_downgrade` is `true`),
    /// and concurrent on-disk modifications detected via `ContentRevision`.
    pub fn rotate_key_checked(
        &mut self,
        current_provider: Option<&VaultKeyProvider>,
        new_provider: &VaultKeyProvider,
        new_kdf: VaultKdfParams,
        allow_kdf_downgrade: bool,
    ) -> Result<(), VaultError> {
        new_kdf
            .validate()
            .map_err(|m| VaultError::CryptoError(m.to_owned()))?;
        if current_provider.is_some_and(|cur| providers_equivalent(cur, new_provider)) {
            return Err(VaultError::CryptoError(
                "new key provider must differ from current key provider".into(),
            ));
        }
        if !allow_kdf_downgrade
            && (new_kdf.m_cost_kib < self.kdf_params.m_cost_kib
                || new_kdf.t_cost < self.kdf_params.t_cost
                || new_kdf.p_cost < self.kdf_params.p_cost)
        {
            return Err(VaultError::CryptoError(
                "refusing silent KDF downgrade without explicit confirmation".into(),
            ));
        }
        let parent = self
            .vault_path
            .parent()
            .ok_or_else(|| VaultError::NotInitialized(self.vault_path.clone()))?;
        prepare_dir(parent, false)?;
        match fs::symlink_metadata(&self.vault_path) {
            Ok(meta) if meta.file_type().is_symlink() || is_reparse_point(&meta) => {
                return Err(VaultError::SymlinkRefused(self.vault_path.clone()))
            }
            Ok(meta) if !meta.is_file() => {
                return Err(VaultError::ParseError(format!(
                    "not a regular file: {}",
                    crate::agent_context_guard::redact_host_paths(
                        &self.vault_path.display().to_string()
                    )
                )))
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(VaultError::NotInitialized(self.vault_path.clone()))
            }
            Err(e) => return Err(io_err(&self.vault_path, e)),
        }
        check_disk_revision(&self.vault_path, self.last_disk_revision.as_ref())?;
        cleanup_orphan_vault_tmps(parent);
        let bytes = encrypt_entries(&self.entries, new_provider, &new_kdf, true)?;
        let staged_path = unique_sibling_path(&self.vault_path, "rotate.tmp");
        write_staged_file(&staged_path, &bytes)?;
        let read_back = match fs::read(&staged_path) {
            Ok(data) => data,
            Err(e) => {
                let _ = fs::remove_file(&staged_path);
                return Err(io_err(&staged_path, e));
            }
        };
        let verify = (|| -> Result<(), VaultError> {
            let (parsed, mut verified) = decrypt_vault_bytes(&read_back, new_provider)?;
            let kdf_matches = parsed.kdf == new_kdf;
            let entries_match = verified.len() == self.entries.len()
                && self.entries.iter().all(|(key, value)| {
                    verified.get(key).map(|v| v.as_str()) == Some(value.as_str())
                });
            for value in verified.values_mut() {
                value.zeroize();
            }
            verified.clear();
            if !kdf_matches {
                return Err(VaultError::CryptoError(
                    "rotated vault header KDF mismatch".into(),
                ));
            }
            if !entries_match {
                return Err(VaultError::CryptoError(
                    "rotated vault verification mismatch".into(),
                ));
            }
            Ok(())
        })();
        if let Err(e) = verify {
            let _ = fs::remove_file(&staged_path);
            return Err(e);
        }
        if let Err(e) = check_disk_revision(&self.vault_path, self.last_disk_revision.as_ref()) {
            let _ = fs::remove_file(&staged_path);
            return Err(e);
        }
        replace_with_backup(&staged_path, &self.vault_path)?;
        self.kdf_params = new_kdf;
        self.last_disk_revision = Some(crate::ContentRevision::of_bytes(&bytes));
        Ok(())
    }
    fn save(&mut self, provider: &VaultKeyProvider, create_key: bool) -> Result<(), VaultError> {
        let bytes = encrypt_entries(&self.entries, provider, &self.kdf_params, create_key)?;
        write_atomic(&self.vault_path, &bytes)?;
        self.last_disk_revision = Some(crate::ContentRevision::of_bytes(&bytes));
        Ok(())
    }
}

fn providers_equivalent(a: &VaultKeyProvider, b: &VaultKeyProvider) -> bool {
    match (a, b) {
        (VaultKeyProvider::Passphrase(p1), VaultKeyProvider::Passphrase(p2)) => {
            p1.as_str() == p2.as_str()
        }
        (VaultKeyProvider::FileKey(p1), VaultKeyProvider::FileKey(p2)) => {
            match (
                fs::canonicalize(p1.as_path()),
                fs::canonicalize(p2.as_path()),
            ) {
                (Ok(c1), Ok(c2)) => c1 == c2,
                _ => {
                    normalize_path_for_compare(p1.as_path())
                        == normalize_path_for_compare(p2.as_path())
                }
            }
        }
        (
            VaultKeyProvider::OsKeyring {
                service: s1,
                account: a1,
            },
            VaultKeyProvider::OsKeyring {
                service: s2,
                account: a2,
            },
        ) => s1 == s2 && a1 == a2,
        _ => false,
    }
}

fn normalize_path_for_compare(path: &Path) -> String {
    let normalized = path.to_string_lossy().replace('\\', "/");
    if cfg!(any(windows, target_os = "macos")) {
        normalized.to_lowercase()
    } else {
        normalized
    }
}

fn check_disk_revision(
    vault_path: &Path,
    expected: Option<&crate::ContentRevision>,
) -> Result<(), VaultError> {
    if let Some(expected_rev) = expected {
        let disk_bytes = fs::read(vault_path).map_err(|e| io_err(vault_path, e))?;
        let actual_rev = crate::ContentRevision::of_bytes(&disk_bytes);
        if actual_rev != *expected_rev {
            return Err(VaultError::IoError(
                "vault modified concurrently on disk; reopen before rotating".into(),
            ));
        }
    }
    Ok(())
}

fn encrypt_entries(
    entries: &BTreeMap<String, String>,
    provider: &VaultKeyProvider,
    kdf: &VaultKdfParams,
    create_key: bool,
) -> Result<Vec<u8>, VaultError> {
    kdf.validate()
        .map_err(|m| VaultError::CryptoError(m.to_owned()))?;
    let plaintext = Zeroizing::new(
        serde_json::to_vec(entries)
            .map_err(|e| VaultError::CryptoError(format!("encode vault payload: {e}")))?,
    );
    let ct_len = plaintext
        .len()
        .checked_add(TAG_LEN)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| VaultError::CryptoError("vault payload is too large".into()))?;
    let salt_source = XNonce::generate();
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&salt_source.as_slice()[..16]);
    let nonce = XNonce::generate();
    let mut nonce_bytes = [0u8; 24];
    nonce_bytes.copy_from_slice(nonce.as_slice());
    let mode = provider_mode(provider);
    let key = derive_key(provider, &salt, kdf, mode, create_key)?;
    let header = build_header(mode, kdf, &salt, &nonce_bytes, ct_len);
    let cipher = XChaCha20Poly1305::new_from_slice(&key[..])
        .map_err(|_| VaultError::CryptoError("invalid vault key length".into()))?;
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext.as_slice(),
                aad: &header[..],
            },
        )
        .map_err(|_| VaultError::CryptoError("vault encryption failed".into()))?;
    let mut bytes = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    bytes.extend_from_slice(&header);
    bytes.extend_from_slice(&ciphertext);
    Ok(bytes)
}

fn decrypt_vault_bytes(
    data: &[u8],
    provider: &VaultKeyProvider,
) -> Result<(ParsedHeader, BTreeMap<String, String>), VaultError> {
    if data.len() < HEADER_LEN {
        return Err(VaultError::ParseError("truncated vault header".into()));
    }
    let (header, ciphertext) = data.split_at(HEADER_LEN);
    let parsed = ParsedHeader::parse(header);
    if (parsed.mode != MODE_PASSPHRASE && parsed.mode != MODE_MASTER)
        || provider_mode(provider) != parsed.mode
        || parsed.kdf.validate().is_err()
    {
        return Err(VaultError::AuthenticationFailed);
    }
    let key = match derive_key(provider, &parsed.salt, &parsed.kdf, parsed.mode, false) {
        Ok(key) => key,
        Err(VaultError::CryptoError(_)) => return Err(VaultError::AuthenticationFailed),
        Err(e) => return Err(e),
    };
    let cipher = XChaCha20Poly1305::new_from_slice(&key[..])
        .map_err(|_| VaultError::AuthenticationFailed)?;
    let nonce = XNonce::from(parsed.nonce);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: header,
                },
            )
            .map_err(|_| VaultError::AuthenticationFailed)?,
    );
    if &parsed.magic != MAGIC
        || parsed.version != VERSION
        || u32::try_from(ciphertext.len()).ok() != Some(parsed.ct_len)
    {
        return Err(VaultError::ParseError(
            "unsupported or inconsistent vault header".into(),
        ));
    }
    let entries: BTreeMap<String, String> = serde_json::from_slice(plaintext.as_slice())
        .map_err(|e| VaultError::ParseError(format!("invalid vault payload: {e}")))?;
    Ok((parsed, entries))
}

struct ParsedHeader {
    magic: [u8; 8],
    version: u16,
    mode: u8,
    kdf: VaultKdfParams,
    salt: [u8; 16],
    nonce: [u8; 24],
    ct_len: u32,
}
impl ParsedHeader {
    fn parse(h: &[u8]) -> Self {
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&h[0..8]);
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[23..39]);
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&h[39..63]);
        Self {
            magic,
            version: u16::from_le_bytes([h[8], h[9]]),
            mode: h[10],
            kdf: VaultKdfParams {
                m_cost_kib: read_u32(h, 11),
                t_cost: read_u32(h, 15),
                p_cost: read_u32(h, 19),
            },
            salt,
            nonce,
            ct_len: read_u32(h, 63),
        }
    }
}
fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    let mut value = [0u8; 4];
    value.copy_from_slice(&bytes[offset..offset + 4]);
    u32::from_le_bytes(value)
}
fn build_header(
    mode: u8,
    kdf: &VaultKdfParams,
    salt: &[u8; 16],
    nonce: &[u8; 24],
    ct_len: u32,
) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[0..8].copy_from_slice(MAGIC);
    h[8..10].copy_from_slice(&VERSION.to_le_bytes());
    h[10] = mode;
    h[11..15].copy_from_slice(&kdf.m_cost_kib.to_le_bytes());
    h[15..19].copy_from_slice(&kdf.t_cost.to_le_bytes());
    h[19..23].copy_from_slice(&kdf.p_cost.to_le_bytes());
    h[23..39].copy_from_slice(salt);
    h[39..63].copy_from_slice(nonce);
    h[63..67].copy_from_slice(&ct_len.to_le_bytes());
    h
}
fn validate_key_name(key: &str) -> Result<(), VaultError> {
    let valid = !key.is_empty()
        && key.len() <= 128
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    if valid {
        Ok(())
    } else {
        Err(VaultError::InvalidKeyName(key.to_owned()))
    }
}
fn provider_mode(provider: &VaultKeyProvider) -> u8 {
    match provider {
        VaultKeyProvider::Passphrase(_) => MODE_PASSPHRASE,
        VaultKeyProvider::FileKey(_) | VaultKeyProvider::OsKeyring { .. } => MODE_MASTER,
    }
}
fn derive_key(
    provider: &VaultKeyProvider,
    salt: &[u8; 16],
    kdf: &VaultKdfParams,
    mode: u8,
    create: bool,
) -> Result<Key32, VaultError> {
    if provider_mode(provider) != mode {
        return Err(VaultError::AuthenticationFailed);
    }
    match provider {
        VaultKeyProvider::Passphrase(passphrase) => {
            kdf.validate()
                .map_err(|m| VaultError::CryptoError(m.to_owned()))?;
            let params = Params::new(kdf.m_cost_kib, kdf.t_cost, kdf.p_cost, Some(32))
                .map_err(|_| VaultError::CryptoError("invalid Argon2 parameters".into()))?;
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            let mut key = Zeroizing::new([0u8; 32]);
            argon2
                .hash_password_into(passphrase.as_bytes(), &salt[..], &mut key[..])
                .map_err(|_| VaultError::CryptoError("Argon2 derivation failed".into()))?;
            Ok(key)
        }
        VaultKeyProvider::FileKey(path) => {
            let master = load_key_file(path, create)?;
            Ok(master_subkey(&master, salt))
        }
        VaultKeyProvider::OsKeyring { service, account } => {
            let master = load_keyring_key(service, account, create)?;
            Ok(master_subkey(&master, salt))
        }
    }
}
fn master_subkey(master: &[u8; 32], salt: &[u8; 16]) -> Key32 {
    let mut hasher = Sha256::new();
    hasher.update(b"diffspan-vault-v1");
    hasher.update(&master[..]);
    hasher.update(&salt[..]);
    let digest = hasher.finalize();
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&digest.as_slice()[..32]);
    key
}
fn generate_master_key() -> Key32 {
    let mut material = Key::generate();
    let mut raw = [0u8; 32];
    raw.copy_from_slice(material.as_slice());
    material.as_mut_slice().zeroize();
    Zeroizing::new(raw)
}
fn restrict_key_file_permissions(path: &Path) -> Result<(), VaultError> {
    crate::dsvault_container::restrict_owner_only_permissions(path).map_err(|e| {
        VaultError::IoError(format!(
            "{}: {e}",
            crate::agent_context_guard::redact_host_paths(&path.display().to_string())
        ))
    })
}
fn load_key_file(path: &Path, create: bool) -> Result<Key32, VaultError> {
    if refuse_symlink(path)? {
        return read_key_file(path);
    }
    if !create {
        return Err(VaultError::NotInitialized(path.to_path_buf()));
    }
    let bytes = generate_master_key();
    let hex = encode_hex(&bytes);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    match opts.open(path) {
        Ok(mut file) => {
            let write_result = file.write_all(hex.as_bytes()).and_then(|_| file.sync_all());
            drop(file);
            if let Err(e) = write_result {
                let _ = fs::remove_file(path);
                return Err(io_err(path, e));
            }
            if let Err(e) = restrict_key_file_permissions(path) {
                let _ = fs::remove_file(path);
                return Err(e);
            }
            Ok(bytes)
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            if refuse_symlink(path)? {
                read_key_file(path)
            } else {
                Err(io_err(path, e))
            }
        }
        Err(e) => Err(io_err(path, e)),
    }
}
fn read_key_file(path: &Path) -> Result<Key32, VaultError> {
    if !refuse_symlink(path)? {
        return Err(VaultError::NotInitialized(path.to_path_buf()));
    }
    let raw = Zeroizing::new(fs::read_to_string(path).map_err(|e| io_err(path, e))?);
    let origin = format!(
        "master key file {}",
        crate::agent_context_guard::redact_host_paths(&path.display().to_string())
    );
    decode_master_key(raw.as_str(), &origin)
}
fn decode_master_key(raw: &str, origin: &str) -> Result<Key32, VaultError> {
    let bytes = raw.trim().as_bytes();
    if bytes.len() != 64 {
        return Err(VaultError::ParseError(format!(
            "{origin}: expected 64 hex characters"
        )));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(pair[0])
            .ok_or_else(|| VaultError::ParseError(format!("{origin}: invalid hex digit")))?;
        let lo = hex_nibble(pair[1])
            .ok_or_else(|| VaultError::ParseError(format!("{origin}: invalid hex digit")))?;
        key[i] = (hi << 4) | lo;
    }
    Ok(key)
}
fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
fn encode_hex(bytes: &[u8; 32]) -> Zeroizing<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    Zeroizing::new(out)
}
fn keyring_fallback_component(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .take(64)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.trim_matches('.').is_empty() {
        "default".into()
    } else {
        cleaned
    }
}
fn insecure_keyring_fallback_file(
    service: &str,
    account: &str,
    create: bool,
) -> Result<Option<Key32>, VaultError> {
    if std::env::var(INSECURE_KEYFILE_ENV).ok().as_deref() != Some("1") {
        return Ok(None);
    }
    let dir = match std::env::var(KEYRING_FALLBACK_DIR_ENV) {
        Ok(value) if !value.trim().is_empty() => PathBuf::from(value),
        _ => return Ok(None),
    };
    prepare_dir(&dir, create)?;
    let file_name = format!(
        "keyring_{}_{}.key",
        keyring_fallback_component(service),
        keyring_fallback_component(account)
    );
    let path = dir.join(file_name);
    load_key_file(&path, create).map(Some)
}
#[cfg(any(windows, target_os = "macos"))]
fn fallback_or_keyring_error(
    service: &str,
    account: &str,
    create: bool,
    message: String,
) -> Result<Key32, VaultError> {
    match insecure_keyring_fallback_file(service, account, create)? {
        Some(key) => Ok(key),
        None => Err(VaultError::KeyringError(message)),
    }
}
#[cfg(any(windows, target_os = "macos"))]
fn load_keyring_key(service: &str, account: &str, create: bool) -> Result<Key32, VaultError> {
    let entry = match Entry::new(service, account) {
        Ok(entry) => entry,
        Err(e) => {
            return fallback_or_keyring_error(service, account, create, e.to_string());
        }
    };
    match entry.get_password() {
        Ok(raw) => {
            let raw = Zeroizing::new(raw);
            decode_master_key(raw.as_str(), "OS keyring credential")
        }
        Err(keyring::Error::NoEntry) if create => {
            let bytes = generate_master_key();
            let hex = encode_hex(&bytes);
            match entry.set_password(hex.as_str()) {
                Ok(()) => Ok(bytes),
                Err(e) => fallback_or_keyring_error(service, account, create, e.to_string()),
            }
        }
        Err(e) => fallback_or_keyring_error(service, account, create, e.to_string()),
    }
}
#[cfg(not(any(windows, target_os = "macos")))]
const SECRET_TOOL_UNAVAILABLE: &str = "OS keyring (secret-tool) unavailable; pass --key-file, --passphrase, or set DIFFSPAN_ALLOW_INSECURE_KEYFILE=1 explicitly for headless fallback";
#[cfg(not(any(windows, target_os = "macos")))]
fn secret_tool_lookup(service: &str, account: &str) -> Result<String, VaultError> {
    let output = Command::new("secret-tool")
        .args(["lookup", "service", service, "account", account])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| VaultError::KeyringError(format!("secret-tool lookup failed: {e}")))?;
    if !output.status.success() {
        return Err(VaultError::KeyringError(format!(
            "secret-tool lookup failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    String::from_utf8(output.stdout)
        .map(|text| text.trim().to_owned())
        .map_err(|_| VaultError::KeyringError("secret-tool returned non-UTF-8 output".into()))
}
#[cfg(not(any(windows, target_os = "macos")))]
fn secret_tool_store(service: &str, account: &str, hex_key: &str) -> Result<(), VaultError> {
    let mut child = Command::new("secret-tool")
        .args([
            "store",
            "--label=DiffSpan Vault Master Key",
            "service",
            service,
            "account",
            account,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| VaultError::KeyringError(format!("secret-tool store failed: {e}")))?;
    let write_result = match child.stdin.take() {
        Some(mut stdin) => stdin
            .write_all(hex_key.as_bytes())
            .and_then(|()| stdin.flush()),
        None => Ok(()),
    };
    if let Err(e) = write_result {
        let _ = child.kill();
        let _ = child.wait();
        return Err(VaultError::KeyringError(format!(
            "secret-tool store stdin failed: {e}"
        )));
    }
    let output = child
        .wait_with_output()
        .map_err(|e| VaultError::KeyringError(format!("secret-tool store failed: {e}")))?;
    if !output.status.success() {
        return Err(VaultError::KeyringError(format!(
            "secret-tool store failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}
#[cfg(not(any(windows, target_os = "macos")))]
fn load_keyring_key(service: &str, account: &str, create: bool) -> Result<Key32, VaultError> {
    match secret_tool_lookup(service, account) {
        Ok(raw) => {
            let raw = Zeroizing::new(raw);
            decode_master_key(raw.as_str(), "OS keyring credential (secret-tool)")
        }
        Err(_) if !create => match insecure_keyring_fallback_file(service, account, false)? {
            Some(key) => Ok(key),
            None => Err(VaultError::KeyringError(SECRET_TOOL_UNAVAILABLE.into())),
        },
        Err(_) => {
            let bytes = generate_master_key();
            let hex = encode_hex(&bytes);
            if secret_tool_store(service, account, hex.as_str()).is_ok() {
                return Ok(bytes);
            }
            match insecure_keyring_fallback_file(service, account, true)? {
                Some(key) => Ok(key),
                None => Err(VaultError::KeyringError(SECRET_TOOL_UNAVAILABLE.into())),
            }
        }
    }
}
fn prepare_dir(dir: &Path, create: bool) -> Result<(), VaultError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || is_reparse_point(&meta) {
                return Err(VaultError::SymlinkRefused(dir.to_path_buf()));
            }
            if meta.is_dir() {
                Ok(())
            } else {
                Err(VaultError::IoError(format!(
                    "not a directory: {}",
                    crate::agent_context_guard::redact_host_paths(&dir.display().to_string())
                )))
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound && create => {
            fs::create_dir_all(dir).map_err(|e| io_err(dir, e))?;
            let created = fs::symlink_metadata(dir).map_err(|e| io_err(dir, e))?;
            if created.file_type().is_symlink() || is_reparse_point(&created) {
                return Err(VaultError::SymlinkRefused(dir.to_path_buf()));
            }
            if !created.is_dir() {
                return Err(VaultError::IoError(format!(
                    "not a directory: {}",
                    crate::agent_context_guard::redact_host_paths(&dir.display().to_string())
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                    .map_err(|e| io_err(dir, e))?;
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_err(dir, e)),
    }
}
#[cfg(windows)]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_attributes() & 0x0400 != 0
}
#[cfg(not(windows))]
fn is_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}
fn refuse_symlink(path: &Path) -> Result<bool, VaultError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || is_reparse_point(&meta) => {
            Err(VaultError::SymlinkRefused(path.to_path_buf()))
        }
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io_err(path, e)),
    }
}
fn unique_sibling_path(target_path: &Path, suffix: &str) -> PathBuf {
    let file_name = target_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(VAULT_FILE_NAME);
    let seq = VAULT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    target_path.with_file_name(format!(
        ".{file_name}.{}.{seq}.{suffix}",
        std::process::id()
    ))
}
fn write_staged_file(staged_path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    refuse_symlink(staged_path)?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let created = opts.open(staged_path).map_err(|e| io_err(staged_path, e))?;
    drop(created);
    if let Err(e) = restrict_key_file_permissions(staged_path) {
        let _ = fs::remove_file(staged_path);
        return Err(e);
    }
    let mut file = match OpenOptions::new().write(true).open(staged_path) {
        Ok(file) => file,
        Err(e) => {
            let _ = fs::remove_file(staged_path);
            return Err(io_err(staged_path, e));
        }
    };
    let write_result = file
        .write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| io_err(staged_path, e));
    drop(file);
    if let Err(e) = write_result {
        let _ = fs::remove_file(staged_path);
        return Err(e);
    }
    Ok(())
}
fn replace_with_backup(staged_path: &Path, target_path: &Path) -> Result<(), VaultError> {
    let result = (|| {
        if let Err(err) =
            crate::agent_context_guard::validate_no_symlink_or_reparse_in_chain(staged_path, None)
        {
            return Err(match err.code {
                crate::agent_context_guard::AgentGuardErrorCode::SymlinkOrNonRegular => {
                    VaultError::SymlinkRefused(staged_path.to_path_buf())
                }
                _ => VaultError::IoError(err.message),
            });
        }
        if let Err(err) =
            crate::agent_context_guard::validate_no_symlink_or_reparse_in_chain(target_path, None)
        {
            return Err(match err.code {
                crate::agent_context_guard::AgentGuardErrorCode::SymlinkOrNonRegular => {
                    VaultError::SymlinkRefused(target_path.to_path_buf())
                }
                _ => VaultError::IoError(err.message),
            });
        }
        if refuse_symlink(staged_path)? {
            let staged_meta =
                fs::symlink_metadata(staged_path).map_err(|e| io_err(staged_path, e))?;
            if !staged_meta.is_file() {
                return Err(VaultError::ParseError(format!(
                    "staged file is not a regular file: {}",
                    crate::agent_context_guard::redact_host_paths(
                        &staged_path.display().to_string()
                    )
                )));
            }
        }
        if refuse_symlink(target_path)? {
            let target_meta =
                fs::symlink_metadata(target_path).map_err(|e| io_err(target_path, e))?;
            if !target_meta.is_file() {
                return Err(VaultError::ParseError(format!(
                    "target is not a regular file: {}",
                    crate::agent_context_guard::redact_host_paths(
                        &target_path.display().to_string()
                    )
                )));
            }
            let bak_path = unique_sibling_path(target_path, "bak");
            if let Err(err) =
                crate::dsvault_container::copy_file_to_new_restricted_backup(target_path, &bak_path)
            {
                return Err(match err {
                    crate::dsvault_container::DsvaultError::SymlinkRefused(path) => {
                        VaultError::SymlinkRefused(path)
                    }
                    other => VaultError::IoError(other.to_string()),
                });
            }
            if let Err(e) = fs::rename(staged_path, target_path) {
                let _ = fs::remove_file(staged_path);
                let _ = fs::remove_file(&bak_path);
                return Err(io_err(target_path, e));
            }
            if let Err(perm_err) = restrict_key_file_permissions(target_path) {
                return match fs::rename(&bak_path, target_path) {
                    Ok(()) => Err(perm_err),
                    Err(rollback_err) => Err(VaultError::IoError(format!(
                        "{}; rollback of backup failed: {}",
                        perm_err,
                        io_err(&bak_path, rollback_err)
                    ))),
                };
            }
            fs::remove_file(&bak_path).map_err(|e| io_err(&bak_path, e))?;
            Ok(())
        } else {
            if let Err(e) = fs::rename(staged_path, target_path) {
                let _ = fs::remove_file(staged_path);
                return Err(io_err(target_path, e));
            }
            if let Err(e) = restrict_key_file_permissions(target_path) {
                let _ = fs::remove_file(target_path);
                return Err(e);
            }
            Ok(())
        }
    })();
    if result.is_err() {
        let _ = fs::remove_file(staged_path);
    }
    result
}
/// Sweep orphaned vault temporary and backup artifacts in `dir` whose
/// owning PID is no longer alive according to `is_pid_alive`, refusing
/// symlinks and reparse points. Returns the number of removed files.
pub fn cleanup_orphan_vault_tmps_with(dir: &Path, is_pid_alive: impl Fn(u32) -> bool) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let legacy_name = format!("{VAULT_FILE_NAME}.tmp");
    let unique_prefix = format!(".{VAULT_FILE_NAME}.");
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let is_legacy = name == legacy_name.as_str();
        let is_unique =
            name.starts_with(&unique_prefix) && (name.ends_with(".tmp") || name.ends_with(".bak"));
        if !is_legacy && !is_unique {
            continue;
        }
        if !is_legacy {
            let rest = &name[unique_prefix.len()..];
            let pid_part = rest.split('.').next().unwrap_or("");
            if let Ok(pid) = pid_part.parse::<u32>() {
                let alive = is_pid_alive(pid);
                if alive {
                    continue;
                }
            }
        }
        let entry_path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&entry_path) else {
            continue;
        };
        if meta.file_type().is_symlink() || is_reparse_point(&meta) || !meta.is_file() {
            continue;
        }
        if fs::remove_file(&entry_path).is_ok() {
            removed += 1;
        }
    }
    removed
}

fn cleanup_orphan_vault_tmps(dir: &Path) {
    let _ = cleanup_orphan_vault_tmps_with(dir, crate::dsvault_container::is_process_pid_alive);
}
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    let staged_path = unique_sibling_path(path, "tmp");
    write_staged_file(&staged_path, bytes)?;
    replace_with_backup(&staged_path, path)
}
fn io_err(path: &Path, error: io::Error) -> VaultError {
    VaultError::IoError(format!(
        "{}: {error}",
        crate::agent_context_guard::redact_host_paths(&path.display().to_string())
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "diffspan-vault-test-{tag}-{}-{nanos}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn defaults_and_key_names() {
        let kdf = VaultKdfParams::default();
        assert_eq!((kdf.m_cost_kib, kdf.t_cost, kdf.p_cost), (19 * 1024, 2, 1));
        assert!(validate_key_name("a.b-C_9").is_ok());
        assert!(matches!(
            validate_key_name("bad key"),
            Err(VaultError::InvalidKeyName(_))
        ));
    }

    #[test]
    fn kdf_params_upper_bounds_are_enforced() {
        assert!(VaultKdfParams::default().validate().is_ok());
        assert!(VaultKdfParams::fast_for_tests().validate().is_ok());
        assert!(VaultKdfParams {
            m_cost_kib: MAX_M_COST_KIB,
            t_cost: MAX_T_COST,
            p_cost: MAX_P_COST,
        }
        .validate()
        .is_ok());
        for bad in [
            VaultKdfParams {
                m_cost_kib: u32::MAX,
                ..VaultKdfParams::fast_for_tests()
            },
            VaultKdfParams {
                m_cost_kib: MAX_M_COST_KIB + 1,
                ..VaultKdfParams::fast_for_tests()
            },
            VaultKdfParams {
                t_cost: u32::MAX,
                ..VaultKdfParams::fast_for_tests()
            },
            VaultKdfParams {
                t_cost: MAX_T_COST + 1,
                ..VaultKdfParams::fast_for_tests()
            },
            VaultKdfParams {
                p_cost: u32::MAX,
                ..VaultKdfParams::fast_for_tests()
            },
            VaultKdfParams {
                p_cost: MAX_P_COST + 1,
                ..VaultKdfParams::fast_for_tests()
            },
            VaultKdfParams {
                t_cost: 0,
                ..VaultKdfParams::fast_for_tests()
            },
            VaultKdfParams {
                p_cost: 0,
                ..VaultKdfParams::fast_for_tests()
            },
        ] {
            assert!(bad.validate().is_err(), "expected rejection for {bad:?}");
            let provider = VaultKeyProvider::Passphrase(Zeroizing::new("passphrase".to_owned()));
            let dir = temp_dir("bad-kdf");
            match SecretVault::init(&dir, &provider, bad) {
                Err(VaultError::CryptoError(_)) => {}
                Err(other) => panic!("expected CryptoError for {bad:?}, got {other:?}"),
                Ok(_) => panic!("expected CryptoError for {bad:?}, got Ok"),
            }
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn file_key_creation_restricts_permissions_and_refuses_symlink() {
        let dir = temp_dir("file-key-perm");
        let key_path = dir.join(MASTER_KEY_FILE_NAME);
        let provider = VaultKeyProvider::FileKey(key_path.clone());
        let mut vault = SecretVault::init(&dir, &provider, VaultKdfParams::fast_for_tests())
            .expect("init file-key vault");
        vault
            .set_secret("sample", "value", &provider)
            .expect("store secret");
        let vault_path = dir.join(VAULT_FILE_NAME);
        assert!(key_path.is_file());
        assert!(vault_path.is_file());
        drop(vault);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&vault_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let link = dir.join("symlink-master.key");
            std::os::unix::fs::symlink(&key_path, &link).unwrap();
            assert!(matches!(
                load_key_file(&link, false),
                Err(VaultError::SymlinkRefused(p)) if p == link
            ));
            assert!(matches!(
                load_key_file(&link, true),
                Err(VaultError::SymlinkRefused(p)) if p == link
            ));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(not(any(windows, target_os = "macos")))]
    #[test]
    fn keyring_fails_closed_without_insecure_opt_in() {
        let previous = std::env::var_os(INSECURE_KEYFILE_ENV);
        std::env::remove_var(INSECURE_KEYFILE_ENV);
        let result = load_keyring_key("diffspan-test-nonexistent", "diffspan-test-account", false);
        if let Some(value) = previous {
            std::env::set_var(INSECURE_KEYFILE_ENV, value);
        }
        match result {
            Err(VaultError::KeyringError(message)) => {
                assert!(
                    message.contains("secret-tool") || message.contains("unavailable"),
                    "unexpected keyring message: {message}"
                );
            }
            other => panic!("expected fail-closed KeyringError, got {other:?}"),
        }
    }

    fn assert_no_temp_artifacts(dir: &Path) {
        for entry in fs::read_dir(dir).unwrap() {
            let name = entry.unwrap().file_name();
            let name = name.to_string_lossy();
            assert!(
                !name.ends_with(".tmp") && !name.ends_with(".bak"),
                "unexpected temp artifact: {name}"
            );
        }
    }

    #[test]
    fn orphan_tmp_cleanup_removes_tmps_and_keeps_vault_and_key() {
        let dir = temp_dir("orphan-tmps");
        let provider = VaultKeyProvider::FileKey(dir.join(MASTER_KEY_FILE_NAME));
        let mut vault =
            SecretVault::init(&dir, &provider, VaultKdfParams::fast_for_tests()).unwrap();
        vault.set_secret("alpha", "one", &provider).unwrap();
        drop(vault);
        let legacy = dir.join(format!("{VAULT_FILE_NAME}.tmp"));
        let unique = dir.join(format!(".{VAULT_FILE_NAME}.999999999.1.tmp"));
        let rotate = dir.join(format!(".{VAULT_FILE_NAME}.999999999.2.rotate.tmp"));
        let unrelated = dir.join("notes.txt");
        fs::write(&legacy, b"legacy").unwrap();
        fs::write(&unique, b"unique").unwrap();
        fs::write(&rotate, b"rotate").unwrap();
        fs::write(&unrelated, b"keep").unwrap();
        let opened = SecretVault::open(&dir, &provider).unwrap();
        assert_eq!(opened.get_secret("alpha").unwrap().as_str(), "one");
        assert!(!legacy.exists());
        assert!(!unique.exists());
        assert!(!rotate.exists());
        assert!(dir.join(VAULT_FILE_NAME).is_file());
        assert!(dir.join(MASTER_KEY_FILE_NAME).is_file());
        assert!(unrelated.is_file());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotate_key_succeeds_and_invalidates_old_passphrase() {
        let dir = temp_dir("rotate-success");
        let old_provider = VaultKeyProvider::Passphrase(Zeroizing::new("old-pass".to_owned()));
        let mut vault =
            SecretVault::init(&dir, &old_provider, VaultKdfParams::fast_for_tests()).unwrap();
        let secrets = [
            ("alpha", "value-one"),
            ("beta", "value-two"),
            ("gamma", "value-three"),
        ];
        for (key, value) in secrets {
            vault.set_secret(key, value, &old_provider).unwrap();
        }
        let new_pass = VaultKeyProvider::Passphrase(Zeroizing::new("new-pass".to_owned()));
        vault
            .rotate_key(&new_pass, VaultKdfParams::fast_for_tests())
            .unwrap();
        assert!(matches!(
            SecretVault::open(&dir, &old_provider),
            Err(VaultError::AuthenticationFailed)
        ));
        let reopened = SecretVault::open(&dir, &new_pass).unwrap();
        for (key, value) in secrets {
            assert_eq!(reopened.get_secret(key).unwrap().as_str(), value);
        }
        assert_no_temp_artifacts(&dir);
        drop(reopened);
        drop(vault);

        let key_provider = VaultKeyProvider::FileKey(dir.join(MASTER_KEY_FILE_NAME));
        let mut vault = SecretVault::open(&dir, &new_pass).unwrap();
        vault
            .rotate_key(&key_provider, VaultKdfParams::fast_for_tests())
            .unwrap();
        assert!(matches!(
            SecretVault::open(&dir, &new_pass),
            Err(VaultError::AuthenticationFailed)
        ));
        let reopened = SecretVault::open(&dir, &key_provider).unwrap();
        for (key, value) in secrets {
            assert_eq!(reopened.get_secret(key).unwrap().as_str(), value);
        }
        assert_no_temp_artifacts(&dir);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotate_key_failure_rolls_back_and_preserves_vault_bytes() {
        let dir = temp_dir("rotate-failure");
        let provider = VaultKeyProvider::Passphrase(Zeroizing::new("old-pass".to_owned()));
        let mut vault =
            SecretVault::init(&dir, &provider, VaultKdfParams::fast_for_tests()).unwrap();
        vault.set_secret("alpha", "one", &provider).unwrap();
        vault.set_secret("beta", "two", &provider).unwrap();
        drop(vault);
        let vault_path = dir.join(VAULT_FILE_NAME);
        let before = fs::read(&vault_path).unwrap();
        let before_hash = Sha256::digest(&before);
        let mut vault = SecretVault::open(&dir, &provider).unwrap();

        let invalid_kdf = VaultKdfParams {
            m_cost_kib: 1,
            ..VaultKdfParams::fast_for_tests()
        };
        let new_pass = VaultKeyProvider::Passphrase(Zeroizing::new("new-pass".to_owned()));
        assert!(matches!(
            vault.rotate_key(&new_pass, invalid_kdf),
            Err(VaultError::CryptoError(_))
        ));

        let bad_key_dir = dir.join("not-a-file");
        fs::create_dir_all(&bad_key_dir).unwrap();
        let bad_key = VaultKeyProvider::FileKey(bad_key_dir);
        assert!(vault
            .rotate_key(&bad_key, VaultKdfParams::fast_for_tests())
            .is_err());

        let after = fs::read(&vault_path).unwrap();
        assert_eq!(before, after);
        assert_eq!(before_hash, Sha256::digest(&after));
        assert_no_temp_artifacts(&dir);
        drop(vault);

        let reopened = SecretVault::open(&dir, &provider).unwrap();
        assert_eq!(reopened.get_secret("alpha").unwrap().as_str(), "one");
        assert_eq!(reopened.get_secret("beta").unwrap().as_str(), "two");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_header_ciphertext_and_truncation_fail_closed() {
        let dir = temp_dir("tampered");
        let provider = VaultKeyProvider::Passphrase(Zeroizing::new("passphrase".to_owned()));
        let mut vault =
            SecretVault::init(&dir, &provider, VaultKdfParams::fast_for_tests()).unwrap();
        vault.set_secret("alpha", "one", &provider).unwrap();
        drop(vault);
        let vault_path = dir.join(VAULT_FILE_NAME);
        let original = fs::read(&vault_path).unwrap();

        let mut header_flipped = original.clone();
        header_flipped[23] ^= 0x01;
        fs::write(&vault_path, &header_flipped).unwrap();
        assert!(matches!(
            SecretVault::open(&dir, &provider),
            Err(VaultError::AuthenticationFailed) | Err(VaultError::ParseError(_))
        ));

        let mut ciphertext_flipped = original.clone();
        let last = ciphertext_flipped.len() - 1;
        ciphertext_flipped[last] ^= 0x01;
        fs::write(&vault_path, &ciphertext_flipped).unwrap();
        assert!(matches!(
            SecretVault::open(&dir, &provider),
            Err(VaultError::AuthenticationFailed) | Err(VaultError::ParseError(_))
        ));

        fs::write(&vault_path, &original[..HEADER_LEN - 1]).unwrap();
        assert!(matches!(
            SecretVault::open(&dir, &provider),
            Err(VaultError::AuthenticationFailed) | Err(VaultError::ParseError(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn error_display_redacts_host_home_path() {
        let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"))
        else {
            return;
        };
        let home = PathBuf::from(home);
        let home_text = home.to_string_lossy().to_string();
        if home_text.is_empty() {
            return;
        }
        let path = home.join("secret-vault").join(VAULT_FILE_NAME);
        let errors = [
            VaultError::NotInitialized(path.clone()),
            VaultError::SymlinkRefused(path.clone()),
            io_err(
                &path,
                io::Error::new(io::ErrorKind::PermissionDenied, "denied"),
            ),
        ];
        for error in errors {
            let rendered = error.to_string();
            assert!(
                !rendered.contains(&home_text),
                "display leaked host home path: {rendered}"
            );
        }
    }

    #[test]
    fn rotate_key_rejects_concurrent_disk_modification() {
        let dir = temp_dir("rotate-concurrent");
        let old_provider = VaultKeyProvider::Passphrase(Zeroizing::new(format!(
            "{}-old",
            concat!("vault", "-pass")
        )));
        let mut vault_a =
            SecretVault::init(&dir, &old_provider, VaultKdfParams::fast_for_tests()).unwrap();
        vault_a.set_secret("alpha", "one", &old_provider).unwrap();
        let mut vault_b = SecretVault::open(&dir, &old_provider).unwrap();
        vault_b
            .set_secret("concurrent", "fresh", &old_provider)
            .unwrap();
        let new_provider = VaultKeyProvider::Passphrase(Zeroizing::new(format!(
            "{}-new",
            concat!("vault", "-pass")
        )));
        let result = vault_a.rotate_key(&new_provider, VaultKdfParams::fast_for_tests());
        match result {
            Err(VaultError::IoError(message)) => {
                assert!(
                    message.contains("concurrently"),
                    "unexpected error message: {message}"
                );
            }
            other => panic!("expected IoError, got {other:?}"),
        }
        let reopened = SecretVault::open(&dir, &old_provider).unwrap();
        assert_eq!(reopened.get_secret("concurrent").unwrap().as_str(), "fresh");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotate_key_checked_rejects_silent_kdf_downgrade_and_allows_explicit() {
        let dir = temp_dir("rotate-kdf-downgrade");
        let old_provider = VaultKeyProvider::Passphrase(Zeroizing::new(format!(
            "{}-old",
            concat!("vault", "-pass")
        )));
        let new_provider = VaultKeyProvider::Passphrase(Zeroizing::new(format!(
            "{}-new",
            concat!("vault", "-pass")
        )));
        let strong = VaultKdfParams {
            m_cost_kib: 128,
            t_cost: 2,
            p_cost: 1,
        };
        let downgraded = || VaultKdfParams {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        };
        let mut vault = SecretVault::init(&dir, &old_provider, strong).unwrap();
        vault.set_secret("alpha", "one", &old_provider).unwrap();
        let rejected =
            vault.rotate_key_checked(Some(&old_provider), &new_provider, downgraded(), false);
        assert!(matches!(rejected, Err(VaultError::CryptoError(_))));
        let reopened_after_rejection = SecretVault::open(&dir, &old_provider).unwrap();
        assert_eq!(
            reopened_after_rejection
                .get_secret("alpha")
                .unwrap()
                .as_str(),
            "one"
        );
        drop(reopened_after_rejection);
        let accepted =
            vault.rotate_key_checked(Some(&old_provider), &new_provider, downgraded(), true);
        assert!(
            accepted.is_ok(),
            "explicit downgrade should succeed: {accepted:?}"
        );
        let reopened = SecretVault::open(&dir, &new_provider).unwrap();
        assert_eq!(reopened.get_secret("alpha").unwrap().as_str(), "one");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotate_key_checked_rejects_equivalent_provider() {
        let dir = temp_dir("rotate-equivalent");
        let pass_a = VaultKeyProvider::Passphrase(Zeroizing::new(format!(
            "{}-same",
            concat!("vault", "-pass")
        )));
        let pass_b = VaultKeyProvider::Passphrase(Zeroizing::new(format!(
            "{}-same",
            concat!("vault", "-pass")
        )));
        let mut vault = SecretVault::init(&dir, &pass_a, VaultKdfParams::fast_for_tests()).unwrap();
        vault.set_secret("alpha", "one", &pass_a).unwrap();
        let before = fs::read(dir.join(VAULT_FILE_NAME)).unwrap();
        let file_key_path = dir.join(MASTER_KEY_FILE_NAME);
        let file_a = VaultKeyProvider::FileKey(file_key_path.clone());
        let file_b = VaultKeyProvider::FileKey(file_key_path);
        let ring_a = VaultKeyProvider::OsKeyring {
            service: format!("{}-svc", concat!("diffspan", "-test")),
            account: format!("{}-acct", concat!("vault", "-test")),
        };
        let ring_b = VaultKeyProvider::OsKeyring {
            service: format!("{}-svc", concat!("diffspan", "-test")),
            account: format!("{}-acct", concat!("vault", "-test")),
        };
        for (current, replacement) in [(&pass_a, &pass_b), (&file_a, &file_b), (&ring_a, &ring_b)] {
            let result = vault.rotate_key_checked(
                Some(current),
                replacement,
                VaultKdfParams::fast_for_tests(),
                true,
            );
            assert!(
                matches!(result, Err(VaultError::CryptoError(_))),
                "equivalent provider must be rejected: {result:?}"
            );
            assert_eq!(fs::read(dir.join(VAULT_FILE_NAME)).unwrap(), before);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn kdf_params_lower_bounds_are_enforced() {
        let too_small_memory = VaultKdfParams {
            m_cost_kib: 7,
            t_cost: 2,
            p_cost: 1,
        };
        let zero_time = VaultKdfParams {
            m_cost_kib: 128,
            t_cost: 0,
            p_cost: 1,
        };
        let zero_parallelism = VaultKdfParams {
            m_cost_kib: 128,
            t_cost: 2,
            p_cost: 0,
        };
        assert!(too_small_memory.validate().is_err());
        assert!(zero_time.validate().is_err());
        assert!(zero_parallelism.validate().is_err());
    }

    #[test]
    fn cleanup_orphan_vault_tmps_with_respects_live_pids_and_cleans_bak() {
        let dir = temp_dir("orphan-cleanup-pid-aware");
        fs::create_dir_all(&dir).unwrap();
        let dead_tmp = dir.join(format!(".{VAULT_FILE_NAME}.424242.0.tmp"));
        let dead_rotate = dir.join(format!(".{VAULT_FILE_NAME}.424242.1.rotate.tmp"));
        let dead_bak = dir.join(format!(".{VAULT_FILE_NAME}.424242.2.bak"));
        let live_tmp = dir.join(format!(".{VAULT_FILE_NAME}.515151.0.tmp"));
        let live_rotate = dir.join(format!(".{VAULT_FILE_NAME}.515151.1.rotate.tmp"));
        let live_bak = dir.join(format!(".{VAULT_FILE_NAME}.515151.2.bak"));
        let legacy = dir.join(format!("{VAULT_FILE_NAME}.tmp"));
        let vault_file = dir.join(VAULT_FILE_NAME);
        let unrelated = dir.join("notes.txt");
        for path in [
            &dead_tmp,
            &dead_rotate,
            &dead_bak,
            &live_tmp,
            &live_rotate,
            &live_bak,
            &legacy,
            &vault_file,
            &unrelated,
        ] {
            fs::write(path, b"orphan").unwrap();
        }
        let removed = cleanup_orphan_vault_tmps_with(&dir, |pid| pid == 515_151);
        assert_eq!(removed, 4);
        assert!(!dead_tmp.exists());
        assert!(!dead_rotate.exists());
        assert!(!dead_bak.exists());
        assert!(!legacy.exists());
        assert!(live_tmp.exists());
        assert!(live_rotate.exists());
        assert!(live_bak.exists());
        assert!(vault_file.exists());
        assert!(unrelated.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn restricted_backup_rejects_preplanted_hardlink_and_preserves_victim() {
        let dir = temp_dir("restricted-backup-hardlink");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let vault_path = dir.join(VAULT_FILE_NAME);
        let provider = VaultKeyProvider::Passphrase(Zeroizing::new(format!(
            "{}-pw",
            concat!("vault", "-hardlink")
        )));
        let vault = SecretVault::init(&dir, &provider, VaultKdfParams::fast_for_tests()).unwrap();
        drop(vault);
        let sentinel: &[u8] = b"victim-sentinel-bytes";
        let victim = dir.join("victim.bin");
        fs::write(&victim, sentinel).unwrap();
        let bak_path = dir.join("victim.bak");
        fs::hard_link(&victim, &bak_path).unwrap();
        assert!(
            crate::dsvault_container::copy_file_to_new_restricted_backup(&vault_path, &bak_path)
                .is_err()
        );
        assert_eq!(fs::read(&victim).unwrap(), sentinel);
        let _ = fs::remove_dir_all(&dir);
    }
}
