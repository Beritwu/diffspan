//! Consumer-side integration tests for DiffSpan's real streaming `.dsvault`
//! authenticated container and crash-recovery session ledger.
//!
//! Every test drives the public `diff_sdk::dsvault_container` surface against
//! real files on disk under the OS temp directory; no mocks or stubs are used.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use diff_sdk::dsvault_container::{
    close_temp_session_cleanly, inspect_header_authenticated, open_file, open_to_temp_session,
    recover_orphaned_temp_sessions, recover_orphaned_temp_sessions_with, seal_bytes_to_vec,
    seal_file, DsvaultCryptoConfig, DsvaultError, TempSessionStatus, LEDGER_FILE_NAME,
};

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
            "diffspan-dsvault-container-{label}-{}-{id}-{nanos}",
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

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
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

fn ledger_json(ledger_dir: &Path) -> serde_json::Value {
    let bytes = fs::read(ledger_dir.join(LEDGER_FILE_NAME)).expect("read session ledger");
    serde_json::from_slice(&bytes).expect("parse session ledger JSON")
}

fn ledger_entry<'a>(ledger: &'a serde_json::Value, session_id: &str) -> &'a serde_json::Value {
    ledger["sessions"]
        .as_array()
        .expect("ledger sessions array")
        .iter()
        .find(|entry| entry["session_id"].as_str() == Some(session_id))
        .unwrap_or_else(|| panic!("session {session_id:?} must exist in ledger"))
}

/// Build a >12 KiB payload mixing deterministic binary framing with repeated
/// Chinese UTF-8 + emoji text so multi-chunk streaming crosses many frames.
fn mixed_binary_and_chinese_payload() -> Vec<u8> {
    const MARKER: &str = "机密账本测试🔐\n";
    let mut plain = Vec::new();
    for i in 0u32..40 {
        plain.extend_from_slice(&i.to_le_bytes());
        plain.extend_from_slice(&[0x00, 0xff, 0x80, 0x7f, i as u8, (i as u8).wrapping_mul(37)]);
        for _ in 0..24 {
            plain.extend_from_slice(MARKER.as_bytes());
        }
    }
    assert!(
        plain.len() > 12 * 1024,
        "payload must exceed 12 KiB, got {}",
        plain.len()
    );
    plain
}

#[test]
fn multi_chunk_roundtrip_large_payload_and_header_check() {
    let dir = TempDir::new("roundtrip");
    let root = dir.path();
    let src = root.join("mixed_payload.bin");
    let vault = root.join("mixed_payload.bin.dsvault");
    let dst = root.join("recovered.bin");
    let passphrase = "correct horse battery staple";

    let plain = mixed_binary_and_chinese_payload();
    fs::write(&src, &plain).expect("write plaintext source");

    let config = DsvaultCryptoConfig {
        chunk_size: 1024,
        ..DsvaultCryptoConfig::fast_for_tests()
    };
    let info = seal_file(&src, &vault, passphrase, config).expect("seal real container");
    assert_eq!(info.original_name, "mixed_payload.bin");
    assert_eq!(info.plaintext_len, plain.len() as u64);
    assert_eq!(info.chunk_size, 1024);
    assert_eq!(info.chunk_count, plain.len().div_ceil(1024) as u64);
    assert!(
        info.chunk_count > 12,
        "expected many 1 KiB chunks, got {}",
        info.chunk_count
    );
    assert_eq!(info.plaintext_sha256_hex.len(), 64);

    // Raw container bytes: magic present, plaintext markers absent.
    let vault_bytes = fs::read(&vault).expect("read sealed container");
    assert_eq!(
        &vault_bytes[..8],
        b"DSVLT001",
        "prelude must start with DSVLT001 magic"
    );
    assert!(
        !contains_bytes(&vault_bytes, "机密账本测试🔐\n".as_bytes()),
        "sealed container must not leak plaintext UTF-8 marker"
    );
    assert!(
        !contains_bytes(&vault_bytes, &plain[..32]),
        "sealed container must not leak plaintext framing bytes"
    );
    assert!(
        !contains_bytes(&vault_bytes, &plain[plain.len() - 64..]),
        "sealed container must not leak trailing plaintext bytes"
    );

    // Authenticated header inspection matches sealing output without payload decrypt.
    let header =
        inspect_header_authenticated(&vault, passphrase).expect("inspect authenticated header");
    assert_eq!(header, info);

    // Full streaming decrypt reproduces every byte exactly.
    let opened = open_file(&vault, &dst, passphrase).expect("open real container");
    assert_eq!(opened, info);
    assert_eq!(fs::read(&dst).expect("read decrypted output"), plain);

    // No staging siblings left behind; directory holds only source, vault, output.
    assert!(!root.join("mixed_payload.bin.dsvault.dsvault.tmp").exists());
    assert!(!root.join("recovered.bin.dsvault.open.tmp").exists());
    assert_eq!(
        sorted_dir_entries(root),
        vec![
            "mixed_payload.bin",
            "mixed_payload.bin.dsvault",
            "recovered.bin"
        ]
    );
}

#[test]
fn tamper_wrong_passphrase_truncated_and_trailing_rejected_fail_closed() {
    let dir = TempDir::new("failclosed");
    let root = dir.path();
    let passphrase = "vault-passphrase-under-test";

    let plain = mixed_binary_and_chinese_payload();
    let config = DsvaultCryptoConfig {
        chunk_size: 1024,
        ..DsvaultCryptoConfig::fast_for_tests()
    };
    let base =
        seal_bytes_to_vec("ledger.bin", &plain, passphrase, config).expect("seal container bytes");
    assert_eq!(&base[..8], b"DSVLT001");

    // Positive control: pristine bytes still open cleanly.
    let ok_vault = root.join("pristine.dsvault");
    let ok_dst = root.join("pristine.decrypted");
    fs::write(&ok_vault, &base).expect("write pristine vault");
    open_file(&ok_vault, &ok_dst, passphrase).expect("pristine vault must open");
    assert_eq!(fs::read(&ok_dst).expect("read pristine output"), plain);

    // Locate frame boundaries for targeted tampering.
    let meta_ct_len = u32::from_le_bytes(base[66..70].try_into().unwrap()) as usize;
    let first_chunk_ct_offset = 70 + meta_ct_len + 4;
    assert!(
        base.len() > first_chunk_ct_offset + 16,
        "need at least one complete chunk frame"
    );

    let check = |name: &str, bytes: &[u8], pass: &str| -> DsvaultError {
        let vault = root.join(format!("{name}.dsvault"));
        let dst = root.join(format!("{name}.out"));
        let stage = root.join(format!("{name}.out.dsvault.open.tmp"));
        fs::write(&vault, bytes).expect("write tampered vault");
        let err = open_file(&vault, &dst, pass).expect_err("tampered vault must be rejected");
        assert!(
            !dst.exists(),
            "{name}: destination must not be created on failure"
        );
        assert!(
            !stage.exists(),
            "{name}: staged plaintext must be cleaned up"
        );
        assert!(
            !sorted_dir_entries(root)
                .iter()
                .any(|n| n.ends_with(".dsvault.open.tmp")),
            "{name}: no stage sibling may remain in the directory"
        );
        err
    };

    // Wrong passphrase fails authentication closed.
    let wrong = check("wrong-passphrase", &base, "not-the-passphrase");
    assert_eq!(wrong, DsvaultError::AuthenticationFailed);
    assert_eq!(
        inspect_header_authenticated(&root.join("wrong-passphrase.dsvault"), "not-the-passphrase")
            .unwrap_err(),
        DsvaultError::AuthenticationFailed
    );

    // Bit flip in the prelude salt -> derived key changes -> authentication failure.
    let mut flipped_prelude = base.clone();
    flipped_prelude[26] ^= 0x01;
    let prelude_err = check("flipped-prelude", &flipped_prelude, passphrase);
    assert_eq!(prelude_err, DsvaultError::AuthenticationFailed);

    // Bit flip inside the encrypted metadata frame -> authentication failure.
    let mut flipped_meta = base.clone();
    flipped_meta[70] ^= 0x01;
    let meta_err = check("flipped-metadata", &flipped_meta, passphrase);
    assert_eq!(meta_err, DsvaultError::AuthenticationFailed);

    // Bit flip inside the first encrypted chunk frame -> authentication failure.
    let mut flipped_chunk = base.clone();
    flipped_chunk[first_chunk_ct_offset] ^= 0x01;
    let chunk_err = check("flipped-chunk", &flipped_chunk, passphrase);
    assert_eq!(chunk_err, DsvaultError::AuthenticationFailed);

    // Truncated final chunk frame -> structural rejection.
    let truncated = check("truncated", &base[..base.len() - 3], passphrase);
    assert!(
        matches!(truncated, DsvaultError::InvalidFormat(_)),
        "got {truncated:?}"
    );

    // Trailing byte after final chunk -> exact-EOF rejection.
    let mut trailing_bytes = base.clone();
    trailing_bytes.push(0x00);
    let trailing = check("trailing", &trailing_bytes, passphrase);
    assert!(
        matches!(trailing, DsvaultError::InvalidFormat(_)),
        "got {trailing:?}"
    );

    // Only the positive-control inputs and the vault files remain; no `.out` or tmp.
    let entries = sorted_dir_entries(root);
    assert!(
        entries.iter().all(|name| !name.ends_with(".out")),
        "unexpected outputs: {entries:?}"
    );
    assert!(
        entries.iter().all(|name| !name.ends_with(".tmp")),
        "unexpected tmp files: {entries:?}"
    );
}

#[test]
fn crash_recovery_ledger_wipes_orphaned_plaintext_preserving_live() {
    let dir = TempDir::new("ledger");
    let root = dir.path();
    let temp_dir = root.join("temp-sessions");
    let ledger_dir = root.join("ledger-state");
    let src = root.join("ledger_secret.txt");
    let vault = root.join("ledger_secret.txt.dsvault");
    let body = b"confidential ledger plaintext body \xe6\x9c\xba\xe5\xaf\x86".to_vec();
    fs::write(&src, &body).expect("write source body");
    seal_file(
        &src,
        &vault,
        "ledger-pass",
        DsvaultCryptoConfig::fast_for_tests(),
    )
    .expect("seal ledger vault");

    let live_pid = std::process::id();
    let mut dead_pid = 424_242u32;
    if dead_pid == live_pid {
        dead_pid = 424_243;
    }

    // Simulate a crashed session and a still-running session in a real ledger.
    let crashed = open_to_temp_session(
        &vault,
        &temp_dir,
        &ledger_dir,
        "ledger-pass",
        "crashed-session",
        dead_pid,
        1_700_000_000,
    )
    .expect("open crashed temp session");
    let live = open_to_temp_session(
        &vault,
        &temp_dir,
        &ledger_dir,
        "ledger-pass",
        "live-session",
        live_pid,
        1_700_000_001,
    )
    .expect("open live temp session");
    assert_eq!(crashed.status, TempSessionStatus::Active);
    assert_eq!(live.status, TempSessionStatus::Active);
    assert_eq!(
        fs::read(&crashed.temp_plaintext_path).expect("crashed plaintext"),
        body
    );
    assert_eq!(
        fs::read(&live.temp_plaintext_path).expect("live plaintext"),
        body
    );

    // Inspect the persisted ledger file on disk before recovery.
    let before = ledger_json(&ledger_dir);
    let sessions = before["sessions"].as_array().expect("sessions array");
    assert_eq!(sessions.len(), 2);
    assert_eq!(ledger_entry(&before, "crashed-session")["status"], "Active");
    assert_eq!(ledger_entry(&before, "crashed-session")["pid"], dead_pid);
    assert_eq!(
        ledger_entry(&before, "crashed-session")["temp_plaintext_path"],
        crashed.temp_plaintext_path.to_string_lossy().as_ref()
    );
    assert_eq!(ledger_entry(&before, "live-session")["status"], "Active");
    assert_eq!(ledger_entry(&before, "live-session")["pid"], live_pid);

    // Recovery keeps the live PID and wipes the dead PID's plaintext.
    let report = recover_orphaned_temp_sessions_with(&ledger_dir, |pid| pid == live_pid)
        .expect("recover orphaned sessions");
    assert_eq!(report.skipped_live_sessions, 1);
    assert_eq!(
        report.wiped_paths,
        vec![crashed.temp_plaintext_path.clone()]
    );
    assert!(report.already_missing_paths.is_empty());
    assert!(
        report.errors.is_empty(),
        "unexpected recovery errors: {:?}",
        report.errors
    );

    assert!(
        !crashed.temp_plaintext_path.exists(),
        "crashed session temp plaintext must be wiped and removed from disk"
    );
    assert!(
        live.temp_plaintext_path.exists(),
        "live session temp plaintext must be preserved"
    );
    assert_eq!(
        fs::read(&live.temp_plaintext_path).expect("live plaintext after sweep"),
        body
    );

    let after = ledger_json(&ledger_dir);
    assert_eq!(
        ledger_entry(&after, "crashed-session")["status"],
        "RecoveredWiped"
    );
    assert_eq!(ledger_entry(&after, "live-session")["status"], "Active");

    // Live session stays usable until explicitly closed cleanly.
    close_temp_session_cleanly(&ledger_dir, "live-session").expect("close live session cleanly");
    assert!(
        !live.temp_plaintext_path.exists(),
        "clean close must wipe live temp plaintext"
    );
    let closed = ledger_json(&ledger_dir);
    assert_eq!(
        ledger_entry(&closed, "live-session")["status"],
        "ClosedCleanly"
    );
    assert_eq!(
        ledger_entry(&closed, "crashed-session")["status"],
        "RecoveredWiped"
    );

    // Default recovery (current-process PID only) wipes a dead-PID orphan too.
    let default_dead = open_to_temp_session(
        &vault,
        &temp_dir,
        &ledger_dir,
        "ledger-pass",
        "default-dead-session",
        dead_pid,
        1_700_000_002,
    )
    .expect("open second dead-PID session");
    assert!(default_dead.temp_plaintext_path.exists());
    let default_report =
        recover_orphaned_temp_sessions(&ledger_dir).expect("default orphan recovery");
    assert_eq!(default_report.skipped_live_sessions, 0);
    assert_eq!(
        default_report.wiped_paths,
        vec![default_dead.temp_plaintext_path.clone()]
    );
    assert!(default_report.already_missing_paths.is_empty());
    assert!(
        default_report.errors.is_empty(),
        "unexpected errors: {:?}",
        default_report.errors
    );
    assert!(
        !default_dead.temp_plaintext_path.exists(),
        "default recovery must remove dead-PID temp plaintext"
    );
    let final_ledger = ledger_json(&ledger_dir);
    assert_eq!(
        ledger_entry(&final_ledger, "default-dead-session")["status"],
        "RecoveredWiped"
    );

    // Default recovery also preserves a session owned by the current process PID.
    let current = open_to_temp_session(
        &vault,
        &temp_dir,
        &ledger_dir,
        "ledger-pass",
        "current-pid-session",
        live_pid,
        1_700_000_003,
    )
    .expect("open current-PID session");
    let live_report =
        recover_orphaned_temp_sessions(&ledger_dir).expect("default sweep with live pid");
    assert_eq!(live_report.skipped_live_sessions, 1);
    assert!(live_report.wiped_paths.is_empty());
    assert!(
        current.temp_plaintext_path.exists(),
        "current-process session must not be wiped"
    );
    close_temp_session_cleanly(&ledger_dir, "current-pid-session").expect("close current session");
    assert!(!current.temp_plaintext_path.exists());
}
