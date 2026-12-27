//! Integration coverage for Stage 3 Items 18, 19 and 20.
//!
//! * Item 19: pure-Rust SHA-256 / HMAC-SHA256 match NIST and RFC 4231 vectors,
//!   `DSPRO1` offline license tokens verify and reject tampering, and the
//!   persisted membership store downgrades expired Pro tokens smoothly across
//!   reloads while honoring remaining gift grants.
//! * Item 18: the long-term savings ledger distinguishes cross-volume
//!   reclamation from same-volume quarantine moves and is idempotent by event
//!   id across reloads.
//! * Item 20: the continuous check controller enforces manual mode, cadence
//!   intervals and wrapping/non-wrapping quiet hours across reloads.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::path::PathBuf;

use diff_sdk::membership_lifecycle::*;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};

#[cfg(feature = "directory")]
use diff_sdk::cleanup_quarantine::{QuarantineOutcome, RestoreOutcome};
#[cfg(feature = "directory")]
use diff_sdk::workbench_hub::{
    CheckCadence, CheckScheduleDecision, ContinuousCheckController, LongTermSavingsLedger,
    QuietHoursWindow, SavingsActionKind, SavingsLedgerEntry, SavingsSummary,
    CONTINUOUS_CHECK_FILE_NAME, SAVINGS_LEDGER_FILE_NAME,
};

struct TempRoot {
    path: PathBuf,
}

impl TempRoot {
    fn new(tag: &str) -> Self {
        let unique = format!(
            "s3_18_19_20_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        );
        let path = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&path).expect("create temp root");
        Self { path }
    }

    fn join(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Test-only Ed25519 signing seed; never used for production licenses.
const TEST_SIGNING_SEED: [u8; 32] = [0x5a; 32];

/// Distinct attacker seed used to prove signature forgery is rejected.
const OTHER_SIGNING_SEED: [u8; 32] = [0x3c; 32];

fn test_public_key() -> [u8; 32] {
    SigningKey::from_bytes(&TEST_SIGNING_SEED)
        .verifying_key()
        .to_bytes()
}

fn other_public_key() -> [u8; 32] {
    SigningKey::from_bytes(&OTHER_SIGNING_SEED)
        .verifying_key()
        .to_bytes()
}

fn sample_claims() -> LicenseTokenClaims {
    LicenseTokenClaims {
        version: 1,
        license_id: "lic-001".to_string(),
        tier: ProductTier::Pro,
        issued_at_ms: 1_000,
        expires_at_ms: 10_000,
        subject_hint: "operator@example.test".to_string(),
        granted_features: vec![
            "history_chain".to_string(),
            "continuous_check_scheduler".to_string(),
        ],
    }
}

#[test]
fn sha256_and_hmac_match_nist_and_rfc4231_vectors() {
    assert_eq!(
        hex(&sha256_digest(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex(&sha256_digest(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        hex(&sha256_digest(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );

    // RFC 4231 test case 1.
    let key_one = [0x0b_u8; 20];
    assert_eq!(
        hex(&hmac_sha256(&key_one, b"Hi There")),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    // RFC 4231 test case 2.
    assert_eq!(
        hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    // Keys longer than the 64-byte block size are hashed first (RFC 4231 case 6).
    let long_key = [0xaa_u8; 131];
    assert_eq!(
        hex(&hmac_sha256(
            &long_key,
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        )),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );

    assert!(ct_eq(b"same-bytes", b"same-bytes"));
    assert!(!ct_eq(b"same-bytes", b"diff-bytes"));
    assert!(!ct_eq(b"short", b"longer"));
}

#[test]
fn base64url_roundtrips_and_rejects_non_canonical_encodings() {
    for length in 0..=10usize {
        let bytes: Vec<u8> = (0..length)
            .map(|value| (value as u8).wrapping_mul(37))
            .collect();
        let encoded = base64url_encode(&bytes);
        assert!(!encoded.contains('='));
        assert!(!encoded.contains('+'));
        assert!(!encoded.contains('/'));
        assert_eq!(base64url_decode(&encoded).expect("decode roundtrip"), bytes);
    }
    assert!(base64url_decode("A").is_err());
    assert!(base64url_decode("AQ==").is_err());
    assert!(base64url_decode("A+").is_err());
    assert!(base64url_decode("A/").is_err());
    assert!(base64url_decode("AB").is_err());
    assert!(base64url_decode("AAB").is_err());
    assert!(base64url_decode("AA").is_ok());
    assert!(base64url_decode("AAA").is_ok());
}

#[test]
fn offline_license_issue_verify_and_rejection_paths() {
    let claims = sample_claims();
    let token = issue_offline_license_token(&claims, &TEST_SIGNING_SEED).expect("issue token");
    assert!(token.starts_with("DSPRO1."));
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3);
    assert_eq!(parts[0], LICENSE_TOKEN_PREFIX);

    let verified = verify_offline_license_token(&token, &test_public_key(), 5_000).unwrap();
    assert_eq!(verified.claims, claims);
    assert_eq!(verified.verified_at_ms, 5_000);
    assert_eq!(verified.remaining_ms, 5_000);

    let padded = format!("  \n{token}\t ");
    assert_eq!(
        verify_offline_license_token(&padded, &test_public_key(), 5_000)
            .unwrap()
            .claims,
        claims
    );

    // Mock/legacy strings and malformed shapes are rejected immediately.
    for malformed in [
        "DS-PRO-1234567890",
        "",
        "DSPRO1.only_two_parts",
        "DSPRO1..abcdef",
        "OTHER.abc.def",
    ] {
        assert_eq!(
            verify_offline_license_token(malformed, &test_public_key(), 5_000),
            Err(LicenseVerifyError::MalformedFormat),
            "token `{malformed}` must be rejected as malformed"
        );
    }

    // Tampered payload (signature covers the encoded payload).
    let tampered_payload_b64 = {
        let first = parts[1].as_bytes()[0];
        let replacement = if first == b'A' { b'B' } else { b'A' };
        let mut mutated = parts[1].to_string();
        mutated.replace_range(0..1, &(replacement as char).to_string());
        format!("DSPRO1.{mutated}.{}", parts[2])
    };
    assert_eq!(
        verify_offline_license_token(&tampered_payload_b64, &test_public_key(), 5_000),
        Err(LicenseVerifyError::SignatureMismatch)
    );

    // Tampered signature byte.
    let tampered_signature_token = {
        let mut signature = base64url_decode(parts[2]).expect("decode signature");
        assert_eq!(signature.len(), 64);
        signature[0] ^= 0x01;
        format!("DSPRO1.{}.{}", parts[1], base64url_encode(&signature))
    };
    assert_eq!(
        verify_offline_license_token(&tampered_signature_token, &test_public_key(), 5_000),
        Err(LicenseVerifyError::SignatureMismatch)
    );

    // Wrong verifying key.
    assert_eq!(
        verify_offline_license_token(&token, &other_public_key(), 5_000),
        Err(LicenseVerifyError::SignatureMismatch)
    );

    // Expiry boundary is inclusive.
    assert_eq!(
        verify_offline_license_token(&token, &test_public_key(), 10_000),
        Err(LicenseVerifyError::Expired {
            expires_at_ms: 10_000,
            now_ms: 10_000,
        })
    );

    // Unsupported version inside a correctly signed payload.
    let mut version_two = sample_claims();
    version_two.version = 2;
    let payload_b64 = base64url_encode(&serde_json::to_vec(&version_two).unwrap());
    let signed = format!("DSPRO1.{payload_b64}");
    let signature = SigningKey::from_bytes(&TEST_SIGNING_SEED).sign(signed.as_bytes());
    let version_two_token = format!(
        "DSPRO1.{payload_b64}.{}",
        base64url_encode(&signature.to_bytes())
    );
    assert_eq!(
        verify_offline_license_token(&version_two_token, &test_public_key(), 5_000),
        Err(LicenseVerifyError::UnsupportedVersion(2))
    );

    // Issuance validation.
    let mut bad_version = sample_claims();
    bad_version.version = 2;
    assert_eq!(
        issue_offline_license_token(&bad_version, &TEST_SIGNING_SEED),
        Err(LicenseVerifyError::UnsupportedVersion(2))
    );
    let mut empty_id = sample_claims();
    empty_id.license_id = "   ".to_string();
    assert_eq!(
        issue_offline_license_token(&empty_id, &TEST_SIGNING_SEED),
        Err(LicenseVerifyError::InvalidValidityWindow)
    );
    let mut inverted_window = sample_claims();
    inverted_window.issued_at_ms = 10_000;
    assert_eq!(
        issue_offline_license_token(&inverted_window, &TEST_SIGNING_SEED),
        Err(LicenseVerifyError::InvalidValidityWindow)
    );

    let json = serde_json::to_value(&verified).unwrap();
    assert_eq!(json["claims"]["tier"], serde_json::json!("pro"));
    let roundtrip: VerifiedLicenseToken = serde_json::from_value(json).unwrap();
    assert_eq!(roundtrip, verified);
}

#[test]
fn ed25519_offline_license_rejects_forgery_tampering_and_hmac_confusion() {
    // Built-in desktop verifying key must parse as a valid Ed25519 point.
    let desktop = VerifyingKey::from_bytes(&DESKTOP_OFFLINE_PUBLIC_KEY_V1)
        .expect("built-in desktop public key must parse");
    assert_eq!(desktop.to_bytes(), DESKTOP_OFFLINE_PUBLIC_KEY_V1);

    let claims = sample_claims();
    let token = issue_offline_license_token(&claims, &TEST_SIGNING_SEED).expect("issue token");
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3);

    // A test-signed token must not verify against the built-in desktop key.
    assert_eq!(
        verify_desktop_offline_license_token(&token, 5_000),
        Err(LicenseVerifyError::SignatureMismatch)
    );

    // An attacker signing seed cannot forge a token accepted under the test key.
    let attacker_token =
        issue_offline_license_token(&claims, &OTHER_SIGNING_SEED).expect("issue attacker token");
    assert_eq!(
        verify_offline_license_token(&attacker_token, &test_public_key(), 5_000),
        Err(LicenseVerifyError::SignatureMismatch)
    );

    // Raw public key bytes used as a signing seed never forge a desktop token.
    let seed_forged = issue_offline_license_token(&claims, &DESKTOP_OFFLINE_PUBLIC_KEY_V1)
        .expect("issue seed-forged token");
    assert_eq!(
        verify_desktop_offline_license_token(&seed_forged, 5_000),
        Err(LicenseVerifyError::SignatureMismatch)
    );

    // An HMAC-SHA256 tag (32 bytes) over the signed prefix is not a valid signature.
    let signed = format!("{}.{}", parts[0], parts[1]);
    let hmac_sig = hmac_sha256(&DESKTOP_OFFLINE_PUBLIC_KEY_V1, signed.as_bytes());
    assert_eq!(hmac_sig.len(), 32);
    let hmac_forged = format!("{}.{}.{}", parts[0], parts[1], base64url_encode(&hmac_sig));
    assert_eq!(
        verify_desktop_offline_license_token(&hmac_forged, 5_000),
        Err(LicenseVerifyError::SignatureMismatch)
    );

    // Tampered payload segment.
    let tampered_payload = {
        let first = parts[1].as_bytes()[0];
        let replacement = if first == b'A' { b'B' } else { b'A' };
        let mut mutated = parts[1].to_string();
        mutated.replace_range(0..1, &(replacement as char).to_string());
        format!("{}.{}.{}", parts[0], mutated, parts[2])
    };
    assert_eq!(
        verify_offline_license_token(&tampered_payload, &test_public_key(), 5_000),
        Err(LicenseVerifyError::SignatureMismatch)
    );

    // Tampered 64-byte signature.
    let mut signature = base64url_decode(parts[2]).expect("decode signature");
    assert_eq!(signature.len(), 64);
    signature[63] ^= 0x80;
    let tampered_signature = format!("{}.{}.{}", parts[0], parts[1], base64url_encode(&signature));
    assert_eq!(
        verify_offline_license_token(&tampered_signature, &test_public_key(), 5_000),
        Err(LicenseVerifyError::SignatureMismatch)
    );

    // Wrong-length signature (e.g. a 32-byte HMAC tag) is rejected.
    let short_signature = format!("{}.{}.{}", parts[0], parts[1], base64url_encode(&[0u8; 32]));
    assert_eq!(
        verify_offline_license_token(&short_signature, &test_public_key(), 5_000),
        Err(LicenseVerifyError::SignatureMismatch)
    );

    // The persisted store uses the same Ed25519 public-key contract.
    let root = TempRoot::new("membership_ed25519");
    let state_dir = root.join("state");
    let mut store =
        PersistedMembershipStore::open_or_create_with_key(&state_dir, test_public_key()).unwrap();
    assert_eq!(
        store.activate_offline_token(&token, &other_public_key(), 5_000),
        Err(LicenseVerifyError::SignatureMismatch)
    );
    let active = store
        .activate_offline_token(&token, &test_public_key(), 5_000)
        .expect("valid token activates");
    assert_eq!(active.effective_tier, ProductTier::Pro);

    // The test-signed token remains rejected when reloaded under the production key.
    let prod_store = PersistedMembershipStore::open_or_create(&state_dir).unwrap();
    assert!(prod_store.load_warning().is_some());
    assert_eq!(
        prod_store.snapshot_at(5_000).effective_tier,
        ProductTier::Free
    );
}

#[test]
fn tier_capability_matrix_splits_free_and_pro_caps() {
    let free = tier_capability_matrix(ProductTier::Free);
    assert_eq!(free.tier, ProductTier::Free);
    assert!(free.local_compare_all_modes);
    assert!(free.mcp_stdio_readonly);
    assert_eq!(free.max_saved_projects, Some(3));
    assert!(!free.history_chain);
    assert!(!free.multi_hop_impact);
    assert!(!free.smart_alerts);
    assert!(free.context_pack);
    assert_eq!(free.context_pack_max_bytes, 8_192);
    assert_eq!(free.context_pack_max_fragments, 6);
    assert!(!free.long_term_savings_ledger);
    assert!(!free.continuous_check_scheduler);

    let pro = tier_capability_matrix(ProductTier::Pro);
    assert_eq!(pro.tier, ProductTier::Pro);
    assert!(pro.local_compare_all_modes);
    assert!(pro.mcp_stdio_readonly);
    assert_eq!(pro.max_saved_projects, None);
    assert!(pro.history_chain);
    assert!(pro.multi_hop_impact);
    assert!(pro.smart_alerts);
    assert!(pro.context_pack);
    assert_eq!(pro.context_pack_max_bytes, 40_960);
    assert_eq!(pro.context_pack_max_fragments, 24);
    assert!(pro.long_term_savings_ledger);
    assert!(pro.continuous_check_scheduler);
    assert_eq!(plan_capability_matrix(MembershipPlanKind::AnnualPro), pro);
    assert_eq!(plan_capability_matrix(MembershipPlanKind::LifetimePro), pro);
}

#[test]
fn persisted_membership_store_downgrades_expired_token_across_reload() {
    let root = TempRoot::new("membership_expiry");
    let state_dir = root.join("state");
    let claims = sample_claims();
    let token = issue_offline_license_token(&claims, &TEST_SIGNING_SEED).expect("issue token");

    let mut store =
        PersistedMembershipStore::open_or_create_with_key(&state_dir, test_public_key()).unwrap();
    assert!(state_dir.join(MEMBERSHIP_STATE_FILE_NAME).exists());
    let initial = store.evaluate_at(0);
    assert_eq!(initial.effective_tier, ProductTier::Free);
    assert!(!initial.downgraded_from_expiry);

    let active = store
        .activate_offline_token(&token, &test_public_key(), 5_000)
        .expect("activate token");
    assert_eq!(active.effective_tier, ProductTier::Pro);
    assert_eq!(active.active_license_id.as_deref(), Some("lic-001"));
    assert_eq!(
        active.subject_hint.as_deref(),
        Some("operator@example.test")
    );
    assert_eq!(active.expires_at_ms, Some(10_000));
    assert!(!active.downgraded_from_expiry);
    assert_eq!(active.capabilities.max_saved_projects, None);
    assert!(active.capabilities.history_chain);
    assert!(active.capabilities.long_term_savings_ledger);
    assert!(active.capabilities.continuous_check_scheduler);
    assert!(active.gift_grants.is_empty());

    // Wrong key must not overwrite the active license.
    assert_eq!(
        store.activate_offline_token(&token, &other_public_key(), 6_000),
        Err(LicenseVerifyError::SignatureMismatch)
    );
    assert_eq!(store.evaluate_at(6_000).effective_tier, ProductTier::Pro);

    // At the exact expiry boundary the tier downgrades smoothly to Free.
    let expired = store.evaluate_at(10_000);
    assert_eq!(expired.effective_tier, ProductTier::Free);
    assert!(expired.downgraded_from_expiry);
    assert_eq!(expired.active_license_id, None);
    assert_eq!(expired.expires_at_ms, None);
    assert_eq!(expired.capabilities.max_saved_projects, Some(3));
    assert!(!expired.capabilities.history_chain);
    assert!(!expired.capabilities.smart_alerts);

    let mut reloaded =
        PersistedMembershipStore::open_or_create_with_key(&state_dir, test_public_key()).unwrap();
    let after_reload = reloaded.evaluate_at(12_000);
    assert_eq!(after_reload, expired);
    assert_eq!(after_reload.effective_tier, ProductTier::Free);
    assert!(after_reload.downgraded_from_expiry);
    assert_eq!(after_reload.capabilities.max_saved_projects, Some(3));
}

#[test]
fn persisted_membership_store_honors_active_gift_until_all_pro_sources_expire() {
    let root = TempRoot::new("membership_gift");
    let state_dir = root.join("state");
    let claims = sample_claims();
    let token = issue_offline_license_token(&claims, &TEST_SIGNING_SEED).expect("issue token");

    let mut store =
        PersistedMembershipStore::open_or_create_with_key(&state_dir, test_public_key()).unwrap();
    store
        .activate_offline_token(&token, &test_public_key(), 5_000)
        .expect("activate token");
    let unsigned_gift = EntitlementGrant::gift("gift-unsigned", GrantOrigin::PartnerAlpha, 20_000);
    assert!(store.add_gift_grant(unsigned_gift, 5_000).is_err());

    let gift_claims = LicenseTokenClaims {
        license_id: "gift-1".to_string(),
        issued_at_ms: 1_000,
        expires_at_ms: 20_000,
        ..sample_claims()
    };
    let gift_token = issue_offline_license_token(&gift_claims, &TEST_SIGNING_SEED).unwrap();
    let with_gift = store
        .add_signed_gift_grant(
            &gift_token,
            &test_public_key(),
            GrantOrigin::PartnerAlpha,
            5_000,
        )
        .expect("add signed gift");
    assert_eq!(with_gift.effective_tier, ProductTier::Pro);
    assert_eq!(with_gift.gift_grants.len(), 1);
    assert_eq!(with_gift.gift_grants[0].grant_id, "gift-1");
    assert_eq!(with_gift.gift_grants[0].state, GrantState::Active);
    assert_eq!(with_gift.gift_grants[0].remaining_ms, 15_000);

    // The test-signed token and gift are rejected under the production key.
    let prod_reloaded = PersistedMembershipStore::open_or_create(&state_dir).unwrap();
    assert!(prod_reloaded.load_warning().is_some());
    assert_eq!(
        prod_reloaded.snapshot_at(5_000).effective_tier,
        ProductTier::Free
    );

    // The Pro token expires but the active gift keeps the installation Pro.
    let mut reloaded =
        PersistedMembershipStore::open_or_create_with_key(&state_dir, test_public_key()).unwrap();
    let at_token_expiry = reloaded.evaluate_at(10_000);
    assert_eq!(at_token_expiry.effective_tier, ProductTier::Pro);
    assert!(!at_token_expiry.downgraded_from_expiry);
    assert_eq!(at_token_expiry.active_license_id, None);
    assert_eq!(at_token_expiry.gift_grants.len(), 1);
    assert_eq!(at_token_expiry.gift_grants[0].state, GrantState::Active);
    assert_eq!(at_token_expiry.gift_grants[0].remaining_ms, 10_000);
    assert!(at_token_expiry.capabilities.history_chain);

    // Once the gift expires too, the effective tier downgrades to Free.
    let all_expired = reloaded.evaluate_at(20_000);
    assert_eq!(all_expired.effective_tier, ProductTier::Free);
    assert!(all_expired.downgraded_from_expiry);
    assert_eq!(all_expired.gift_grants[0].state, GrantState::Expired);
    assert_eq!(all_expired.gift_grants[0].remaining_ms, 0);

    // Re-activating a fresh token clears the downgrade marker.
    let fresh_claims = LicenseTokenClaims {
        license_id: "lic-002".to_string(),
        issued_at_ms: 21_000,
        expires_at_ms: 30_000,
        ..sample_claims()
    };
    let fresh_token = issue_offline_license_token(&fresh_claims, &TEST_SIGNING_SEED).unwrap();
    let renewed = reloaded
        .activate_offline_token(&fresh_token, &test_public_key(), 22_000)
        .unwrap();
    assert_eq!(renewed.effective_tier, ProductTier::Pro);
    assert!(!renewed.downgraded_from_expiry);
    assert_eq!(renewed.active_license_id.as_deref(), Some("lic-002"));
}

#[test]
fn persisted_membership_store_clear_license_removes_token_and_persists() {
    let root = TempRoot::new("membership_clear");
    let state_dir = root.join("state");
    let claims = sample_claims();
    let token = issue_offline_license_token(&claims, &TEST_SIGNING_SEED).expect("issue token");

    let mut store =
        PersistedMembershipStore::open_or_create_with_key(&state_dir, test_public_key()).unwrap();
    let active = store
        .activate_offline_token(&token, &test_public_key(), 5_000)
        .expect("activate token");
    assert_eq!(active.effective_tier, ProductTier::Pro);

    let cleared = store.clear_license(6_000).unwrap();
    assert_eq!(cleared.effective_tier, ProductTier::Free);
    assert_eq!(cleared.active_license_id, None);
    assert_eq!(cleared.subject_hint, None);
    assert_eq!(cleared.expires_at_ms, None);
    assert!(!cleared.downgraded_from_expiry);
    assert_eq!(cleared.capabilities.max_saved_projects, Some(3));

    let mut reloaded =
        PersistedMembershipStore::open_or_create_with_key(&state_dir, test_public_key()).unwrap();
    let after_reload = reloaded.evaluate_at(7_000);
    assert_eq!(after_reload, cleared);
    assert_eq!(after_reload.effective_tier, ProductTier::Free);
    assert!(!after_reload.downgraded_from_expiry);
}

#[cfg(feature = "directory")]
#[test]
fn savings_ledger_tracks_cross_volume_reclaim_and_same_volume_quarantine() {
    let root = TempRoot::new("savings_ledger");
    let state_dir = root.join("state");
    let mut ledger = LongTermSavingsLedger::open_or_create(&state_dir).unwrap();
    assert_eq!(ledger.summary(), SavingsSummary::default());
    assert!(ledger.entries().is_empty());
    assert!(state_dir.join(SAVINGS_LEDGER_FILE_NAME).exists());

    let same_volume = QuarantineOutcome {
        rel_path: "dup/same.bin".to_string(),
        staging_rel: "dup/same.bin".to_string(),
        quarantined_bytes: 4096,
        reclaimed_bytes: 0,
        already_quarantined: false,
    };
    assert!(ledger
        .record_quarantine_outcome("evt-q-same", "proj-1", &same_volume, 1_000)
        .unwrap());
    let summary = ledger.summary();
    assert_eq!(summary.quarantined_same_volume_bytes, 4096);
    assert_eq!(summary.actually_freed_bytes, 0);
    assert_eq!(summary.restored_bytes, 0);
    assert_eq!(summary.pending_quarantine_bytes(), 4096);
    assert_eq!(summary.total_entries, 1);
    assert_eq!(summary.last_updated_unix_ms, Some(1_000));
    assert_eq!(
        ledger.entries()[0].kind,
        SavingsActionKind::SameVolumeMoveQuarantined
    );

    let cross_volume = QuarantineOutcome {
        rel_path: "dup/cross.bin".to_string(),
        staging_rel: "dup/cross.bin".to_string(),
        quarantined_bytes: 8192,
        reclaimed_bytes: 8192,
        already_quarantined: false,
    };
    assert!(ledger
        .record_quarantine_outcome("evt-q-cross", "proj-1", &cross_volume, 2_000)
        .unwrap());
    assert!(!ledger
        .record_quarantine_outcome("evt-q-cross", "proj-1", &cross_volume, 3_000)
        .unwrap());
    let summary = ledger.summary();
    assert_eq!(summary.actually_freed_bytes, 8192);
    assert_eq!(summary.quarantined_same_volume_bytes, 4096);
    assert_eq!(summary.total_entries, 2);
    assert_eq!(summary.last_updated_unix_ms, Some(2_000));

    let restore = RestoreOutcome {
        rel_path: "dup/same.bin".to_string(),
        restored_to: root.join("restored/dup/same.bin"),
        restored_bytes: 4096,
        already_restored: false,
        used_alternate_path: false,
        verified: true,
    };
    assert!(ledger
        .record_restore_outcome("evt-r-1", "proj-1", &restore, 4_000)
        .unwrap());
    assert_eq!(ledger.summary().restored_bytes, 4096);
    assert_eq!(ledger.summary().pending_quarantine_bytes(), 0);
    assert_eq!(ledger.summary().actually_freed_bytes, 8192);

    let superseded = SavingsLedgerEntry {
        event_id: "evt-s-1".to_string(),
        project_id: "proj-1".to_string(),
        rel_path: "dup/old.bin".to_string(),
        kind: SavingsActionKind::SupersededCandidate,
        bytes: 512,
        timestamp_unix_ms: 5_000,
        note: "superseded by a newer candidate".to_string(),
    };
    assert!(ledger.record_entry(superseded.clone()).unwrap());
    assert!(!ledger.record_entry(superseded).unwrap());
    let protected = SavingsLedgerEntry {
        event_id: "evt-p-1".to_string(),
        project_id: "proj-1".to_string(),
        rel_path: "dup/protected.bin".to_string(),
        kind: SavingsActionKind::ProtectedOrRetained,
        bytes: 1024,
        timestamp_unix_ms: 6_000,
        note: "protected by keep mark".to_string(),
    };
    assert!(ledger.record_entry(protected).unwrap());

    let mut reloaded = LongTermSavingsLedger::open_or_create(&state_dir).unwrap();
    let summary = reloaded.summary();
    assert_eq!(summary.actually_freed_bytes, 8192);
    assert_eq!(summary.quarantined_same_volume_bytes, 4096);
    assert_eq!(summary.restored_bytes, 4096);
    assert_eq!(summary.superseded_bytes, 512);
    assert_eq!(summary.protected_retained_bytes, 1024);
    assert_eq!(summary.pending_quarantine_bytes(), 0);
    assert_eq!(summary.total_entries, 5);
    assert_eq!(summary.last_updated_unix_ms, Some(6_000));
    assert_eq!(reloaded.entries().len(), 5);

    // Duplicate event ids remain idempotent after reload.
    assert!(!reloaded
        .record_quarantine_outcome("evt-q-same", "proj-1", &same_volume, 7_000)
        .unwrap());
    assert_eq!(reloaded.summary(), summary);
}

#[cfg(feature = "directory")]
#[test]
fn continuous_check_controller_enforces_cadence_and_overnight_quiet_hours() {
    let root = TempRoot::new("continuous_check");
    let state_dir = root.join("state");
    let mut controller = ContinuousCheckController::open_or_create(&state_dir).unwrap();
    assert!(state_dir.join(CONTINUOUS_CHECK_FILE_NAME).exists());
    assert_eq!(controller.config().cadence, CheckCadence::ManualOnly);
    assert!(!controller.config().quiet_hours.enabled);
    assert_eq!(controller.config().last_run_unix_ms, None);
    assert_eq!(
        controller.evaluate_due(1_000, 0),
        CheckScheduleDecision::ManualModeOnly
    );

    assert_eq!(CheckCadence::ManualOnly.interval_ms(), None);
    assert_eq!(CheckCadence::EveryMinutes(0).interval_ms(), Some(60_000));
    assert_eq!(CheckCadence::EveryMinutes(5).interval_ms(), Some(300_000));
    assert_eq!(CheckCadence::Hourly.interval_ms(), Some(3_600_000));
    assert_eq!(CheckCadence::Daily.interval_ms(), Some(86_400_000));

    let quiet = QuietHoursWindow {
        enabled: true,
        start_minute_of_day: 22 * 60,
        end_minute_of_day: 8 * 60,
    };
    controller
        .update_settings(true, true, CheckCadence::Hourly, quiet.clone())
        .unwrap();
    controller.record_run_completed(1_000_000).unwrap();
    assert_eq!(
        controller.evaluate_due(1_000_000 + 3_599_999, 700),
        CheckScheduleDecision::NotDueYet
    );
    // 23:30 (1410) and 03:00 (180) are inside overnight quiet hours.
    assert_eq!(
        controller.evaluate_due(4_600_000, 1410),
        CheckScheduleDecision::DeferredQuietHours
    );
    assert_eq!(controller.config().last_deferred_unix_ms, Some(4_600_000));
    assert_eq!(controller.config().last_run_unix_ms, Some(1_000_000));
    assert_eq!(
        controller.evaluate_due(4_700_000, 180),
        CheckScheduleDecision::DeferredQuietHours
    );
    assert_eq!(controller.config().last_deferred_unix_ms, Some(4_700_000));

    let mut reloaded = ContinuousCheckController::open_or_create(&state_dir).unwrap();
    assert_eq!(reloaded.config().cadence, CheckCadence::Hourly);
    assert!(reloaded.config().tray_enabled);
    assert!(reloaded.config().close_to_tray);
    assert_eq!(reloaded.config().quiet_hours, quiet);
    assert_eq!(reloaded.config().last_run_unix_ms, Some(1_000_000));
    assert_eq!(reloaded.config().last_deferred_unix_ms, Some(4_700_000));
    assert_eq!(
        reloaded.evaluate_due(4_799_999, 479),
        CheckScheduleDecision::DeferredQuietHours
    );
    // 08:00 (480) is the exclusive end of quiet hours: the check runs now.
    assert_eq!(
        reloaded.evaluate_due(4_800_000, 480),
        CheckScheduleDecision::DueNow
    );
    reloaded.record_run_completed(4_800_000).unwrap();
    assert_eq!(
        reloaded.evaluate_due(4_800_000, 1410),
        CheckScheduleDecision::NotDueYet
    );
    assert_eq!(
        reloaded.evaluate_due(4_800_000 + 3_600_000, 1410),
        CheckScheduleDecision::DeferredQuietHours
    );

    // Disabling quiet hours lets due checks run.
    reloaded
        .update_settings(
            true,
            false,
            CheckCadence::EveryMinutes(15),
            QuietHoursWindow {
                enabled: false,
                start_minute_of_day: 1320,
                end_minute_of_day: 480,
            },
        )
        .unwrap();
    assert_eq!(
        reloaded.evaluate_due(4_800_000 + 900_000, 1410),
        CheckScheduleDecision::DueNow
    );

    // Non-wrapping window semantics: [start, end).
    let daytime = QuietHoursWindow {
        enabled: true,
        start_minute_of_day: 540,
        end_minute_of_day: 1020,
    };
    assert!(!daytime.is_quiet_at_minute(539));
    assert!(daytime.is_quiet_at_minute(540));
    assert!(daytime.is_quiet_at_minute(1019));
    assert!(!daytime.is_quiet_at_minute(1020));
    let disabled = QuietHoursWindow {
        enabled: false,
        start_minute_of_day: 540,
        end_minute_of_day: 1020,
    };
    assert!(!disabled.is_quiet_at_minute(600));
    let empty_window = QuietHoursWindow {
        enabled: true,
        start_minute_of_day: 600,
        end_minute_of_day: 600,
    };
    assert!(!empty_window.is_quiet_at_minute(600));
    assert!(quiet.is_quiet_at_minute(1320));
    assert!(quiet.is_quiet_at_minute(1410));
    assert!(quiet.is_quiet_at_minute(0));
    assert!(quiet.is_quiet_at_minute(179));
    assert!(!quiet.is_quiet_at_minute(480));
    assert!(!quiet.is_quiet_at_minute(1319));
}
