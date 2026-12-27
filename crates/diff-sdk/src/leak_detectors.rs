//! Outbound leak gate types, checksum validators and secret excerpt masking.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use crate::proof_bundle::{MaskingPolicy, ProofBundle};
use diff_formats::archive::ArchiveLimits;
use serde::{Deserialize, Serialize};

/// Category of a potential outbound data leak.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum LeakCategory {
    /// PEM-encoded private key block.
    PrivateKeyPem,
    /// API secret or access token.
    ApiSecretOrToken,
    /// Chinese resident identity number (GB 11643).
    ChineseNationalId,
    /// Payment card number passing the Luhn check.
    BankCardLuhn,
    /// Sensitive personal or financial identifier (passport, IBAN, SSN/NINO/NHS,
    /// email address, crypto wallet, and equivalent PII).
    SensitivePii,
    /// Phone number.
    PhoneNumber,
    /// Local machine or user path.
    LocalMachinePath,
    /// Unresolved comment left inside a DOCX package.
    DocxUncleanedComment,
    /// Tracked revision left inside a DOCX package.
    DocxTrackedRevision,
    /// Hidden worksheet inside an XLSX workbook.
    XlsxHiddenSheet,
    /// External workbook reference inside an XLSX workbook.
    XlsxExternalWorkbookRef,
    /// Formula overwritten in an XLSX workbook.
    XlsxFormulaOverwritten,
    /// Archive member not scanned because a budget was exhausted.
    UncoveredArchiveBudget,
}
/// Severity assigned to an [`OutboundLeakFinding`].
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum LeakSeverity {
    /// Direct credential or identity exposure.
    Critical,
    /// High-risk personal or structural data exposure.
    High,
    /// Medium-risk metadata or auxiliary exposure.
    Medium,
}
/// One leak finding produced by the outbound gate.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct OutboundLeakFinding {
    /// Detector category that produced the finding.
    pub category: LeakCategory,
    /// Risk severity assigned by the detector.
    pub severity: LeakSeverity,
    /// Relative location of the finding (path, sheet, line, ...).
    pub location: String,
    /// Masked excerpt that never contains the full secret.
    pub masked_excerpt: String,
    /// Stable rule identifier of the matching detector.
    pub rule_id: String,
}
/// Configuration for one outbound leak gate run.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct OutboundGateOptions {
    /// Bounds applied when scanning archive containers.
    pub archive_limits: ArchiveLimits,
    /// Maximum nesting depth followed while scanning structured inputs.
    pub max_nesting_depth: usize,
    /// Optional baseline XLSX bytes used to detect overwritten formulas.
    pub baseline_xlsx_bytes: Option<Vec<u8>>,
    /// Field-level masking policy shared with the proof bundle.
    pub masking_policy: MaskingPolicy,
}
impl Default for OutboundGateOptions {
    fn default() -> Self {
        Self {
            archive_limits: ArchiveLimits::default(),
            max_nesting_depth: 8,
            baseline_xlsx_bytes: None,
            masking_policy: MaskingPolicy {
                sensitive_markers: Vec::new(),
                authorized_ref_token: String::new(),
            },
        }
    }
}
/// Result of running the outbound leak gate over one target.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct OutboundGateReport {
    /// Target that was scanned.
    pub target: String,
    /// True only when no blocking finding was found and coverage is complete.
    pub passed: bool,
    /// True when a budget or depth limit stopped scanning before full coverage.
    pub coverage_incomplete: bool,
    /// Number of items visited by the scanners.
    pub scanned_items: usize,
    /// Findings in deterministic discovery order.
    pub findings: Vec<OutboundLeakFinding>,
    /// Sealed offline proof bundle for the scan.
    pub proof_bundle: ProofBundle,
    /// Fully masked JSON view of the proof bundle, safe for sharing.
    pub masked_bundle_view: serde_json::Value,
}
fn ascii_number(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0u32, |acc, &b| acc * 10 + u32::from(b - b'0'))
}
/// Validate an 18-character Chinese resident identity number (GB 11643).
/// Requires 17 ASCII digits plus final digit or `X`/`x`, dates `1900..=2099`
/// /`01..=12`/`01..=31`, and ISO 7064 MOD 11-2 check digit `"10X98765432"`.
pub fn validate_cn_resident_id_checksum(digits18: &str) -> bool {
    let bytes = digits18.as_bytes();
    let valid = bytes.len() == 18
        && bytes[..17].iter().all(u8::is_ascii_digit)
        && (bytes[17].is_ascii_digit() || matches!(bytes[17], b'X' | b'x'))
        && (1900..=2099).contains(&ascii_number(&bytes[6..10]))
        && (1..=12).contains(&ascii_number(&bytes[10..12]))
        && (1..=31).contains(&ascii_number(&bytes[12..14]));
    if !valid {
        return false;
    }
    const WEIGHTS: [u32; 17] = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
    let mut sum = 0u32;
    for (&byte, weight) in bytes[..17].iter().zip(WEIGHTS) {
        sum += u32::from(byte - b'0') * weight;
    }
    b"10X98765432"[(sum % 11) as usize] == bytes[17].to_ascii_uppercase()
}
/// Validate a payment card number: 13-19 ASCII digits, not all identical,
/// and Luhn mod-10 checksum zero.
pub fn validate_luhn_digits(digits: &str) -> bool {
    let bytes = digits.as_bytes();
    if !(13..=19).contains(&bytes.len())
        || !bytes.iter().all(u8::is_ascii_digit)
        || bytes.iter().all(|&byte| byte == bytes[0])
    {
        return false;
    }
    let mut sum = 0u32;
    for (index, &byte) in bytes.iter().enumerate() {
        let mut digit = u32::from(byte - b'0');
        if (bytes.len() - 1 - index) % 2 == 1 {
            digit = 2 * digit - if digit > 4 { 9 } else { 0 };
        }
        sum += digit;
    }
    sum.is_multiple_of(10)
}
/// Redact on char boundaries: `<= 6` chars become `<REDACTED>`; longer keep
/// first/last two chars around `***` (or `<REDACTED>` if equal to secret).
pub fn mask_secret_excerpt(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 6 {
        return "<REDACTED>".to_string();
    }
    let mut masked = String::with_capacity(secret.len());
    masked.extend(chars[..2].iter().copied());
    masked.push_str("***");
    masked.extend(chars[chars.len() - 2..].iter().copied());
    if masked == secret {
        "<REDACTED>".to_string()
    } else {
        masked
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validators_and_masking_cover_valid_and_invalid_inputs() {
        assert!(validate_cn_resident_id_checksum("11010519491231002X"));
        assert!(!validate_cn_resident_id_checksum("110105194912310021"));
        assert!(validate_luhn_digits("4539578763621486"));
        assert!(!validate_luhn_digits("4539578763621487"));
        assert!(!validate_luhn_digits("0000000000000"));
        assert_eq!(mask_secret_excerpt("abc123"), "<REDACTED>");
        assert_eq!(mask_secret_excerpt("sk-abcdefghijk"), "sk***jk");
        assert_eq!(mask_secret_excerpt("密钥令牌abcd"), "密钥***cd");
    }
}
