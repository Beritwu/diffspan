//! Line-by-line text leak scanning for secrets, identifiers, and local paths.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::sync::OnceLock;

use redact_core::{AnalyzerEngine, EntityType};

use crate::leak_detectors::{
    mask_secret_excerpt, validate_cn_resident_id_checksum, validate_luhn_digits, LeakCategory,
    LeakSeverity, OutboundLeakFinding,
};

type Span = (usize, usize);
const TOKEN_PREFIXES: &str = "sk_live_|sk_test_|sk-proj-|ghp_|gho_|ghu_|ghs_|AIza|AKIA|xoxb-|xoxp-";
const ENV_SECRET_MARKERS: &str = "API_KEY|SECRET|TOKEN|PASSWORD|PRIVATE_KEY|ACCESS_KEY";
const REDACT_CORE_CREDENTIAL_RULE: &str = "leak.redact_core.credential";
const REDACT_CORE_GENERIC_SECRET_RULE: &str = "leak.redact_core.generic_secret";
const REDACT_CORE_PRIVATE_KEY_RULE: &str = "leak.redact_core.private_key";
const REDACT_CORE_BANK_CARD_RULE: &str = "leak.redact_core.bank_card";
const REDACT_CORE_PHONE_RULE: &str = "leak.redact_core.phone";
const REDACT_CORE_PII_RULE: &str = "leak.redact_core.sensitive_pii";

/// Lazily initialized `redact-core` analyzer shared across all scans so its
/// recognizer regexes are compiled only once.
static ANALYZER: OnceLock<AnalyzerEngine> = OnceLock::new();

/// One credential or sensitive-PII match reported by the `redact-core` analyzer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactCoreMatch {
    /// Leak category assigned to the matched entity class.
    pub category: LeakCategory,
    /// Risk severity assigned to the matched entity class.
    pub severity: LeakSeverity,
    /// Stable rule identifier of the matcher that produced this match.
    pub rule_id: &'static str,
    /// Whether the match is a credential or secret rather than plain PII.
    pub is_credential: bool,
    /// Byte offset where the match starts in the scanned text.
    pub start: usize,
    /// Byte offset where the match ends in the scanned text.
    pub end: usize,
    /// Raw matched substring.
    pub matched: String,
}

/// Scan `text` with the cached `redact-core` analyzer and map recognized
/// credentials and sensitive PII to leak findings.
///
/// Structural and metadata entities such as dates, URLs, domains, IP
/// addresses, hashes, postal codes, person names, and locations are ignored so
/// ordinary document identifiers never produce false positives. Matches that
/// fall outside UTF-8 character boundaries, already-redacted placeholders, and
/// low-confidence generic secrets are skipped.
pub fn scan_with_redact_core(text: &str) -> Vec<RedactCoreMatch> {
    if text.is_empty() {
        return Vec::new();
    }
    let analyzer = ANALYZER.get_or_init(AnalyzerEngine::new);
    let results = analyzer
        .analyze(text, None)
        .map(|res| res.detected_entities)
        .unwrap_or_default();
    let mut matches = Vec::new();
    for result in results {
        #[allow(clippy::useless_conversion)]
        let score = f64::from(result.score);
        let Some((category, severity, rule_id, is_credential)) =
            classify_entity(&result.entity_type, score)
        else {
            continue;
        };
        let (start, end) = (result.start, result.end);
        if start >= end
            || end > text.len()
            || !text.is_char_boundary(start)
            || !text.is_char_boundary(end)
        {
            continue;
        }
        let matched = &text[start..end];
        if is_excluded_match(matched) {
            continue;
        }
        if matches!(&result.entity_type, EntityType::GenericSecret)
            && !is_plausible_generic_secret(matched)
        {
            continue;
        }
        if matches.iter().any(|existing: &RedactCoreMatch| {
            existing.start == start && existing.end == end && existing.matched == matched
        }) {
            continue;
        }
        matches.push(RedactCoreMatch {
            category,
            severity,
            rule_id,
            is_credential,
            start,
            end,
            matched: matched.to_string(),
        });
    }
    matches.sort_by(|left, right| {
        left.start
            .cmp(&right.start)
            .then_with(|| right.end.cmp(&left.end))
            .then_with(|| left.matched.cmp(&right.matched))
    });
    matches
}

fn classify_entity(
    entity: &EntityType,
    score: f64,
) -> Option<(LeakCategory, LeakSeverity, &'static str, bool)> {
    match entity {
        EntityType::AwsAccessKey
        | EntityType::GithubToken
        | EntityType::GitlabToken
        | EntityType::SlackToken
        | EntityType::SlackWebhook
        | EntityType::StripeApiKey
        | EntityType::GoogleApiKey
        | EntityType::OpenAiApiKey
        | EntityType::AnthropicApiKey
        | EntityType::NpmToken
        | EntityType::PyPiToken
        | EntityType::SendGridApiKey
        | EntityType::TwilioApiKey
        | EntityType::TelegramBotToken
        | EntityType::HashicorpVaultToken
        | EntityType::DatabaseConnectionString
        | EntityType::HuggingFaceToken
        | EntityType::DatabricksToken
        | EntityType::DigitalOceanToken
        | EntityType::NotionApiKey
        | EntityType::PerplexityApiKey
        | EntityType::HttpBasicAuth
        | EntityType::JwtToken => Some((
            LeakCategory::ApiSecretOrToken,
            LeakSeverity::Critical,
            REDACT_CORE_CREDENTIAL_RULE,
            true,
        )),
        EntityType::GenericSecret => (score >= 0.70).then_some((
            LeakCategory::ApiSecretOrToken,
            LeakSeverity::Critical,
            REDACT_CORE_GENERIC_SECRET_RULE,
            true,
        )),
        EntityType::PrivateKey => Some((
            LeakCategory::PrivateKeyPem,
            LeakSeverity::Critical,
            REDACT_CORE_PRIVATE_KEY_RULE,
            true,
        )),
        EntityType::CreditCard => Some((
            LeakCategory::BankCardLuhn,
            LeakSeverity::Critical,
            REDACT_CORE_BANK_CARD_RULE,
            false,
        )),
        EntityType::PhoneNumber | EntityType::UkPhoneNumber | EntityType::UkMobileNumber => Some((
            LeakCategory::PhoneNumber,
            LeakSeverity::High,
            REDACT_CORE_PHONE_RULE,
            false,
        )),
        EntityType::Iban
        | EntityType::IbanCode
        | EntityType::UsBankNumber
        | EntityType::UsSsn
        | EntityType::UsDriverLicense
        | EntityType::UsPassport
        | EntityType::UkNhs
        | EntityType::UkNino
        | EntityType::UkDriverLicense
        | EntityType::UkPassportNumber
        | EntityType::UkSortCode
        | EntityType::PassportNumber
        | EntityType::EmailAddress
        | EntityType::MedicalLicense
        | EntityType::MedicalRecordNumber
        | EntityType::CryptoWallet
        | EntityType::BtcAddress
        | EntityType::EthAddress => Some((
            LeakCategory::SensitivePii,
            LeakSeverity::Critical,
            REDACT_CORE_PII_RULE,
            false,
        )),
        // Explicitly ignored structural/metadata noise: DateTime, Url,
        // DomainName, IpAddress, Age, Isbn, Guid, Md5Hash, Sha1Hash,
        // Sha256Hash, PoBox, UsZipCode, UkPostcode, UkCompanyNumber, Person,
        // Location, Organization, Custom(_), and any future variants.
        _ => None,
    }
}

fn is_excluded_match(matched: &str) -> bool {
    let trimmed = matched.trim();
    trimmed.is_empty()
        || trimmed.contains("<<DS:")
        || trimmed.contains("<DS>")
        || trimmed.contains("<REDACTED>")
        || trimmed.contains("[REDACTED]")
}

fn has_token_prefix(value: &str) -> bool {
    TOKEN_PREFIXES
        .split('|')
        .any(|prefix| value.starts_with(prefix))
}

fn is_obvious_placeholder(value: &str) -> bool {
    let trimmed = value.trim().trim_matches(|ch| ch == '"' || ch == '\'');
    let lower = trimmed.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "" | "changeme"
            | "example"
            | "example_value"
            | "password"
            | "secret"
            | "token"
            | "none"
            | "null"
            | "true"
            | "false"
            | "redacted"
            | "<redacted>"
            | "[redacted]"
    ) || lower.contains("changeme")
        || lower.contains("placeholder")
        || trimmed.contains("...")
        || trimmed.chars().all(|ch| ch == '.')
        || (trimmed.starts_with('<') && trimmed.ends_with('>'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
}

fn is_plausible_generic_secret(matched: &str) -> bool {
    let trimmed = matched.trim().trim_matches(|ch| ch == '"' || ch == '\'');
    if trimmed.len() < 6 || is_excluded_match(trimmed) || is_obvious_placeholder(trimmed) {
        return false;
    }
    if let Some((lhs, rhs)) = trimmed.split_once('=') {
        let upper = lhs.to_ascii_uppercase();
        if !ENV_SECRET_MARKERS
            .split('|')
            .any(|marker| upper.contains(marker))
        {
            return false;
        }
        let value = rhs.trim().trim_matches(|ch| ch == '"' || ch == '\'');
        return value.len() >= 6
            && !is_excluded_match(value)
            && !is_obvious_placeholder(value)
            && !has_token_prefix(value);
    }
    if has_token_prefix(trimmed)
        || trimmed
            .chars()
            .any(|ch| matches!(ch, '/' | '\\' | ':' | '.'))
    {
        return false;
    }
    let bytes = trimmed.as_bytes();
    let has_digit = bytes.iter().any(u8::is_ascii_digit);
    let has_upper = bytes.iter().any(u8::is_ascii_uppercase);
    let has_lower = bytes.iter().any(u8::is_ascii_lowercase);
    (has_upper && has_lower && has_digit) || (trimmed.len() >= 32 && has_digit)
}

struct Ctx<'a> {
    location: &'a str,
    findings: &'a mut Vec<OutboundLeakFinding>,
    raw_secrets_out: &'a mut Vec<String>,
    line_raw: Vec<String>,
}

impl Ctx<'_> {
    fn emit(&mut self, category: LeakCategory, rule_id: &str, raw: &str) {
        let severity = match &category {
            LeakCategory::PhoneNumber => LeakSeverity::High,
            LeakCategory::LocalMachinePath => LeakSeverity::Medium,
            _ => LeakSeverity::Critical,
        };
        self.emit_with(category, severity, rule_id, raw);
    }

    fn emit_with(
        &mut self,
        category: LeakCategory,
        severity: LeakSeverity,
        rule_id: &str,
        raw: &str,
    ) {
        let normalized = raw.trim().trim_matches(|ch| ch == '"' || ch == '\'');
        if normalized.is_empty() || self.is_exact_duplicate(raw, normalized) {
            return;
        }
        self.line_raw.push(raw.to_string());
        self.raw_secrets_out.push(raw.to_string());
        self.findings.push(OutboundLeakFinding {
            category,
            severity,
            location: self.location.to_string(),
            masked_excerpt: mask_secret_excerpt(raw),
            rule_id: rule_id.to_string(),
        });
    }

    fn is_exact_duplicate(&self, raw: &str, normalized: &str) -> bool {
        self.line_raw.iter().any(|seen| {
            if seen == raw {
                return true;
            }
            let seen_normalized = seen.trim().trim_matches(|ch| ch == '"' || ch == '\'');
            !seen_normalized.is_empty() && seen_normalized == normalized
        })
    }

    fn is_contained_by_existing(&self, normalized: &str) -> bool {
        self.line_raw.iter().any(|seen| {
            let seen_normalized = seen.trim().trim_matches(|ch| ch == '"' || ch == '\'');
            !seen_normalized.is_empty()
                && (normalized.contains(seen_normalized) || seen.contains(normalized))
        })
    }
}

/// Scan `text` line by line for PII, secrets, and local machine paths.
///
/// Every raw matched secret is appended to `raw_secrets_out`; each finding
/// stores only its masked excerpt and never the raw secret. Lines are checked
/// by the built-in detectors and by the cached `redact-core` analyzer, and
/// multi-line matches are emitted at their starting line.
pub fn scan_text_for_leaks(
    base_location: &str,
    text: &str,
    raw_secrets_out: &mut Vec<String>,
) -> Vec<OutboundLeakFinding> {
    let mut findings = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let location = format!("{base_location}:line:{}", index + 1);
        let mut ctx = Ctx {
            location: &location,
            findings: &mut findings,
            raw_secrets_out: &mut *raw_secrets_out,
            line_raw: Vec::new(),
        };
        scan_line(line, &mut ctx);
    }
    for hit in scan_with_redact_core(text) {
        if !hit.matched.contains('\n') && !hit.matched.contains('\r') {
            continue;
        }
        let location = format!("{base_location}:line:{}", line_number_at(text, hit.start));
        let mut ctx = Ctx {
            location: &location,
            findings: &mut findings,
            raw_secrets_out: &mut *raw_secrets_out,
            line_raw: Vec::new(),
        };
        ctx.emit_with(hit.category, hit.severity, hit.rule_id, &hit.matched);
    }
    findings
}

fn line_number_at(text: &str, offset: usize) -> usize {
    let end = offset.min(text.len());
    text[..end].bytes().filter(|&byte| byte == b'\n').count() + 1
}

fn scan_line(line: &str, ctx: &mut Ctx<'_>) {
    scan_pem(line, ctx);
    let token_spans = scan_token_prefixes(line, ctx);
    scan_env_secrets(line, ctx, &token_spans);
    let mut blocked = scan_cn_ids(line, ctx);
    let card_spans = scan_bank_cards(line, ctx, &blocked);
    blocked.extend(card_spans);
    scan_phones(line, ctx, &blocked);
    scan_local_paths(line, ctx);
    scan_redact_core_line(line, ctx);
}

fn scan_redact_core_line(line: &str, ctx: &mut Ctx<'_>) {
    for hit in scan_with_redact_core(line) {
        let normalized = hit
            .matched
            .trim()
            .trim_matches(|ch| ch == '"' || ch == '\'');
        if normalized.is_empty() || ctx.is_contained_by_existing(normalized) {
            continue;
        }
        ctx.emit_with(hit.category, hit.severity, hit.rule_id, &hit.matched);
    }
}

fn scan_pem(line: &str, ctx: &mut Ctx<'_>) {
    let Some(start) = line.find("-----BEGIN ") else {
        return;
    };
    let Some(offset) = line[start..].find("PRIVATE KEY-----") else {
        return;
    };
    let end = start + offset + "PRIVATE KEY-----".len();
    ctx.emit(
        LeakCategory::PrivateKeyPem,
        "leak.private_key_pem",
        &line[start..end],
    );
}

fn scan_token_prefixes(line: &str, ctx: &mut Ctx<'_>) -> Vec<Span> {
    let (bytes, mut spans, mut i) = (line.as_bytes(), Vec::new(), 0);
    while i < line.len() {
        let rest = &line[i..];
        let prefix = TOKEN_PREFIXES
            .split('|')
            .find(|p| rest.starts_with(*p) && (i == 0 || !is_token_byte(bytes[i - 1])));
        if let Some(prefix) = prefix {
            let mut end = i + prefix.len();
            while end < bytes.len() && is_token_byte(bytes[end]) {
                end += 1;
            }
            if end > i + prefix.len() {
                ctx.emit(
                    LeakCategory::ApiSecretOrToken,
                    "leak.api_token",
                    &line[i..end],
                );
                spans.push((i, end));
                i = end;
                continue;
            }
        }
        i += rest.chars().next().map_or(1, char::len_utf8);
    }
    spans
}

fn scan_env_secrets(line: &str, ctx: &mut Ctx<'_>, tokens: &[Span]) {
    let mut cursor = 0usize;
    while let Some(relative) = line[cursor..].find('=') {
        let eq_index = cursor + relative;
        let mut lhs_start = eq_index;
        while lhs_start > 0 {
            let ch = line[..lhs_start]
                .chars()
                .next_back()
                .expect("prefix is non-empty");
            if ch.is_whitespace() || matches!(ch, ';' | '&' | '|' | ',' | '"' | '\'') {
                break;
            }
            lhs_start -= ch.len_utf8();
        }
        let lhs = &line[lhs_start..eq_index];
        let upper = lhs.to_ascii_uppercase();
        let (value, abs_start, abs_end) = env_value_span(line, eq_index + 1);
        cursor = abs_end.max(eq_index + 1);
        if !ENV_SECRET_MARKERS.split('|').any(|m| upper.contains(m)) {
            continue;
        }
        let lower = value.to_ascii_lowercase();
        let bad = value.is_empty()
            || matches!(lower.as_str(), "changeme" | "example")
            || value.contains("...")
            || value.chars().all(|ch| ch == '.')
            || (value.starts_with('<') && value.ends_with('>'))
            || value.chars().count() < 6
            || overlaps(tokens, abs_start, abs_end);
        if !bad {
            ctx.emit(LeakCategory::ApiSecretOrToken, "leak.env_secret", value);
        }
    }
}

fn env_value_span(line: &str, rhs_start: usize) -> (&str, usize, usize) {
    let bytes = line.as_bytes();
    let mut start = rhs_start;
    while start < bytes.len() && bytes[start].is_ascii_whitespace() {
        start += 1;
    }
    let first = line[start..].chars().next();
    if let Some(quote @ ('"' | '\'')) = first {
        let quote_len = quote.len_utf8();
        let content_start = start + quote_len;
        if let Some(relative_end) = line[content_start..].find(quote) {
            let content_end = content_start + relative_end;
            let abs_end = content_end + quote_len;
            return (&line[content_start..content_end], content_start, abs_end);
        }
    }
    let mut end = start;
    for (offset, ch) in line[start..].char_indices() {
        if ch.is_whitespace() || matches!(ch, ';' | '&' | ',') {
            end = start + offset;
            break;
        }
        end = start + offset + ch.len_utf8();
    }
    (&line[start..end], start, end)
}

fn scan_cn_ids(line: &str, ctx: &mut Ctx<'_>) -> Vec<Span> {
    let (bytes, mut spans, mut i) = (line.as_bytes(), Vec::new(), 0);
    while i < bytes.len() {
        if !bytes[i].is_ascii_alphanumeric() {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
            i += 1;
        }
        if i - start == 18 && validate_cn_resident_id_checksum(&line[start..i]) {
            ctx.emit(
                LeakCategory::ChineseNationalId,
                "leak.cn_resident_id",
                &line[start..i],
            );
            spans.push((start, i));
        }
    }
    spans
}

fn scan_bank_cards(line: &str, ctx: &mut Ctx<'_>, cn: &[Span]) -> Vec<Span> {
    let (bytes, mut spans, mut i) = (line.as_bytes(), Vec::new(), 0);
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() || (i > 0 && bytes[i - 1].is_ascii_digit()) {
            i += 1;
            continue;
        }
        let (start, mut j, mut digits) = (i, i, String::new());
        while j < bytes.len() {
            if bytes[j].is_ascii_digit() {
                digits.push(char::from(bytes[j]));
                j += 1;
            } else if matches!(bytes[j], b'-' | b' ')
                && bytes.get(j + 1).is_some_and(u8::is_ascii_digit)
            {
                j += 1;
            } else {
                break;
            }
        }
        if (13..=19).contains(&digits.len())
            && !overlaps(cn, start, j)
            && validate_luhn_digits(&digits)
        {
            ctx.emit(
                LeakCategory::BankCardLuhn,
                "leak.bank_card_luhn",
                &line[start..j],
            );
            spans.push((start, j));
            i = j;
        } else {
            i += 1;
        }
    }
    spans
}

fn scan_phones(line: &str, ctx: &mut Ctx<'_>, blocked: &[Span]) {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let boundary = i == 0 || !is_word_byte(bytes[i - 1]);
        let digits_at = if boundary && bytes[i] == b'+' && line[i..].starts_with("+86") {
            let mut at = i + 3;
            if bytes.get(at).is_some_and(|&b| matches!(b, b' ' | b'-')) {
                at += 1;
            }
            Some(at)
        } else if boundary && bytes[i].is_ascii_digit() {
            Some(i)
        } else {
            None
        };
        let end = digits_at
            .and_then(|at| match_mobile_11(bytes, at))
            .filter(|&end| {
                (end >= bytes.len() || !is_word_byte(bytes[end])) && !overlaps(blocked, i, end)
            });
        if let Some(end) = end {
            ctx.emit(
                LeakCategory::PhoneNumber,
                "leak.phone_number",
                &line[i..end],
            );
            i = end;
            continue;
        }
        i += 1;
    }
}

fn match_mobile_11(bytes: &[u8], start: usize) -> Option<usize> {
    let end = start.checked_add(11)?;
    let run = bytes.get(start..end)?;
    let valid =
        run.iter().all(u8::is_ascii_digit) && run[0] == b'1' && (b'3'..=b'9').contains(&run[1]);
    valid.then_some(end)
}

fn scan_local_paths(line: &str, ctx: &mut Ctx<'_>) {
    let mut i = 0;
    while i < line.len() {
        let rest = &line[i..];
        let matched = rest.starts_with("C:\\Users\\")
            || rest.starts_with("D:\\Users\\")
            || rest.starts_with("file:///")
            || rest.starts_with("/Users/")
            || rest.starts_with("/home/")
            || is_unc_path(rest);
        if matched {
            let end = rest.find(is_path_terminator).unwrap_or(rest.len());
            ctx.emit(
                LeakCategory::LocalMachinePath,
                "leak.local_machine_path",
                &rest[..end],
            );
            i += end;
            continue;
        }
        i += rest.chars().next().map_or(1, char::len_utf8);
    }
}

fn is_unc_path(rest: &str) -> bool {
    let Some(after) = rest.strip_prefix("\\\\") else {
        return false;
    };
    let Some((host, share)) = after.split_once('\\') else {
        return false;
    };
    let share_ok = share
        .chars()
        .next()
        .is_some_and(|ch| ch != '\\' && !is_path_terminator(ch));
    !host.is_empty() && !host.chars().any(is_path_terminator) && share_ok
}

fn overlaps(spans: &[Span], start: usize, end: usize) -> bool {
    spans.iter().any(|&(s, e)| start < e && s < end)
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}

fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn is_path_terminator(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, '"' | '\'' | '<' | '>')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_text_flags_leaks_and_masks_every_raw_secret() {
        let text = "-----BEGIN RSA PRIVATE KEY-----\n\
            token sk_live_abcdef1234567890\n\
            API_KEY=supersecretvalue123\n\
            id 11010519491231002X card 4539578763621486\n\
            phone 13800138000 intl +86 13900139000\n\
            path C:\\Users\\alice\\project\\secret.txt file:///tmp/log\n\
            unc \\\\host\\share\\folder\\file.txt /Users/bob/id /home/carol/id\n";
        let mut raw = Vec::new();
        let findings = scan_text_for_leaks("outbound/sample.txt", text, &mut raw);
        let has = |want: LeakCategory| findings.iter().any(|f| f.category == want);
        assert!(has(LeakCategory::PrivateKeyPem) && has(LeakCategory::ApiSecretOrToken));
        assert!(has(LeakCategory::ChineseNationalId) && has(LeakCategory::BankCardLuhn));
        assert!(has(LeakCategory::PhoneNumber) && has(LeakCategory::LocalMachinePath));
        assert!(findings.iter().any(|f| {
            f.category == LeakCategory::PhoneNumber && f.severity == LeakSeverity::High
        }));
        assert!(findings.iter().any(|f| {
            f.category == LeakCategory::LocalMachinePath && f.severity == LeakSeverity::Medium
        }));
        assert_eq!(findings[0].location, "outbound/sample.txt:line:1");
        assert!(raw.len() >= 9 && raw.len() == findings.len());
        assert!(findings.iter().all(|f| f.masked_excerpt.contains("***")));
        for secret in &raw {
            assert!(findings
                .iter()
                .all(|f| !f.masked_excerpt.contains(secret.as_str())));
        }
    }

    #[test]
    fn redact_core_detects_credentials_pii_and_never_exposes_raw_matches() {
        let text = "aws AKIAIOSFODNN7EXAMPLE\n\
            SECRET=ProdSecretToken998877\n\
            iban DE89370400440532013000\n\
            email alice@example.org\n\
            card 4539578763621486 passport A12345678 AB1234567\n";
        let mut raw = Vec::new();
        let findings = scan_text_for_leaks("outbound/pii.txt", text, &mut raw);
        let has = |want: LeakCategory| findings.iter().any(|f| f.category == want);
        assert!(has(LeakCategory::ApiSecretOrToken), "{findings:?}");
        assert!(has(LeakCategory::SensitivePii), "{findings:?}");
        assert!(has(LeakCategory::BankCardLuhn), "{findings:?}");
        for secret in [
            "AKIAIOSFODNN7EXAMPLE",
            "ProdSecretToken998877",
            "DE89370400440532013000",
            "alice@example.org",
            "4539578763621486",
        ] {
            assert!(
                raw.iter().any(|token| token.contains(secret)),
                "missing detection for {secret}: {raw:?}"
            );
            assert!(
                findings
                    .iter()
                    .all(|finding| !finding.masked_excerpt.contains(secret)),
                "masked excerpt leaked {secret}: {findings:?}"
            );
            assert!(
                !format!("{findings:?}").contains(secret),
                "finding debug leaked {secret}"
            );
        }
        assert!(
            raw.iter()
                .any(|token| token.contains("12345678") || token.contains("AB1234567")),
            "expected passport detection in {raw:?}"
        );
        assert!(
            findings.iter().any(|finding| {
                finding.category == LeakCategory::SensitivePii
                    && !finding.masked_excerpt.contains("12345678")
                    && !finding.masked_excerpt.contains("AB1234567")
            }),
            "expected masked passport-class PII finding: {findings:?}"
        );
        let direct = scan_with_redact_core(text);
        assert!(direct
            .iter()
            .any(|hit| hit.category == LeakCategory::SensitivePii));
        assert!(direct
            .iter()
            .all(|hit| !hit.matched.contains("<DS>") && !hit.matched.contains("[REDACTED]")));
    }

    #[test]
    fn detects_and_masks_openai_project_secret_prefix() {
        let synthetic = format!("{}-{}-{}", "sk", "proj", "TestCanary0123456789");
        let text = format!("token = {synthetic}\n");
        let mut raw = Vec::new();
        let findings = scan_text_for_leaks("outbound/openai.txt", &text, &mut raw);
        assert!(
            findings
                .iter()
                .any(|hit| hit.category == LeakCategory::ApiSecretOrToken),
            "expected an ApiSecretOrToken finding for the synthetic project token"
        );
        assert!(
            raw.iter().any(|token| token.contains(synthetic.as_str())),
            "raw sink should retain the original matched token: {raw:?}"
        );
        assert!(
            !format!("{findings:?}").contains(synthetic.as_str()),
            "debug formatting must not leak the raw token"
        );
        assert!(
            findings
                .iter()
                .all(|hit| !hit.masked_excerpt.contains(synthetic.as_str())),
            "masked excerpts must not leak the raw token"
        );
        assert!(
            findings
                .iter()
                .any(|hit| hit.masked_excerpt.contains("***")),
            "masked excerpt should include masking markers"
        );
    }
}
