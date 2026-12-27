//! Consumer-side coverage for the auditable cross-format alias and domain
//! table (`diff_sdk::cross_format_alias`).
//!
//! Coverage:
//!
//! * Positive: Markdown `保留天数`, JSON `retention_days`, a DOCX paragraph,
//!   an XLSX sheet cell/column, and a code text line link inside one business
//!   domain under an authorized [`AliasEntry`], while another domain holding
//!   the same numeric value `30` stays unconfirmed.
//! * Failure: `30 Days == 720 Hours` is verified ONLY under an active,
//!   authorized `UnitConversionRule` (factor 24); without the rule the check
//!   returns `UnauthorizedConversion`, and an unknown formula, a missing
//!   document page, and an invalidated old locator each emit an explicit gap
//!   verdict with `bytes_identical == false`.

use diff_sdk::cross_format_alias::{
    trace_cross_format_relations, verify_cross_file_equivalence, AliasEntry, CrossFormatFact,
    CrossFormatGapKind, EquivalenceVerdict, FormatKind, SourceLocation, UnitConversionRule,
    UnitKind,
};

#[allow(clippy::too_many_arguments)]
fn make_fact(
    id: &str,
    format: FormatKind,
    domain: &str,
    raw: &str,
    parsed: Option<&str>,
    unit: Option<UnitKind>,
    derived_terms: Vec<String>,
    location: SourceLocation,
) -> CrossFormatFact {
    CrossFormatFact {
        id: id.to_string(),
        format,
        business_domain: domain.to_string(),
        raw_value: raw.to_string(),
        parsed_value: parsed.map(|s| s.to_string()),
        unit,
        derived_terms,
        location,
        byte_digest: None,
    }
}

#[test]
fn cross_format_alias_links_docs_json_xlsx_and_blocks_wrong_domain() {
    let alias_entries = vec![AliasEntry {
        id: "retention-alias".to_string(),
        business_domain: "data-retention".to_string(),
        aliases: vec!["保留天数".to_string(), "retention_days".to_string()],
        authorized: true,
    }];

    let facts = vec![
        make_fact(
            "md-line-1",
            FormatKind::Markdown,
            "data-retention",
            "30",
            Some("30"),
            None,
            vec!["保留天数".to_string()],
            SourceLocation::MarkdownLine { line: 1 },
        ),
        make_fact(
            "json-retention",
            FormatKind::Json,
            "data-retention",
            "30",
            Some("30"),
            None,
            vec!["retention_days".to_string()],
            SourceLocation::JsonKeyPath {
                path: "policy.retention_days".to_string(),
            },
        ),
        make_fact(
            "docx-para-0",
            FormatKind::Docx,
            "data-retention",
            "30",
            Some("30"),
            None,
            vec!["保留天数".to_string()],
            SourceLocation::DocxParagraph { paragraph: 0 },
        ),
        make_fact(
            "xlsx-cell-B12",
            FormatKind::Xlsx,
            "data-retention",
            "30",
            Some("30"),
            None,
            vec!["retention_days".to_string()],
            SourceLocation::XlsxCell {
                sheet: "Policy".to_string(),
                cell: Some("B12".to_string()),
                column: "B".to_string(),
            },
        ),
        make_fact(
            "code-line-5",
            FormatKind::CodeText,
            "data-retention",
            "30",
            Some("30"),
            None,
            vec!["retention_days".to_string()],
            SourceLocation::CodeTextLine { line: 5 },
        ),
        make_fact(
            "xlsx-other-domain",
            FormatKind::Xlsx,
            "quota",
            "30",
            Some("30"),
            None,
            vec!["quota_limit".to_string()],
            SourceLocation::XlsxCell {
                sheet: "Quota".to_string(),
                cell: Some("A1".to_string()),
                column: "A".to_string(),
            },
        ),
    ];

    let report = trace_cross_format_relations(&facts, &alias_entries);

    // All five same-domain facts should be linked.
    assert!(
        report.links.len() >= 4,
        "expected at least 4 links for 5 same-domain facts"
    );
    assert!(report
        .links
        .iter()
        .all(|l| l.business_domain == "data-retention"));

    // The different-domain fact should be flagged as uncorroborated.
    let uncorroborated = report
        .gaps
        .iter()
        .filter(|g| g.kind == CrossFormatGapKind::UncorroboratedSameValue)
        .collect::<Vec<_>>();
    assert!(
        !uncorroborated.is_empty(),
        "cross-domain value 30 must be flagged"
    );
    assert!(
        uncorroborated
            .iter()
            .any(|g| g.fact_id == "xlsx-other-domain"),
        "xlsx-other-domain must be flagged"
    );

    // No link should connect the retention domain with the quota domain.
    assert!(
        report
            .links
            .iter()
            .all(|l| l.business_domain == "data-retention"),
        "no cross-domain link allowed"
    );
}

#[test]
fn cross_file_unit_equivalence_and_explicit_extraction_gaps() {
    let days_fact = make_fact(
        "retention-days",
        FormatKind::Markdown,
        "data-retention",
        "30",
        Some("30"),
        Some(UnitKind::Days),
        vec!["保留天数".to_string()],
        SourceLocation::MarkdownLine { line: 1 },
    );

    let hours_fact = make_fact(
        "retention-hours",
        FormatKind::Xlsx,
        "data-retention",
        "720",
        Some("720"),
        Some(UnitKind::Hours),
        vec!["retention_hours".to_string()],
        SourceLocation::XlsxCell {
            sheet: "Policy".to_string(),
            cell: Some("B12".to_string()),
            column: "B".to_string(),
        },
    );

    // No conversion rule: must be unauthorized.
    let result_no_rule = verify_cross_file_equivalence(
        &days_fact,
        &hours_fact,
        &[],
        false,
        false,
        false,
        Some(b"30 days"),
        Some(b"720 hours"),
    );
    assert_eq!(
        result_no_rule.verdict,
        EquivalenceVerdict::UnauthorizedConversion
    );
    assert!(!result_no_rule.bytes_identical);

    // With authorized conversion rule: equivalent.
    let rule = UnitConversionRule {
        id: "days-to-hours".to_string(),
        from_unit: UnitKind::Days,
        to_unit: UnitKind::Hours,
        factor: 24.0,
        business_domain: "data-retention".to_string(),
        active: true,
    };
    let result_with_rule = verify_cross_file_equivalence(
        &days_fact,
        &hours_fact,
        std::slice::from_ref(&rule),
        false,
        false,
        false,
        Some(b"30"),
        Some(b"720"),
    );
    assert_eq!(
        result_with_rule.verdict,
        EquivalenceVerdict::EquivalentAuthorized
    );
    assert!(!result_with_rule.bytes_identical); // bytes differ across units

    // Missing page: explicit gap.
    let result_missing_page = verify_cross_file_equivalence(
        &days_fact,
        &hours_fact,
        std::slice::from_ref(&rule),
        false,
        true,
        false,
        Some(b"30"),
        Some(b"720"),
    );
    assert_eq!(
        result_missing_page.verdict,
        EquivalenceVerdict::MissingPageGap
    );
    assert!(!result_missing_page.bytes_identical);

    // Stale locator: explicit gap.
    let result_stale = verify_cross_file_equivalence(
        &days_fact,
        &hours_fact,
        &[rule],
        false,
        false,
        true,
        Some(b"30"),
        Some(b"720"),
    );
    assert_eq!(result_stale.verdict, EquivalenceVerdict::StaleLocatorGap);
    assert!(!result_stale.bytes_identical);

    // Unknown formula: explicit gap.
    let result_unknown = verify_cross_file_equivalence(
        &days_fact,
        &hours_fact,
        &[],
        true,
        false,
        false,
        Some(b"30"),
        Some(b"720"),
    );
    assert_eq!(result_unknown.verdict, EquivalenceVerdict::UnknownFormula);
    assert!(!result_unknown.bytes_identical);
}
