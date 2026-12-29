//! Quick positional command-line parser and SdkRequest translator for diffspan.

use std::io::Write as _;

use diff_sdk::{CompareInput, CompareOutcome, CompareResponse, ResponseStatus, SdkRequest};

/// Exit code for a successful run: equivalent inputs, or an informational
/// `--help`/`--version`/`--print-request` run.
pub const EXIT_OK: u8 = 0;
/// Exit code for a comparison that completed but is not equivalent
/// (different, partial or failed).
pub const EXIT_DIFFERENT: u8 = 1;
/// Exit code for every usage or parse error.
pub const EXIT_USAGE: u8 = 2;

/// Comparison strength accepted by the quick CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickMode {
    /// Metadata-only precheck (`--mode quick`).
    Quick,
    /// Exact byte verification (`--mode exact`, the default for files).
    Exact,
    /// Byte verification plus a rule-driven semantic verdict (`--mode
    /// semantic`; the default whenever CSV rules are in effect).
    Semantic,
}

impl QuickMode {
    /// Parse the CLI spelling (`quick`, `exact` or `semantic`).
    ///
    /// # Errors
    ///
    /// Returns a [`QuickCliError`] with kind [`QuickCliErrorKind::InvalidMode`]
    /// for any other value.
    pub fn parse(name: &str) -> Result<Self, QuickCliError> {
        match name {
            "quick" => Ok(Self::Quick),
            "exact" => Ok(Self::Exact),
            "semantic" => Ok(Self::Semantic),
            _ => Err(QuickCliError::usage(
                QuickCliErrorKind::InvalidMode,
                format!("unknown mode `{name}` (expected quick, exact or semantic)"),
            )),
        }
    }

    /// The contract spelling used in `SdkRequest.request.mode`.
    pub fn as_sdk_mode(self) -> diff_sdk::CompareMode {
        match self {
            Self::Quick => diff_sdk::CompareMode::Quick,
            Self::Exact => diff_sdk::CompareMode::Exact,
            Self::Semantic => diff_sdk::CompareMode::Semantic,
        }
    }

    /// Snake-case name as used on the command line.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Quick => "quick",
            Self::Exact => "exact",
            Self::Semantic => "semantic",
        }
    }
}

/// Comparison format accepted by the quick CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickFormat {
    /// Raw byte comparison (`--format bytes`).
    Bytes,
    /// Text comparison (`--format text`).
    Text,
    /// Keyed CSV table comparison (`--format csv`).
    Csv,
    /// Compound-key CSV table comparison (`--format compound_csv`).
    CompoundCsv,
    /// Text-extraction document comparison (`--format document`).
    Document,
    /// Spreadsheet workbook comparison (`--format xlsx`).
    Xlsx,
    /// JSON tree comparison (`--format json`).
    Json,
    /// JSON Lines record comparison (`--format jsonl`).
    Jsonl,
    /// XML tree comparison (`--format xml`).
    Xml,
    /// HTML table comparison (`--format html_table`).
    HtmlTable,
    /// Source-code syntax comparison (`--format syntax`).
    Syntax,
    /// Raster image comparison (`--format image`).
    Image,
    /// SQLite snapshot comparison (`--format sqlite`).
    Sqlite,
    /// Archive container comparison (`--format archive`).
    Archive,
    /// Parquet columnar comparison (`--format parquet`).
    Parquet,
    /// Structured records comparison (`--format records`).
    Records,
    /// Media manifest comparison (`--format media`).
    Media,
    /// Directory-tree comparison (`--format local_directory`).
    LocalDirectory,
}

impl QuickFormat {
    /// Parse the CLI spelling of any DiffSpan SDK format identifier.
    ///
    /// # Errors
    ///
    /// Returns a [`QuickCliError`] with kind [`QuickCliErrorKind::InvalidFormat`]
    /// for any other value.
    pub fn parse(name: &str) -> Result<Self, QuickCliError> {
        match name {
            "bytes" => Ok(Self::Bytes),
            "text" => Ok(Self::Text),
            "csv" => Ok(Self::Csv),
            "compound_csv" => Ok(Self::CompoundCsv),
            "document" => Ok(Self::Document),
            "xlsx" => Ok(Self::Xlsx),
            "json" => Ok(Self::Json),
            "jsonl" => Ok(Self::Jsonl),
            "xml" => Ok(Self::Xml),
            "html_table" => Ok(Self::HtmlTable),
            "syntax" => Ok(Self::Syntax),
            "image" => Ok(Self::Image),
            "sqlite" => Ok(Self::Sqlite),
            "archive" => Ok(Self::Archive),
            "parquet" => Ok(Self::Parquet),
            "records" => Ok(Self::Records),
            "media" => Ok(Self::Media),
            "local_directory" => Ok(Self::LocalDirectory),
            _ => Err(QuickCliError::usage(
                QuickCliErrorKind::InvalidFormat,
                format!(
                    "unknown format `{name}` (expected bytes, text, csv, compound_csv, \
                     document, xlsx, json, jsonl, xml, html_table, syntax, image, sqlite, \
                     archive, parquet, records, media or local_directory)"
                ),
            )),
        }
    }

    /// The contract spelling used in `SdkRequest.format`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bytes => "bytes",
            Self::Text => "text",
            Self::Csv => "csv",
            Self::CompoundCsv => "compound_csv",
            Self::Document => "document",
            Self::Xlsx => "xlsx",
            Self::Json => "json",
            Self::Jsonl => "jsonl",
            Self::Xml => "xml",
            Self::HtmlTable => "html_table",
            Self::Syntax => "syntax",
            Self::Image => "image",
            Self::Sqlite => "sqlite",
            Self::Archive => "archive",
            Self::Parquet => "parquet",
            Self::Records => "records",
            Self::Media => "media",
            Self::LocalDirectory => "local_directory",
        }
    }
}

/// Machine-readable classification of a [`QuickCliError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum QuickCliErrorKind {
    /// Too few or too many positional arguments.
    ArgumentCount,
    /// A positional path argument was empty.
    EmptyPath,
    /// A path argument carried characters this CLI rejects outright.
    UnsupportedPath,
    /// An unknown flag was passed.
    UnknownFlag,
    /// An option that takes a value was missing it, or received an empty one.
    MissingValue,
    /// A CSV comparison lacked an explicit `--key`.
    MissingKey,
    /// An option was passed more than once.
    DuplicateOption,
    /// A `--tol` rule was malformed.
    InvalidTolerance,
    /// Multiple `--tol` rules were passed; only one is supported.
    MultipleTolerances,
    /// `--tol` was passed without the CSV format or `--key`.
    ToleranceWithoutKey,
    /// `--mode` received an unknown value.
    InvalidMode,
    /// `--format` received an unknown value.
    InvalidFormat,
    /// An option conflicted with the effective format or the input shape.
    ConflictingOption,
    /// `--json` was combined with `--print-request`, or `--help`/`--version`
    /// were combined with comparison arguments.
    ConflictingOutput,
    /// The request or response could not be serialized.
    Serialization,
}

/// Structured quick-CLI usage error.
///
/// Carries a machine-readable [`QuickCliErrorKind`], a human message and the
/// exit code `2` ([`EXIT_USAGE`]) the CLI reports for it. The quick CLI never
/// guesses a key column, a format or a tolerance: every ambiguity surfaces as
/// one of these errors instead of a silent fallback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickCliError {
    /// Machine-readable classification of the rejection.
    pub kind: QuickCliErrorKind,
    /// Human-readable explanation shown on stderr.
    pub message: String,
    /// Exit code the CLI reports; always [`EXIT_USAGE`].
    pub exit_code: u8,
}

impl QuickCliError {
    /// Build a usage error for the given classification and message.
    pub fn usage(kind: QuickCliErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            exit_code: EXIT_USAGE,
        }
    }

    /// The `diffspan:`-prefixed stderr line for this error.
    pub fn to_line(&self) -> String {
        format!("diffspan: error: {}", self.message)
    }
}

impl std::fmt::Display for QuickCliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for QuickCliError {}

/// A parsed, fully validated quick-CLI invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickInvocation {
    /// Left input path exactly as given on the command line.
    pub left: String,
    /// Right input path exactly as given on the command line.
    pub right: String,
    /// Explicit CSV key column; `None` unless `--key` was passed.
    pub key: Option<String>,
    /// Explicit CSV tolerance column; `None` unless `--tol` was passed.
    pub tol_column: Option<String>,
    /// Explicit CSV tolerance value, verbatim (strict decimal, no sign).
    pub tolerance: Option<String>,
    /// Optional workbook worksheet name filter (`--sheet <name>`).
    pub sheet: Option<String>,
    /// Effective comparison format after inference and validation.
    pub format: QuickFormat,
    /// Effective comparison mode after defaulting.
    pub mode: QuickMode,
    /// Whether machine JSON output was requested (`--json`).
    pub json: bool,
    /// Whether the canonical request should be printed instead of running
    /// the comparison (`--print-request`).
    pub print_request: bool,
    /// Optional path to write a self-contained offline HTML report (`--html-report <path>`).
    pub html_report: Option<String>,
    /// Whether an existing file at `--html-report <path>` may be replaced
    /// (`--overwrite-html`).
    pub overwrite_html: bool,
    /// The deterministic request identifier carried by the translated
    /// request; derived from the two paths.
    pub request_id: String,
}

impl QuickInvocation {
    /// Parse the two positional paths and every option without touching the
    /// filesystem for content (only path metadata is inspected for format
    /// inference).
    ///
    /// Resolves the effective format and mode, validates option compatibility
    /// and derives the deterministic [`QuickInvocation::request_id`]. It
    /// never infers a CSV key column and never silently ignores an
    /// unsupported rule.
    ///
    /// # Errors
    ///
    /// Returns a [`QuickCliError`] (exit code [`EXIT_USAGE`]) for unknown
    /// flags, wrong argument counts, empty or unsupported paths, duplicate
    /// options, a missing `--key`, malformed or multi-column `--tol` rules,
    /// invalid `--mode`/`--format` values, conflicting options, or `--json`
    /// combined with `--print-request`.
    pub fn from_args(args: &[String]) -> Result<Self, QuickCliError> {
        let mut positional: Vec<&str> = Vec::new();
        let mut key: Option<String> = None;
        let mut format_name: Option<&str> = None;
        let mut mode_name: Option<&str> = None;
        let mut tol: Option<(&str, &str)> = None;
        let mut json = false;
        let mut print_request = false;
        let mut html_report: Option<String> = None;
        let mut overwrite_html = false;
        let mut sheet: Option<String> = None;

        let mut index = 0;
        while index < args.len() {
            let arg = args[index].as_str();
            if arg == "--help" || arg == "-h" || arg == "--version" || arg == "-V" {
                return Err(QuickCliError::usage(
                    QuickCliErrorKind::ConflictingOutput,
                    format!("`{arg}` cannot be combined with comparison arguments; run it alone"),
                ));
            }
            match arg {
                "--key" | "--format" | "--mode" | "--tol" | "--sheet" | "--html-report" => {
                    index += 1;
                    let value = match args.get(index) {
                        Some(value) if !value.trim().is_empty() => value.as_str(),
                        _ => return Err(missing_value_error(arg)),
                    };
                    match arg {
                        "--key" => {
                            if key.is_some() {
                                return Err(duplicate_option_error("--key"));
                            }
                            key = Some(value.to_string());
                        }
                        "--format" => {
                            if format_name.is_some() {
                                return Err(duplicate_option_error("--format"));
                            }
                            format_name = Some(value);
                        }
                        "--mode" => {
                            if mode_name.is_some() {
                                return Err(duplicate_option_error("--mode"));
                            }
                            mode_name = Some(value);
                        }
                        "--sheet" => {
                            if sheet.is_some() {
                                return Err(duplicate_option_error("--sheet"));
                            }
                            sheet = Some(value.to_string());
                        }
                        "--html-report" => {
                            if html_report.is_some() {
                                return Err(duplicate_option_error("--html-report"));
                            }
                            html_report = Some(value.to_string());
                        }
                        _ => {
                            if tol.is_some() {
                                return Err(QuickCliError::usage(
                                    QuickCliErrorKind::MultipleTolerances,
                                    "multiple --tol rules are not supported; pass at most one \
                                     <column>=<decimal> rule",
                                ));
                            }
                            let (column, decimal) = parse_tolerance_rule(value)?;
                            tol = Some((column, decimal));
                        }
                    }
                }
                "--json" => {
                    if json {
                        return Err(duplicate_option_error("--json"));
                    }
                    json = true;
                }
                "--print-request" => {
                    if print_request {
                        return Err(duplicate_option_error("--print-request"));
                    }
                    print_request = true;
                }
                "--overwrite-html" => {
                    if overwrite_html {
                        return Err(duplicate_option_error("--overwrite-html"));
                    }
                    overwrite_html = true;
                }
                other if other.starts_with('-') && other != "-" => {
                    return Err(QuickCliError::usage(
                        QuickCliErrorKind::UnknownFlag,
                        format!("unknown flag `{other}` (see --help)"),
                    ));
                }
                _ => positional.push(arg),
            }
            index += 1;
        }

        if json && print_request {
            return Err(QuickCliError::usage(
                QuickCliErrorKind::ConflictingOutput,
                "--json and --print-request cannot be combined; choose one output mode",
            ));
        }
        if html_report.is_some() && print_request {
            return Err(QuickCliError::usage(
                QuickCliErrorKind::ConflictingOutput,
                "--html-report cannot be combined with --print-request; choose one output mode",
            ));
        }
        if overwrite_html && html_report.is_none() {
            return Err(QuickCliError::usage(
                QuickCliErrorKind::ConflictingOption,
                "--overwrite-html requires --html-report <path>",
            ));
        }

        match positional.len() {
            0 => {
                return Err(QuickCliError::usage(
                    QuickCliErrorKind::ArgumentCount,
                    "missing <left> <right> paths (see --help)",
                ))
            }
            1 => {
                return Err(QuickCliError::usage(
                    QuickCliErrorKind::ArgumentCount,
                    "missing <right> path (see --help)",
                ))
            }
            2 => {}
            count => {
                return Err(QuickCliError::usage(
                    QuickCliErrorKind::ArgumentCount,
                    format!("expected exactly 2 paths, got {count} positional arguments"),
                ))
            }
        }

        let left = validate_path(positional[0])?;
        let right = validate_path(positional[1])?;

        let explicit_format = format_name.map(QuickFormat::parse).transpose()?;
        let requested_mode = mode_name.map(QuickMode::parse).transpose()?;

        // Pure-syntax inference inputs: extension and directory shape.
        let left_is_dir = std::fs::metadata(&left)
            .map(|m| m.is_dir())
            .unwrap_or(false);
        let right_is_dir = std::fs::metadata(&right)
            .map(|m| m.is_dir())
            .unwrap_or(false);
        let left_is_csv = has_csv_extension(&left);
        let right_is_csv = has_csv_extension(&right);
        let both_dirs = left_is_dir && right_is_dir;
        let csv_shape = (left_is_csv && right_is_csv) || explicit_format == Some(QuickFormat::Csv);
        let csv_options = key.is_some() || tol.is_some();

        if both_dirs && csv_options {
            return Err(QuickCliError::usage(
                QuickCliErrorKind::ConflictingOption,
                "directory inputs cannot carry csv options; drop --key/--tol or compare files",
            ));
        }
        if left_is_dir != right_is_dir {
            return Err(QuickCliError::usage(
                QuickCliErrorKind::ConflictingOption,
                format!(
                    "left is {} and right is {}; a file/directory mix cannot be compared",
                    if left_is_dir { "a directory" } else { "a file" },
                    if right_is_dir {
                        "a directory"
                    } else {
                        "a file"
                    },
                ),
            ));
        }

        let format = match explicit_format {
            Some(QuickFormat::LocalDirectory) => {
                if !both_dirs {
                    return Err(QuickCliError::usage(
                        QuickCliErrorKind::ConflictingOption,
                        "--format local_directory requires both paths to be existing directories",
                    ));
                }
                if csv_shape {
                    return Err(QuickCliError::usage(
                        QuickCliErrorKind::ConflictingOption,
                        "--format local_directory conflicts with csv inputs; drop --format csv",
                    ));
                }
                QuickFormat::LocalDirectory
            }
            Some(QuickFormat::Csv) => {
                if both_dirs {
                    return Err(QuickCliError::usage(
                        QuickCliErrorKind::ConflictingOption,
                        "--format csv conflicts with directory inputs; use --format local_directory",
                    ));
                }
                QuickFormat::Csv
            }
            Some(explicit) => {
                if both_dirs {
                    return Err(QuickCliError::usage(
                        QuickCliErrorKind::ConflictingOption,
                        format!(
                            "--format {} conflicts with directory inputs; use --format local_directory",
                            explicit.as_str()
                        ),
                    ));
                }
                if csv_shape && explicit != QuickFormat::CompoundCsv {
                    return Err(QuickCliError::usage(
                        QuickCliErrorKind::ConflictingOption,
                        format!(
                            "csv inputs require --format csv (not --format {})",
                            explicit.as_str()
                        ),
                    ));
                }
                explicit
            }
            None => {
                if both_dirs {
                    QuickFormat::LocalDirectory
                } else if csv_shape {
                    QuickFormat::Csv
                } else if let Some(inferred) = infer_matching_format(&left, &right) {
                    inferred
                } else if has_text_extension(&left) && has_text_extension(&right) {
                    QuickFormat::Text
                } else {
                    QuickFormat::Bytes
                }
            }
        };

        if csv_options && format != QuickFormat::Csv {
            return Err(QuickCliError::usage(
                QuickCliErrorKind::ConflictingOption,
                "--key/--tol require the csv format; pass --format csv or drop them",
            ));
        }
        if format == QuickFormat::Csv && key.is_none() {
            return Err(QuickCliError::usage(
                QuickCliErrorKind::MissingKey,
                "csv comparison requires an explicit --key <column>; the key column is \
                 never guessed",
            ));
        }
        if tol.is_some() && format != QuickFormat::Csv {
            return Err(QuickCliError::usage(
                QuickCliErrorKind::ToleranceWithoutKey,
                "--tol requires the csv format with --key <column>",
            ));
        }

        if sheet.is_some() && format != QuickFormat::Xlsx {
            return Err(QuickCliError::usage(
                QuickCliErrorKind::ConflictingOption,
                "--sheet requires a workbook format (.xlsx/.xlsm/.xls/.xlsb/.ods or --format xlsx)",
            ));
        }

        let mode = match requested_mode {
            Some(mode) => mode,
            // Every semantic-capable format defaults to semantic mode; raw
            // byte comparison defaults to exact byte verification.
            None if format == QuickFormat::Bytes => QuickMode::Exact,
            None => QuickMode::Semantic,
        };
        if format == QuickFormat::Csv && mode == QuickMode::Quick {
            return Err(QuickCliError::usage(
                QuickCliErrorKind::ConflictingOption,
                "--mode quick performs a metadata-only precheck and cannot carry csv rules; \
                 use --mode exact or --mode semantic",
            ));
        }

        let request_id = build_request_id(&left, &right);
        Ok(Self {
            left,
            right,
            key,
            tol_column: tol.map(|(column, _)| column.to_string()),
            tolerance: tol.map(|(_, decimal)| decimal.to_string()),
            sheet,
            format,
            mode,
            json,
            print_request,
            html_report,
            overwrite_html,
            request_id,
        })
    }
}

fn duplicate_option_error(option: &str) -> QuickCliError {
    QuickCliError::usage(
        QuickCliErrorKind::DuplicateOption,
        format!("duplicate {option}; pass it at most once"),
    )
}

fn missing_value_error(option: &str) -> QuickCliError {
    QuickCliError::usage(
        QuickCliErrorKind::MissingValue,
        format!("{option} requires a non-empty value"),
    )
}

/// Reject path shapes this CLI refuses outright: empty, leading/trailing
/// whitespace, or control characters. Interior spaces and all non-control
/// Unicode — including CJK — are accepted verbatim.
fn validate_path(raw: &str) -> Result<String, QuickCliError> {
    if raw.is_empty() {
        return Err(QuickCliError::usage(
            QuickCliErrorKind::EmptyPath,
            "path arguments must not be empty",
        ));
    }
    if raw.trim() != raw {
        return Err(QuickCliError::usage(
            QuickCliErrorKind::UnsupportedPath,
            format!(
                "path `{raw}` has leading or trailing whitespace; the argument itself \
                 must be the exact path"
            ),
        ));
    }
    if raw.chars().any(char::is_control) {
        return Err(QuickCliError::usage(
            QuickCliErrorKind::UnsupportedPath,
            "path contains unsupported control characters",
        ));
    }
    Ok(raw.to_string())
}

fn file_name_lower(path: &str) -> String {
    path.rsplit(['/', '\\'])
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase()
}

fn extension_lower(path: &str) -> Option<String> {
    std::path::Path::new(path)
        .extension()
        .and_then(|value| value.to_str())
        .map(str::to_ascii_lowercase)
}

fn has_csv_extension(path: &str) -> bool {
    let name = file_name_lower(path);
    name.len() > 4 && name.ends_with(".csv")
}

fn has_text_extension(path: &str) -> bool {
    extension_lower(path).is_some_and(|ext| {
        matches!(
            ext.as_str(),
            "txt"
                | "md"
                | "log"
                | "json"
                | "xml"
                | "yaml"
                | "yml"
                | "toml"
                | "rs"
                | "py"
                | "js"
                | "ts"
                | "html"
                | "css"
                | "tsv"
        )
    })
}

/// Infer a rich structured format from one path's extension. Compound
/// suffixes (`.media.json`, `.syntax.rs`) are checked before their base
/// extension; matching is ASCII case-insensitive.
fn infer_rich_format(path: &str) -> Option<QuickFormat> {
    let name = file_name_lower(path);
    if name.ends_with(".media.json") {
        return Some(QuickFormat::Media);
    }
    if name.ends_with(".syntax.rs") {
        return Some(QuickFormat::Syntax);
    }
    let ext = extension_lower(path)?;
    match ext.as_str() {
        "rs" => Some(QuickFormat::Syntax),
        "docx" | "pdf" | "pptx" | "doc" => Some(QuickFormat::Document),
        "xlsx" | "xls" | "xlsm" | "xlsb" | "ods" => Some(QuickFormat::Xlsx),
        "json" => Some(QuickFormat::Json),
        "jsonl" | "ndjson" => Some(QuickFormat::Jsonl),
        "xml" => Some(QuickFormat::Xml),
        "html" | "htm" => Some(QuickFormat::HtmlTable),
        "png" | "jpg" | "jpeg" | "webp" | "gif" | "tiff" | "bmp" | "ppm" => {
            Some(QuickFormat::Image)
        }
        "sqlite" | "sqlite3" | "db" => Some(QuickFormat::Sqlite),
        "zip" => Some(QuickFormat::Archive),
        "parquet" => Some(QuickFormat::Parquet),
        "reg" => Some(QuickFormat::Records),
        _ => None,
    }
}

/// Infer a rich format only when both paths carry extensions of the same
/// format family.
fn infer_matching_format(left: &str, right: &str) -> Option<QuickFormat> {
    let left_format = infer_rich_format(left)?;
    let right_format = infer_rich_format(right)?;
    (left_format == right_format).then_some(left_format)
}

/// Parse one `--tol <column>=<decimal>` rule.
///
/// The decimal must be a strict non-negative base-ten value: digits with at
/// most one optional fractional part, no sign, no exponent, no whitespace.
/// Negative (`score=-1`), non-numeric (`score=abc`), malformed (`badformat`,
/// missing `=`, empty side) values are rejected with
/// [`QuickCliErrorKind::InvalidTolerance`] instead of being ignored. The
/// decimal is carried verbatim so the exported request is canonical.
fn parse_tolerance_rule(raw: &str) -> Result<(&str, &str), QuickCliError> {
    let invalid = |detail: &str| -> QuickCliError {
        QuickCliError::usage(
            QuickCliErrorKind::InvalidTolerance,
            format!("invalid --tol `{raw}`: {detail}"),
        )
    };
    let Some((column, decimal)) = raw.split_once('=') else {
        return Err(invalid("expected <column>=<decimal>"));
    };
    if column.is_empty() {
        return Err(invalid("column name must not be empty"));
    }
    if column.contains(char::is_whitespace) {
        return Err(invalid("column name must not contain whitespace"));
    }
    if decimal.is_empty() {
        return Err(invalid("decimal value must not be empty"));
    }
    let mut chars = decimal.chars().peekable();
    let mut seen_digit = false;
    let mut seen_dot = false;
    while let Some(c) = chars.peek() {
        if c.is_ascii_digit() {
            seen_digit = true;
            chars.next();
        } else if *c == '.' && !seen_dot {
            seen_dot = true;
            chars.next();
        } else {
            return Err(invalid(
                "decimal value must be a non-negative base-ten number",
            ));
        }
    }
    if !seen_digit && !seen_dot {
        return Err(invalid("decimal value must contain at least one digit"));
    }
    Ok((column, decimal))
}

/// Derive the deterministic request identifier from the two input paths.
///
/// Identical path pairs map to the identical identifier, so `--print-request`
/// output is canonical and repeatable across runs and transports.
fn build_request_id(left: &str, right: &str) -> String {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in left.as_bytes().iter().chain(right.as_bytes()).chain(b"\0") {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("diffspan-quick-{hash:016x}")
}

/// Parse the process argument vector (excluding the program name) into a
/// fully validated [`QuickInvocation`].
///
/// A bare `--help`/`-h` or `--version`/`-V` invocation is reported as a
/// [`QuickCliOutcome`] by [`classify_args`]; combining them with other
/// arguments is a usage error here.
///
/// # Errors
///
/// Returns a [`QuickCliError`] with exit code [`EXIT_USAGE`] for any unknown
/// flag, wrong argument count, empty or unsupported path, duplicate option,
/// missing `--key`, malformed or multi-column `--tol`, invalid `--mode` or
/// `--format`, or conflicting output options. Never guesses a key column.
pub fn parse_quick_args(args: &[String]) -> Result<QuickInvocation, QuickCliError> {
    QuickInvocation::from_args(args)
}

/// Outcome of classifying the quick-CLI arguments, including the
/// informational `--help`/`--version` requests and parse errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuickCliOutcome {
    /// A fully validated invocation to translate and run.
    Invocation(QuickInvocation),
    /// `--help` was requested: print [`HELP_TEXT`] and exit [`EXIT_OK`].
    Help,
    /// `--version` was requested: print [`version_line`] and exit [`EXIT_OK`].
    Version,
    /// A usage error; print [`QuickCliError::to_line`] on stderr and exit
    /// with its `exit_code`.
    Error(QuickCliError),
}

/// Classify parsed arguments into a [`QuickCliOutcome`], handling
/// `--help`/`--version` (alone on the command line) and reporting every
/// other rejection as [`QuickCliOutcome::Error`].
pub fn classify_args(args: &[String]) -> QuickCliOutcome {
    let mut help = false;
    let mut version = false;
    for arg in args {
        match arg.as_str() {
            "--help" | "-h" => help = true,
            "--version" | "-V" => version = true,
            _ => {}
        }
    }
    if help && version {
        return QuickCliOutcome::Error(QuickCliError::usage(
            QuickCliErrorKind::ConflictingOutput,
            "--help and --version cannot be combined",
        ));
    }
    if help {
        return if args.len() == 1 {
            QuickCliOutcome::Help
        } else {
            QuickCliOutcome::Error(QuickCliError::usage(
                QuickCliErrorKind::ConflictingOutput,
                "--help cannot be combined with comparison arguments; run it alone",
            ))
        };
    }
    if version {
        return if args.len() == 1 {
            QuickCliOutcome::Version
        } else {
            QuickCliOutcome::Error(QuickCliError::usage(
                QuickCliErrorKind::ConflictingOutput,
                "--version cannot be combined with comparison arguments; run it alone",
            ))
        };
    }
    match QuickInvocation::from_args(args) {
        Ok(invocation) => QuickCliOutcome::Invocation(invocation),
        Err(error) => QuickCliOutcome::Error(error),
    }
}

/// Translate a validated invocation into the canonical [`SdkRequest`].
///
/// The mapping is exact and deterministic:
///
/// * directory invocations use `input.kind = local_directory` and always set
///   `format = "local_directory"`;
/// * CSV invocations carry `rules.csv` with the explicit key column plus the
///   tolerance column and value when `--tol` was given, use profile
///   `csv-score`, and set `format = "csv"`;
/// * file invocations use `input.kind = files`; bytes and plain text leave
///   `format` unset so the SDK infers them exactly as it would for a
///   hand-built request, while every structured format sets `format` to its
///   contract spelling (`json`, `jsonl`, `xml`, `xlsx`, `document`,
///   `html_table`, `syntax`, `image`, `sqlite`, `archive`, `parquet`,
///   `records`, `media`, `compound_csv`).
pub fn to_sdk_request(cmd: &QuickInvocation) -> SdkRequest {
    let request = diff_sdk::CompareRequest::new(
        cmd.request_id.clone(),
        format!("{} <-> {}", cmd.left, cmd.right),
        cmd.mode.as_sdk_mode(),
        diff_sdk::SourceInput::new(cmd.left.clone()),
        diff_sdk::SourceInput::new(cmd.right.clone()),
    );
    let request = match (&cmd.key, &cmd.tol_column, &cmd.tolerance) {
        (Some(key), Some(column), Some(decimal)) => request.with_csv_rules(
            diff_sdk::CsvRules::decimal_score(key.clone(), column.clone(), decimal.clone()),
        ),
        (Some(key), None, None) => request.with_csv_rules(diff_sdk::CsvRules {
            key: key.clone(),
            ..Default::default()
        }),
        _ => request,
    };
    let mut request = if cmd.format == QuickFormat::Csv {
        request.with_profile(diff_sdk::ProfileRef::new("csv-score", "1"))
    } else {
        request
    };
    request.rules.container_name = cmd.sheet.clone();
    let format = match cmd.format {
        QuickFormat::Bytes | QuickFormat::Text => None,
        other => Some(other.as_str().to_string()),
    };
    let input = if cmd.format == QuickFormat::LocalDirectory {
        CompareInput::LocalDirectory {
            left_root: cmd.left.clone(),
            right_root: cmd.right.clone(),
            semantic_threshold_bytes: None,
            quick_skip_on_metadata_match: None,
        }
    } else {
        CompareInput::Files {
            left_path: cmd.left.clone(),
            right_path: cmd.right.clone(),
        }
    };
    SdkRequest {
        format,
        request,
        input,
    }
}

/// Serialize a request as canonical JSON (compact, deterministic field
/// order) for `--print-request`.
///
/// # Errors
///
/// Returns a [`QuickCliError`] with kind [`QuickCliErrorKind::Serialization`]
/// when the request cannot be serialized (unreachable for a valid request).
pub fn request_to_json(request: &SdkRequest) -> Result<String, QuickCliError> {
    serde_json::to_string(request).map_err(|error| {
        QuickCliError::usage(
            QuickCliErrorKind::Serialization,
            format!("failed to serialize the request: {error}"),
        )
    })
}

/// Render the human-readable summary of a compare response.
///
/// The verdict section and the coverage/limits gap section are kept strictly
/// separate so a reader can never mistake an unverified layer for a match.
/// This text is for humans only: `--json` output never includes it.
pub fn format_human_summary(resp: &CompareResponse) -> String {
    let mut out = String::new();
    let request_id = resp.request_id.as_deref().unwrap_or("(no id)");
    let format = resp.format.as_deref().unwrap_or("unknown");
    out.push_str("== diffspan summary ==\n");
    out.push_str(&format!("request: {request_id}\n"));
    out.push_str(&format!("format:  {format}\n"));
    out.push_str(&format!("status:  {}\n", resp.status.as_str()));
    match &resp.outcome {
        CompareOutcome::Pair { result } => {
            out.push_str(&format!(
                "verdict: bytes={} semantic={}\n",
                bytes_verdict_word(result.bytes.verdict),
                semantic_verdict_word(result.semantic.verdict)
            ));
            let total = result.total_changes.unwrap_or(result.changes.len() as u64);
            out.push_str(&format!("changes: {total}"));
            if result.changes_truncated {
                out.push_str(" (truncated)");
            }
            out.push('\n');
            for change in result.changes.iter().take(HUMAN_SUMMARY_CHANGE_LIMIT) {
                out.push_str(&format!("  - {}\n", describe_change(change)));
            }
            out.push('\n');
            out.push_str(&format!(
                "coverage: state={} bytes={} semantic={}\n",
                coverage_word(result.coverage.state),
                coverage_word(result.coverage.bytes),
                coverage_word(result.coverage.semantic)
            ));
            if let Some(reason) = result.coverage.reason {
                out.push_str(&format!("gap:    {}\n", gap_reason_word(reason)));
            }
            if result.changes_truncated {
                out.push_str("limit:  change list truncated by budget\n");
            }
            if !result.errors.is_empty() {
                out.push_str(&format!("errors: {}\n", result.errors.len()));
            }
            if !result.type_fallbacks.is_empty() {
                out.push_str(&format!(
                    "fallbacks: {} cell(s) fell back to text comparison\n",
                    result.type_fallbacks.len()
                ));
            }
        }
        #[cfg(feature = "directory")]
        CompareOutcome::Directory { report } => {
            out.push_str(&format!(
                "verdict: state={} results_valid={}\n",
                directory_state_word(report.state),
                report.results_valid
            ));
            let mut compared = 0usize;
            let mut left_only = 0usize;
            let mut right_only = 0usize;
            let mut gaps = 0usize;
            for entry in &report.entries {
                match &entry.outcome {
                    diff_sdk::scan::PairOutcome::Compared { .. } => compared += 1,
                    diff_sdk::scan::PairOutcome::LeftOnly { .. } => left_only += 1,
                    diff_sdk::scan::PairOutcome::RightOnly { .. } => right_only += 1,
                    _ => gaps += 1,
                }
            }
            out.push_str(&format!(
                "entries: {} (compared={compared} left_only={left_only} \
                 right_only={right_only} gaps={gaps})\n",
                report.entries.len()
            ));
            out.push('\n');
            out.push_str(&format!(
                "coverage: state={}\n",
                directory_state_word(report.state)
            ));
            if !report.scan_issues.is_empty() {
                out.push_str(&format!(
                    "gap:    {} scan issue(s)\n",
                    report.scan_issues.len()
                ));
            }
        }
        CompareOutcome::Error { error } => {
            out.push_str(&format!("verdict: failed ({})\n", error.code.as_str()));
            out.push_str(&format!("error:   {}\n", error.message));
        }
        _ => out.push_str("verdict: no outcome\n"),
    }
    out.push_str("\nread-only: yes; write-back: never\n");
    out
}

/// Cap on change lines printed in the human summary.
const HUMAN_SUMMARY_CHANGE_LIMIT: usize = 20;

fn bytes_verdict_word(verdict: diff_sdk::BytesVerdict) -> &'static str {
    match verdict {
        diff_sdk::BytesVerdict::Same => "same",
        diff_sdk::BytesVerdict::Different => "different",
        diff_sdk::BytesVerdict::Unknown => "unknown",
    }
}

fn semantic_verdict_word(verdict: diff_sdk::SemanticVerdict) -> &'static str {
    match verdict {
        diff_sdk::SemanticVerdict::Equivalent => "equivalent",
        diff_sdk::SemanticVerdict::Different => "different",
        diff_sdk::SemanticVerdict::Unknown => "unknown",
    }
}

fn coverage_word(state: diff_sdk::CoverageState) -> &'static str {
    match state {
        diff_sdk::CoverageState::Complete => "complete",
        diff_sdk::CoverageState::Partial => "partial",
        diff_sdk::CoverageState::None => "none",
    }
}

fn gap_reason_word(reason: diff_sdk::GapReason) -> &'static str {
    match reason {
        diff_sdk::GapReason::QuickMetadataOnly => "quick_metadata_only",
        diff_sdk::GapReason::DecodeError => "decode_error",
        diff_sdk::GapReason::LimitExceeded => "limit_exceeded",
        diff_sdk::GapReason::Cancelled => "cancelled",
        diff_sdk::GapReason::StaleRevision => "stale_revision",
        diff_sdk::GapReason::InvalidRequest => "invalid_request",
        diff_sdk::GapReason::InvalidRule => "invalid_rule",
        diff_sdk::GapReason::AmbiguousKey => "ambiguous_key",
        diff_sdk::GapReason::SemanticThresholdExceeded => "semantic_threshold_exceeded",
    }
}

#[cfg(feature = "directory")]
fn directory_state_word(state: diff_sdk::scan::DirectoryState) -> &'static str {
    match state {
        diff_sdk::scan::DirectoryState::Complete => "complete",
        diff_sdk::scan::DirectoryState::Partial => "partial",
        diff_sdk::scan::DirectoryState::Failed => "failed",
        diff_sdk::scan::DirectoryState::Cancelled => "cancelled",
        diff_sdk::scan::DirectoryState::Stale => "stale",
    }
}

fn describe_change(change: &diff_sdk::Change) -> String {
    let mut parts: Vec<String> = Vec::new();
    parts.push(match change.kind {
        diff_sdk::ChangeKind::Changed => "changed".to_string(),
        diff_sdk::ChangeKind::LeftOnly => "left-only".to_string(),
        diff_sdk::ChangeKind::RightOnly => "right-only".to_string(),
    });
    parts.push(match change.importance {
        diff_sdk::Importance::Minor => "minor".to_string(),
        diff_sdk::Importance::Major => "major".to_string(),
    });
    if let Some(column) = &change.column {
        parts.push(format!("column={column}"));
    }
    if let Some(key) = &change.row_key {
        parts.push(format!("key={key}"));
    }
    if let (Some(left), Some(right)) = (&change.left_value, &change.right_value) {
        parts.push(format!("{left} -> {right}"));
    }
    if let Some(location) = &change.left {
        parts.push(format!("left{}", location.span));
    }
    if let Some(location) = &change.right {
        parts.push(format!("right{}", location.span));
    }
    parts.join(" ")
}

/// Usage text printed for `--help`.
pub const HELP_TEXT: &str = "\
diffspan — content comparison and local recovery toolkit

USAGE:
  diffspan <left> <right> [options]
  diffspan compare <left> <right> [options]
  diffspan batch <plan|run|status> [options]
  diffspan merge [options] -- <paths...>
  diffspan drafts <list|diff|accept|reject> [options]
  diffspan dup [PATH] [options]
  diffspan quarantine <list|restore|purge|verify> [options]
  diffspan search <query> [PATH] [options]
  diffspan watch [PATH] [options]
  diffspan backup <create|list|verify|prune> --state-dir <dir> [options]
  diffspan restore <preview|apply> --state-dir <dir> --anchor-id <id> --dest <dir> [options]
  diffspan outbound <scan|sanitize> [PATH] [options]
  diffspan storage [PATH] [--residuals] [--[no-]agent-dirs] [--[no-]worktrees] [options]
  diffspan clean --preview [PATH] [--residuals] [--[no-]agent-dirs] [--[no-]worktrees] [options]
  diffspan mcp [--root <dir>] [--state-dir <dir>] [--max-response-bytes <n>] [--redact-column <col>]...
  diffspan vault <init|set|list|delete|open> [options]
  diffspan vault open <file.dsvault|.ds> [options]
  diffspan --open <file.dsvault|.ds> [options]
  diffspan run [options] -- <cmd> [args...]

OPTIONS:
  --key <col>        CSV key column (required for csv; never guessed)
  --tol <col>=<dec>  non-negative decimal absolute tolerance for one csv
                     value column (at most one rule)
  --sheet <name>     worksheet name to compare (workbooks only: .xlsx/.xlsm/.xls/.xlsb/.ods)
  --format <fmt>     bytes | text | csv | compound_csv | document | xlsx |
                     json | jsonl | xml | html_table | syntax | image |
                     sqlite | archive | parquet | records | media |
                     local_directory
  --mode <mode>      quick | exact | semantic (default exact for bytes;
                     semantic for text, csv rules and structured formats)
  --json             machine-readable output on stdout (one JSON object,
                     no diagnostics)
  --print-request    print the canonical SdkRequest JSON and exit (no run)
  --html-report <path>
                     write a self-contained offline HTML report to <path>;
                     refuses to overwrite an existing file unless
                     --overwrite-html is passed
  --overwrite-html   replace an existing file at --html-report <path>
  --help, -h         show this help
  --version, -V      show the version

EXIT CODES:
  0  equivalent (or informational)
  1  different / partial / failed comparison
  2  usage or parse error
";

/// Version line printed for `--version`.
pub fn version_line() -> String {
    format!("diffspan {}", env!("CARGO_PKG_VERSION"))
}

/// Run the quick CLI with an explicit argument list.
///
/// Classifies `args` (already excluding the program name) and either prints
/// help/version, exports the canonical request (`--print-request`), or runs
/// the comparison and prints either one pure JSON document (`--json`,
/// matching `diff-cli compare`) or the human summary.
pub fn run_args(args: &[String]) -> std::process::ExitCode {
    match classify_args(args) {
        QuickCliOutcome::Help => {
            write_stdout(HELP_TEXT);
            std::process::ExitCode::from(EXIT_OK)
        }
        QuickCliOutcome::Version => {
            write_stdout(&version_line());
            std::process::ExitCode::from(EXIT_OK)
        }
        QuickCliOutcome::Error(error) => {
            eprintln!("{}", error.to_line());
            std::process::ExitCode::from(error.exit_code)
        }
        QuickCliOutcome::Invocation(cmd) => run_invocation(&cmd),
    }
}

/// Run the quick CLI from the process environment.
///
/// Reads `std::env::args_os()` (skipping the program name), classifies the
/// arguments, and either prints help/version, exports the canonical request
/// (`--print-request`), or runs the comparison and prints either one pure
/// JSON document (`--json`, matching `diff-cli compare`) or the human
/// summary.
///
/// Returns [`EXIT_OK`] for equivalent or informational runs,
/// [`EXIT_DIFFERENT`] for different/partial/failed comparisons and
/// [`EXIT_USAGE`] for parse errors. Diagnostics go to stderr only; stdout
/// never mixes human text into `--json` output.
pub fn run_from_env() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    if let Some(first) = args.first().map(String::as_str) {
        if first == "mcp" {
            return run_mcp_subcommand(&args[1..]);
        }
        if first == "run" || first == "vault" {
            return crate::vault_cli::run_subcommand(first, &args[1..]);
        }
        if first == "--open" {
            return crate::vault_cli::run_subcommand("open", &args[1..]);
        }
    }
    run_args(&args)
}

fn run_mcp_subcommand(args: &[String]) -> std::process::ExitCode {
    let mut root: Option<std::path::PathBuf> = None;
    let mut state_dir: Option<std::path::PathBuf> = None;
    let mut max_response_bytes: usize = 1_048_576;
    let mut sensitive_columns: Vec<String> = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        match arg {
            "--help" | "-h" => {
                write_stdout(
                    "diffspan mcp [--root <dir>] [--state-dir <dir>] [--max-response-bytes <n>] [--redact-column <col>]",
                );
                return std::process::ExitCode::from(EXIT_OK);
            }
            "--root" => {
                index += 1;
                let Some(val) = args.get(index) else {
                    eprintln!("diffspan mcp: missing value for --root");
                    return std::process::ExitCode::from(EXIT_USAGE);
                };
                root = Some(std::path::PathBuf::from(val));
            }
            "--state-dir" => {
                index += 1;
                let Some(val) = args.get(index) else {
                    eprintln!("diffspan mcp: missing value for --state-dir");
                    return std::process::ExitCode::from(EXIT_USAGE);
                };
                if val.is_empty() {
                    eprintln!("diffspan mcp: invalid empty --state-dir value");
                    return std::process::ExitCode::from(EXIT_USAGE);
                }
                state_dir = Some(std::path::PathBuf::from(val));
            }
            "--max-response-bytes" => {
                index += 1;
                let Some(val) = args.get(index) else {
                    eprintln!("diffspan mcp: missing value for --max-response-bytes");
                    return std::process::ExitCode::from(EXIT_USAGE);
                };
                max_response_bytes = match val.parse::<usize>() {
                    Ok(n) if n > 0 => n,
                    _ => {
                        eprintln!("diffspan mcp: invalid --max-response-bytes value `{val}`");
                        return std::process::ExitCode::from(EXIT_USAGE);
                    }
                };
            }
            "--redact-column" => {
                index += 1;
                let Some(val) = args.get(index) else {
                    eprintln!("diffspan mcp: missing value for --redact-column");
                    return std::process::ExitCode::from(EXIT_USAGE);
                };
                sensitive_columns.push(val.clone());
            }
            other => {
                eprintln!("diffspan mcp: unknown option `{other}`");
                return std::process::ExitCode::from(EXIT_USAGE);
            }
        }
        index += 1;
    }

    let allowed_root = match root {
        Some(dir) => dir,
        None => match std::env::current_dir() {
            Ok(cwd) => cwd,
            Err(err) => {
                eprintln!("diffspan mcp: failed to determine current directory: {err}");
                return std::process::ExitCode::from(EXIT_USAGE);
            }
        },
    };

    let mut server = match match state_dir {
        Some(dir) => diff_mcp::stdio_tools::StdioToolServer::with_bridge(
            allowed_root,
            max_response_bytes,
            sensitive_columns,
            diff_mcp::stdio_tools::ToolProfile::Legacy11,
            Some(dir),
        ),
        None => diff_mcp::stdio_tools::StdioToolServer::new(
            allowed_root,
            max_response_bytes,
            sensitive_columns,
        ),
    } {
        Ok(srv) => srv,
        Err(err) => {
            eprintln!("diffspan mcp: {err}");
            return std::process::ExitCode::from(EXIT_USAGE);
        }
    };

    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    if let Err(err) = server.run_stdio_loop(stdin.lock(), &mut out) {
        eprintln!("diffspan mcp: stdio error: {err}");
        return std::process::ExitCode::from(EXIT_DIFFERENT);
    }
    std::process::ExitCode::from(EXIT_OK)
}

fn write_stdout(text: &str) {
    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    let _ = handle.write_all(text.as_bytes());
    let _ = handle.write_all(b"\n");
    let _ = handle.flush();
}

fn run_invocation(cmd: &QuickInvocation) -> std::process::ExitCode {
    let request = to_sdk_request(cmd);
    if cmd.print_request {
        return match request_to_json(&request) {
            Ok(json) => {
                write_stdout(&json);
                std::process::ExitCode::from(EXIT_OK)
            }
            Err(error) => {
                eprintln!("{}", error.to_line());
                std::process::ExitCode::from(EXIT_USAGE)
            }
        };
    }
    let response = diff_sdk::compare(&request);
    if let Some(ref report_path) = cmd.html_report {
        let label = format!("{} vs {}", cmd.left, cmd.right);
        if let Err(error) = diff_sdk::html_report::write_compare_response_html_checked(
            std::path::Path::new(report_path),
            &label,
            &response,
            true,
            cmd.overwrite_html,
        ) {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                eprintln!(
                    "diffspan: error: HTML report path `{report_path}` already exists; \
                     pass --overwrite-html to replace it"
                );
            } else {
                eprintln!(
                    "diffspan: error: failed to write HTML report to `{report_path}`: {error}"
                );
            }
            return std::process::ExitCode::from(EXIT_DIFFERENT);
        }
    }
    if cmd.json {
        match serde_json::to_string(&response) {
            Ok(json) => write_stdout(&json),
            Err(error) => {
                eprintln!("diffspan: error: failed to serialize the response: {error}");
                return std::process::ExitCode::from(EXIT_USAGE);
            }
        }
    } else {
        write_stdout(&format_human_summary(&response));
    }
    exit_code_for(&response)
}

fn pair_is_equivalent(result: &diff_sdk::CompareResult) -> bool {
    match result.mode {
        diff_sdk::CompareMode::Quick => result
            .metadata
            .as_ref()
            .is_some_and(|meta| meta.verdict == diff_sdk::QuickVerdict::MetadataMatch),
        diff_sdk::CompareMode::Exact => {
            result.coverage.state == diff_sdk::CoverageState::Complete
                && result.bytes.verdict == diff_sdk::BytesVerdict::Same
        }
        diff_sdk::CompareMode::Semantic => {
            result.coverage.state == diff_sdk::CoverageState::Complete
                && (result.semantic.verdict == diff_sdk::SemanticVerdict::Equivalent
                    || (result.semantic.basis == diff_sdk::Basis::None
                        && result.bytes.verdict == diff_sdk::BytesVerdict::Same))
        }
    }
}

/// Map a compare response onto the quick-CLI exit code:
/// [`EXIT_OK`] when the comparison completed and its verdict is equivalent
/// (semantic `equivalent`, exact `same` bytes, a `quick` metadata match, or
/// a complete directory report with all entries equivalent and zero gaps),
/// [`EXIT_DIFFERENT`] otherwise.
pub fn exit_code_for(resp: &CompareResponse) -> std::process::ExitCode {
    let equivalent = match &resp.outcome {
        CompareOutcome::Pair { result } => {
            resp.status == ResponseStatus::Completed && pair_is_equivalent(result)
        }
        #[cfg(feature = "directory")]
        CompareOutcome::Directory { report } => {
            resp.status == ResponseStatus::Completed
                && matches!(report.state, diff_sdk::scan::DirectoryState::Complete)
                && report.entries.iter().all(|entry| match &entry.outcome {
                    diff_sdk::scan::PairOutcome::Compared { result, .. } => {
                        pair_is_equivalent(result)
                    }
                    diff_sdk::scan::PairOutcome::LeftOnly { .. }
                    | diff_sdk::scan::PairOutcome::RightOnly { .. } => false,
                    _ => false,
                })
        }
        _ => false,
    };
    std::process::ExitCode::from(if equivalent { EXIT_OK } else { EXIT_DIFFERENT })
}

#[cfg(test)]
mod tests {
    use super::*;
    use diff_sdk::{CompareMode, CsvRules, ProfileRef, SourceInput};
    use std::path::PathBuf;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| item.to_string()).collect()
    }

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "diffspan-quick-unit-{label}-{}-{nonce}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn write(&self, rel: &str, data: &[u8]) -> String {
            let target = self.path.join(rel);
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(&target, data).unwrap();
            target.to_string_lossy().into_owned()
        }

        fn sub(&self, rel: &str) -> String {
            let target = self.path.join(rel);
            std::fs::create_dir_all(&target).unwrap();
            target.to_string_lossy().into_owned()
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    const LEFT_CSV: &str = "id,score\n1,10.00\n";
    const RIGHT_CSV: &str = "id,score\n1,10.04\n";

    #[test]
    fn paths_with_spaces_and_chinese_parse_verbatim() {
        let temp = TempDir::new("utf8");
        let left = temp.write("我的 样本/左 1.csv", LEFT_CSV.as_bytes());
        let right = temp.write("我的 样本/右 1.csv", RIGHT_CSV.as_bytes());
        let cmd = QuickInvocation::from_args(&s(&[&left, &right, "--key", "id"]))
            .expect("spaces and Chinese must parse");
        assert_eq!(cmd.left, left);
        assert_eq!(cmd.right, right);
        assert_eq!(cmd.key.as_deref(), Some("id"));
        let request = to_sdk_request(&cmd);
        match request.input {
            CompareInput::Files {
                left_path,
                right_path,
            } => {
                assert_eq!(left_path, left);
                assert_eq!(right_path, right);
            }
            other => panic!("unexpected input {other:?}"),
        }
    }

    #[test]
    fn relative_dot_paths_parse_as_directories() {
        let temp = TempDir::new("relative");
        let left = temp.sub("left");
        let right = temp.sub("right");
        let previous = std::env::current_dir().unwrap();
        std::env::set_current_dir(&left).unwrap();
        let result = QuickInvocation::from_args(&s(&[".", &right]));
        std::env::set_current_dir(previous).unwrap();
        let cmd = result.expect("`.` and absolute paths must parse");
        assert_eq!(cmd.left, ".");
        assert_eq!(cmd.format, QuickFormat::LocalDirectory);
    }

    #[test]
    fn csv_without_key_is_rejected_never_guessed() {
        let temp = TempDir::new("no-key");
        let left = temp.write("left.csv", LEFT_CSV.as_bytes());
        let right = temp.write("right.csv", RIGHT_CSV.as_bytes());
        let error = QuickInvocation::from_args(&s(&[&left, &right]))
            .expect_err("csv without --key must be rejected");
        assert_eq!(error.kind, QuickCliErrorKind::MissingKey);
        assert_eq!(error.exit_code, EXIT_USAGE);
    }

    #[test]
    fn explicit_csv_format_without_key_is_rejected() {
        let temp = TempDir::new("fmt-no-key");
        let left = temp.write("left.txt", b"alpha\n");
        let right = temp.write("right.txt", b"beta\n");
        let error = QuickInvocation::from_args(&s(&[&left, &right, "--format", "csv"]))
            .expect_err("explicit csv format without --key must be rejected");
        assert_eq!(error.kind, QuickCliErrorKind::MissingKey);
    }

    #[test]
    fn duplicate_key_is_rejected() {
        let temp = TempDir::new("dup-key");
        let left = temp.write("left.csv", LEFT_CSV.as_bytes());
        let right = temp.write("right.csv", RIGHT_CSV.as_bytes());
        let error =
            QuickInvocation::from_args(&s(&[&left, &right, "--key", "id", "--key", "name"]))
                .expect_err("duplicate --key must be rejected");
        assert_eq!(error.kind, QuickCliErrorKind::DuplicateOption);
    }

    #[test]
    fn invalid_tolerance_forms_are_rejected() {
        let temp = TempDir::new("tol");
        let left = temp.write("left.csv", LEFT_CSV.as_bytes());
        let right = temp.write("right.csv", RIGHT_CSV.as_bytes());
        for bad in [
            "score=-1",
            "score=abc",
            "score=+1e5",
            "score=-0.05",
            "badformat",
            "score=",
            "=0.5",
            "score=0.0.5",
            "score= 0.5",
        ] {
            let error =
                QuickInvocation::from_args(&s(&[&left, &right, "--key", "id", "--tol", bad]))
                    .expect_err(&format!("`{bad}` must be rejected"));
            assert_eq!(
                error.kind,
                QuickCliErrorKind::InvalidTolerance,
                "unexpected kind for `{bad}`: {error}"
            );
        }
    }

    #[test]
    fn multiple_tolerance_rules_are_rejected() {
        let temp = TempDir::new("multi-tol");
        let left = temp.write("left.csv", LEFT_CSV.as_bytes());
        let right = temp.write("right.csv", RIGHT_CSV.as_bytes());
        let error = QuickInvocation::from_args(&s(&[
            &left, &right, "--key", "id", "--tol", "a=1", "--tol", "b=2",
        ]))
        .expect_err("multi-column --tol must be rejected, not ignored");
        assert_eq!(error.kind, QuickCliErrorKind::MultipleTolerances);
    }

    #[test]
    fn empty_and_padded_paths_are_rejected() {
        let temp = TempDir::new("empty");
        let left = temp.write("left.txt", b"alpha\n");
        let error = QuickInvocation::from_args(&s(&[left.as_str(), ""]))
            .expect_err("empty path must be rejected");
        assert_eq!(error.kind, QuickCliErrorKind::EmptyPath);
        let padded = format!("{left} ");
        let error = QuickInvocation::from_args(&s(&[padded.as_str(), "right.txt"]))
            .expect_err("trailing whitespace must be rejected");
        assert_eq!(error.kind, QuickCliErrorKind::UnsupportedPath);
    }

    #[test]
    fn wrong_argument_count_is_rejected() {
        assert!(QuickInvocation::from_args(&s(&[])).is_err());
        assert!(QuickInvocation::from_args(&s(&["only-one"])).is_err());
        assert!(QuickInvocation::from_args(&s(&["a", "b", "c"])).is_err());
    }

    #[test]
    fn unknown_flag_is_rejected() {
        let error = QuickInvocation::from_args(&s(&["a", "b", "--nope"])).expect_err("unknown");
        assert_eq!(error.kind, QuickCliErrorKind::UnknownFlag);
    }

    #[test]
    fn print_request_emits_canonical_json() {
        let temp = TempDir::new("canonical");
        let left = temp.write("left.csv", LEFT_CSV.as_bytes());
        let right = temp.write("right.csv", RIGHT_CSV.as_bytes());
        let cmd =
            QuickInvocation::from_args(&s(&[&left, &right, "--key", "id", "--tol", "score=0.05"]))
                .expect("parse");
        assert!(!cmd.print_request);
        let request = to_sdk_request(&cmd);
        let json = request_to_json(&request).expect("serialize");
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["request"]["schema_version"], "diff-engine/1");
        assert_eq!(value["request"]["mode"], "semantic");
        assert_eq!(value["request"]["rules"]["csv"]["key"], "id");
        assert_eq!(value["request"]["rules"]["csv"]["column"], "score");
        assert_eq!(
            value["request"]["rules"]["csv"]["absolute_tolerance"],
            "0.05"
        );
        assert_eq!(value["format"], "csv");
        assert_eq!(value["input"]["kind"], "files");
        assert_eq!(value["input"]["left_path"], left);
        assert_eq!(value["input"]["right_path"], right);
        // Canonical: the same inputs export the identical document, with a
        // stable non-empty request id.
        let again = to_sdk_request(&cmd);
        assert_eq!(request_to_json(&again).unwrap(), json);
        assert_eq!(request.request.request_id, cmd.request_id);
        assert!(!request.request.request_id.is_empty());
    }

    #[test]
    fn translation_matches_manually_built_request() {
        let temp = TempDir::new("manual");
        let left = temp.write("left.csv", LEFT_CSV.as_bytes());
        let right = temp.write("right.csv", RIGHT_CSV.as_bytes());
        let cmd =
            QuickInvocation::from_args(&s(&[&left, &right, "--key", "id", "--tol", "score=0.05"]))
                .expect("parse");
        let translated = to_sdk_request(&cmd);
        let manual = SdkRequest {
            format: Some("csv".to_string()),
            request: diff_sdk::CompareRequest::new(
                cmd.request_id.clone(),
                format!("{left} <-> {right}"),
                CompareMode::Semantic,
                SourceInput::new(left.clone()),
                SourceInput::new(right.clone()),
            )
            .with_csv_rules(CsvRules::decimal_score("id", "score", "0.05"))
            .with_profile(ProfileRef::new("csv-score", "1")),
            input: CompareInput::Files {
                left_path: left,
                right_path: right,
            },
        };
        assert_eq!(translated, manual);
    }

    #[test]
    fn binary_pair_defaults_to_bytes_and_text_pair_defaults_to_semantic() {
        let temp = TempDir::new("defaults");
        let left_bin = temp.write("left.bin", b"\x00\x01");
        let right_bin = temp.write("right.bin", b"\x00\x02");
        let bin_cmd = QuickInvocation::from_args(&s(&[&left_bin, &right_bin])).expect("parse");
        assert_eq!(bin_cmd.format, QuickFormat::Bytes);
        assert_eq!(bin_cmd.mode, QuickMode::Exact);
        assert!(bin_cmd.key.is_none());
        assert!(bin_cmd.tolerance.is_none());
        let bin_req = to_sdk_request(&bin_cmd);
        assert!(bin_req.format.is_none());
        assert_eq!(bin_req.request.mode, CompareMode::Exact);
        assert!(bin_req.request.rules.csv.is_none());
        assert!(matches!(bin_req.input, CompareInput::Files { .. }));

        let left_txt = temp.write("left.txt", b"alpha\n");
        let right_txt = temp.write("right.txt", b"beta\n");
        let txt_cmd = QuickInvocation::from_args(&s(&[&left_txt, &right_txt])).expect("parse");
        assert_eq!(txt_cmd.format, QuickFormat::Text);
        assert_eq!(txt_cmd.mode, QuickMode::Semantic);
        let txt_req = to_sdk_request(&txt_cmd);
        assert!(txt_req.format.is_none());
        assert_eq!(txt_req.request.mode, CompareMode::Semantic);
    }

    #[test]
    fn csv_key_without_tolerance_pairs_rows_as_text() {
        let temp = TempDir::new("csv-plain");
        let left = temp.write("left.csv", LEFT_CSV.as_bytes());
        let right = temp.write("right.csv", RIGHT_CSV.as_bytes());
        let cmd = QuickInvocation::from_args(&s(&[&left, &right, "--key", "id"])).expect("parse");
        assert_eq!(cmd.mode, QuickMode::Semantic);
        let request = to_sdk_request(&cmd);
        assert_eq!(request.format.as_deref(), Some("csv"));
        let rules = request.request.rules.csv.expect("csv rules");
        assert_eq!(rules.key, "id");
        assert!(rules.absolute_tolerance.is_none());
        assert_eq!(request.request.profile.id, "csv-score");
    }

    #[test]
    fn directory_pair_infers_local_directory() {
        let temp = TempDir::new("dirs");
        let left = temp.sub("left");
        let right = temp.sub("right");
        let cmd = QuickInvocation::from_args(&s(&[&left, &right])).expect("parse");
        assert_eq!(cmd.format, QuickFormat::LocalDirectory);
        let request = to_sdk_request(&cmd);
        assert!(matches!(request.input, CompareInput::LocalDirectory { .. }));
        assert_eq!(request.format.as_deref(), Some("local_directory"));
    }

    #[test]
    fn mixed_file_directory_is_rejected() {
        let temp = TempDir::new("mixed");
        let file = temp.write("left.txt", b"alpha\n");
        let dir = temp.sub("right");
        let error =
            QuickInvocation::from_args(&s(&[&file, &dir])).expect_err("mix must be rejected");
        assert_eq!(error.kind, QuickCliErrorKind::ConflictingOption);
    }

    #[test]
    fn help_and_version_are_informational() {
        assert_eq!(classify_args(&s(&["--help"])), QuickCliOutcome::Help);
        assert_eq!(classify_args(&s(&["-h"])), QuickCliOutcome::Help);
        assert_eq!(classify_args(&s(&["--version"])), QuickCliOutcome::Version);
        assert_eq!(classify_args(&s(&["-V"])), QuickCliOutcome::Version);
        assert!(version_line().starts_with("diffspan "));
        assert!(HELP_TEXT.contains("diffspan"));
        // Combining them with comparison arguments is a usage error.
        assert!(matches!(
            classify_args(&s(&["--help", "a", "b"])),
            QuickCliOutcome::Error(_)
        ));
    }

    #[test]
    fn json_and_print_request_conflict() {
        let temp = TempDir::new("conflict");
        let left = temp.write("left.txt", b"alpha\n");
        let right = temp.write("right.txt", b"beta\n");
        let error = QuickInvocation::from_args(&s(&[&left, &right, "--json", "--print-request"]))
            .expect_err("--json + --print-request must conflict");
        assert_eq!(error.kind, QuickCliErrorKind::ConflictingOutput);
    }

    #[test]
    fn summary_separates_verdict_from_gaps() {
        let temp = TempDir::new("summary");
        let left = temp.write("left.csv", LEFT_CSV.as_bytes());
        let right = temp.write("right.csv", RIGHT_CSV.as_bytes());
        let cmd =
            QuickInvocation::from_args(&s(&[&left, &right, "--key", "id", "--tol", "score=0.05"]))
                .expect("parse");
        let response = diff_sdk::compare(&to_sdk_request(&cmd));
        let summary = format_human_summary(&response);
        assert!(summary.contains("== diffspan summary =="));
        assert!(summary.contains("verdict:"));
        assert!(summary.contains("coverage:"));
        // The 0.04 delta is inside the 0.05 tolerance: semantic equivalent.
        assert!(summary.contains("equivalent"), "summary: {summary}");
        // Machine purity: the JSON document carries no human summary text.
        let json = serde_json::to_string(&response).unwrap();
        assert!(!json.contains("== diffspan summary =="));
        assert_eq!(
            exit_code_for(&response),
            std::process::ExitCode::from(EXIT_OK)
        );
    }

    #[test]
    fn exit_codes_map_verdicts() {
        let temp = TempDir::new("exit");
        let left = temp.write("left.txt", b"alpha\n");
        let same = temp.write("same.txt", b"alpha\n");
        let other = temp.write("other.txt", b"beta\n");

        let cmd = QuickInvocation::from_args(&s(&[&left, &same])).expect("parse");
        let response = diff_sdk::compare(&to_sdk_request(&cmd));
        assert_eq!(
            exit_code_for(&response),
            std::process::ExitCode::from(EXIT_OK)
        );

        let cmd = QuickInvocation::from_args(&s(&[&left, &other])).expect("parse");
        let response = diff_sdk::compare(&to_sdk_request(&cmd));
        assert_eq!(
            exit_code_for(&response),
            std::process::ExitCode::from(EXIT_DIFFERENT)
        );
    }

    #[test]
    fn format_names_parse_to_all_sdk_formats() {
        let cases = [
            ("bytes", QuickFormat::Bytes),
            ("text", QuickFormat::Text),
            ("csv", QuickFormat::Csv),
            ("compound_csv", QuickFormat::CompoundCsv),
            ("document", QuickFormat::Document),
            ("xlsx", QuickFormat::Xlsx),
            ("json", QuickFormat::Json),
            ("jsonl", QuickFormat::Jsonl),
            ("xml", QuickFormat::Xml),
            ("html_table", QuickFormat::HtmlTable),
            ("syntax", QuickFormat::Syntax),
            ("image", QuickFormat::Image),
            ("sqlite", QuickFormat::Sqlite),
            ("archive", QuickFormat::Archive),
            ("parquet", QuickFormat::Parquet),
            ("records", QuickFormat::Records),
            ("media", QuickFormat::Media),
            ("local_directory", QuickFormat::LocalDirectory),
        ];
        for (name, expected) in cases {
            let parsed = QuickFormat::parse(name).unwrap_or_else(|error| panic!("{name}: {error}"));
            assert_eq!(parsed, expected);
            assert_eq!(parsed.as_str(), name);
        }
        let error = QuickFormat::parse("yaml").expect_err("unknown format must fail");
        assert_eq!(error.kind, QuickCliErrorKind::InvalidFormat);
        assert_eq!(error.exit_code, EXIT_USAGE);
    }

    #[test]
    fn rich_format_extensions_auto_infer_for_matching_pairs() {
        let cases: &[(&str, &str, QuickFormat, &str)] = &[
            ("left.docx", "right.pdf", QuickFormat::Document, "document"),
            ("a.pptx", "b.pptx", QuickFormat::Document, "document"),
            ("a.doc", "b.doc", QuickFormat::Document, "document"),
            ("left.xlsx", "right.ods", QuickFormat::Xlsx, "xlsx"),
            ("left.json", "right.json", QuickFormat::Json, "json"),
            ("left.jsonl", "right.ndjson", QuickFormat::Jsonl, "jsonl"),
            ("left.xml", "right.xml", QuickFormat::Xml, "xml"),
            (
                "left.html",
                "right.htm",
                QuickFormat::HtmlTable,
                "html_table",
            ),
            ("left.rs", "right.rs", QuickFormat::Syntax, "syntax"),
            (
                "left.syntax.rs",
                "right.syntax.rs",
                QuickFormat::Syntax,
                "syntax",
            ),
            (
                "left.media.json",
                "right.media.json",
                QuickFormat::Media,
                "media",
            ),
            ("left.png", "right.webp", QuickFormat::Image, "image"),
            ("left.jpg", "right.jpeg", QuickFormat::Image, "image"),
            ("left.sqlite", "right.db", QuickFormat::Sqlite, "sqlite"),
            ("left.zip", "right.zip", QuickFormat::Archive, "archive"),
            (
                "left.parquet",
                "right.parquet",
                QuickFormat::Parquet,
                "parquet",
            ),
            ("left.reg", "right.reg", QuickFormat::Records, "records"),
            (
                "LEFT.MEDIA.JSON",
                "RIGHT.MEDIA.JSON",
                QuickFormat::Media,
                "media",
            ),
            ("LEFT.PNG", "RIGHT.JPG", QuickFormat::Image, "image"),
        ];
        for &(left, right, expected, sdk_format) in cases {
            let cmd = QuickInvocation::from_args(&s(&[left, right]))
                .unwrap_or_else(|error| panic!("{left}/{right}: {error}"));
            assert_eq!(cmd.format, expected, "{left}/{right}");
            assert_eq!(cmd.mode, QuickMode::Semantic, "{left}/{right}");
            let request = to_sdk_request(&cmd);
            assert_eq!(
                request.format.as_deref(),
                Some(sdk_format),
                "{left}/{right}"
            );
            assert_eq!(
                request.request.mode,
                CompareMode::Semantic,
                "{left}/{right}"
            );
            assert!(request.request.rules.csv.is_none(), "{left}/{right}");
            assert!(matches!(request.input, CompareInput::Files { .. }));
        }
    }

    #[test]
    fn legacy_doc_auto_infers_document_format() {
        let cmd = QuickInvocation::from_args(&s(&["a.doc", "b.doc"]))
            .unwrap_or_else(|error| panic!("a.doc/b.doc: {error}"));
        assert_eq!(cmd.format, QuickFormat::Document);
        assert_eq!(cmd.mode, QuickMode::Semantic);
        let request = to_sdk_request(&cmd);
        assert_eq!(request.format.as_deref(), Some("document"));
    }

    #[test]
    fn rich_format_inference_requires_matching_family() {
        let cmd = QuickInvocation::from_args(&s(&["left.png", "right.zip"])).expect("parse");
        assert_eq!(cmd.format, QuickFormat::Bytes);
        assert_eq!(cmd.mode, QuickMode::Exact);
        assert!(to_sdk_request(&cmd).format.is_none());

        let cmd =
            QuickInvocation::from_args(&s(&["left.media.json", "right.json"])).expect("parse");
        assert_eq!(cmd.format, QuickFormat::Text);
        assert_eq!(cmd.mode, QuickMode::Semantic);
        assert!(to_sdk_request(&cmd).format.is_none());
    }

    #[test]
    fn plain_text_tsv_defaults_to_text_without_explicit_format() {
        let cmd = QuickInvocation::from_args(&s(&["left.tsv", "right.tsv"])).expect("parse");
        assert_eq!(cmd.format, QuickFormat::Text);
        assert_eq!(cmd.mode, QuickMode::Semantic);
        let request = to_sdk_request(&cmd);
        assert!(request.format.is_none());
        assert_eq!(request.request.mode, CompareMode::Semantic);
    }

    #[test]
    fn explicit_formats_translate_to_sdk_format_names() {
        let cases: &[(&str, QuickFormat, Option<&str>)] = &[
            ("bytes", QuickFormat::Bytes, None),
            ("text", QuickFormat::Text, None),
            (
                "compound_csv",
                QuickFormat::CompoundCsv,
                Some("compound_csv"),
            ),
            ("document", QuickFormat::Document, Some("document")),
            ("xlsx", QuickFormat::Xlsx, Some("xlsx")),
            ("json", QuickFormat::Json, Some("json")),
            ("jsonl", QuickFormat::Jsonl, Some("jsonl")),
            ("xml", QuickFormat::Xml, Some("xml")),
            ("html_table", QuickFormat::HtmlTable, Some("html_table")),
            ("syntax", QuickFormat::Syntax, Some("syntax")),
            ("image", QuickFormat::Image, Some("image")),
            ("sqlite", QuickFormat::Sqlite, Some("sqlite")),
            ("archive", QuickFormat::Archive, Some("archive")),
            ("parquet", QuickFormat::Parquet, Some("parquet")),
            ("records", QuickFormat::Records, Some("records")),
            ("media", QuickFormat::Media, Some("media")),
        ];
        for &(name, expected, sdk_format) in cases {
            let cmd = QuickInvocation::from_args(&s(&["left.bin", "right.bin", "--format", name]))
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert_eq!(cmd.format, expected, "{name}");
            let expected_mode = if expected == QuickFormat::Bytes {
                QuickMode::Exact
            } else {
                QuickMode::Semantic
            };
            assert_eq!(cmd.mode, expected_mode, "{name}");
            let request = to_sdk_request(&cmd);
            assert_eq!(request.format.as_deref(), sdk_format, "{name}");
            assert_eq!(request.request.mode, expected_mode.as_sdk_mode(), "{name}");
        }
    }

    #[test]
    fn explicit_compound_csv_accepts_csv_paths_without_key() {
        let cmd =
            QuickInvocation::from_args(&s(&["left.csv", "right.csv", "--format", "compound_csv"]))
                .expect("explicit compound_csv must be accepted for csv paths");
        assert_eq!(cmd.format, QuickFormat::CompoundCsv);
        assert_eq!(cmd.mode, QuickMode::Semantic);
        assert!(cmd.key.is_none());
        let request = to_sdk_request(&cmd);
        assert_eq!(request.format.as_deref(), Some("compound_csv"));
        assert_eq!(request.request.mode, CompareMode::Semantic);
        assert!(request.request.rules.csv.is_none());

        let error = QuickInvocation::from_args(&s(&[
            "left.csv",
            "right.csv",
            "--format",
            "compound_csv",
            "--key",
            "id",
        ]))
        .expect_err("--key still requires --format csv");
        assert_eq!(error.kind, QuickCliErrorKind::ConflictingOption);
    }

    #[test]
    fn html_report_option_is_parsed_and_combined_with_json() {
        let cmd =
            QuickInvocation::from_args(&s(&["left.txt", "right.txt", "--html-report", "out.html"]))
                .expect("--html-report must parse");
        assert_eq!(cmd.html_report.as_deref(), Some("out.html"));

        let cmd = QuickInvocation::from_args(&s(&[
            "left.txt",
            "right.txt",
            "--html-report",
            "out.html",
            "--json",
        ]))
        .expect("--html-report may be combined with --json");
        assert_eq!(cmd.html_report.as_deref(), Some("out.html"));
        assert!(cmd.json);
    }

    #[test]
    fn html_report_rejects_missing_empty_and_duplicate_values() {
        let error = QuickInvocation::from_args(&s(&["left.txt", "right.txt", "--html-report"]))
            .expect_err("missing --html-report value must be rejected");
        assert_eq!(error.kind, QuickCliErrorKind::MissingValue);

        let error =
            QuickInvocation::from_args(&s(&["left.txt", "right.txt", "--html-report", "   "]))
                .expect_err("whitespace-only --html-report value must be rejected");
        assert_eq!(error.kind, QuickCliErrorKind::MissingValue);

        let error = QuickInvocation::from_args(&s(&[
            "left.txt",
            "right.txt",
            "--html-report",
            "a.html",
            "--html-report",
            "b.html",
        ]))
        .expect_err("duplicate --html-report must be rejected");
        assert_eq!(error.kind, QuickCliErrorKind::DuplicateOption);
    }

    #[test]
    fn html_report_conflicts_with_print_request() {
        let error = QuickInvocation::from_args(&s(&[
            "left.txt",
            "right.txt",
            "--html-report",
            "out.html",
            "--print-request",
        ]))
        .expect_err("--html-report must not combine with --print-request");
        assert_eq!(error.kind, QuickCliErrorKind::ConflictingOutput);
    }

    fn unique_temp_path(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "diffspan_quick_test_{}_{}_{}",
            std::process::id(),
            tag,
            nanos
        ))
    }

    #[test]
    fn html_report_end_to_end_writes_self_contained_report() {
        let left = unique_temp_path("left.txt");
        let right = unique_temp_path("right.txt");
        let report = unique_temp_path("report.html");
        std::fs::write(&left, "alpha\nbeta\n").expect("write left");
        std::fs::write(&right, "alpha\ngamma\n").expect("write right");

        let cmd = QuickInvocation::from_args(&s(&[
            left.to_str().expect("left path utf8"),
            right.to_str().expect("right path utf8"),
            "--html-report",
            report.to_str().expect("report path utf8"),
        ]))
        .expect("invocation must parse");

        let exit = run_invocation(&cmd);
        assert_eq!(exit, std::process::ExitCode::from(EXIT_DIFFERENT));

        let html = std::fs::read_to_string(&report).expect("read report");
        assert!(html.to_ascii_lowercase().contains("<!doctype html>"));
        assert!(html.contains("default-src 'none'"));
        for forbidden in ["LeftOnly", "RightOnly", "Major", "Minor", "CompareError {"] {
            assert!(
                !html.contains(forbidden),
                "HTML report must not contain {forbidden:?}"
            );
        }

        let _ = std::fs::remove_file(&left);
        let _ = std::fs::remove_file(&right);
        let _ = std::fs::remove_file(&report);
    }

    #[test]
    fn html_report_failure_path_returns_different_exit_code() {
        let left = unique_temp_path("same_left.txt");
        let right = unique_temp_path("same_right.txt");
        let dir = unique_temp_path("report_dir");
        std::fs::write(&left, "same\n").expect("write left");
        std::fs::write(&right, "same\n").expect("write right");
        std::fs::create_dir_all(&dir).expect("create report dir");

        let cmd = QuickInvocation::from_args(&s(&[
            left.to_str().expect("left path utf8"),
            right.to_str().expect("right path utf8"),
            "--html-report",
            dir.to_str().expect("dir path utf8"),
        ]))
        .expect("invocation must parse");

        let exit = run_invocation(&cmd);
        assert_eq!(exit, std::process::ExitCode::from(EXIT_DIFFERENT));

        let _ = std::fs::remove_file(&left);
        let _ = std::fs::remove_file(&right);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn overwrite_html_requires_html_report_and_rejects_duplicate() {
        let error = QuickInvocation::from_args(&s(&["--overwrite-html"]))
            .expect_err("--overwrite-html without --html-report must fail");
        assert_eq!(error.kind, QuickCliErrorKind::ConflictingOption);

        let error = QuickInvocation::from_args(&s(&[
            "--html-report",
            "out.html",
            "--overwrite-html",
            "--overwrite-html",
        ]))
        .expect_err("duplicate --overwrite-html must fail");
        assert_eq!(error.kind, QuickCliErrorKind::DuplicateOption);

        let cmd = QuickInvocation::from_args(&s(&[
            "left.txt",
            "right.txt",
            "--html-report",
            "out.html",
            "--overwrite-html",
        ]))
        .expect("invocation must parse");
        assert!(cmd.overwrite_html);
    }

    #[test]
    fn html_report_refuses_overwrite_unless_flag_is_set() {
        let left = unique_temp_path("overwrite_left.txt");
        let right = unique_temp_path("overwrite_right.txt");
        let report = unique_temp_path("overwrite_report.html");
        std::fs::write(&left, "same\n").expect("write left");
        std::fs::write(&right, "same\n").expect("write right");
        let sentinel: &[u8] = b"existing-report-sentinel";
        std::fs::write(&report, sentinel).expect("write sentinel");

        let cmd = QuickInvocation::from_args(&s(&[
            left.to_str().expect("left path utf8"),
            right.to_str().expect("right path utf8"),
            "--html-report",
            report.to_str().expect("report path utf8"),
        ]))
        .expect("invocation must parse");
        let exit = run_invocation(&cmd);
        assert_eq!(exit, std::process::ExitCode::from(EXIT_DIFFERENT));
        assert_eq!(
            std::fs::read(&report).expect("read report").as_slice(),
            sentinel
        );

        let cmd = QuickInvocation::from_args(&s(&[
            left.to_str().expect("left path utf8"),
            right.to_str().expect("right path utf8"),
            "--html-report",
            report.to_str().expect("report path utf8"),
            "--overwrite-html",
        ]))
        .expect("invocation must parse");
        let exit = run_invocation(&cmd);
        assert_eq!(exit, std::process::ExitCode::from(EXIT_OK));
        let html = std::fs::read_to_string(&report).expect("read report");
        assert!(html.starts_with("<!doctype html>"));

        let _ = std::fs::remove_file(&left);
        let _ = std::fs::remove_file(&right);
        let _ = std::fs::remove_file(&report);
    }
}
