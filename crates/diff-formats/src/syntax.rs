//! Deterministic AST token/structure alignment and safe text fallback reporting.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
use syntect::parsing::{ParseState, Scope, ScopeStack, SyntaxReference, SyntaxSet};

/// The only comparison protocol version this engine accepts.
const SUPPORTED_PROTOCOL_VERSION: u32 = 1;

/// Why a structured syntax comparison could not be produced.
///
/// When a variant is present the report degrades gracefully: no panics, no
/// partial structural conclusions, and text-level comparison stays available.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SyntaxFallbackReason {
    /// A lexical or structural error was found (unbalanced delimiters,
    /// unterminated string, unterminated block or raw string).
    SyntaxError {
        /// 1-based line where the error was detected.
        line: usize,
        /// Human-readable description of the problem.
        detail: String,
    },
    /// The requested language has no deterministic tokenizer in this engine.
    UnsupportedLanguage(String),
    /// One of the inputs exceeded the configured per-side token budget.
    BudgetTimeout,
    /// The requested protocol version is not compatible with this engine.
    ProtocolIncompatible,
}

/// The kind of difference detected between two syntax inputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SyntaxChangeKind {
    /// Inputs differ only in whitespace or layout; token streams are identical.
    FormattingOnly,
    /// Only comment tokens changed; all code tokens are unchanged.
    CommentOnly,
    /// Identifier tokens were renamed between the inputs.
    IdentifierRenamed,
    /// Operators, values, strings or other expression tokens changed.
    ExpressionChanged,
    /// A balanced group or block (`{}`, `()`, `[]`) was added or removed.
    StructuralAddedOrRemoved,
}

/// A byte span within one of the compared inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyntaxSpan {
    /// First byte offset of the span (inclusive).
    pub start: usize,
    /// One past the last byte offset of the span (exclusive).
    pub end: usize,
    /// 1-based line on which the span starts.
    pub line: usize,
}

/// A single classified difference between the two inputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyntaxChange {
    /// Classification of this difference.
    pub kind: SyntaxChangeKind,
    /// Deterministic human-readable description.
    pub description: String,
    /// Span on the left input, if the change has left-side tokens.
    pub left_span: Option<SyntaxSpan>,
    /// Span on the right input, if the change has right-side tokens.
    pub right_span: Option<SyntaxSpan>,
}

/// Full result of a deterministic syntax comparison.
///
/// `is_executable_patch` is always `false`: this module explains syntax
/// differences and never emits an executable patch. Raw byte equality is
/// tracked independently of any syntax conclusion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyntaxComparisonReport {
    /// Whether the two inputs are byte-for-byte identical.
    pub raw_bytes_equal: bool,
    /// Whether the inputs are syntax-equivalent (only formatting or comment
    /// differences, and no fallback was used).
    pub syntax_equivalent: bool,
    /// Populated when the comparison degraded to safe text fallback.
    pub fallback_used: Option<SyntaxFallbackReason>,
    /// Always `false`; syntax explanations are never executable patches.
    pub is_executable_patch: bool,
    /// Whether text-level comparison remains available as a fallback.
    pub text_fallback_available: bool,
    /// Classified differences, in deterministic source order.
    pub changes: Vec<SyntaxChange>,
    /// Whether the original bytes changed (inverse of `raw_bytes_equal`).
    pub original_byte_changes: bool,
}

// ---------------------------------------------------------------------------
// Token model
// ---------------------------------------------------------------------------

/// Lexical category of a source token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenKind {
    /// Identifier or keyword.
    Ident,
    /// Numeric literal.
    Number,
    /// Regular string literal `"..."`.
    Str,
    /// Raw string literal `r"..."` / `r#"..."#` / `r##"..."##`.
    RawStr,
    /// Character literal such as `'a'` or `'\n'`.
    CharLit,
    /// Lifetime such as `'a`.
    Lifetime,
    /// Line comment `// ...`.
    LineComment,
    /// Block comment `/* ... */` with nesting support.
    BlockComment,
    /// Single-byte punctuation.
    Punct,
}

impl TokenKind {
    /// Whether this kind is a comment (line or block).
    fn is_comment(self) -> bool {
        matches!(self, TokenKind::LineComment | TokenKind::BlockComment)
    }
}

/// A single lexical token with its source position.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Token<'a> {
    /// Lexical category.
    kind: TokenKind,
    /// Exact source text of the token.
    text: &'a str,
    /// First byte offset (inclusive).
    start: usize,
    /// One past the last byte offset (exclusive).
    end: usize,
    /// 1-based line on which the token starts.
    line: usize,
}

impl Token<'_> {
    /// Build a source span from this token.
    fn span(&self) -> SyntaxSpan {
        SyntaxSpan {
            start: self.start,
            end: self.end,
            line: self.line,
        }
    }
}

/// Byte class helper for identifier continuation characters.
fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

/// Byte class helper for identifier start characters.
fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b >= 0x80
}

/// Return the index of the opening `"` when `b[h..]` starts the delimiter of
/// a raw string (`#*"`), or `None` when it does not.
fn raw_string_open(b: &[u8], mut h: usize) -> Option<usize> {
    while h < b.len() && b[h] == b'#' {
        h += 1;
    }
    (h < b.len() && b[h] == b'"').then_some(h)
}

// ---------------------------------------------------------------------------
// Tokenizer
// ---------------------------------------------------------------------------

/// Result of tokenization, with lexical errors carrying a line and detail.
type TokenizeResult<'a> = Result<Vec<Token<'a>>, (usize, String)>;

/// Deterministic lexer for Rust-like source.
///
/// Handles identifiers/keywords, numbers, `"..."` strings, byte/C strings
/// (`b"..."`, `c"..."`), raw strings `r"..."` / `r#"..."#` and their
/// `br`/`cr` variants, char literals (including byte chars and escapes),
/// lifetimes, `//` line comments, nested `/* ... */` block comments and
/// single-byte punctuation.
/// Comment-like sequences inside string or raw-string literals are consumed
/// as literal content and are never emitted as comment tokens (V35).
fn tokenize(src: &str) -> TokenizeResult<'_> {
    let b = src.as_bytes();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut out: Vec<Token<'_>> = Vec::new();

    while i < b.len() {
        let c = b[i];

        // Whitespace: skipped, never emitted (reformatting is invisible).
        if c == b' ' || c == b'\t' || c == b'\r' || c == b'\n' {
            if c == b'\n' {
                line += 1;
            }
            i += 1;
            continue;
        }

        // Line comment.
        if c == b'/' && i + 1 < b.len() && b[i + 1] == b'/' {
            let (start, start_line) = (i, line);
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            out.push(Token {
                kind: TokenKind::LineComment,
                text: &src[start..i],
                start,
                end: i,
                line: start_line,
            });
            continue;
        }

        // Block comment with nesting.
        if c == b'/' && i + 1 < b.len() && b[i + 1] == b'*' {
            let (start, start_line) = (i, line);
            i += 2;
            let mut depth = 1usize;
            let mut closed = false;
            while i < b.len() {
                if b[i] == b'/' && i + 1 < b.len() && b[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if b[i] == b'*' && i + 1 < b.len() && b[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        closed = true;
                        break;
                    }
                } else if b[i] == b'\n' {
                    line += 1;
                    i += 1;
                } else {
                    i += 1;
                }
            }
            if !closed {
                return Err((start_line, "unterminated block comment".to_string()));
            }
            out.push(Token {
                kind: TokenKind::BlockComment,
                text: &src[start..i],
                start,
                end: i,
                line: start_line,
            });
            continue;
        }

        // Regular string literal: comment-like text inside is literal content.
        if c == b'"' {
            scan_string_literal(src, b, &mut i, &mut line, &mut out, 0)?;
            continue;
        }

        // Raw string literal: comment-like text inside is literal content.
        if c == b'r' && raw_string_open(b, i + 1).is_some() {
            scan_raw_string_literal(src, b, &mut i, &mut line, &mut out, 1)?;
            continue;
        }

        // Byte/C string, raw byte/C string and byte char prefixes.
        if (c == b'b' || c == b'c') && i + 1 < b.len() {
            if b[i + 1] == b'r' && raw_string_open(b, i + 2).is_some() {
                scan_raw_string_literal(src, b, &mut i, &mut line, &mut out, 2)?;
                continue;
            }
            if b[i + 1] == b'"' {
                scan_string_literal(src, b, &mut i, &mut line, &mut out, 1)?;
                continue;
            }
            if c == b'b' && b[i + 1] == b'\'' {
                scan_char_or_lifetime(src, b, &mut i, &mut line, &mut out, 1)?;
                continue;
            }
        }

        // Character literal or lifetime.
        if c == b'\'' {
            scan_char_or_lifetime(src, b, &mut i, &mut line, &mut out, 0)?;
            continue;
        }

        // Numeric literal.
        if c.is_ascii_digit() {
            let (start, start_line) = (i, line);
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'.') {
                i += 1;
            }
            out.push(Token {
                kind: TokenKind::Number,
                text: &src[start..i],
                start,
                end: i,
                line: start_line,
            });
            continue;
        }

        // Identifier or keyword (including non-ASCII identifier bytes).
        if c.is_ascii_alphabetic() || c == b'_' || c >= 0x80 {
            let (start, start_line) = (i, line);
            while i < b.len() && is_ident_char(b[i]) {
                i += 1;
            }
            out.push(Token {
                kind: TokenKind::Ident,
                text: &src[start..i],
                start,
                end: i,
                line: start_line,
            });
            continue;
        }

        // Punctuation: single byte.
        let (start, start_line) = (i, line);
        i += 1;
        out.push(Token {
            kind: TokenKind::Punct,
            text: &src[start..i],
            start,
            end: i,
            line: start_line,
        });
    }

    Ok(out)
}

/// Consume a `"..."` literal (optionally prefixed by `b` or `c`); unterminated
/// literals are lexical errors.
fn scan_string_literal<'a>(
    src: &'a str,
    b: &[u8],
    i: &mut usize,
    line: &mut usize,
    out: &mut Vec<Token<'a>>,
    prefix_len: usize,
) -> Result<(), (usize, String)> {
    let (start, start_line) = (*i, *line);
    *i += prefix_len + 1;
    let mut closed = false;
    while *i < b.len() {
        match b[*i] {
            b'\\' => {
                *i += 1;
                if *i < b.len() {
                    if b[*i] == b'\n' {
                        *line += 1;
                    }
                    let ch = src[*i..]
                        .chars()
                        .next()
                        .ok_or_else(|| (start_line, "unterminated string literal".to_string()))?;
                    *i += ch.len_utf8();
                }
            }
            b'"' => {
                *i += 1;
                closed = true;
                break;
            }
            b'\n' => {
                *line += 1;
                *i += 1;
            }
            _ => *i += 1,
        }
    }
    if !closed {
        return Err((start_line, "unterminated string literal".to_string()));
    }
    out.push(Token {
        kind: TokenKind::Str,
        text: &src[start..*i],
        start,
        end: *i,
        line: start_line,
    });
    Ok(())
}

/// Consume a raw string literal, honouring the `r#"..."#` hash-count rule and
/// optional `b`/`c` prefix (`br#"..."#`, `cr#"..."#`).
fn scan_raw_string_literal<'a>(
    src: &'a str,
    b: &[u8],
    i: &mut usize,
    line: &mut usize,
    out: &mut Vec<Token<'a>>,
    prefix_len: usize,
) -> Result<(), (usize, String)> {
    let (start, start_line) = (*i, *line);
    let mut h = *i + prefix_len;
    let mut hashes = 0usize;
    while h < b.len() && b[h] == b'#' {
        hashes += 1;
        h += 1;
    }
    // Caller guarantees b[h] == b'"'.
    let mut j = h + 1;
    let mut closed = false;
    while j < b.len() {
        if b[j] == b'"' {
            let mut k = j + 1;
            let mut m = 0usize;
            while m < hashes && k < b.len() && b[k] == b'#' {
                k += 1;
                m += 1;
            }
            if m == hashes {
                *i = k;
                closed = true;
                break;
            }
        }
        if b[j] == b'\n' {
            *line += 1;
        }
        j += 1;
    }
    if !closed {
        return Err((start_line, "unterminated raw string literal".to_string()));
    }
    out.push(Token {
        kind: TokenKind::RawStr,
        text: &src[start..*i],
        start,
        end: *i,
        line: start_line,
    });
    Ok(())
}

/// Consume a char literal (`'\n'`, `'\x41'`, `'\u{4e2d}'`, `'{'`, `'中'`, or
/// a `b'...'` byte char) or a `'a` lifetime.
fn scan_char_or_lifetime<'a>(
    src: &'a str,
    b: &[u8],
    i: &mut usize,
    line: &mut usize,
    out: &mut Vec<Token<'a>>,
    prefix_len: usize,
) -> Result<(), (usize, String)> {
    let (start, start_line) = (*i, *line);
    let quote = *i + prefix_len;
    let after = quote + 1;
    if after >= b.len() {
        return Err((start_line, "unterminated char literal".to_string()));
    }

    if b[after] == b'\\' {
        let mut j = after + 1;
        if j >= b.len() {
            return Err((start_line, "unterminated char literal".to_string()));
        }
        match b[j] {
            b'x' => {
                let hs = j + 1;
                if hs + 1 >= b.len() || !b[hs].is_ascii_hexdigit() || !b[hs + 1].is_ascii_hexdigit()
                {
                    return Err((start_line, "invalid char literal escape".to_string()));
                }
                j = hs + 2;
            }
            b'u' if j + 1 < b.len() && b[j + 1] == b'{' => {
                let mut k = j + 2;
                let mut digits = 0usize;
                while k < b.len() && b[k] != b'}' {
                    if !(b[k].is_ascii_hexdigit() || b[k] == b'_') {
                        return Err((
                            start_line,
                            "invalid unicode escape in char literal".to_string(),
                        ));
                    }
                    if b[k] != b'_' {
                        digits += 1;
                    }
                    k += 1;
                }
                if k >= b.len() || digits == 0 {
                    return Err((start_line, "unterminated char literal".to_string()));
                }
                j = k + 1;
            }
            b'\n' | b'\r' => {
                return Err((start_line, "unterminated char literal".to_string()));
            }
            _ => {
                let ch = src[j..]
                    .chars()
                    .next()
                    .ok_or_else(|| (start_line, "unterminated char literal".to_string()))?;
                j += ch.len_utf8();
            }
        }
        if j < b.len() && b[j] == b'\'' {
            let end = j + 1;
            out.push(Token {
                kind: TokenKind::CharLit,
                text: &src[start..end],
                start,
                end,
                line: start_line,
            });
            *i = end;
            return Ok(());
        }
        return Err((start_line, "unterminated char literal".to_string()));
    }

    let ch = src[after..]
        .chars()
        .next()
        .ok_or_else(|| (start_line, "unterminated char literal".to_string()))?;
    let after_ch = after + ch.len_utf8();
    if ch != '\''
        && ch != '\\'
        && ch != '\n'
        && ch != '\r'
        && after_ch < b.len()
        && b[after_ch] == b'\''
    {
        let end = after_ch + 1;
        out.push(Token {
            kind: TokenKind::CharLit,
            text: &src[start..end],
            start,
            end,
            line: start_line,
        });
        *i = end;
        return Ok(());
    }

    if prefix_len == 0 && is_ident_start(b[after]) {
        let mut j = after + 1;
        while j < b.len() && is_ident_char(b[j]) {
            j += 1;
        }
        out.push(Token {
            kind: TokenKind::Lifetime,
            text: &src[start..j],
            start,
            end: j,
            line: start_line,
        });
        *i = j;
        return Ok(());
    }
    Err((start_line, "unterminated char literal".to_string()))
}

/// Verify delimiter balance for one side; returns the first structural error.
fn check_balance(tokens: &[Token<'_>]) -> Result<(), (usize, String)> {
    let mut stack: Vec<(&str, usize)> = Vec::new();
    for t in tokens {
        if t.kind != TokenKind::Punct {
            continue;
        }
        match t.text {
            "{" | "(" | "[" => stack.push((t.text, t.line)),
            "}" | ")" | "]" => match stack.pop() {
                None => {
                    return Err((t.line, format!("unexpected closing '{}'", t.text)));
                }
                Some((open, _)) => {
                    let ok = (open == "{" && t.text == "}")
                        || (open == "(" && t.text == ")")
                        || (open == "[" && t.text == "]");
                    if !ok {
                        return Err((t.line, format!("mismatched closing delimiter '{}'", t.text)));
                    }
                }
            },
            _ => {}
        }
    }
    if let Some((open, open_line)) = stack.first() {
        return Err((*open_line, format!("unclosed delimiter '{}'", open)));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Multi-language tokenizer (syntect, pure-Rust parsing)
// ---------------------------------------------------------------------------

/// Lazily-initialized default Sublime syntax set (newline-preserving).
static SYNTAX_SET: OnceLock<SyntaxSet> = OnceLock::new();

/// Cached scope prefixes used to classify syntect scopes without rebuilding
/// selectors on every segment.
struct ScopeSelectors {
    /// Line-comment prefix (`comment.line`).
    comment_line: Scope,
    /// Generic comment prefix (`comment`).
    comment: Scope,
    /// String literal prefix (`string`).
    string: Scope,
    /// Numeric literal prefix (`constant.numeric`).
    number: Scope,
    /// Keyword prefix (`keyword`).
    keyword: Scope,
    /// Storage keyword prefix (`storage`).
    storage: Scope,
    /// Entity prefix (`entity`).
    entity: Scope,
    /// Variable prefix (`variable`).
    variable: Scope,
    /// Support prefix (`support`).
    support: Scope,
}

/// Cached selector set initialized on first use.
static SCOPE_SELECTORS: OnceLock<ScopeSelectors> = OnceLock::new();

/// Return the shared default syntax set, initializing it on first use.
fn syntax_set() -> &'static SyntaxSet {
    SYNTAX_SET.get_or_init(SyntaxSet::load_defaults_newlines)
}

/// Return the cached scope-prefix selectors.
fn scope_selectors() -> &'static ScopeSelectors {
    SCOPE_SELECTORS.get_or_init(|| ScopeSelectors {
        comment_line: Scope::new("comment.line").expect("valid static scope literal"),
        comment: Scope::new("comment").expect("valid static scope literal"),
        string: Scope::new("string").expect("valid static scope literal"),
        number: Scope::new("constant.numeric").expect("valid static scope literal"),
        keyword: Scope::new("keyword").expect("valid static scope literal"),
        storage: Scope::new("storage").expect("valid static scope literal"),
        entity: Scope::new("entity").expect("valid static scope literal"),
        variable: Scope::new("variable").expect("valid static scope literal"),
        support: Scope::new("support").expect("valid static scope literal"),
    })
}

/// Look up a default syntax by file extension with a `'static` lifetime.
fn find_syntax_ext(ps: &'static SyntaxSet, ext: &str) -> Option<&'static SyntaxReference> {
    ps.find_syntax_by_extension(ext)
}

/// Resolve a supported non-Rust language name to a syntax definition and
/// whether balanced delimiter checking is appropriate for it.
///
/// `cobol` and unknown names intentionally return `None` so callers degrade to
/// `SyntaxFallbackReason::UnsupportedLanguage`. TypeScript falls back to the
/// JavaScript grammar when the default syntax dump has no `ts` extension.
fn resolve_language_syntax(language: &str) -> Option<(&'static SyntaxReference, bool)> {
    let normalized = language.trim().to_ascii_lowercase();
    let ps = syntax_set();
    match normalized.as_str() {
        "py" | "python" => find_syntax_ext(ps, "py").map(|s| (s, true)),
        "js" | "javascript" | "mjs" | "cjs" | "jsx" => find_syntax_ext(ps, "js").map(|s| (s, true)),
        "ts" | "typescript" | "tsx" => find_syntax_ext(ps, "ts")
            .or_else(|| find_syntax_ext(ps, "js"))
            .map(|s| (s, true)),
        "go" | "golang" => find_syntax_ext(ps, "go").map(|s| (s, true)),
        "c" | "h" => find_syntax_ext(ps, "c").map(|s| (s, true)),
        "cpp" | "c++" | "cc" | "cxx" | "hpp" => find_syntax_ext(ps, "cpp").map(|s| (s, true)),
        "java" => find_syntax_ext(ps, "java").map(|s| (s, true)),
        "cs" | "csharp" | "c#" => find_syntax_ext(ps, "cs").map(|s| (s, true)),
        "sql" => find_syntax_ext(ps, "sql").map(|s| (s, true)),
        "json" => find_syntax_ext(ps, "json").map(|s| (s, true)),
        "yaml" | "yml" => find_syntax_ext(ps, "yaml").map(|s| (s, false)),
        "sh" | "bash" | "shell" | "zsh" => find_syntax_ext(ps, "sh").map(|s| (s, false)),
        "rb" | "ruby" => find_syntax_ext(ps, "rb").map(|s| (s, false)),
        "php" => find_syntax_ext(ps, "php").map(|s| (s, true)),
        "html" | "htm" => find_syntax_ext(ps, "html").map(|s| (s, false)),
        "xml" => find_syntax_ext(ps, "xml").map(|s| (s, false)),
        "css" | "scss" => find_syntax_ext(ps, "css").map(|s| (s, true)),
        "md" | "markdown" => find_syntax_ext(ps, "md").map(|s| (s, false)),
        "lua" => find_syntax_ext(ps, "lua").map(|s| (s, true)),
        "perl" | "pl" => find_syntax_ext(ps, "pl").map(|s| (s, false)),
        "haskell" | "hs" => find_syntax_ext(ps, "hs").map(|s| (s, true)),
        "scala" => find_syntax_ext(ps, "scala").map(|s| (s, true)),
        "erlang" | "erl" => find_syntax_ext(ps, "erl").map(|s| (s, true)),
        "r" => find_syntax_ext(ps, "r").map(|s| (s, true)),
        _ => None,
    }
}

/// Coarse classification of the active syntect scope stack for one segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SyntectClass {
    /// Line comment scope.
    LineComment,
    /// Block comment scope.
    BlockComment,
    /// String literal scope.
    Str,
    /// Numeric literal scope.
    Number,
    /// Keyword-like scope (`keyword`, `storage`, `entity`, `variable`, `support`).
    KeywordLike,
    /// Everything else.
    Plain,
}

/// Whether any scope on the stack matches the cached prefix selector.
fn stack_matches(stack: &ScopeStack, scope: &Scope) -> bool {
    stack.as_slice().iter().any(|s| scope.is_prefix_of(*s))
}

/// Classify the current scope stack into a coarse token category.
fn classify_syntect_scope(stack: &ScopeStack, selectors: &ScopeSelectors) -> SyntectClass {
    if stack_matches(stack, &selectors.comment_line) {
        SyntectClass::LineComment
    } else if stack_matches(stack, &selectors.comment) {
        SyntectClass::BlockComment
    } else if stack_matches(stack, &selectors.string) {
        SyntectClass::Str
    } else if stack_matches(stack, &selectors.number) {
        SyntectClass::Number
    } else if stack_matches(stack, &selectors.keyword)
        || stack_matches(stack, &selectors.storage)
        || stack_matches(stack, &selectors.entity)
        || stack_matches(stack, &selectors.variable)
        || stack_matches(stack, &selectors.support)
    {
        SyntectClass::KeywordLike
    } else {
        SyntectClass::Plain
    }
}

/// Whether `src[start..end]` contains only ASCII whitespace.
fn is_ws_gap(src: &str, start: usize, end: usize) -> bool {
    start <= end
        && src
            .as_bytes()
            .get(start..end)
            .map(|gap| gap.iter().all(|b| b.is_ascii_whitespace()))
            .unwrap_or(false)
}

/// Trim ASCII whitespace from both ends of an absolute byte range.
fn trim_ascii_ws_range(src: &str, start: usize, end: usize) -> (usize, usize) {
    let bytes = src.as_bytes();
    let mut s = start.min(end).min(bytes.len());
    let mut e = end.min(bytes.len());
    while s < e && bytes[s].is_ascii_whitespace() {
        s += 1;
    }
    while e > s && bytes[e - 1].is_ascii_whitespace() {
        e -= 1;
    }
    (s, e)
}

/// Push a token, coalescing adjacent fragments of the same literal/comment
/// when the scope chain has stayed continuous across the boundary.
fn push_token<'a>(
    src: &'a str,
    tokens: &mut Vec<Token<'a>>,
    kind: TokenKind,
    range: std::ops::Range<usize>,
    line: usize,
    allow_merge: bool,
    max_tokens: usize,
) -> Result<(), SyntaxFallbackReason> {
    let (start, end) = (range.start, range.end);
    if start >= end {
        return Ok(());
    }
    let mut merged = false;
    if allow_merge {
        if let Some(last) = tokens.last_mut() {
            if last.kind == kind && last.line == line {
                let joinable = match kind {
                    TokenKind::LineComment | TokenKind::BlockComment => {
                        last.end <= start && is_ws_gap(src, last.end, start)
                    }
                    _ => last.end == start,
                };
                if joinable {
                    last.end = end;
                    last.text = &src[last.start..end];
                    merged = true;
                }
            }
        }
    }
    if !merged {
        tokens.push(Token {
            kind,
            text: &src[start..end],
            start,
            end,
            line,
        });
    }
    if tokens.len() > max_tokens {
        return Err(SyntaxFallbackReason::BudgetTimeout);
    }
    Ok(())
}

/// Split an unclassified (or keyword-like) segment into identifier, numeric
/// and single-byte punctuation tokens so `a+b` never collapses into one token.
fn split_plain_segment<'a>(
    src: &'a str,
    tokens: &mut Vec<Token<'a>>,
    abs_start: usize,
    abs_end: usize,
    line: usize,
    max_tokens: usize,
) -> Result<(), SyntaxFallbackReason> {
    let bytes = src.as_bytes();
    let mut i = abs_start.min(abs_end).min(bytes.len());
    let end = abs_end.min(bytes.len());
    while i < end {
        let c = bytes[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if is_ident_start(c) {
            let start = i;
            i += 1;
            while i < end && is_ident_char(bytes[i]) {
                i += 1;
            }
            push_token(
                src,
                tokens,
                TokenKind::Ident,
                start..i,
                line,
                false,
                max_tokens,
            )?;
            continue;
        }
        if c.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < end
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
            {
                i += 1;
            }
            push_token(
                src,
                tokens,
                TokenKind::Number,
                start..i,
                line,
                false,
                max_tokens,
            )?;
            continue;
        }
        let start = i;
        i += 1;
        push_token(
            src,
            tokens,
            TokenKind::Punct,
            start..i,
            line,
            false,
            max_tokens,
        )?;
    }
    Ok(())
}

/// Emit the tokens for one classified segment of source.
fn emit_syntect_segment<'a>(
    src: &'a str,
    tokens: &mut Vec<Token<'a>>,
    class: SyntectClass,
    range: std::ops::Range<usize>,
    line: usize,
    allow_merge: bool,
    max_tokens: usize,
) -> Result<(), SyntaxFallbackReason> {
    match class {
        SyntectClass::LineComment => {
            let (s, e) = trim_ascii_ws_range(src, range.start, range.end);
            push_token(
                src,
                tokens,
                TokenKind::LineComment,
                s..e,
                line,
                allow_merge,
                max_tokens,
            )
        }
        SyntectClass::BlockComment => {
            let (s, e) = trim_ascii_ws_range(src, range.start, range.end);
            push_token(
                src,
                tokens,
                TokenKind::BlockComment,
                s..e,
                line,
                allow_merge,
                max_tokens,
            )
        }
        SyntectClass::Str => push_token(
            src,
            tokens,
            TokenKind::Str,
            range,
            line,
            allow_merge,
            max_tokens,
        ),
        SyntectClass::Number => {
            let (s, e) = trim_ascii_ws_range(src, range.start, range.end);
            push_token(
                src,
                tokens,
                TokenKind::Number,
                s..e,
                line,
                false,
                max_tokens,
            )
        }
        SyntectClass::KeywordLike | SyntectClass::Plain => {
            split_plain_segment(src, tokens, range.start, range.end, line, max_tokens)
        }
    }
}

/// Tokenize one input with a syntect syntax definition.
///
/// Lines are sliced directly from `src` with their trailing `\n` preserved so
/// `SyntaxSet::load_defaults_newlines()` and `parse_line` see the exact line
/// layout without requiring syntect's `util` module.
fn tokenize_with_syntect<'a>(
    src: &'a str,
    syntax: &SyntaxReference,
    ps: &SyntaxSet,
    max_tokens: usize,
) -> Result<Vec<Token<'a>>, SyntaxFallbackReason> {
    let selectors = scope_selectors();
    let mut state = ParseState::new(syntax);
    let mut stack = ScopeStack::new();
    let mut tokens: Vec<Token<'a>> = Vec::new();
    let mut pos = 0usize;
    let mut line_no = 1usize;
    let mut chain: Option<SyntectClass> = None;

    while pos < src.len() {
        let remainder = &src[pos..];
        let (line_str, next_pos) = match remainder.find('\n') {
            Some(idx) => (&remainder[..=idx], pos + idx + 1),
            None => (remainder, src.len()),
        };
        let byte_base = pos;
        let ops =
            state
                .parse_line(line_str, ps)
                .map_err(|_| SyntaxFallbackReason::SyntaxError {
                    line: line_no,
                    detail: "syntect parse error".to_string(),
                })?;

        let mut prev = 0usize;
        for (offset, op) in ops {
            let end = offset.min(line_str.len());
            if end > prev {
                let class = classify_syntect_scope(&stack, selectors);
                let allow_merge = chain == Some(class);
                emit_syntect_segment(
                    src,
                    &mut tokens,
                    class,
                    (byte_base + prev)..(byte_base + end),
                    line_no,
                    allow_merge,
                    max_tokens,
                )?;
                chain = Some(class);
                prev = end;
            }
            let _ = stack.apply(&op);
            let after = classify_syntect_scope(&stack, selectors);
            if chain != Some(after) {
                chain = None;
            }
        }
        if line_str.len() > prev {
            let class = classify_syntect_scope(&stack, selectors);
            let allow_merge = chain == Some(class);
            emit_syntect_segment(
                src,
                &mut tokens,
                class,
                (byte_base + prev)..(byte_base + line_str.len()),
                line_no,
                allow_merge,
                max_tokens,
            )?;
            chain = Some(class);
        }
        pos = next_pos;
        line_no += 1;
    }
    Ok(tokens)
}

// ---------------------------------------------------------------------------
// Alignment (LCS edit script)
// ---------------------------------------------------------------------------

/// One operation of the alignment edit script.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    /// Tokens at these indices are equal.
    Equal(usize, usize),
    /// Left token exists only on the left side.
    Delete(usize),
    /// Right token exists only on the right side.
    Insert(usize),
}

/// Distinct one-character prefix encoding a [`TokenKind`] in an intern key.
fn token_key_prefix(kind: TokenKind) -> char {
    match kind {
        TokenKind::Ident => '\u{0}',
        TokenKind::Number => '\u{1}',
        TokenKind::Str => '\u{2}',
        TokenKind::RawStr => '\u{3}',
        TokenKind::CharLit => '\u{4}',
        TokenKind::Lifetime => '\u{5}',
        TokenKind::LineComment => '\u{6}',
        TokenKind::BlockComment => '\u{7}',
        TokenKind::Punct => '\u{8}',
    }
}

/// Build an owned interning key that preserves `(kind, text)` token equality
/// for `imara_diff::intern::InternedInput<&str>`.
fn token_key(token: &Token<'_>) -> String {
    let prefix = token_key_prefix(token.kind);
    let mut key = String::with_capacity(token.text.len() + prefix.len_utf8());
    key.push(prefix);
    key.push_str(token.text);
    key
}

/// Compute an edit script between two token streams with `imara_diff`'s
/// linear-space Histogram alignment.
///
/// Tokens are keyed by `(kind, text)` so alignment ignores positions and
/// whitespace while keeping reformatting invisible.
/// Memory stays linear in the token budget and runtime is linear in the token
/// count plus the number of changed tokens, replacing the quadratic LCS table.
fn align(left: &[Token<'_>], right: &[Token<'_>]) -> Vec<Op> {
    let left_keys: Vec<String> = left.iter().map(token_key).collect();
    let right_keys: Vec<String> = right.iter().map(token_key).collect();
    let mut input: imara_diff::intern::InternedInput<&str> =
        imara_diff::intern::InternedInput::default();
    input.update_before(left_keys.iter().map(String::as_str));
    input.update_after(right_keys.iter().map(String::as_str));

    let mut ops = Vec::with_capacity(left.len() + right.len());
    let mut left_cursor = 0u32;
    let mut right_cursor = 0u32;
    imara_diff::diff(
        imara_diff::Algorithm::Histogram,
        &input,
        |before: std::ops::Range<u32>, after: std::ops::Range<u32>| {
            // Emit the unchanged gap preceding this change hunk as paired
            // equal operations, then deletes followed by inserts for the hunk.
            let left_gap = before.start.saturating_sub(left_cursor) as usize;
            let right_gap = after.start.saturating_sub(right_cursor) as usize;
            let gap = left_gap.min(right_gap);
            let left_start = left_cursor as usize + gap;
            let right_start = right_cursor as usize + gap;
            let before_start = before.start as usize;
            let before_end = before.end as usize;
            let after_start = after.start as usize;
            let after_end = after.end as usize;
            for offset in 0..gap {
                ops.push(Op::Equal(
                    left_cursor as usize + offset,
                    right_cursor as usize + offset,
                ));
            }
            for left_index in left_start..before_start {
                ops.push(Op::Delete(left_index));
            }
            for right_index in right_start..after_start {
                ops.push(Op::Insert(right_index));
            }
            for left_index in before_start..before_end {
                ops.push(Op::Delete(left_index));
            }
            for right_index in after_start..after_end {
                ops.push(Op::Insert(right_index));
            }
            left_cursor = before.end;
            right_cursor = after.end;
        },
    );

    // Trailing unchanged tail after the final change hunk, followed by any
    // degenerate leftovers.
    while (left_cursor as usize) < left.len() && (right_cursor as usize) < right.len() {
        ops.push(Op::Equal(left_cursor as usize, right_cursor as usize));
        left_cursor += 1;
        right_cursor += 1;
    }
    while (left_cursor as usize) < left.len() {
        ops.push(Op::Delete(left_cursor as usize));
        left_cursor += 1;
    }
    while (right_cursor as usize) < right.len() {
        ops.push(Op::Insert(right_cursor as usize));
        right_cursor += 1;
    }
    ops
}

/// Classify one maximal run of delete/insert operations.
///
/// Precedence is conservative and deterministic: delimiter add/remove is
/// structural, an all-comment run is comment-only, a pure identifier
/// substitution is a rename, everything else is an expression change.
fn classify_run(del: &[&Token<'_>], ins: &[&Token<'_>]) -> SyntaxChangeKind {
    let is_delim = |t: &&Token<'_>| {
        t.kind == TokenKind::Punct && matches!(t.text, "{" | "}" | "(" | ")" | "[" | "]")
    };
    if del.iter().any(&is_delim) || ins.iter().any(&is_delim) {
        return SyntaxChangeKind::StructuralAddedOrRemoved;
    }
    if del.iter().chain(ins.iter()).all(|t| t.kind.is_comment()) {
        return SyntaxChangeKind::CommentOnly;
    }
    if del.len() == ins.len()
        && del.iter().all(|t| t.kind == TokenKind::Ident)
        && ins.iter().all(|t| t.kind == TokenKind::Ident)
    {
        return SyntaxChangeKind::IdentifierRenamed;
    }
    SyntaxChangeKind::ExpressionChanged
}

/// Build a deterministic description for one classified change.
fn describe(kind: &SyntaxChangeKind, del: &[&Token<'_>], ins: &[&Token<'_>]) -> String {
    match kind {
        SyntaxChangeKind::FormattingOnly => {
            "inputs differ only in whitespace or layout".to_string()
        }
        SyntaxChangeKind::CommentOnly => {
            if del.is_empty() {
                format!("comment added: `{}`", ins[0].text)
            } else if ins.is_empty() {
                format!("comment removed: `{}`", del[0].text)
            } else {
                format!("comment changed: `{}` -> `{}`", del[0].text, ins[0].text)
            }
        }
        SyntaxChangeKind::IdentifierRenamed => {
            let from = del.iter().map(|t| t.text).collect::<Vec<_>>().join(", ");
            let to = ins.iter().map(|t| t.text).collect::<Vec<_>>().join(", ");
            format!("identifier renamed: `{}` -> `{}`", from, to)
        }
        SyntaxChangeKind::ExpressionChanged => {
            let from = del.iter().map(|t| t.text).collect::<Vec<_>>().join(" ");
            let to = ins.iter().map(|t| t.text).collect::<Vec<_>>().join(" ");
            if del.is_empty() {
                format!("expression added: `{}`", to)
            } else if ins.is_empty() {
                format!("expression removed: `{}`", from)
            } else {
                format!("expression changed: `{}` -> `{}`", from, to)
            }
        }
        SyntaxChangeKind::StructuralAddedOrRemoved => {
            let added = !ins.is_empty();
            format!(
                "balanced group {} here",
                if added { "added" } else { "removed" }
            )
        }
    }
}

/// Turn the alignment edit script into ordered change records.
fn changes_from_ops(ops: &[Op], left: &[Token<'_>], right: &[Token<'_>]) -> Vec<SyntaxChange> {
    let mut changes = Vec::new();
    let mut del: Vec<&Token<'_>> = Vec::new();
    let mut ins: Vec<&Token<'_>> = Vec::new();

    for op in ops {
        match *op {
            Op::Equal(_, _) => {
                if !del.is_empty() || !ins.is_empty() {
                    changes.push(build_change(&mut del, &mut ins, left, right));
                }
            }
            Op::Delete(a) => del.push(&left[a]),
            Op::Insert(b) => ins.push(&right[b]),
        }
    }
    if !del.is_empty() || !ins.is_empty() {
        changes.push(build_change(&mut del, &mut ins, left, right));
    }
    changes
}

/// Build one change record from a completed delete/insert run.
fn build_change(
    del: &mut Vec<&Token<'_>>,
    ins: &mut Vec<&Token<'_>>,
    _left: &[Token<'_>],
    _right: &[Token<'_>],
) -> SyntaxChange {
    let kind = classify_run(del, ins);
    let description = describe(&kind, del, ins);
    let left_span = del.first().map(|t| t.span());
    let right_span = ins.first().map(|t| t.span());
    del.clear();
    ins.clear();
    SyntaxChange {
        kind,
        description,
        left_span,
        right_span,
    }
}

/// Severity ordering used to compute overall syntax equivalence.
fn kind_blocks_equivalence(kind: &SyntaxChangeKind) -> bool {
    matches!(
        kind,
        SyntaxChangeKind::IdentifierRenamed
            | SyntaxChangeKind::ExpressionChanged
            | SyntaxChangeKind::StructuralAddedOrRemoved
    )
}

/// Whether the language uses the hand-written Rust lexical path.
fn is_rust_language(language: &str) -> bool {
    matches!(language.trim().to_ascii_lowercase().as_str(), "rust" | "rs")
}

/// Whether the language name is supported by this engine's tokenizer.
fn is_supported_language(language: &str) -> bool {
    is_rust_language(language) || resolve_language_syntax(language).is_some()
}

// ---------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------

/// Compare two sources in a supported language with deterministic
/// token/structure alignment.
///
/// Rust (`rust`/`rs`) uses the hand-written native lexer; other supported
/// language names are tokenized through syntect's pure-Rust parsing engine.
///
/// Guarantees:
/// - `is_executable_patch` is always `false` (explanations, never patches).
/// - Raw byte equality is reported independently of syntax conclusions.
/// - Every failure mode (unbalanced delimiters, unterminated literals,
///   unsupported language, exceeded token budget, protocol mismatch) falls
///   back gracefully with `fallback_used` set and no panic.
pub fn compare_syntax(
    language: &str,
    left_src: &str,
    right_src: &str,
    max_tokens: usize,
    protocol_version: u32,
) -> SyntaxComparisonReport {
    let raw_bytes_equal = left_src == right_src;
    let original_byte_changes = !raw_bytes_equal;

    // Protocol gate: incompatible versions fall back before any work.
    if protocol_version != SUPPORTED_PROTOCOL_VERSION {
        return fallback_report(
            raw_bytes_equal,
            original_byte_changes,
            SyntaxFallbackReason::ProtocolIncompatible,
        );
    }

    // Language gate.
    if !is_supported_language(language) {
        return fallback_report(
            raw_bytes_equal,
            original_byte_changes,
            SyntaxFallbackReason::UnsupportedLanguage(language.to_string()),
        );
    }

    // Tokenize both sides with lexical error propagation. Rust keeps the
    // hand-written native lexical/structural path; other supported languages
    // go through syntect's pure-Rust parsing state machine.
    let left: Vec<Token<'_>>;
    let right: Vec<Token<'_>>;
    let check_delims_required: bool;
    if is_rust_language(language) {
        left = match tokenize(left_src) {
            Ok(t) => t,
            Err((line, detail)) => {
                return fallback_report(
                    raw_bytes_equal,
                    original_byte_changes,
                    SyntaxFallbackReason::SyntaxError { line, detail },
                );
            }
        };
        right = match tokenize(right_src) {
            Ok(t) => t,
            Err((line, detail)) => {
                return fallback_report(
                    raw_bytes_equal,
                    original_byte_changes,
                    SyntaxFallbackReason::SyntaxError { line, detail },
                );
            }
        };
        check_delims_required = true;
    } else {
        let (syntax, check_delims) = match resolve_language_syntax(language) {
            Some(found) => found,
            None => {
                return fallback_report(
                    raw_bytes_equal,
                    original_byte_changes,
                    SyntaxFallbackReason::UnsupportedLanguage(language.to_string()),
                );
            }
        };
        let ps = syntax_set();
        left = match tokenize_with_syntect(left_src, syntax, ps, max_tokens) {
            Ok(t) => t,
            Err(reason) => return fallback_report(raw_bytes_equal, original_byte_changes, reason),
        };
        right = match tokenize_with_syntect(right_src, syntax, ps, max_tokens) {
            Ok(t) => t,
            Err(reason) => return fallback_report(raw_bytes_equal, original_byte_changes, reason),
        };
        check_delims_required = check_delims;
    }

    // Token budget gate.
    if left.len() > max_tokens || right.len() > max_tokens {
        return fallback_report(
            raw_bytes_equal,
            original_byte_changes,
            SyntaxFallbackReason::BudgetTimeout,
        );
    }

    // Structural balance gate (disabled for languages whose presentation or
    // closure syntax legitimately contains unbalanced delimiters).
    if check_delims_required {
        if let Err((line, detail)) = check_balance(&left) {
            return fallback_report(
                raw_bytes_equal,
                original_byte_changes,
                SyntaxFallbackReason::SyntaxError { line, detail },
            );
        }
        if let Err((line, detail)) = check_balance(&right) {
            return fallback_report(
                raw_bytes_equal,
                original_byte_changes,
                SyntaxFallbackReason::SyntaxError { line, detail },
            );
        }
    }

    // Alignment and classification.
    let mut changes = changes_from_ops(&align(&left, &right), &left, &right);

    // Pure reformatting: identical token streams, different bytes.
    if changes.is_empty() && original_byte_changes {
        changes.push(SyntaxChange {
            kind: SyntaxChangeKind::FormattingOnly,
            description: describe(&SyntaxChangeKind::FormattingOnly, &[], &[]),
            left_span: None,
            right_span: None,
        });
    }

    let syntax_equivalent = !changes.iter().any(|c| kind_blocks_equivalence(&c.kind));

    SyntaxComparisonReport {
        raw_bytes_equal,
        syntax_equivalent,
        fallback_used: None,
        is_executable_patch: false,
        text_fallback_available: true,
        changes,
        original_byte_changes,
    }
}

/// Build the graceful-degradation report for a fallback condition.
fn fallback_report(
    raw_bytes_equal: bool,
    original_byte_changes: bool,
    reason: SyntaxFallbackReason,
) -> SyntaxComparisonReport {
    SyntaxComparisonReport {
        raw_bytes_equal,
        syntax_equivalent: false,
        fallback_used: Some(reason),
        is_executable_patch: false,
        text_fallback_available: true,
        changes: Vec::new(),
        original_byte_changes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUDGET: usize = 10_000;

    fn kinds(report: &SyntaxComparisonReport) -> Vec<SyntaxChangeKind> {
        report.changes.iter().map(|c| c.kind.clone()).collect()
    }

    // -- V35 case 1: formatting-only change -------------------------------

    #[test]
    fn formatting_only_change() {
        let report = compare_syntax("rust", "fn f() {}", "fn   f()  {  }", BUDGET, 1);
        assert!(!report.raw_bytes_equal);
        assert!(report.original_byte_changes);
        assert!(report.syntax_equivalent);
        assert_eq!(report.fallback_used, None);
        assert!(!report.is_executable_patch);
        assert!(report.text_fallback_available);
        assert_eq!(kinds(&report), vec![SyntaxChangeKind::FormattingOnly]);
    }

    // -- V35 case 2: comment-only change ----------------------------------

    #[test]
    fn comment_only_change() {
        let left = "fn f() // keep\n{}\n";
        let right = "fn f() // changed\n{}\n";
        let report = compare_syntax("rust", left, right, BUDGET, 1);
        assert!(report.syntax_equivalent);
        assert_eq!(report.fallback_used, None);
        assert!(!report.is_executable_patch);
        assert_eq!(kinds(&report), vec![SyntaxChangeKind::CommentOnly]);
    }

    // -- V35 case 3: identifier rename ------------------------------------

    #[test]
    fn identifier_rename_detected() {
        let report = compare_syntax("rust", "fn foo() {}", "fn bar() {}", BUDGET, 1);
        assert!(!report.syntax_equivalent);
        assert_eq!(kinds(&report), vec![SyntaxChangeKind::IdentifierRenamed]);
        let change = &report.changes[0];
        assert!(change.left_span.is_some());
        assert!(change.right_span.is_some());
        assert!(!report.is_executable_patch);
    }

    // -- V35 case 4: expression change ------------------------------------

    #[test]
    fn expression_change_detected() {
        let report = compare_syntax("rust", "let x = 1;", "let x = 2;", BUDGET, 1);
        assert!(!report.syntax_equivalent);
        assert_eq!(kinds(&report), vec![SyntaxChangeKind::ExpressionChanged]);
        assert!(!report.is_executable_patch);
    }

    // -- V35 critical: comment-like text inside strings is NOT a comment --

    #[test]
    fn comment_like_text_in_string_is_expression_change() {
        let report = compare_syntax(
            "rust",
            "let s = \"// not a comment\";",
            "let s = \"// yes it changed\";",
            BUDGET,
            1,
        );
        assert!(!report.syntax_equivalent);
        assert_eq!(
            kinds(&report),
            vec![SyntaxChangeKind::ExpressionChanged],
            "comment-like text inside a string must not be stripped as a comment"
        );
    }

    #[test]
    fn comment_like_text_in_raw_string_is_expression_change() {
        let report = compare_syntax(
            "rust",
            "let s = r#\"/* keep me */\"#;",
            "let s = r#\"/* changed */\"#;",
            BUDGET,
            1,
        );
        assert!(!report.syntax_equivalent);
        assert_eq!(
            kinds(&report),
            vec![SyntaxChangeKind::ExpressionChanged],
            "comment-like text inside a raw string must not be stripped as a comment"
        );
    }

    // -- Identical inputs --------------------------------------------------

    #[test]
    fn identical_inputs_are_trivially_equivalent() {
        let src = "fn main() { /* hi */ let x = 'a'; }";
        let report = compare_syntax("rust", src, src, BUDGET, 1);
        assert!(report.raw_bytes_equal);
        assert!(!report.original_byte_changes);
        assert!(report.syntax_equivalent);
        assert!(report.changes.is_empty());
        assert!(!report.is_executable_patch);
    }

    // -- Structural change -------------------------------------------------

    #[test]
    fn structural_group_added_or_removed() {
        let report = compare_syntax("rust", "fn f() {}", "fn f() {} fn g() {}", BUDGET, 1);
        assert!(!report.syntax_equivalent);
        assert_eq!(
            kinds(&report),
            vec![SyntaxChangeKind::StructuralAddedOrRemoved]
        );
        assert!(!report.is_executable_patch);
    }

    // -- V36 fallback 1: unbalanced braces (syntax error) ------------------

    #[test]
    fn unbalanced_braces_fall_back() {
        let report = compare_syntax("rust", "fn f() { fn g() {}", "fn f() {}", BUDGET, 1);
        assert!(!report.syntax_equivalent);
        assert!(report.text_fallback_available);
        assert!(!report.is_executable_patch);
        assert!(matches!(
            report.fallback_used,
            Some(SyntaxFallbackReason::SyntaxError { .. })
        ));
    }

    #[test]
    fn mismatched_closing_delimiter_falls_back() {
        let report = compare_syntax("rust", "fn f() { ]", "fn f() {}", BUDGET, 1);
        assert!(matches!(
            report.fallback_used,
            Some(SyntaxFallbackReason::SyntaxError { .. })
        ));
        assert!(report.text_fallback_available);
        assert!(!report.is_executable_patch);
    }

    #[test]
    fn unterminated_string_falls_back() {
        let report = compare_syntax("rust", "let s = \"oops;", "let s = \"ok\";", BUDGET, 1);
        assert!(matches!(
            report.fallback_used,
            Some(SyntaxFallbackReason::SyntaxError { .. })
        ));
        assert!(report.text_fallback_available);
        assert!(!report.is_executable_patch);
    }

    #[test]
    fn unterminated_block_comment_falls_back() {
        let report = compare_syntax("rust", "/* never closed", "/* fine */", BUDGET, 1);
        assert!(matches!(
            report.fallback_used,
            Some(SyntaxFallbackReason::SyntaxError { .. })
        ));
        assert!(!report.is_executable_patch);
    }

    // -- V36 fallback 2: unknown language ---------------------------------

    #[test]
    fn unknown_language_falls_back() {
        let report = compare_syntax("cobol", "MOVE A TO B.", "MOVE A TO C.", BUDGET, 1);
        assert!(!report.syntax_equivalent);
        assert_eq!(
            report.fallback_used,
            Some(SyntaxFallbackReason::UnsupportedLanguage(
                "cobol".to_string()
            ))
        );
        assert!(report.text_fallback_available);
        assert!(!report.is_executable_patch);
    }

    // -- V36 fallback 3: exceeded token budget -----------------------------

    #[test]
    fn exceeded_token_budget_falls_back() {
        let src = "fn f() { let a = 1; let b = 2; let c = 3; }";
        let report = compare_syntax("rust", src, src, 4, 1);
        assert!(!report.syntax_equivalent);
        assert_eq!(
            report.fallback_used,
            Some(SyntaxFallbackReason::BudgetTimeout)
        );
        assert!(report.text_fallback_available);
        assert!(!report.is_executable_patch);
    }

    // -- V36 fallback 4: protocol mismatch ---------------------------------

    #[test]
    fn protocol_mismatch_falls_back() {
        let report = compare_syntax("rust", "fn f() {}", "fn f() {}", BUDGET, 2);
        assert!(!report.syntax_equivalent);
        assert_eq!(
            report.fallback_used,
            Some(SyntaxFallbackReason::ProtocolIncompatible)
        );
        assert!(report.text_fallback_available);
        assert!(!report.is_executable_patch);
    }

    // -- Tokenizer unit coverage -------------------------------------------

    #[test]
    fn nested_block_comment_is_one_token() {
        let tokens = tokenize("/* a /* b */ c */ fn f() {}").unwrap();
        assert_eq!(tokens[0].kind, TokenKind::BlockComment);
        assert_eq!(tokens[0].text, "/* a /* b */ c */");
    }

    #[test]
    fn raw_string_variants_tokenize() {
        let tokens = tokenize("r\"x\" r#\"y\"# r##\"z\"##").unwrap();
        assert_eq!(tokens.len(), 3);
        assert!(tokens.iter().all(|t| t.kind == TokenKind::RawStr));
    }

    #[test]
    fn lifetimes_and_char_literals_distinct() {
        let tokens = tokenize("'a 'b").unwrap();
        assert_eq!(tokens.len(), 2);
        assert_eq!(tokens[0].kind, TokenKind::Lifetime);
        assert_eq!(tokens[1].kind, TokenKind::Lifetime);

        let tokens = tokenize("'a' 'z'").unwrap();
        assert_eq!(tokens.len(), 2);
        assert!(tokens.iter().all(|t| t.kind == TokenKind::CharLit));
    }

    #[test]
    fn line_numbers_tracked() {
        let tokens = tokenize("// one\nlet x = 2;").unwrap();
        assert_eq!(tokens[0].line, 1);
        assert_eq!(tokens[1].line, 2);
    }

    #[test]
    fn is_executable_patch_always_false() {
        let cases = [
            compare_syntax("rust", "a", "b", BUDGET, 1),
            compare_syntax("nope", "a", "b", BUDGET, 1),
            compare_syntax("rust", "a", "b", 1, 1),
            compare_syntax("rust", "a", "b", BUDGET, 9),
        ];
        assert!(cases.iter().all(|r| !r.is_executable_patch));
    }

    #[test]
    fn char_literals_punctuation_unicode_and_escapes_preserve_balance() {
        let src = concat!(
            "fn f() { let c = '{'; let q = '\"'; let z = '中'; ",
            "let x = '\\x41'; let u = '\\u{4e2d}'; let n = '\\0'; ",
            "let e = '\\''; let b = b'{'; }"
        );
        let tokens = tokenize(src).unwrap();
        let char_count = tokens
            .iter()
            .filter(|t| t.kind == TokenKind::CharLit)
            .count();
        assert_eq!(char_count, 8);
        assert!(tokens
            .iter()
            .any(|t| t.kind == TokenKind::CharLit && t.text == "b'{'"));
        assert!(tokens
            .iter()
            .any(|t| t.kind == TokenKind::CharLit && t.text == "'\\u{4e2d}'"));
        assert_eq!(
            tokens
                .iter()
                .filter(|t| t.kind == TokenKind::Punct && t.text == "{")
                .count(),
            1
        );
        assert_eq!(
            tokens
                .iter()
                .filter(|t| t.kind == TokenKind::Punct && t.text == "}")
                .count(),
            1
        );
        let report = compare_syntax("rust", src, src, BUDGET, 1);
        assert_eq!(report.fallback_used, None);
        assert!(report.syntax_equivalent);
    }

    #[test]
    fn byte_c_and_raw_string_prefixes_tokenize_without_forgery() {
        let src = r###"fn f() {
    let s = br#"/* { not comment */ "#;
    let t = cr#"\"}"#;
    let b = b"// { ";
    let c = c"/* { */";
}"###;
        let tokens = tokenize(src).unwrap();
        assert_eq!(
            tokens
                .iter()
                .filter(|t| t.kind == TokenKind::RawStr)
                .count(),
            2
        );
        assert_eq!(
            tokens.iter().filter(|t| t.kind == TokenKind::Str).count(),
            2
        );
        assert!(!tokens.iter().any(|t| t.kind.is_comment()));
        assert!(tokens
            .iter()
            .any(|t| t.kind == TokenKind::RawStr && t.text == "br#\"/* { not comment */ \"#"));
        assert!(tokens
            .iter()
            .any(|t| t.kind == TokenKind::RawStr && t.text == "cr#\"\\\"}\"#"));
        assert!(tokens
            .iter()
            .any(|t| t.kind == TokenKind::Str && t.text == "b\"// { \""));
        assert!(tokens
            .iter()
            .any(|t| t.kind == TokenKind::Str && t.text == "c\"/* { */\""));
        assert_eq!(
            tokens
                .iter()
                .filter(|t| t.kind == TokenKind::Punct && t.text == "{")
                .count(),
            1
        );
        assert_eq!(
            tokens
                .iter()
                .filter(|t| t.kind == TokenKind::Punct && t.text == "}")
                .count(),
            1
        );

        let left = r###"fn f() { let s = br#"/* { a */"#; }"###;
        let right = r###"fn f() { let s = br#"/* { b */"#; }"###;
        let report = compare_syntax("rust", left, right, BUDGET, 1);
        assert_eq!(report.fallback_used, None);
        assert!(!report.syntax_equivalent);
        assert_eq!(kinds(&report), vec![SyntaxChangeKind::ExpressionChanged]);
    }

    // -- Multi-language syntect path ---------------------------------------

    #[test]
    fn python_formatting_only_equivalent() {
        let left = "def f(a, b):\n    return a + b\n";
        let right = "def f( a , b ):\n  return a+b\n";
        let report = compare_syntax("python", left, right, BUDGET, 1);
        assert_eq!(report.fallback_used, None);
        assert!(!report.raw_bytes_equal);
        assert!(report.syntax_equivalent);
        assert!(!report.is_executable_patch);
        assert_eq!(kinds(&report), vec![SyntaxChangeKind::FormattingOnly]);
    }

    #[test]
    fn python_comment_only_change() {
        let left = "# old\ndef f(): pass\n";
        let right = "# new\ndef f(): pass\n";
        let report = compare_syntax("py", left, right, BUDGET, 1);
        assert_eq!(report.fallback_used, None);
        assert!(report.syntax_equivalent);
        assert_eq!(kinds(&report), vec![SyntaxChangeKind::CommentOnly]);
    }

    #[test]
    fn python_identifier_rename_detected() {
        let left = "def compute(x): return x\n";
        let right = "def evaluate(x): return x\n";
        let report = compare_syntax("python", left, right, BUDGET, 1);
        assert_eq!(report.fallback_used, None);
        assert!(!report.syntax_equivalent);
        assert_eq!(kinds(&report), vec![SyntaxChangeKind::IdentifierRenamed]);
    }

    #[test]
    fn multi_language_expression_changes_report_semantics() {
        let cases = [
            ("javascript", "const x = a + b;", "const x = a - b;"),
            (
                "typescript",
                "const x: number = a + b;",
                "const x: number = a - b;",
            ),
            (
                "go",
                "func f() int { return 1 + 2 }",
                "func f() int { return 1 - 2 }",
            ),
            ("sql", "SELECT a + b FROM t;", "SELECT a - b FROM t;"),
        ];
        for (language, left, right) in cases {
            let report = compare_syntax(language, left, right, BUDGET, 1);
            assert_eq!(
                report.fallback_used, None,
                "{language} unexpectedly fell back"
            );
            assert!(!report.syntax_equivalent, "{language} should differ");
            assert_eq!(
                kinds(&report),
                vec![SyntaxChangeKind::ExpressionChanged],
                "{language} change classification"
            );
        }
    }

    #[test]
    fn python_token_budget_exceeded_falls_back() {
        let src = "def f(a, b):\n    return a + b\n";
        let report = compare_syntax("python", src, src, 4, 1);
        assert!(!report.syntax_equivalent);
        assert_eq!(
            report.fallback_used,
            Some(SyntaxFallbackReason::BudgetTimeout)
        );
        assert!(report.text_fallback_available);
        assert!(!report.is_executable_patch);
    }

    #[test]
    fn syntect_language_aliases_resolve_and_unknowns_stay_unsupported() {
        assert!(is_rust_language(" Rust "));
        assert!(is_rust_language("RS"));
        assert!(is_supported_language("typescript"));
        assert!(resolve_language_syntax(" TS ").is_some());
        assert!(resolve_language_syntax("csharp").is_some());
        assert!(resolve_language_syntax("yaml").is_some());
        assert!(resolve_language_syntax("bash").is_some());
        assert!(resolve_language_syntax("cobol").is_none());
        assert!(resolve_language_syntax("nope").is_none());
    }

    #[test]
    fn large_token_stream_aligns_in_linear_space_accurately() {
        let mut left_src = String::from("fn main() {\n");
        let mut right_src = String::from("fn main() {\n");
        for i in 0..600 {
            let name_left = format!("value_{i:04}");
            let name_right = if i == 100 {
                format!("renamed_{i:04}")
            } else {
                name_left.clone()
            };
            let rhs = if i == 300 { 2 } else { 1 };
            let comment_left = if i == 200 { " // note old" } else { "" };
            let comment_right = if i == 200 { " // note new" } else { "" };
            left_src.push_str(&format!("let {name_left} = {i} + 1;{comment_left}\n"));
            right_src.push_str(&format!("let {name_right} = {i} + {rhs};{comment_right}\n"));
        }
        left_src.push_str("}\n");
        right_src.push_str("}\n");

        let left_tokens = tokenize(&left_src).expect("tokenize left");
        let right_tokens = tokenize(&right_src).expect("tokenize right");
        assert!(
            left_tokens.len() > 4_000,
            "left token count: {}",
            left_tokens.len()
        );
        assert!(
            right_tokens.len() > 4_000,
            "right token count: {}",
            right_tokens.len()
        );

        // Verify the linear-space edit script covers every token index strictly
        // in order and pairs only alignment-equal tokens.
        let ops = align(&left_tokens, &right_tokens);
        let mut next_left = 0usize;
        let mut next_right = 0usize;
        for op in &ops {
            match *op {
                Op::Equal(a, b) => {
                    assert_eq!(a, next_left);
                    assert_eq!(b, next_right);
                    assert_eq!(left_tokens[a].kind, right_tokens[b].kind);
                    assert_eq!(left_tokens[a].text, right_tokens[b].text);
                    next_left += 1;
                    next_right += 1;
                }
                Op::Delete(a) => {
                    assert_eq!(a, next_left);
                    next_left += 1;
                }
                Op::Insert(b) => {
                    assert_eq!(b, next_right);
                    next_right += 1;
                }
            }
        }
        assert_eq!(next_left, left_tokens.len());
        assert_eq!(next_right, right_tokens.len());

        let report = compare_syntax("rust", &left_src, &right_src, BUDGET, 1);
        assert_eq!(report.fallback_used, None);
        assert!(!report.raw_bytes_equal);
        assert!(report.original_byte_changes);
        assert!(!report.syntax_equivalent);
        assert!(!report.is_executable_patch);
        assert_eq!(
            kinds(&report),
            vec![
                SyntaxChangeKind::IdentifierRenamed,
                SyntaxChangeKind::CommentOnly,
                SyntaxChangeKind::ExpressionChanged,
            ]
        );
        assert_eq!(report.changes[0].left_span.map(|s| s.line), Some(102));
        assert_eq!(report.changes[0].right_span.map(|s| s.line), Some(102));
        assert_eq!(report.changes[1].left_span.map(|s| s.line), Some(202));
        assert_eq!(report.changes[1].right_span.map(|s| s.line), Some(202));
        assert_eq!(report.changes[2].left_span.map(|s| s.line), Some(302));
        assert_eq!(report.changes[2].right_span.map(|s| s.line), Some(302));
        assert!(report.changes[0]
            .description
            .contains("`value_0100` -> `renamed_0100`"));
        assert!(report.changes[1]
            .description
            .contains("`// note old` -> `// note new`"));
        assert!(report.changes[2].description.contains("`1` -> `2`"));
    }
}
