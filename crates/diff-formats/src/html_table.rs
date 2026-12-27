//! Read-only HTML multi-table extraction and structural cell comparison.
//!
//! This module parses `<table>` elements out of raw HTML fragments and
//! compares them cell-by-cell across two documents. It is intentionally
//! read-only: it never writes anything and never fabricates writable
//! coordinates.
//!
//! # Pairing rules (deterministic)
//!
//! 1. Tables carrying an `id` attribute are paired by id.
//! 2. Otherwise tables carrying a `<caption>` are paired by caption text
//!    (first occurrence wins; duplicate keys are warned about and the
//!    duplicated table degrades to unkeyed).
//! 3. Tables with neither `id` nor `<caption>` are never guessed. If either
//!    side holds unkeyed tables, the report carries a single
//!    [`TableIdentity::AmbiguousUnkeyed`] entry with
//!    [`HtmlTableStatus::AmbiguousIdentity`] instead of positional guessing.
//!
//! [`HtmlTableReport::equivalent`] is `true` only when at least one keyed table
//! pair was compared and every comparison came back [`HtmlTableStatus::Equivalent`];
//! any difference, missing table, or ambiguous identity forces it to `false`.
//! [`HtmlTableReport::read_only`] is always `true`, and
//! [`HtmlTableReport::applicable`] is always `false` (HTML table comparison
//! is strictly read-only and never generates writable output).

use std::cell::{Cell, RefCell};
use std::collections::{btree_map::Entry, BTreeMap, BTreeSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::rc::Rc;

use html5ever::tendril::{SliceExt, StrTendril};
use html5ever::tokenizer::states::RawKind;
use html5ever::tokenizer::{
    BufferQueue, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};

/// Byte range within the source document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HtmlSpan {
    /// Start offset, inclusive (byte index into the source HTML).
    pub start: usize,
    /// End offset, exclusive (byte index just past the closing tag).
    pub end: usize,
}

/// Options controlling extraction and comparison behaviour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HtmlTableOptions {
    /// When true, cell and caption text has runs of whitespace collapsed and
    /// is trimmed before comparison. When false, text is compared verbatim.
    pub ignore_whitespace: bool,
    /// When true, HTML tag names (`table`, `tr`, `td`, `th`, `caption`,
    /// `script`, `style`) match case-insensitively. When false, matching is
    /// case-sensitive (raw-text `script`/`style` elements are still skipped
    /// case-insensitively so mixed-case raw text cannot swallow the document).
    /// Attribute names are always matched case-insensitively.
    pub case_insensitive_tags: bool,
}

/// A single table cell anchored at its top-left grid coordinate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtmlCell {
    /// Anchor row index (0-based), as computed through the occupancy grid.
    pub row: usize,
    /// Anchor column index (0-based), after skipping slots claimed by earlier
    /// `colspan`/`rowspan` cells.
    pub col: usize,
    /// Number of grid rows the cell occupies (1 when absent).
    pub rowspan: usize,
    /// Number of grid columns the cell occupies (1 when absent).
    pub colspan: usize,
    /// True when the cell originates from a `<th>` element.
    pub is_header: bool,
    /// Decoded, option-normalized cell text.
    pub text: String,
    /// Byte span of the full `<td>`/`<th>` element in the source document.
    pub span: HtmlSpan,
}

/// A single `<table>` element with its extracted structure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtmlTable {
    /// Value of the `id` attribute, when present.
    pub id: Option<String>,
    /// Text of the first `<caption>` element, when present.
    pub caption: Option<String>,
    /// Zero-based position of this table among all tables in the document.
    pub index_in_doc: usize,
    /// Number of `<tr>` elements seen in this table.
    pub rows: usize,
    /// Width of the grid actually reached by placed cells (max anchor col +
    /// colspan), i.e. 0 for a table with no cells.
    pub cols: usize,
    /// Placed cells, in document order, each anchored via the occupancy grid.
    pub cells: Vec<HtmlCell>,
    /// Total grid slots claimed by all cells (sum of `rowspan * colspan`).
    /// Equals `cells.len()` only for tables without spanning.
    pub covered_grid_count: usize,
    /// Byte span of the whole `<table>...</table>` element in the source.
    pub span: HtmlSpan,
}

/// Deterministic pairing identity for a table on either side.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum TableIdentity {
    /// Paired via the `id` attribute.
    ById(String),
    /// Paired via unique `<caption>` text.
    ByCaption(String),
    /// Unkeyed table(s) that cannot be paired deterministically. The payload
    /// is the combined count of unkeyed tables seen on both sides.
    AmbiguousUnkeyed(usize),
}

/// Kind of difference detected between two matched cells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HtmlCellDiffKind {
    /// Cell exists only on the left side.
    LeftOnly,
    /// Cell exists only on the right side.
    RightOnly,
    /// Same anchor, span, and header role on both sides, different text.
    TextChanged,
    /// Same anchor, text, and header role on both sides, different
    /// `rowspan`/`colspan`.
    SpanChanged,
    /// A cell's semantic role changed between header (`<th>`) and data (`<td>`).
    HeaderChanged,
}

/// A structural difference at one grid coordinate of one table pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtmlCellDiff {
    /// Stable key of the owning table pair (e.g. `"id:t1"`).
    pub table_key: String,
    /// Anchor row of the difference.
    pub row: usize,
    /// Anchor column of the difference.
    pub col: usize,
    /// What kind of change this is.
    pub kind: HtmlCellDiffKind,
    /// Left-side cell text, when a left cell exists at this anchor.
    pub left_text: Option<String>,
    /// Right-side cell text, when a right cell exists at this anchor.
    pub right_text: Option<String>,
    /// Left-side cell byte span, when a left cell exists at this anchor.
    pub left_span: Option<HtmlSpan>,
    /// Right-side cell byte span, when a right cell exists at this anchor.
    pub right_span: Option<HtmlSpan>,
}

/// Outcome of comparing one table pair (or the absence of a pair).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HtmlTableStatus {
    /// Both tables present and structurally identical.
    Equivalent,
    /// Both present but at least one cell differs.
    Differs,
    /// Table exists only on the left side.
    MissingRight,
    /// Table exists only on the right side.
    MissingLeft,
    /// Unkeyed tables could not be paired without guessing.
    AmbiguousIdentity,
}

/// Diff result for one table identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtmlTableDiff {
    /// How this table (or absence thereof) was identified on each side.
    pub identity: TableIdentity,
    /// Comparison outcome.
    pub status: HtmlTableStatus,
    /// Cell-level differences; empty for missing/ambiguous entries.
    pub cell_diffs: Vec<HtmlCellDiff>,
    /// Byte span of the left table, when present.
    pub left_span: Option<HtmlSpan>,
    /// Byte span of the right table, when present.
    pub right_span: Option<HtmlSpan>,
}

/// Final read-only comparison report.
///
/// Invariants enforced by [`compare_html_tables`]:
/// - `read_only` is always `true`.
/// - `applicable` is always `false` (HTML table comparison is read-only and
///   never emits an applicable edit).
/// - `equivalent` is `false` whenever any table differs, is missing, or is
///   ambiguous.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtmlTableReport {
    /// Always `true`: this module never mutates or writes anything.
    pub read_only: bool,
    /// Always `false`: HTML table comparison never mutates or generates edits.
    pub applicable: bool,
    /// True only when at least one keyed table pair was compared and all
    /// comparisons are [`HtmlTableStatus::Equivalent`].
    pub equivalent: bool,
    /// One entry per table identity encountered on either side, in
    /// deterministic order (keyed tables in left-document order, then
    /// right-only tables, then the unkeyed batch).
    pub table_diffs: Vec<HtmlTableDiff>,
    /// Non-fatal anomalies (duplicate keys, ambiguous unkeyed batches).
    pub warnings: Vec<String>,
}

// ---------------------------------------------------------------------------
// HTML5 tokenizer integration
// ---------------------------------------------------------------------------

/// One tag emitted by the HTML5 tokenizer, with raw byte offsets.
struct HtmlTag {
    start: usize,
    end: usize,
    /// ASCII-lowercased tag name reported by `html5ever`.
    name_lower: String,
    /// Tag name exactly as written in the source (case preserved).
    raw_name: String,
    closing: bool,
    attrs: Vec<(String, String)>,
}

impl HtmlTag {
    /// Does this tag's raw (case-preserved) name match `want`, honoring the
    /// case-sensitivity option?
    fn matches(&self, want: &str, opts: &HtmlTableOptions) -> bool {
        if opts.case_insensitive_tags {
            self.raw_name.eq_ignore_ascii_case(want) || self.name_lower == want
        } else {
            self.raw_name == want
        }
    }

    /// Value of attribute `name` (matched case-insensitively), when present.
    fn attr(&self, name: &str) -> Option<String> {
        self.attrs
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.clone())
    }
}

/// A tokenizer event retained for structural table extraction.
enum HtmlEvent {
    /// A start/end tag with raw byte offsets.
    Tag(HtmlTag),
    /// Already entity-decoded character data.
    Text(String),
}

/// Shared state between the tokenizer sink and the feeding driver.
struct SinkState {
    events: Vec<HtmlEvent>,
    /// Start offset of the `<` currently being fed as a potential tag.
    candidate_start: Option<usize>,
    /// Byte offset just past the chunk currently being fed.
    chunk_end: usize,
    /// Number of `TagToken`s emitted so far.
    tag_count: u64,
    /// Number of non-tag tokens emitted so far.
    non_tag_count: u64,
}

/// Tokenizer sink that records raw tag spans and decoded text.
struct HtmlSink {
    state: Rc<RefCell<SinkState>>,
    /// True while inside a raw-text `script`/`style` element whose character
    /// data must not contribute to cell text.
    skip_text: Cell<bool>,
}

impl TokenSink for HtmlSink {
    type Handle = ();

    fn process_token(&self, token: Token, _line_number: u64) -> TokenSinkResult<Self::Handle> {
        match token {
            Token::TagToken(tag) => {
                let closing = matches!(&tag.kind, TagKind::EndTag);
                let name_lower = {
                    let name_ref: &str = tag.name.as_ref();
                    name_ref.to_string()
                };
                let mut attrs = Vec::with_capacity(tag.attrs.len());
                for attr in &tag.attrs {
                    let attr_name: &str = attr.name.local.as_ref();
                    let attr_value: &str = &attr.value;
                    attrs.push((attr_name.to_string(), attr_value.to_string()));
                }
                let mut result: TokenSinkResult<Self::Handle> = TokenSinkResult::Continue;
                if closing {
                    if name_lower == "script" || name_lower == "style" {
                        self.skip_text.set(false);
                    }
                } else {
                    match name_lower.as_str() {
                        "script" => {
                            self.skip_text.set(true);
                            result = TokenSinkResult::RawData(RawKind::ScriptData);
                        }
                        "style" => {
                            self.skip_text.set(true);
                            result = TokenSinkResult::RawData(RawKind::Rawtext);
                        }
                        "xmp" | "noembed" | "noframes" | "iframe" => {
                            result = TokenSinkResult::RawData(RawKind::Rawtext);
                        }
                        "title" | "textarea" => {
                            result = TokenSinkResult::RawData(RawKind::Rcdata);
                        }
                        _ => {}
                    }
                }
                let mut state = self.state.borrow_mut();
                let start = state
                    .candidate_start
                    .take()
                    .unwrap_or_else(|| state.chunk_end.saturating_sub(1));
                let end = state.chunk_end;
                state.tag_count += 1;
                state.events.push(HtmlEvent::Tag(HtmlTag {
                    start,
                    end,
                    name_lower,
                    raw_name: String::new(),
                    closing,
                    attrs,
                }));
                drop(state);
                result
            }
            Token::CharacterTokens(chars) => {
                let text = {
                    let chars_ref: &str = &chars;
                    chars_ref.to_string()
                };
                let mut state = self.state.borrow_mut();
                state.non_tag_count += 1;
                if !self.skip_text.get() {
                    state.events.push(HtmlEvent::Text(text));
                }
                TokenSinkResult::Continue
            }
            Token::NullCharacterToken => {
                let mut state = self.state.borrow_mut();
                state.non_tag_count += 1;
                if !self.skip_text.get() {
                    state.events.push(HtmlEvent::Text("\0".to_string()));
                }
                drop(state);
                TokenSinkResult::Continue
            }
            Token::CommentToken(_) | Token::DoctypeToken(_) => {
                self.state.borrow_mut().non_tag_count += 1;
                TokenSinkResult::Continue
            }
            Token::EOFToken | Token::ParseError(_) => TokenSinkResult::Continue,
        }
    }
}

/// Extract the tag name exactly as written (case preserved) from a raw tag
/// slice. Returns an empty string when the span is not a syntactically
/// plausible tag start.
fn raw_tag_name(html: &str, start: usize, end: usize) -> String {
    let slice = match html.get(start..end) {
        Some(s) => s,
        None => return String::new(),
    };
    let bytes = slice.as_bytes();
    let mut i = 1usize;
    if bytes.get(i) == Some(&b'/') {
        i += 1;
    }
    let mut e = i;
    while e < bytes.len() {
        let b = bytes[e];
        if b.is_ascii_alphanumeric() || b == b'-' || b == b':' {
            e += 1;
        } else {
            break;
        }
    }
    slice.get(i..e).unwrap_or("").to_string()
}

/// Push one chunk of source text into the tokenizer's input queue.
fn push_html_chunk(buf: &mut BufferQueue, chunk: &str) {
    let tendril: StrTendril = chunk.to_tendril();
    buf.push_back(tendril);
}

/// Feed one chunk and report whether it emitted a tag token and/or a non-tag
/// token.
fn feed_html_chunk<S: TokenSink>(
    tokenizer: &mut Tokenizer<S>,
    buf: &mut BufferQueue,
    state: &Rc<RefCell<SinkState>>,
    chunk: &str,
    end: usize,
) -> (bool, bool) {
    let tag_before = {
        let mut st = state.borrow_mut();
        st.chunk_end = end;
        st.tag_count
    };
    let nontag_before = state.borrow().non_tag_count;
    push_html_chunk(buf, chunk);
    let _ = tokenizer.feed(buf);
    let st = state.borrow();
    (
        st.tag_count != tag_before,
        st.non_tag_count != nontag_before,
    )
}

/// Tokenize `html` with `html5ever`, preserving raw byte spans for tags and
/// entity-decoded character data for text.
fn tokenize_html(html: &str) -> Vec<HtmlEvent> {
    let state = Rc::new(RefCell::new(SinkState {
        events: Vec::new(),
        candidate_start: None,
        chunk_end: 0,
        tag_count: 0,
        non_tag_count: 0,
    }));
    let sink = HtmlSink {
        state: Rc::clone(&state),
        skip_text: Cell::new(false),
    };
    #[allow(unused_mut)]
    let mut tokenizer = Tokenizer::new(sink, TokenizerOpts::default());
    #[allow(unused_mut)]
    let mut buf = BufferQueue::default();

    let mut pos = 0usize;
    let mut pending: Option<usize> = None;
    while pos < html.len() {
        if pending.is_some() {
            // Feed from the current position up to and including the next
            // `>`, or stop just before the next `<`. `>` characters inside
            // quoted attribute values emit no token, so the candidate start
            // stays locked until the real tag-closing `>` emits a TagToken.
            let first_len = html[pos..].chars().next().map_or(0, char::len_utf8);
            let search_from = pos + first_len;
            let mut boundary: Option<(usize, bool)> = None;
            for (off, ch) in html[search_from..].char_indices() {
                if ch == '>' {
                    boundary = Some((search_from + off, true));
                    break;
                }
                if ch == '<' {
                    boundary = Some((search_from + off, false));
                    break;
                }
            }
            let end = match boundary {
                Some((idx, true)) => idx + 1,
                Some((idx, false)) => idx,
                None => html.len(),
            };
            let (got_tag, got_nontag) =
                feed_html_chunk(&mut tokenizer, &mut buf, &state, &html[pos..end], end);
            pos = end;
            if got_tag {
                pending = None;
            } else if got_nontag {
                // The construct did not become a tag (bogus `<`, comment,
                // doctype, or raw-text character data): unlock the candidate.
                state.borrow_mut().candidate_start = None;
                pending = None;
            }
        } else if html.as_bytes()[pos] == b'<' {
            state.borrow_mut().candidate_start = Some(pos);
            pending = Some(pos);
        } else {
            let end = match html[pos..].find('<') {
                Some(rel) => pos + rel,
                None => html.len(),
            };
            let _ = feed_html_chunk(&mut tokenizer, &mut buf, &state, &html[pos..end], end);
            pos = end;
        }
    }
    state.borrow_mut().chunk_end = html.len();
    tokenizer.end();

    let mut events = {
        let mut st = state.borrow_mut();
        std::mem::take(&mut st.events)
    };
    for event in &mut events {
        if let HtmlEvent::Tag(tag) = event {
            tag.raw_name = raw_tag_name(html, tag.start, tag.end);
        }
    }
    events
}

/// Normalize already-decoded tokenizer text: optionally collapse whitespace
/// per [`HtmlTableOptions::ignore_whitespace`].
fn normalize_text(decoded: &str, opts: &HtmlTableOptions) -> String {
    if opts.ignore_whitespace {
        decoded.split_whitespace().collect::<Vec<_>>().join(" ")
    } else {
        decoded.to_string()
    }
}

/// Maximum accepted `rowspan`/`colspan` attribute value. Larger values are
/// clamped so one malformed cell cannot request a pathological grid.
const MAX_SPAN: usize = 1024;

/// Maximum number of occupancy-grid slots allocated for one table. Once this
/// budget is exhausted, further cell footprints are clamped so memory stays
/// bounded instead of growing without limit.
const MAX_GRID_SLOTS: usize = 1_000_000;

/// Bounded occupancy grid used to anchor cells in a table.
struct OccupancyGrid {
    /// Claimed slots per grid row.
    rows: Vec<Vec<bool>>,
    /// Smallest column that may still be free in each grid row.
    next_col: Vec<usize>,
    /// Total number of slots allocated across all grid rows.
    slots: usize,
}

impl OccupancyGrid {
    /// Create an empty grid.
    fn new() -> Self {
        Self {
            rows: Vec::new(),
            next_col: Vec::new(),
            slots: 0,
        }
    }

    /// Ensure grid row `row` exists (allocating no column slots yet).
    fn ensure_row(&mut self, row: usize) {
        while self.rows.len() <= row {
            self.rows.push(Vec::new());
            self.next_col.push(0);
        }
    }

    /// Number of additional grid slots that claiming `rowspan` rows at
    /// `target_width` columns would allocate.
    fn additional_slots(&self, row: usize, rowspan: usize, target_width: usize) -> usize {
        let mut add = 0usize;
        for dr in 0..rowspan {
            let r = row + dr;
            let old = self.rows.get(r).map_or(0, Vec::len);
            if target_width > old {
                add = add.saturating_add(target_width - old);
            }
        }
        add
    }

    /// Place a cell into the occupancy grid.
    ///
    /// Returns `(row, col, rowspan, colspan, clamped)` where `(row, col)` is
    /// the anchor (the first column not yet claimed by earlier cells),
    /// `rowspan`/`colspan` are the effective bounded spans, and `clamped` is
    /// true when a span or the per-table grid-slot budget forced shrinking.
    fn place_cell(
        &mut self,
        row: usize,
        colspan: usize,
        rowspan: usize,
    ) -> (usize, usize, usize, usize, bool) {
        let colspan = colspan.clamp(1, MAX_SPAN);
        let rowspan = rowspan.clamp(1, MAX_SPAN);
        self.ensure_row(row);
        let mut col = self.next_col[row];
        while self.rows[row].get(col).copied().unwrap_or(false) {
            col += 1;
        }
        self.next_col[row] = col;

        let remaining = MAX_GRID_SLOTS.saturating_sub(self.slots);
        let mut eff_rowspan = rowspan;
        let mut eff_colspan = colspan;
        let mut clamped = false;
        let target_width = |cs: usize| col.saturating_add(cs);

        if self.additional_slots(row, rowspan, target_width(colspan)) > remaining {
            clamped = true;
            let fits_cs = |grid: &OccupancyGrid, cs: usize| {
                grid.additional_slots(row, rowspan, target_width(cs)) <= remaining
            };
            if fits_cs(self, 1) {
                // Keep the full rowspan and find the largest fitting colspan.
                let mut lo = 1usize;
                let mut hi = colspan;
                let mut best = 1usize;
                while lo <= hi {
                    let mid = lo + (hi - lo) / 2;
                    if fits_cs(self, mid) {
                        best = mid;
                        lo = mid + 1;
                    } else {
                        hi = mid - 1;
                    }
                }
                eff_colspan = best;
            } else {
                eff_colspan = 1;
                let fits_rs = |grid: &OccupancyGrid, rs: usize| {
                    grid.additional_slots(row, rs, target_width(1)) <= remaining
                };
                if fits_rs(self, 1) {
                    let mut lo = 1usize;
                    let mut hi = rowspan;
                    let mut best = 1usize;
                    while lo <= hi {
                        let mid = lo + (hi - lo) / 2;
                        if fits_rs(self, mid) {
                            best = mid;
                            lo = mid + 1;
                        } else {
                            hi = mid - 1;
                        }
                    }
                    eff_rowspan = best;
                } else {
                    // Even a 1x1 footprint exceeds the remaining budget: keep
                    // the anchor but do not allocate further grid slots.
                    return (row, col, 1, 1, true);
                }
            }
        }

        for dr in 0..eff_rowspan {
            let r = row + dr;
            self.ensure_row(r);
            for dc in 0..eff_colspan {
                let c = col + dc;
                while self.rows[r].len() <= c {
                    self.rows[r].push(false);
                    self.slots += 1;
                }
                self.rows[r][c] = true;
            }
            while self.rows[r].get(self.next_col[r]).copied().unwrap_or(false) {
                self.next_col[r] += 1;
            }
        }
        (row, col, eff_rowspan, eff_colspan, clamped)
    }
}

/// Parse a decoded `colspan`/`rowspan` attribute value; clamps to at least 1
/// and to at most [`MAX_SPAN`]. Invalid or missing values yield `(1, None)`; a
/// value above the cap yields `(MAX_SPAN, Some(raw))` so the caller can warn.
fn parse_span_attr(value: Option<&str>) -> (usize, Option<String>) {
    let Some(value) = value else {
        return (1, None);
    };
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return (1, None);
    }
    let mut n = 0usize;
    let mut valid = true;
    let mut overflow = false;
    for b in trimmed.bytes() {
        if !b.is_ascii_digit() {
            valid = false;
            break;
        }
        n = n.saturating_mul(10).saturating_add(usize::from(b - b'0'));
        if n > MAX_SPAN {
            overflow = true;
        }
    }
    if !valid || n == 0 {
        return (1, None);
    }
    if overflow || n > MAX_SPAN {
        (MAX_SPAN, Some(trimmed.to_string()))
    } else {
        (n, None)
    }
}

/// The pairing identity of a keyed table, or `None` when unkeyed.
fn table_identity(t: &HtmlTable) -> Option<TableIdentity> {
    if let Some(id) = &t.id {
        Some(TableIdentity::ById(id.clone()))
    } else {
        t.caption
            .as_ref()
            .map(|cap| TableIdentity::ByCaption(cap.clone()))
    }
}

/// Extract every `<table>` element from `html`, in document order, including
/// nested tables (each nested table is also extracted as its own entry).
///
/// Cells are anchored through a per-table occupancy grid so `colspan` and
/// `rowspan` shift subsequent cells into correct columns and rows. Text is
/// entity-decoded by the HTML5 tokenizer and normalized per
/// [`HtmlTableOptions::ignore_whitespace`].
pub fn extract_html_tables(html: &str, opts: &HtmlTableOptions) -> Vec<HtmlTable> {
    catch_unwind(AssertUnwindSafe(|| extract_html_tables_inner(html, opts).0)).unwrap_or_default()
}

/// Internal extraction entry point that also surfaces bounded-span warnings.
fn extract_html_tables_inner(html: &str, opts: &HtmlTableOptions) -> (Vec<HtmlTable>, Vec<String>) {
    let events = tokenize_html(html);
    let mut out: Vec<HtmlTable> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    for (idx, event) in events.iter().enumerate() {
        if let HtmlEvent::Tag(tag) = event {
            if !tag.closing && tag.matches("table", opts) {
                let table_index = out.len();
                let (table, table_warnings) =
                    extract_table_at(&events, idx, html, opts, table_index);
                warnings.extend(table_warnings);
                out.push(table);
            }
        }
    }
    (out, warnings)
}

/// A cell whose closing tag has not been seen yet.
struct PendingCell {
    row: usize,
    col: usize,
    rowspan: usize,
    colspan: usize,
    is_header: bool,
    start: usize,
    text: String,
}

/// Finalize an open cell at `span_end` and push it into `cells`.
fn finish_cell(
    cell: PendingCell,
    span_end: usize,
    opts: &HtmlTableOptions,
    cells: &mut Vec<HtmlCell>,
) {
    cells.push(HtmlCell {
        row: cell.row,
        col: cell.col,
        rowspan: cell.rowspan,
        colspan: cell.colspan,
        is_header: cell.is_header,
        text: normalize_text(&cell.text, opts),
        span: HtmlSpan {
            start: cell.start,
            end: span_end.max(cell.start),
        },
    });
}

/// Extract one table opened at `open_idx`. Nested tables are skipped
/// structurally and their text is excluded from any open outer cell; nested
/// tables are extracted separately by the caller when their own open tag is
/// reached.
fn extract_table_at(
    events: &[HtmlEvent],
    open_idx: usize,
    html: &str,
    opts: &HtmlTableOptions,
    table_index: usize,
) -> (HtmlTable, Vec<String>) {
    let mut warnings: Vec<String> = Vec::new();
    let open_tag = match &events[open_idx] {
        HtmlEvent::Tag(tag) => tag,
        HtmlEvent::Text(_) => unreachable!("table open index must point at a tag"),
    };
    let id = open_tag.attr("id");

    // Locate the matching `</table>` by tag depth (matching-tag option aware).
    let mut depth = 1usize;
    let mut close_idx: Option<usize> = None;
    for (j, event) in events.iter().enumerate().skip(open_idx + 1) {
        if let HtmlEvent::Tag(tag) = event {
            if tag.matches("table", opts) {
                if tag.closing {
                    depth -= 1;
                    if depth == 0 {
                        close_idx = Some(j);
                        break;
                    }
                } else {
                    depth += 1;
                }
            }
        }
    }
    let region_end_idx = close_idx.unwrap_or(events.len());
    let table_span_end = close_idx
        .and_then(|c| match &events[c] {
            HtmlEvent::Tag(tag) => Some(tag.end),
            HtmlEvent::Text(_) => None,
        })
        .unwrap_or(html.len());

    let mut caption: Option<String> = None;
    let mut grid = OccupancyGrid::new();
    let mut cells: Vec<HtmlCell> = Vec::new();
    let mut rows = 0usize;
    let mut row_idx = 0usize;
    let mut cols = 0usize;
    let mut covered = 0usize;
    let mut warned_span = false;
    let mut warned_grid = false;
    let mut open_cell: Option<PendingCell> = None;
    let mut nested_table_depth = 0usize;

    let mut k = open_idx + 1;
    while k < region_end_idx {
        match &events[k] {
            HtmlEvent::Text(text) => {
                // Text inside a nested `<table>` belongs to that inner table,
                // never to an open cell of the enclosing table.
                if nested_table_depth == 0 {
                    if let Some(cell) = open_cell.as_mut() {
                        cell.text.push_str(text);
                    }
                }
            }
            HtmlEvent::Tag(tag) => {
                if tag.matches("table", opts) {
                    if tag.closing {
                        nested_table_depth = nested_table_depth.saturating_sub(1);
                    } else {
                        nested_table_depth += 1;
                    }
                } else if nested_table_depth > 0 {
                    // Ignore nested-table structure for the outer table.
                } else if tag.matches("tr", opts) {
                    if tag.closing {
                        if let Some(cell) = open_cell.take() {
                            finish_cell(cell, tag.end, opts, &mut cells);
                        }
                    } else {
                        if let Some(cell) = open_cell.take() {
                            finish_cell(cell, tag.start, opts, &mut cells);
                        }
                        rows += 1;
                        row_idx = rows - 1;
                    }
                } else if tag.matches("td", opts) || tag.matches("th", opts) {
                    if tag.closing {
                        if let Some(cell) = open_cell.take() {
                            finish_cell(cell, tag.end, opts, &mut cells);
                        }
                    } else {
                        if let Some(cell) = open_cell.take() {
                            finish_cell(cell, tag.start, opts, &mut cells);
                        }
                        let colspan_val = tag.attr("colspan");
                        let rowspan_val = tag.attr("rowspan");
                        let (colspan_attr, colspan_raw) = parse_span_attr(colspan_val.as_deref());
                        let (rowspan_attr, rowspan_raw) = parse_span_attr(rowspan_val.as_deref());
                        if !warned_span && (colspan_raw.is_some() || rowspan_raw.is_some()) {
                            let mut parts: Vec<String> = Vec::new();
                            if let Some(raw) = &colspan_raw {
                                parts.push(format!("colspan='{raw}'"));
                            }
                            if let Some(raw) = &rowspan_raw {
                                parts.push(format!("rowspan='{raw}'"));
                            }
                            warnings.push(format!(
                                "table {table_index}: {} exceeded maximum span {} and was clamped",
                                parts.join(", "),
                                MAX_SPAN
                            ));
                            warned_span = true;
                        }
                        let (row, col, rowspan, colspan, grid_clamped) =
                            grid.place_cell(row_idx, colspan_attr, rowspan_attr);
                        if grid_clamped && !warned_grid {
                            warnings.push(format!(
                                "table {table_index}: occupancy grid reached {} slot budget; \
                                 cell spans were clamped to stay bounded",
                                MAX_GRID_SLOTS
                            ));
                            warned_grid = true;
                        }
                        covered = covered.saturating_add(rowspan.saturating_mul(colspan));
                        cols = cols.max(col.saturating_add(colspan));
                        open_cell = Some(PendingCell {
                            row,
                            col,
                            rowspan,
                            colspan,
                            is_header: tag.matches("th", opts),
                            start: tag.start,
                            text: String::new(),
                        });
                    }
                } else if tag.matches("caption", opts) && !tag.closing && caption.is_none() {
                    let close = (k + 1..region_end_idx).find(|&x| match &events[x] {
                        HtmlEvent::Tag(ct) => ct.closing && ct.matches("caption", opts),
                        HtmlEvent::Text(_) => false,
                    });
                    let text_limit = close.unwrap_or(region_end_idx);
                    let mut cap_text = String::new();
                    for event in &events[k + 1..text_limit] {
                        if let HtmlEvent::Text(text) = event {
                            cap_text.push_str(text);
                        }
                    }
                    caption = Some(normalize_text(&cap_text, opts));
                    k = close.map_or(region_end_idx, |c| c + 1);
                    continue;
                }
            }
        }
        k += 1;
    }
    if let Some(cell) = open_cell.take() {
        finish_cell(cell, table_span_end, opts, &mut cells);
    }
    (
        HtmlTable {
            id,
            caption,
            index_in_doc: table_index,
            rows,
            cols,
            cells,
            covered_grid_count: covered,
            span: HtmlSpan {
                start: open_tag.start,
                end: table_span_end,
            },
        },
        warnings,
    )
}

// ---------------------------------------------------------------------------
// Comparison
// ---------------------------------------------------------------------------

/// Stable string key for a table identity, used in [`HtmlCellDiff::table_key`].
fn identity_key(identity: &TableIdentity) -> String {
    match identity {
        TableIdentity::ById(s) => format!("id:{s}"),
        TableIdentity::ByCaption(s) => format!("cap:{s}"),
        TableIdentity::AmbiguousUnkeyed(n) => format!("unkeyed:{n}"),
    }
}

/// Build a map from anchor coordinate `(row, col)` to cell index. When two
/// cells claim the same anchor (malformed input), the first occurrence wins
/// and the conflict is reported through `warned`.
fn cell_index_by_anchor(
    table: &HtmlTable,
    warned: &mut BTreeSet<(usize, usize)>,
) -> BTreeMap<(usize, usize), usize> {
    let mut map = BTreeMap::new();
    for (i, cell) in table.cells.iter().enumerate() {
        let key = (cell.row, cell.col);
        if map.insert(key, i).is_some() {
            warned.insert(key);
        }
    }
    map
}

/// Compare two extracted tables cell-by-cell, keyed by anchor coordinate.
///
/// Cells present only on one side yield [`HtmlCellDiffKind::LeftOnly`] /
/// [`HtmlCellDiffKind::RightOnly`]. A change in the header/data role
/// (`<th>` vs `<td>`) yields [`HtmlCellDiffKind::HeaderChanged`]; otherwise
/// cells with different span attributes are [`HtmlCellDiffKind::SpanChanged`],
/// and remaining differences are [`HtmlCellDiffKind::TextChanged`].
fn diff_table_pair(left: &HtmlTable, right: &HtmlTable, key: &str) -> Vec<HtmlCellDiff> {
    let mut warned = BTreeSet::new();
    let left_map = cell_index_by_anchor(left, &mut warned);
    let right_map = cell_index_by_anchor(right, &mut warned);
    let mut diffs = Vec::new();
    let mut seen: BTreeSet<(usize, usize)> = BTreeSet::new();
    for (anchor, li) in &left_map {
        seen.insert(*anchor);
        let left_cell = &left.cells[*li];
        match right_map.get(anchor) {
            None => diffs.push(HtmlCellDiff {
                table_key: key.to_string(),
                row: anchor.0,
                col: anchor.1,
                kind: HtmlCellDiffKind::LeftOnly,
                left_text: Some(left_cell.text.clone()),
                right_text: None,
                left_span: Some(left_cell.span),
                right_span: None,
            }),
            Some(&ri) => {
                let right_cell = &right.cells[ri];
                let kind = if left_cell.is_header != right_cell.is_header {
                    HtmlCellDiffKind::HeaderChanged
                } else if left_cell.rowspan != right_cell.rowspan
                    || left_cell.colspan != right_cell.colspan
                {
                    HtmlCellDiffKind::SpanChanged
                } else if left_cell.text != right_cell.text {
                    HtmlCellDiffKind::TextChanged
                } else {
                    continue;
                };
                diffs.push(HtmlCellDiff {
                    table_key: key.to_string(),
                    row: anchor.0,
                    col: anchor.1,
                    kind,
                    left_text: Some(left_cell.text.clone()),
                    right_text: Some(right_cell.text.clone()),
                    left_span: Some(left_cell.span),
                    right_span: Some(right_cell.span),
                });
            }
        }
    }
    for (anchor, ri) in &right_map {
        if seen.contains(anchor) {
            continue;
        }
        diffs.push(HtmlCellDiff {
            table_key: key.to_string(),
            row: anchor.0,
            col: anchor.1,
            kind: HtmlCellDiffKind::RightOnly,
            left_text: None,
            right_text: Some(right.cells[*ri].text.clone()),
            left_span: None,
            right_span: Some(right.cells[*ri].span),
        });
    }
    diffs
}

/// Extract, pair, and structurally compare every `<table>` in two documents.
///
/// Pairing is deterministic: by `id`, else by unique `<caption>`. Tables
/// without either key are never guessed — if either side holds unkeyed
/// tables, one [`HtmlTableStatus::AmbiguousIdentity`] entry is emitted instead.
///
/// The returned [`HtmlTableReport`] is always `read_only: true` and
/// `applicable: false`; `equivalent` is `false` whenever any table differs,
/// is missing on either side, is ambiguous, or when no tables were found.
pub fn compare_html_tables(
    left_html: &str,
    right_html: &str,
    opts: &HtmlTableOptions,
) -> HtmlTableReport {
    match catch_unwind(AssertUnwindSafe(|| {
        compare_html_tables_inner(left_html, right_html, opts)
    })) {
        Ok(report) => report,
        Err(_) => HtmlTableReport {
            read_only: true,
            applicable: false,
            equivalent: false,
            table_diffs: Vec::new(),
            warnings: vec![
                "html_table: internal panic during comparison; aborted safely".to_string(),
            ],
        },
    }
}

fn compare_html_tables_inner(
    left_html: &str,
    right_html: &str,
    opts: &HtmlTableOptions,
) -> HtmlTableReport {
    let (left, left_warnings) = extract_html_tables_inner(left_html, opts);
    let (right, right_warnings) = extract_html_tables_inner(right_html, opts);
    let mut warnings: Vec<String> = Vec::new();
    warnings.extend(left_warnings.into_iter().map(|w| format!("left: {w}")));
    warnings.extend(right_warnings.into_iter().map(|w| format!("right: {w}")));
    let mut diffs: Vec<HtmlTableDiff> = Vec::new();

    let mut left_by_key: BTreeMap<TableIdentity, usize> = BTreeMap::new();
    let mut right_by_key: BTreeMap<TableIdentity, usize> = BTreeMap::new();
    let mut unkeyed_left = 0usize;
    let mut unkeyed_right = 0usize;

    for (i, t) in left.iter().enumerate() {
        match table_identity(t) {
            Some(id) => match left_by_key.entry(id) {
                Entry::Occupied(entry) => {
                    warnings.push(format!(
                        "duplicate table key '{}' on left side; \
                             later occurrence treated as unkeyed",
                        identity_key(entry.key())
                    ));
                    unkeyed_left += 1;
                }
                Entry::Vacant(slot) => {
                    slot.insert(i);
                }
            },
            None => unkeyed_left += 1,
        }
    }
    for (i, t) in right.iter().enumerate() {
        match table_identity(t) {
            Some(id) => match right_by_key.entry(id) {
                Entry::Occupied(entry) => {
                    warnings.push(format!(
                        "duplicate table key '{}' on right side; \
                             later occurrence treated as unkeyed",
                        identity_key(entry.key())
                    ));
                    unkeyed_right += 1;
                }
                Entry::Vacant(slot) => {
                    slot.insert(i);
                }
            },
            None => unkeyed_right += 1,
        }
    }

    // Deterministic iteration: keyed identities in left-document order first.
    let mut order: Vec<TableIdentity> = Vec::new();
    for t in left.iter().chain(right.iter()) {
        if let Some(id) = table_identity(t) {
            if !order.contains(&id) {
                order.push(id);
            }
        }
    }

    for id in &order {
        let key = identity_key(id);
        match (left_by_key.get(id), right_by_key.get(id)) {
            (Some(&li), Some(&ri)) => {
                let cell_diffs = diff_table_pair(&left[li], &right[ri], &key);
                let status = if cell_diffs.is_empty() {
                    HtmlTableStatus::Equivalent
                } else {
                    HtmlTableStatus::Differs
                };
                diffs.push(HtmlTableDiff {
                    identity: id.clone(),
                    status,
                    cell_diffs,
                    left_span: Some(left[li].span),
                    right_span: Some(right[ri].span),
                });
            }
            (Some(&li), None) => diffs.push(HtmlTableDiff {
                identity: id.clone(),
                status: HtmlTableStatus::MissingRight,
                cell_diffs: Vec::new(),
                left_span: Some(left[li].span),
                right_span: None,
            }),
            (None, Some(&ri)) => diffs.push(HtmlTableDiff {
                identity: id.clone(),
                status: HtmlTableStatus::MissingLeft,
                cell_diffs: Vec::new(),
                left_span: None,
                right_span: Some(right[ri].span),
            }),
            (None, None) => {}
        }
    }

    let total_unkeyed = unkeyed_left + unkeyed_right;
    if unkeyed_left > 0 || unkeyed_right > 0 {
        let reason = format!(
            "{} unkeyed table(s) on left, {} on right; positional pairing skipped",
            unkeyed_left, unkeyed_right
        );
        warnings.push(format!("ambiguous identity: {reason}"));
        diffs.push(HtmlTableDiff {
            identity: TableIdentity::AmbiguousUnkeyed(total_unkeyed),
            status: HtmlTableStatus::AmbiguousIdentity,
            cell_diffs: Vec::new(),
            left_span: None,
            right_span: None,
        });
    }

    let compared = diffs
        .iter()
        .filter(|d| !matches!(d.status, HtmlTableStatus::AmbiguousIdentity))
        .count();
    // Explicitly guard the invariant: a semantic header/data change always
    // makes the report non-equivalent.
    let has_header_change = diffs.iter().any(|d| {
        d.cell_diffs
            .iter()
            .any(|c| c.kind == HtmlCellDiffKind::HeaderChanged)
    });
    let equivalent = compared > 0
        && !has_header_change
        && diffs
            .iter()
            .all(|d| d.status == HtmlTableStatus::Equivalent);
    let applicable = false;

    HtmlTableReport {
        read_only: true,
        applicable,
        equivalent,
        table_diffs: diffs,
        warnings,
    }
}

// ---------------------------------------------------------------------------
// Byte decoding (encoding_rs)
// ---------------------------------------------------------------------------

/// Maximum number of leading bytes inspected when sniffing `<meta charset>`
/// declarations from raw HTML bytes.
const CHARSET_SNIFF_LIMIT: usize = 2048;

/// Find the byte offset just past the closing `>` of a tag body, ignoring `>`
/// characters inside single- or double-quoted attribute values. Returns `None`
/// when the tag is not terminated within `body`.
fn find_tag_end(body: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    for (i, ch) in body.char_indices() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                }
            }
            None => {
                if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                } else if ch == '>' {
                    return Some(i + 1);
                }
            }
        }
    }
    None
}

/// Extract a charset label from one already-lowercased `<meta ...>` tag.
/// Recognizes direct `charset=...` attributes (quoted or unquoted) and
/// `content="text/html; charset=..."` declarations.
fn charset_in_meta_tag(tag: &str) -> Option<String> {
    let bytes = tag.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel) = tag[search_from..].find("charset") {
        let idx = search_from + rel;
        let keyword_end = idx + "charset".len();
        let prev_ok = idx == 0
            || !(bytes[idx - 1].is_ascii_alphanumeric()
                || bytes[idx - 1] == b'-'
                || bytes[idx - 1] == b'_');
        let mut pos = keyword_end;
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if !prev_ok || bytes.get(pos).copied() != Some(b'=') {
            search_from = keyword_end;
            continue;
        }
        pos += 1;
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        let quote = match bytes.get(pos).copied() {
            Some(b'"') => {
                pos += 1;
                Some('"')
            }
            Some(b'\'') => {
                pos += 1;
                Some('\'')
            }
            _ => None,
        };
        let rest = &tag[pos..];
        let mut value_end = rest.len();
        for (off, ch) in rest.char_indices() {
            let stop = match quote {
                Some(q) => ch == q,
                None => ch.is_whitespace() || matches!(ch, ';' | '>' | '"' | '\''),
            };
            if stop {
                value_end = off;
                break;
            }
        }
        let label = rest[..value_end].trim();
        if !label.is_empty() {
            return Some(label.to_string());
        }
        search_from = keyword_end;
    }
    None
}

/// Sniff a `<meta ... charset=...>` declaration from the leading prefix of raw
/// HTML bytes, case-insensitively.
fn sniff_meta_charset(bytes: &[u8]) -> Option<String> {
    let limit = bytes.len().min(CHARSET_SNIFF_LIMIT);
    let prefix = String::from_utf8_lossy(&bytes[..limit]).to_ascii_lowercase();
    let mut search_from = 0usize;
    while search_from < prefix.len() {
        let rel = match prefix[search_from..].find("<meta") {
            Some(rel) => rel,
            None => break,
        };
        let start = search_from + rel;
        let body_start = start + 5;
        let after = prefix.as_bytes().get(body_start).copied();
        if let Some(b) = after {
            if !(b.is_ascii_whitespace() || b == b'/' || b == b'>') {
                search_from = body_start;
                continue;
            }
        }
        let end = match find_tag_end(&prefix[body_start..]) {
            Some(rel_end) => body_start + rel_end,
            None => prefix.len(),
        };
        if let Some(label) = charset_in_meta_tag(&prefix[start..end]) {
            return Some(label);
        }
        search_from = end.max(body_start);
    }
    None
}

/// Decode raw HTML bytes into a UTF-8 string, returning the decoded text and
/// the name of the encoding that was used.
///
/// Resolution order:
/// 1. A byte-order mark recognized by `encoding_rs::Encoding::for_bom`; the
///    BOM is removed and malformed input is an error.
/// 2. A `<meta ... charset=...>` (or `content="...; charset=..."`) declaration
///    sniffed from the first 2048 bytes and resolved via
///    `encoding_rs::Encoding::for_label`; malformed input is an error.
/// 3. Strict UTF-8 (reported as `"UTF-8"`).
/// 4. GB18030 as a last-resort fallback for legacy Chinese HTML (reported as
///    `"GB18030"`).
///
/// Returns `Err` when the bytes cannot be decoded cleanly by any of the above.
pub fn decode_html_bytes(bytes: &[u8]) -> Result<(String, &'static str), String> {
    if let Some((encoding, _bom_len)) = encoding_rs::Encoding::for_bom(bytes) {
        let (decoded, had_errors) = encoding.decode_with_bom_removal(bytes);
        if had_errors {
            return Err(format!(
                "HTML bytes contain malformed sequences for BOM-declared encoding {}",
                encoding.name()
            ));
        }
        return Ok((decoded.into_owned(), encoding.name()));
    }
    if let Some(label) = sniff_meta_charset(bytes) {
        if let Some(encoding) = encoding_rs::Encoding::for_label(label.as_bytes()) {
            return match encoding.decode_without_bom_handling_and_without_replacement(bytes) {
                Some(decoded) => Ok((decoded.into_owned(), encoding.name())),
                None => Err(format!(
                    "unable to decode HTML bytes cleanly as declared charset '{label}' ({})",
                    encoding.name()
                )),
            };
        }
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        return Ok((text.to_string(), "UTF-8"));
    }
    if let Some(decoded) =
        encoding_rs::GB18030.decode_without_bom_handling_and_without_replacement(bytes)
    {
        return Ok((decoded.into_owned(), "GB18030"));
    }
    Err("unable to decode HTML bytes cleanly".to_string())
}

/// Decode raw HTML bytes with [`decode_html_bytes`] and extract every
/// `<table>` element in document order.
///
/// Returns an empty vector when the bytes cannot be decoded cleanly.
pub fn extract_html_tables_bytes(bytes: &[u8], opts: &HtmlTableOptions) -> Vec<HtmlTable> {
    match decode_html_bytes(bytes) {
        Ok((html, _encoding)) => extract_html_tables(&html, opts),
        Err(_) => Vec::new(),
    }
}

/// Decode two raw HTML byte buffers with [`decode_html_bytes`] and compare
/// every keyed `<table>` pair structurally.
///
/// When either side cannot be decoded cleanly, a non-equivalent
/// [`HtmlTableReport`] carrying decode warnings is returned instead of
/// attempting a comparison.
pub fn compare_html_tables_bytes(
    left_bytes: &[u8],
    right_bytes: &[u8],
    opts: &HtmlTableOptions,
) -> HtmlTableReport {
    let left = decode_html_bytes(left_bytes);
    let right = decode_html_bytes(right_bytes);
    let mut warnings = Vec::new();
    let left_html = match left {
        Ok((html, _encoding)) => Some(html),
        Err(err) => {
            warnings.push(format!("left: HTML decode error: {err}"));
            None
        }
    };
    let right_html = match right {
        Ok((html, _encoding)) => Some(html),
        Err(err) => {
            warnings.push(format!("right: HTML decode error: {err}"));
            None
        }
    };
    match (left_html, right_html) {
        (Some(left_html), Some(right_html)) => compare_html_tables(&left_html, &right_html, opts),
        _ => HtmlTableReport {
            read_only: true,
            applicable: false,
            equivalent: false,
            table_diffs: Vec::new(),
            warnings,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> HtmlTableOptions {
        HtmlTableOptions {
            ignore_whitespace: true,
            case_insensitive_tags: true,
        }
    }

    /// Multi-table page where ONLY table 2's cell changes: table 1 must be
    /// Equivalent while table 2 reports exactly one TextChanged diff.
    #[test]
    fn only_second_table_changed() {
        let left = "<html><body>\
            <table id=\"t1\"><tr><td>a</td></tr></table>\
            <table id=\"t2\"><tr><td>old</td></tr></table>\
            </body></html>";
        let right = "<html><body>\
            <table id=\"t1\"><tr><td>a</td></tr></table>\
            <table id=\"t2\"><tr><td>new</td></tr></table>\
            </body></html>";
        let report = compare_html_tables(left, right, &opts());
        assert!(report.read_only);
        assert!(!report.equivalent);
        assert!(!report.applicable);
        assert_eq!(report.table_diffs.len(), 2);
        assert_eq!(
            report.table_diffs[0].identity,
            TableIdentity::ById("t1".into())
        );
        assert_eq!(report.table_diffs[0].status, HtmlTableStatus::Equivalent);
        assert!(report.table_diffs[0].cell_diffs.is_empty());
        assert_eq!(
            report.table_diffs[1].identity,
            TableIdentity::ById("t2".into())
        );
        assert_eq!(report.table_diffs[1].status, HtmlTableStatus::Differs);
        let d = &report.table_diffs[1].cell_diffs;
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].kind, HtmlCellDiffKind::TextChanged);
        assert_eq!(d[0].left_text.as_deref(), Some("old"));
        assert_eq!(d[0].right_text.as_deref(), Some("new"));
        assert_eq!(d[0].table_key, "id:t2");
        assert_eq!((d[0].row, d[0].col), (0, 0));
    }

    /// colspan/rowspan must advance subsequent cells past occupied slots,
    /// anchoring them at the correct (row, col).
    #[test]
    fn spanning_cells_shift_subsequent_columns() {
        let html = "<table id=\"s\">\
            <tr><td colspan=\"2\">wide</td><td>c</td></tr>\
            <tr><td rowspan=\"2\">tall</td><td rowspan=\"2\">t2</td><td>x</td></tr>\
            <tr><td>y</td><td>z</td></tr>\
            </table>";
        let tables = extract_html_tables(html, &opts());
        assert_eq!(tables.len(), 1);
        let t = &tables[0];
        assert_eq!(t.rows, 3);
        // Row 2 reaches column 3 (rowspans from row 1 occupy cols 0-1 there,
        // pushing "y" to col 2 and "z" to col 3), so grid width is 4.
        assert_eq!(t.cols, 4);
        let anchors: Vec<((usize, usize), &str)> = t
            .cells
            .iter()
            .map(|c| ((c.row, c.col), c.text.as_str()))
            .collect();
        assert_eq!(
            anchors,
            vec![
                ((0, 0), "wide"),
                ((0, 2), "c"),
                ((1, 0), "tall"),
                ((1, 1), "t2"),
                ((1, 2), "x"),
                ((2, 2), "y"),
                ((2, 3), "z"),
            ]
        );
        // 7 cells, but grid slots claimed = 2 + 1 + 2 + 2 + 1 + 1 + 1 = 10.
        assert_eq!(t.covered_grid_count, 10);
        // Every placed cell ends at or before `cols` by construction.
        for c in &t.cells {
            assert!(c.col + c.colspan <= t.cols);
        }
        assert_eq!(t.cells[0].colspan, 2);
        assert_eq!(t.cells[2].rowspan, 2);
    }

    /// A table removed on the right yields MissingRight and forces
    /// equivalent == false, while untouched tables stay Equivalent.
    #[test]
    fn missing_table_reports_missing_right() {
        let left = "<table id=\"t1\"><tr><td>a</td></tr></table>\
                    <table id=\"t2\"><tr><td>b</td></tr></table>";
        let right = "<table id=\"t1\"><tr><td>a</td></tr></table>";
        let report = compare_html_tables(left, right, &opts());
        assert!(!report.equivalent);
        assert!(!report.applicable);
        assert_eq!(report.table_diffs.len(), 2);
        assert_eq!(
            report.table_diffs[0].identity,
            TableIdentity::ById("t1".into())
        );
        assert_eq!(report.table_diffs[0].status, HtmlTableStatus::Equivalent);
        assert_eq!(
            report.table_diffs[1].identity,
            TableIdentity::ById("t2".into())
        );
        assert_eq!(report.table_diffs[1].status, HtmlTableStatus::MissingRight);
        assert!(report.table_diffs[1].cell_diffs.is_empty());
        assert!(report.table_diffs[1].left_span.is_some());
        assert!(report.table_diffs[1].right_span.is_none());
    }

    /// Unkeyed tables on both sides are never positionally guessed: the report
    /// carries one AmbiguousIdentity entry and equivalent == false.
    #[test]
    fn unkeyed_tables_are_ambiguous() {
        let left = "<table><tr><td>a</td></tr></table><table><tr><td>b</td></tr></table>";
        let right = "<table><tr><td>a</td></tr></table>";
        let report = compare_html_tables(left, right, &opts());
        assert!(!report.equivalent);
        assert!(!report.applicable);
        assert_eq!(report.table_diffs.len(), 1);
        let d = &report.table_diffs[0];
        assert_eq!(d.identity, TableIdentity::AmbiguousUnkeyed(3));
        assert_eq!(d.status, HtmlTableStatus::AmbiguousIdentity);
        assert!(d.cell_diffs.is_empty());
        assert!(!report.warnings.is_empty());
    }

    /// Unkeyed tables on only one side are still ambiguous (no guessing).
    #[test]
    fn unkeyed_on_one_side_is_ambiguous() {
        let left = "<table id=\"k\"><tr><td>a</td></tr></table><table><tr><td>b</td></tr></table>";
        let right = "<table id=\"k\"><tr><td>a</td></tr></table>";
        let report = compare_html_tables(left, right, &opts());
        assert!(!report.equivalent);
        assert!(report
            .table_diffs
            .iter()
            .any(|d| d.status == HtmlTableStatus::AmbiguousIdentity));
    }

    /// Deterministic repeat equivalence: identical inputs give identical
    /// reports, twice, with read_only == true and applicable == false.
    #[test]
    fn deterministic_repeat_equivalence() {
        let doc = "<html><body>\
            <table id=\"x\"><caption>Cap</caption><tr><th>h</th></tr>\
            <tr><td>&amp;&#65;&lt;&gt;&quot;&#x27;&nbsp;&#66;</td></tr></table>\
            </body></html>";
        let a = compare_html_tables(doc, doc, &opts());
        let b = compare_html_tables(doc, doc, &opts());
        assert_eq!(a, b);
        assert!(a.read_only);
        assert!(a.equivalent);
        assert!(!a.applicable);
        assert_eq!(a.table_diffs.len(), 1);
        assert_eq!(a.table_diffs[0].status, HtmlTableStatus::Equivalent);

        // Extraction spot-checks: entity decoding + header flag.
        let tables = extract_html_tables(doc, &opts());
        assert_eq!(tables.len(), 1);
        let t = &tables[0];
        assert_eq!(t.caption.as_deref(), Some("Cap"));
        assert_eq!(t.id.as_deref(), Some("x"));
        assert!(t.cells[0].is_header);
        // `&#x27;` decodes to `'`; `&nbsp;` decodes to U+00A0, which
        // `ignore_whitespace` normalization folds into a plain space.
        assert_eq!(t.cells[1].text, "&A<>\"' B");

        // No tables at all: applicable and equivalent must both be false.
        let empty = compare_html_tables("<p>nothing</p>", "<p>nothing</p>", &opts());
        assert!(empty.read_only);
        assert!(!empty.equivalent);
        assert!(!empty.applicable);
        assert!(empty.table_diffs.is_empty());
    }

    /// caption-only tables pair by caption; case-insensitive tag option
    /// controls tag matching; script/style content never yields tables.
    #[test]
    fn caption_pairing_and_tag_case() {
        let left = "<TABLE ID='a'><caption>Q1</caption><tr><td>x</td></tr></TABLE>\
                    <script>var t = '<table><tr><td>fake</td></tr></table>';</script>\
                    <style>table { display: none }</style>";
        let right = "<table id=\"a\"><caption>Q1</caption><tr><td>x</td></tr></table>";
        let report = compare_html_tables(left, right, &opts());
        assert!(report.equivalent && !report.applicable);
        assert_eq!(extract_html_tables(left, &opts()).len(), 1);

        // With case_sensitive_tags, the uppercase tags are invisible.
        let strict = HtmlTableOptions {
            ignore_whitespace: true,
            case_insensitive_tags: false,
        };
        assert!(extract_html_tables(left, &strict).is_empty());
    }

    /// Whitespace normalization option: verbatim vs collapsed comparison.
    #[test]
    fn whitespace_option_behavior() {
        let left = "<table id=\"w\"><tr><td>  hello   world  </td></tr></table>";
        let right = "<table id=\"w\"><tr><td>hello world</td></tr></table>";
        let collapsed = compare_html_tables(left, right, &opts());
        assert!(collapsed.equivalent);
        let verbatim = compare_html_tables(
            left,
            right,
            &HtmlTableOptions {
                ignore_whitespace: false,
                case_insensitive_tags: true,
            },
        );
        assert!(!verbatim.equivalent);
        assert_eq!(verbatim.table_diffs[0].status, HtmlTableStatus::Differs);
    }

    /// Cell added on one side surfaces as LeftOnly/RightOnly at its anchor.
    #[test]
    fn added_and_removed_cells() {
        let left = "<table id=\"c\"><tr><td>a</td><td>b</td></tr></table>";
        let right = "<table id=\"c\"><tr><td>a</td></tr></table>";
        let report = compare_html_tables(left, right, &opts());
        let d = &report.table_diffs[0].cell_diffs;
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].kind, HtmlCellDiffKind::LeftOnly);
        assert_eq!(d[0].col, 1);
        let report2 = compare_html_tables(right, left, &opts());
        assert_eq!(
            report2.table_diffs[0].cell_diffs[0].kind,
            HtmlCellDiffKind::RightOnly
        );
    }

    /// colspan change on an otherwise-identical table is SpanChanged.
    #[test]
    fn span_attribute_change() {
        let left = "<table id=\"g\"><tr><td colspan=\"2\">w</td><td>c</td></tr></table>";
        let right = "<table id=\"g\"><tr><td colspan=\"3\">w</td><td>c</td></tr></table>";
        let report = compare_html_tables(left, right, &opts());
        let d = &report.table_diffs[0].cell_diffs;
        assert_eq!(d[0].kind, HtmlCellDiffKind::SpanChanged);
        // The cell's span covers `<td colspan="2">w</td>` inclusive.
        let open_at = left.find("<td").expect("td present");
        assert_eq!(
            d[0].left_span,
            Some(HtmlSpan {
                start: open_at,
                end: open_at + "<td colspan=\"2\">w</td>".len(),
            })
        );
        assert_eq!(
            d[0].right_span,
            Some(HtmlSpan {
                start: right.find("<td").expect("td present"),
                end: right.find("<td").expect("td present") + "<td colspan=\"3\">w</td>".len(),
            })
        );
    }

    /// Mixed-case raw-text elements must still terminate case-insensitively
    /// when strict tag matching is enabled, instead of swallowing later tables.
    #[test]
    fn raw_text_script_matching_ignores_strict_tag_case() {
        let strict = HtmlTableOptions {
            ignore_whitespace: true,
            case_insensitive_tags: false,
        };
        let html = "<SCRIPT>var t = '<table id=\"fake\"><tr><td>x</td></tr></table>';</ScRiPt>\
                    <table id=\"real\"><tr><td>ok</td></tr></table>";
        let tables = extract_html_tables(html, &strict);
        assert_eq!(tables.len(), 1);
        assert_eq!(tables[0].id.as_deref(), Some("real"));
        assert_eq!(tables[0].cells.len(), 1);
        assert_eq!(tables[0].cells[0].text, "ok");
    }

    /// Pathological span attributes are clamped to sane bounds instead of
    /// allocating an unbounded occupancy grid.
    #[test]
    fn pathological_spans_are_bounded() {
        let html = "<table id=\"huge\"><tr>\
                    <td rowspan=\"1000000000\" colspan=\"1000000\">x</td>\
                    </tr></table>";
        let tables = extract_html_tables(html, &opts());
        assert_eq!(tables.len(), 1);
        let cell = &tables[0].cells[0];
        assert!(cell.rowspan <= MAX_SPAN);
        assert!(cell.colspan <= MAX_SPAN);
        assert!(tables[0].covered_grid_count <= MAX_GRID_SLOTS);
        assert!(tables[0].cols <= MAX_GRID_SLOTS);

        let report = compare_html_tables(html, html, &opts());
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("exceeded maximum span")),
            "expected a clamped-span warning, got {:?}",
            report.warnings
        );
    }

    /// Duplicate `id` attributes keep the first occurrence, warn, and degrade
    /// later tables to unkeyed instead of silently overwriting the first one.
    #[test]
    fn duplicate_id_warns_and_degrades_to_unkeyed() {
        let left = "<table id=\"t1\"><tr><td>first</td></tr></table>\
                    <table id=\"t1\"><tr><td>second</td></tr></table>";
        let right = "<table id=\"t1\"><tr><td>first</td></tr></table>";
        let report = compare_html_tables(left, right, &opts());
        assert!(!report.equivalent);
        assert!(report
            .warnings
            .iter()
            .any(|w| w.contains("duplicate table key") && w.contains("id:t1")));
        let by_id: Vec<_> = report
            .table_diffs
            .iter()
            .filter(|d| d.identity == TableIdentity::ById("t1".into()))
            .collect();
        assert_eq!(by_id.len(), 1);
        assert_eq!(by_id[0].status, HtmlTableStatus::Equivalent);
        assert!(report.table_diffs.iter().any(|d| {
            d.identity == TableIdentity::AmbiguousUnkeyed(1)
                && d.status == HtmlTableStatus::AmbiguousIdentity
        }));
    }

    /// Uppercase raw-text elements are skipped regardless of strict tag
    /// matching, while nested tables are extracted separately with exact
    /// byte spans.
    #[test]
    fn uppercase_script_rawtext_and_nested_table_spans() {
        let strict = HtmlTableOptions {
            ignore_whitespace: true,
            case_insensitive_tags: false,
        };
        let html = "<SCRIPT>var t = '<table id=\"fake\"><tr><td>no</td></tr></table>';</SCRIPT>\
                    <table id=\"outer\"><tr><td>before\
                    <table id=\"inner\"><tr><td>in</td></tr></table>\
                    after</td></tr></table>\
                    <STYLE>table { color: red }</STYLE>";
        let tables = extract_html_tables(html, &strict);
        assert_eq!(tables.len(), 2);
        let outer = &tables[0];
        let inner = &tables[1];
        assert_eq!(outer.id.as_deref(), Some("outer"));
        assert_eq!(inner.id.as_deref(), Some("inner"));

        assert_eq!(outer.rows, 1);
        assert_eq!(outer.cells.len(), 1);
        // Inner-table text ("in") no longer leaks into the outer cell; only
        // the outer cell's own text tokens ("before" + "after") remain.
        assert_eq!(outer.cells[0].text, "beforeafter");
        assert!(!outer.cells[0].text.contains("in"));
        let outer_src = "<table id=\"outer\"><tr><td>before\
                         <table id=\"inner\"><tr><td>in</td></tr></table>\
                         after</td></tr></table>";
        let outer_at = html.find("<table id=\"outer\">").expect("outer table");
        assert_eq!(
            outer.span,
            HtmlSpan {
                start: outer_at,
                end: outer_at + outer_src.len()
            }
        );
        assert_eq!(&html[outer.span.start..outer.span.end], outer_src);

        assert_eq!(inner.rows, 1);
        assert_eq!(inner.cells.len(), 1);
        assert_eq!(inner.cells[0].text, "in");
        let inner_src = "<table id=\"inner\"><tr><td>in</td></tr></table>";
        let inner_at = html.find(inner_src).expect("inner table");
        assert_eq!(
            inner.span,
            HtmlSpan {
                start: inner_at,
                end: inner_at + inner_src.len()
            }
        );
        assert_eq!(&html[inner.span.start..inner.span.end], inner_src);

        // Case-insensitive mode sees the same two real tables (never the
        // script/style fakes).
        let lenient = extract_html_tables(html, &opts());
        assert_eq!(lenient.len(), 2);
    }

    /// HTML5 entities decode via html5ever; spans remain exact byte slices
    /// even with multibyte UTF-8 before the table and `>` inside an attribute
    /// value.
    #[test]
    fn html5_entities_and_byte_accurate_spans() {
        let verbatim = HtmlTableOptions {
            ignore_whitespace: false,
            case_insensitive_tags: true,
        };
        let html = "<p>中文</p><table id=\"e\"><tr>\
                    <td title=\"a>b\">&nbsp;</td><td>&mdash;&#x4E2D;</td>\
                    </tr></table>";
        let tables = extract_html_tables(html, &verbatim);
        assert_eq!(tables.len(), 1);
        let t = &tables[0];
        let table_src = "<table id=\"e\"><tr>\
                         <td title=\"a>b\">&nbsp;</td><td>&mdash;&#x4E2D;</td>\
                         </tr></table>";
        assert_eq!(&html[t.span.start..t.span.end], table_src);
        assert_eq!(t.cells.len(), 2);
        assert_eq!(t.cells[0].text, "\u{A0}");
        assert_eq!(
            &html[t.cells[0].span.start..t.cells[0].span.end],
            "<td title=\"a>b\">&nbsp;</td>"
        );
        assert_eq!(t.cells[1].text, "\u{2014}\u{4E2D}");
        assert_eq!(
            &html[t.cells[1].span.start..t.cells[1].span.end],
            "<td>&mdash;&#x4E2D;</td>"
        );
        assert_eq!(t.cells[0].row, 0);
        assert_eq!(t.cells[0].col, 0);
        assert_eq!(t.cells[1].col, 1);
    }

    /// Unclosed cells/tables auto-close predictably at sibling tags, outer
    /// closing tags, or EOF, and their spans slice the source exactly.
    #[test]
    fn unclosed_cells_and_tables_have_bounded_spans() {
        // Cell closed implicitly by `</tr>`; table span ends at `</table>`.
        let html = "<table id=\"u\"><tr><td>open</tr></table>";
        let tables = extract_html_tables(html, &opts());
        assert_eq!(tables.len(), 1);
        let t = &tables[0];
        assert_eq!(t.cells.len(), 1);
        assert_eq!(t.cells[0].text, "open");
        let td_at = html.find("<td>").unwrap();
        let tr_end = html.find("</tr>").unwrap() + "</tr>".len();
        assert_eq!(
            t.cells[0].span,
            HtmlSpan {
                start: td_at,
                end: tr_end
            }
        );
        assert_eq!(
            &html[t.cells[0].span.start..t.cells[0].span.end],
            "<td>open</tr>"
        );
        assert_eq!(
            t.span,
            HtmlSpan {
                start: 0,
                end: html.len()
            }
        );

        // Cell closed implicitly by `</table>` directly.
        let html2 = "<table id=\"u2\"><tr><td>cell</table>";
        let tables2 = extract_html_tables(html2, &opts());
        let t2 = &tables2[0];
        assert_eq!(t2.cells[0].text, "cell");
        assert_eq!(t2.cells[0].span.end, html2.len());
        assert_eq!(
            &html2[t2.cells[0].span.start..t2.cells[0].span.end],
            "<td>cell</table>"
        );

        // Unclosed cell and unclosed table at EOF.
        let html3 = "<table id=\"eof\"><tr><td>tail";
        let tables3 = extract_html_tables(html3, &opts());
        let t3 = &tables3[0];
        assert_eq!(t3.span.end, html3.len());
        assert_eq!(t3.cells[0].span.end, html3.len());
        assert_eq!(t3.cells[0].text, "tail");
        assert_eq!(
            &html3[t3.cells[0].span.start..t3.cells[0].span.end],
            "<td>tail"
        );

        // A new sibling cell auto-closes the previous unclosed cell at the
        // new tag's start offset.
        let html4 = "<table id=\"sib\"><tr><td>a<td>b</td></tr></table>";
        let tables4 = extract_html_tables(html4, &opts());
        let t4 = &tables4[0];
        assert_eq!(t4.cells.len(), 2);
        let second_td = html4.rfind("<td>").unwrap();
        assert_eq!(t4.cells[0].text, "a");
        assert_eq!(t4.cells[0].span.end, second_td);
        assert_eq!(
            &html4[t4.cells[0].span.start..t4.cells[0].span.end],
            "<td>a"
        );
        assert_eq!(t4.cells[1].text, "b");
        assert_eq!(
            &html4[t4.cells[1].span.start..t4.cells[1].span.end],
            "<td>b</td>"
        );
    }

    /// Text inside a nested `<table>` must never leak into the enclosing
    /// table's open cell, while the nested table is still extracted on its own.
    #[test]
    fn nested_table_text_does_not_leak_into_outer_cell() {
        let html = "<table><tr><td>Outer<table><tr><td>INNER</td></tr></table></td></tr></table>";
        let tables = extract_html_tables(html, &opts());
        assert_eq!(tables.len(), 2);
        let outer = &tables[0];
        let inner = &tables[1];
        assert_eq!(outer.cells.len(), 1);
        assert_eq!(outer.cells[0].text, "Outer");
        assert!(!outer.cells[0].text.contains("INNER"));
        assert_eq!(inner.cells.len(), 1);
        assert_eq!(inner.cells[0].text, "INNER");
    }

    /// Changing a cell from `<th>` to `<td>` (or vice versa) is a semantic
    /// header-role change and must make the report non-equivalent.
    ///
    /// The tables are keyed by `id` because unkeyed tables are intentionally
    /// never paired positionally (see `unkeyed_tables_are_ambiguous`).
    #[test]
    fn header_vs_data_cell_is_detected_as_header_changed() {
        let left = "<table id=\"h\"><tr><th>Name</th></tr></table>";
        let right = "<table id=\"h\"><tr><td>Name</td></tr></table>";
        let report = compare_html_tables(left, right, &opts());
        assert!(!report.equivalent);
        assert_eq!(report.table_diffs.len(), 1);
        let cell_diffs = &report.table_diffs[0].cell_diffs;
        assert_eq!(cell_diffs.len(), 1);
        let diff = &cell_diffs[0];
        assert_eq!(diff.kind, HtmlCellDiffKind::HeaderChanged);
        assert_eq!(diff.left_text.as_deref(), Some("Name"));
        assert_eq!(diff.right_text.as_deref(), Some("Name"));
        assert!(diff.left_span.is_some());
        assert!(diff.right_span.is_some());
        assert_eq!((diff.row, diff.col), (0, 0));
    }

    /// GB18030-encoded HTML bytes declared via `<meta charset="gb18030">`
    /// must decode and compare equivalent to the same UTF-8 HTML document.
    #[test]
    fn gb18030_html_bytes_compare_equivalent_with_utf8() {
        let left_html = "<meta charset=\"gb18030\"><table id=\"p\">\
                         <tr><th>姓名</th><td>张三</td></tr></table>";
        let right_html = "<meta charset=\"utf-8\"><table id=\"p\">\
                          <tr><th>姓名</th><td>张三</td></tr></table>";
        let (left_bytes, _, had_errors) = encoding_rs::GB18030.encode(left_html);
        assert!(
            !had_errors,
            "GB18030 encoding must be lossless for the test document"
        );
        let report = compare_html_tables_bytes(left_bytes.as_ref(), right_html.as_bytes(), &opts());
        assert!(
            report.equivalent,
            "expected equivalent GB18030 vs UTF-8 tables, warnings: {:?}",
            report.warnings
        );
        assert_eq!(report.table_diffs.len(), 1);
        assert_eq!(report.table_diffs[0].status, HtmlTableStatus::Equivalent);
    }

    /// Malformed bytes with a declared charset are rejected by
    /// `decode_html_bytes`, produce an empty extraction, and surface a clear
    /// non-equivalent report with a decode warning.
    #[test]
    fn malformed_bytes_report_decode_warning() {
        let malformed = b"<meta charset=\"utf-8\"><table id=\"x\"><tr><td>\xFF</td></tr></table>";
        assert!(decode_html_bytes(malformed).is_err());
        assert!(extract_html_tables_bytes(malformed, &opts()).is_empty());
        let ok = b"<table id=\"x\"><tr><td>ok</td></tr></table>";
        let report = compare_html_tables_bytes(malformed, ok, &opts());
        assert!(!report.equivalent);
        assert!(!report.applicable);
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.starts_with("left:") && w.contains("decode")),
            "expected left decode warning, got {:?}",
            report.warnings
        );
    }
}
