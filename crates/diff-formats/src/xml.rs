//! XML structural comparison adapter.
//!
//! This module implements a pure-Rust, lossless byte-span XML parser and a
//! structural comparison engine. It handles XML declarations, comments, CDATA
//! sections, self-closing tags, attributes with `'` or `"`, entity unescaping
//! (`&lt;&gt;&amp;&quot;&apos;&#...;`), namespace declarations (`xmlns` and
//! `xmlns:prefix`), and enforces a depth cap of 256.
//!
//! Every element open/full span, every attribute span, and text nodes are
//! recorded with exact byte `Span { start, end }`. Namespace bindings are
//! resolved down the element stack (`prefix -> uri`), computing
//! `(Option<namespace_uri>, local_name)` alongside raw `prefix` for every
//! element and prefixed attribute.
//!
//! # Examples
//!
//! ```
//! use diff_formats::xml::{compare_xml, XmlDiffOptions, XmlError};
//!
//! let left = b"<root><item id=\"1\"/></root>";
//! let right = b"<root><item id=\"2\"/></root>";
//! let options = XmlDiffOptions::default();
//!
//! let result = compare_xml(left, right, &options);
//! assert!(result.is_ok());
//! // The comparison detects the attribute value change.
//! ```

use diff_core::model::ByteSpan;
use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};
use std::collections::BTreeMap;
use std::fmt;

/// Maximum element nesting depth allowed by the parser.
const MAX_DEPTH: usize = 256;

/// A parsed XML element with exact byte spans and namespace resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlElement {
    /// Byte span of the opening tag `<name ...>`.
    pub open_span: ByteSpan,
    /// Byte span of the full element including closing tag, or just the
    /// self-closing tag if self-closing.
    pub full_span: ByteSpan,
    /// Resolved namespace URI, or `None` for the default namespace.
    pub namespace_uri: Option<String>,
    /// Local name without prefix.
    pub local_name: String,
    /// Raw qualified name as written in the document.
    pub raw_name: String,
    /// Attributes in document order.
    pub attributes: Vec<XmlAttribute>,
    /// Text content between open and close tags, or empty for self-closing.
    pub text_content: String,
    /// Byte span of the text content, or empty span if no text.
    pub text_span: ByteSpan,
    /// Child elements in document order.
    pub children: Vec<XmlElement>,
}

/// A parsed XML attribute with exact byte spans and namespace resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlAttribute {
    /// Resolved namespace URI, or `None` for the default namespace.
    pub namespace_uri: Option<String>,
    /// Local name without prefix.
    pub local_name: String,
    /// Raw qualified name as written in the document.
    pub raw_name: String,
    /// Byte span of the attribute name in the opening tag.
    pub name_span: ByteSpan,
    /// Decoded attribute value after entity unescaping.
    pub value: String,
    /// Byte span of the attribute value (including quotes) in the source.
    pub value_span: ByteSpan,
}

/// How sibling elements are compared when their order differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SiblingOrder {
    /// Siblings must appear in the same order; reordering is a difference.
    #[default]
    StrictOrder,
    /// Sibling order is ignored; only the multiset of siblings matters.
    IgnoreSiblingOrder,
}

/// Options controlling XML structural comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlDiffOptions {
    /// How to treat sibling element reordering.
    pub sibling_order: SiblingOrder,
    /// When `true`, `ns1:item` bound to `urn:x` vs `ns2:item` bound to `urn:x`
    /// is structurally equivalent. Changing URI `urn:x` vs `urn:y` is ALWAYS
    /// different, regardless of this setting.
    pub ignore_namespace_prefix_only: bool,
}

impl Default for XmlDiffOptions {
    fn default() -> Self {
        Self {
            sibling_order: SiblingOrder::StrictOrder,
            ignore_namespace_prefix_only: false,
        }
    }
}

/// A located structural difference in the XML tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlDifference {
    /// Element or attribute path locating the difference.
    pub path: String,
    /// Resolved namespace URI of the differing element or attribute, if any.
    pub namespace_uri: Option<String>,
    /// Left-side value for changed or removed text/attributes, if any.
    pub left_value: Option<String>,
    /// Right-side value for changed or added text/attributes, if any.
    pub right_value: Option<String>,
    /// Byte span of the difference on the left side, or `None` if only on right.
    pub left_span: Option<ByteSpan>,
    /// Byte span of the difference on the right side, or `None` if only on left.
    pub right_span: Option<ByteSpan>,
    /// Human-readable description of the difference.
    pub description: String,
}

/// Structural comparison result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlComparison {
    /// Whether the two XML documents are structurally equivalent under the
    /// given [`XmlDiffOptions`].
    pub equivalent: bool,
    /// Located differences in document order.
    pub differences: Vec<XmlDifference>,
}

/// Error returned when XML parsing or comparison fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlError {
    /// Human-readable error message.
    pub message: String,
    /// Byte offset where the error occurred.
    pub offset: usize,
    /// 1-based line number.
    pub line: usize,
    /// 1-based column number.
    pub column: usize,
}

impl fmt::Display for XmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} at line {}, column {} (byte offset {})",
            self.message, self.line, self.column, self.offset
        )
    }
}

impl std::error::Error for XmlError {}

/// Parse an XML document and return its root element.
///
/// Returns an [`XmlError`] with byte offset, line, and column if the input is
/// malformed, unclosed, or has mismatched tags.
///
/// # Errors
///
/// Returns [`XmlError`] for:
/// - Malformed XML (unclosed tags, mismatched tags, invalid syntax).
/// - Exceeding the 256-depth nesting cap.
/// - Invalid UTF-8 input.
pub fn parse_xml(input: &[u8]) -> Result<XmlElement, XmlError> {
    let text = std::str::from_utf8(input)
        .map_err(|e| make_error(input, "invalid UTF-8", e.valid_up_to()))?;
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| parse_document_quick(text))) {
        Ok(result) => result,
        Err(_) => Err(XmlError {
            message: "XML parser panicked unexpectedly".to_string(),
            offset: 0,
            line: 1,
            column: 1,
        }),
    }
}

/// Compare two XML documents structurally under the given options.
///
/// Both documents are parsed first. If either fails to parse, an [`XmlError`]
/// is returned. The comparison then walks both trees in parallel, respecting
/// [`XmlDiffOptions::sibling_order`] and [`XmlDiffOptions::ignore_namespace_prefix_only`].
///
/// # Errors
///
/// Returns [`XmlError`] if either input fails to parse.
pub fn compare_xml(
    left: &[u8],
    right: &[u8],
    options: &XmlDiffOptions,
) -> Result<XmlComparison, XmlError> {
    let left_tree = parse_xml(left)?;
    let right_tree = parse_xml(right)?;

    let mut differences = Vec::new();
    let root_path = format!("/{}", left_tree.local_name);
    compare_elements(
        &left_tree,
        &right_tree,
        &root_path,
        options,
        &mut differences,
    )?;

    Ok(XmlComparison {
        equivalent: differences.is_empty(),
        differences,
    })
}

/// A fully parsed opening tag, before its element body is known.
struct OpenTag {
    /// Raw qualified element name as written in the source.
    raw_name: String,
    /// Resolved namespace URI for the element.
    namespace_uri: Option<String>,
    /// Local element name without prefix.
    local_name: String,
    /// Parsed attributes in document order.
    attributes: Vec<XmlAttribute>,
    /// Namespace bindings active inside this element.
    scope_ns: Vec<(Option<String>, String)>,
    /// Byte span of the opening tag.
    open_span: ByteSpan,
}

/// An element whose opening tag was seen but whose closing tag is pending.
struct OpenFrame {
    /// Raw qualified element name.
    raw_name: String,
    /// Resolved element namespace URI.
    namespace_uri: Option<String>,
    /// Resolved element local name.
    local_name: String,
    /// Start offset of the opening tag.
    open_start: usize,
    /// Span of the opening tag.
    open_span: ByteSpan,
    /// Namespace bindings active inside this element.
    scope_ns: Vec<(Option<String>, String)>,
    /// Parsed attributes in document order.
    attributes: Vec<XmlAttribute>,
    /// Accumulated direct text content (untrimmed).
    text_content: String,
    /// Start offset of the first direct text/CDATA/entity event.
    text_span_start: Option<usize>,
    /// End offset of the most recent direct text/CDATA/entity event.
    text_span_end: Option<usize>,
    /// Completed child elements in document order.
    children: Vec<XmlElement>,
}

impl OpenFrame {
    /// Finish this frame into an [`XmlElement`] ending at `close_end`.
    fn finish(self, close_end: usize) -> XmlElement {
        let text_span = match (self.text_span_start, self.text_span_end) {
            (Some(start), Some(end)) => ByteSpan::new(start as u64, end as u64),
            _ => ByteSpan::new(0, 0),
        };
        XmlElement {
            open_span: self.open_span,
            full_span: ByteSpan::new(self.open_start as u64, close_end as u64),
            namespace_uri: self.namespace_uri,
            local_name: self.local_name,
            raw_name: self.raw_name,
            attributes: self.attributes,
            text_content: self.text_content.trim().to_string(),
            text_span,
            children: self.children,
        }
    }
}

/// Parse the document with `quick-xml`, enforcing one root and the depth cap.
fn parse_document_quick(src: &str) -> Result<XmlElement, XmlError> {
    let bytes = src.as_bytes();
    let mut reader = Reader::from_str(src);
    let mut stack: Vec<OpenFrame> = Vec::new();
    let mut root: Option<XmlElement> = None;

    loop {
        let event_start = (reader.buffer_position() as usize).min(src.len());
        let event = match reader.read_event() {
            Ok(event) => event,
            Err(err) => {
                let offset = (reader.buffer_position() as usize).min(src.len());
                let raw = err.to_string();
                let lower = raw.to_ascii_lowercase();
                let message = if lower.contains("mismatch") {
                    format!("mismatched closing tag: {raw}")
                } else if !stack.is_empty() {
                    format!("unclosed or mismatched closing tag: {raw}")
                } else {
                    format!("malformed XML: {raw}")
                };
                return Err(make_error(bytes, &message, offset));
            }
        };
        let event_end = (reader.buffer_position() as usize).min(src.len());
        let raw_event = src.get(event_start..event_end).ok_or_else(|| {
            make_error(
                bytes,
                "invalid UTF-8 boundary in parser event span",
                event_start,
            )
        })?;

        match event {
            Event::Start(tag) => {
                if stack.is_empty() && root.is_some() {
                    return Err(make_error(
                        bytes,
                        "unexpected content after root element",
                        event_start,
                    ));
                }
                let depth = stack.len() + 1;
                if depth > MAX_DEPTH {
                    return Err(make_error(
                        bytes,
                        &format!("element nesting exceeds maximum depth of {MAX_DEPTH}"),
                        event_start,
                    ));
                }
                let parent_scope: &[(Option<String>, String)] = stack
                    .last()
                    .map(|frame| frame.scope_ns.as_slice())
                    .unwrap_or(&[]);
                let open = parse_open_tag(src, &tag, event_start, event_end, parent_scope)?;
                stack.push(OpenFrame {
                    raw_name: open.raw_name,
                    namespace_uri: open.namespace_uri,
                    local_name: open.local_name,
                    open_start: event_start,
                    open_span: open.open_span,
                    scope_ns: open.scope_ns,
                    attributes: open.attributes,
                    text_content: String::new(),
                    text_span_start: None,
                    text_span_end: None,
                    children: Vec::new(),
                });
            }
            Event::Empty(tag) => {
                if stack.is_empty() && root.is_some() {
                    return Err(make_error(
                        bytes,
                        "unexpected content after root element",
                        event_start,
                    ));
                }
                let depth = stack.len() + 1;
                if depth > MAX_DEPTH {
                    return Err(make_error(
                        bytes,
                        &format!("element nesting exceeds maximum depth of {MAX_DEPTH}"),
                        event_start,
                    ));
                }
                let parent_scope: &[(Option<String>, String)] = stack
                    .last()
                    .map(|frame| frame.scope_ns.as_slice())
                    .unwrap_or(&[]);
                let open = parse_open_tag(src, &tag, event_start, event_end, parent_scope)?;
                let span = ByteSpan::new(event_start as u64, event_end as u64);
                let element = XmlElement {
                    open_span: span,
                    full_span: span,
                    namespace_uri: open.namespace_uri,
                    local_name: open.local_name,
                    raw_name: open.raw_name,
                    attributes: open.attributes,
                    text_content: String::new(),
                    text_span: ByteSpan::new(0, 0),
                    children: Vec::new(),
                };
                attach_element(&mut stack, &mut root, element);
            }
            Event::End(tag) => {
                let Some(frame) = stack.pop() else {
                    return Err(make_error(
                        bytes,
                        "unexpected closing tag without matching opening tag",
                        event_start,
                    ));
                };
                let qname = tag.name();
                let closing_name = qname.as_ref();
                let (closing_namespace, closing_local) =
                    resolve_element_qname(closing_name, &frame.scope_ns);
                if frame.local_name != closing_local || frame.namespace_uri != closing_namespace {
                    return Err(make_error(
                        bytes,
                        &format!(
                            "mismatched closing tag: expected `</{}>`, found `</{closing_name}>`",
                            frame.raw_name
                        ),
                        event_start,
                    ));
                }
                let element = frame.finish(event_end);
                attach_element(&mut stack, &mut root, element);
            }
            Event::Text(_) => {
                if stack.is_empty() {
                    if !raw_event.bytes().all(|b| b.is_ascii_whitespace()) {
                        let message = if root.is_none() {
                            "expected `<`"
                        } else {
                            "unexpected content after root element"
                        };
                        return Err(make_error(bytes, message, event_start));
                    }
                } else {
                    let decoded = decode_text_chunk(raw_event)
                        .map_err(|msg| make_error(bytes, &msg, event_start))?;
                    let frame = stack.last_mut().expect("stack non-empty");
                    frame.text_content.push_str(&decoded);
                    mark_text_span(frame, event_start, event_end);
                }
            }
            Event::CData(_) => {
                if stack.is_empty() {
                    return Err(make_error(
                        bytes,
                        "unexpected CDATA section outside root element",
                        event_start,
                    ));
                }
                let content = raw_event
                    .strip_prefix("<![CDATA[")
                    .and_then(|rest| rest.strip_suffix("]]>"))
                    .ok_or_else(|| make_error(bytes, "malformed CDATA section", event_start))?;
                let frame = stack.last_mut().expect("stack non-empty");
                frame.text_content.push_str(content);
                mark_text_span(frame, event_start, event_end);
            }
            Event::GeneralRef(_) => {
                if stack.is_empty() {
                    return Err(make_error(
                        bytes,
                        "unexpected entity reference outside root element",
                        event_start,
                    ));
                }
                let entity = normalize_entity_slice(raw_event)
                    .map_err(|msg| make_error(bytes, &msg, event_start))?;
                let decoded = decode_entity_token(&entity)
                    .map_err(|msg| make_error(bytes, &msg, event_start))?;
                let frame = stack.last_mut().expect("stack non-empty");
                frame.text_content.push_str(&decoded);
                mark_text_span(frame, event_start, event_end);
            }
            Event::Eof => break,
            _ => {
                if raw_event.starts_with("<!DOCTYPE") {
                    return Err(make_error(
                        bytes,
                        "DOCTYPE declarations are not supported",
                        event_start,
                    ));
                }
            }
        }
    }

    if let Some(frame) = stack.last() {
        return Err(make_error(
            bytes,
            &format!(
                "unclosed element `<{}>`: unexpected end of input, expected closing tag",
                frame.raw_name
            ),
            src.len(),
        ));
    }
    root.ok_or_else(|| {
        make_error(
            bytes,
            "unexpected end of input, expected root element",
            src.len(),
        )
    })
}

/// Mark `[start..end]` as the current direct text span of a frame.
fn mark_text_span(frame: &mut OpenFrame, start: usize, end: usize) {
    if frame.text_span_start.is_none() {
        frame.text_span_start = Some(start);
    }
    frame.text_span_end = Some(end);
}

/// Attach a finished element to the current parent frame or as document root.
fn attach_element(stack: &mut [OpenFrame], root: &mut Option<XmlElement>, element: XmlElement) {
    if let Some(parent) = stack.last_mut() {
        parent.children.push(element);
    } else {
        *root = Some(element);
    }
}

/// Parse an opening tag into names, spans, attributes, and namespace scope.
fn parse_open_tag(
    src: &str,
    tag_event: &BytesStart<'_>,
    event_start: usize,
    event_end: usize,
    parent_scope: &[(Option<String>, String)],
) -> Result<OpenTag, XmlError> {
    let bytes = src.as_bytes();
    let raw_tag = src
        .get(event_start..event_end)
        .ok_or_else(|| make_error(bytes, "invalid opening tag span", event_start))?;
    if !raw_tag.starts_with('<') {
        return Err(make_error(bytes, "malformed opening tag", event_start));
    }

    let qname = tag_event.name();
    let raw_name = qname.as_ref().to_string();

    let tag_bytes = raw_tag.as_bytes();
    let mut scan = 1 + raw_name.len();
    if scan > tag_bytes.len() {
        return Err(make_error(bytes, "malformed opening tag", event_start));
    }

    let mut attributes = Vec::new();
    for attr_result in tag_event.attributes() {
        let attr = attr_result.map_err(|err| {
            make_error(bytes, &format!("malformed attribute: {err}"), event_start)
        })?;
        let attr_name = attr.key.as_ref().to_string();

        while scan < tag_bytes.len() && tag_bytes[scan].is_ascii_whitespace() {
            scan += 1;
        }
        let attr_tail = raw_tag
            .get(scan..)
            .ok_or_else(|| make_error(bytes, "malformed attribute span", event_start))?;
        if !attr_tail.starts_with(attr_name.as_str()) {
            return Err(make_error(
                bytes,
                "unable to locate attribute name in opening tag",
                event_start,
            ));
        }
        let name_start = event_start + scan;
        let name_end = name_start + attr_name.len();
        scan += attr_name.len();

        while scan < tag_bytes.len() && tag_bytes[scan].is_ascii_whitespace() {
            scan += 1;
        }
        if scan >= tag_bytes.len() || tag_bytes[scan] != b'=' {
            return Err(make_error(
                bytes,
                "expected `=` after attribute name",
                event_start + scan.min(tag_bytes.len()),
            ));
        }
        scan += 1;
        while scan < tag_bytes.len() && tag_bytes[scan].is_ascii_whitespace() {
            scan += 1;
        }
        if scan >= tag_bytes.len() || (tag_bytes[scan] != b'"' && tag_bytes[scan] != b'\'') {
            return Err(make_error(
                bytes,
                "attribute value must be quoted with `\"` or `'`",
                event_start + scan.min(tag_bytes.len()),
            ));
        }
        let quote = tag_bytes[scan];
        scan += 1;
        let value_start_rel = scan;
        while scan < tag_bytes.len() && tag_bytes[scan] != quote {
            scan += 1;
        }
        if scan >= tag_bytes.len() {
            return Err(make_error(
                bytes,
                "unterminated attribute value",
                event_start + value_start_rel,
            ));
        }
        let value_end_rel = scan;
        scan += 1;
        let value_start = event_start + value_start_rel;
        let value_end = event_start + value_end_rel;

        let value = attr
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(|err| {
                make_error(
                    bytes,
                    &format!("invalid entity reference in attribute value: {err}"),
                    value_start,
                )
            })?
            .into_owned();

        let (namespace_uri, local_name) = match attr_name.split_once(':') {
            Some((prefix, local)) => (Some(prefix.to_string()), local.to_string()),
            None => (None, attr_name.clone()),
        };
        attributes.push(XmlAttribute {
            namespace_uri,
            local_name,
            raw_name: attr_name,
            name_span: ByteSpan::new(name_start as u64, name_end as u64),
            value,
            value_span: ByteSpan::new(value_start as u64, value_end as u64),
        });
    }

    let mut scope_ns = parent_scope.to_vec();
    for attr in &attributes {
        if attr.raw_name == "xmlns" {
            scope_ns.push((None, attr.value.clone()));
        } else if let Some(prefix) = attr.raw_name.strip_prefix("xmlns:") {
            scope_ns.push((Some(prefix.to_string()), attr.value.clone()));
        }
    }
    for attr in &mut attributes {
        if attr.raw_name == "xmlns" || attr.raw_name.starts_with("xmlns:") {
            attr.namespace_uri = Some("http://www.w3.org/2000/xmlns/".to_string());
            if let Some((_, local)) = attr.raw_name.split_once(':') {
                attr.local_name = local.to_string();
            } else {
                attr.local_name = "xmlns".to_string();
            }
        } else {
            let (ns_uri, local) = resolve_attr_qname(&attr.raw_name, &scope_ns);
            attr.namespace_uri = ns_uri;
            attr.local_name = local;
        }
    }

    let (namespace_uri, local_name) = resolve_element_qname(&raw_name, &scope_ns);
    Ok(OpenTag {
        raw_name,
        namespace_uri,
        local_name,
        attributes,
        scope_ns,
        open_span: ByteSpan::new(event_start as u64, event_end as u64),
    })
}

/// Validate a raw entity event slice (`&name;` or `&#...;`).
fn normalize_entity_slice(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('&') && trimmed.ends_with(';') && trimmed.len() >= 3 {
        Ok(trimmed.to_string())
    } else {
        Err("unrecognized entity reference".to_string())
    }
}

/// Decode entity references inside a raw text chunk.
fn decode_text_chunk(raw: &str) -> Result<String, String> {
    let mut out = String::with_capacity(raw.len());
    let mut index = 0usize;
    while index < raw.len() {
        let rest = &raw[index..];
        let ch = rest
            .chars()
            .next()
            .ok_or_else(|| "unexpected end of input".to_string())?;
        if ch == '&' {
            match rest.find(';') {
                Some(semi) => {
                    let entity = &rest[..=semi];
                    out.push_str(&decode_entity_token(entity)?);
                    index += entity.len();
                }
                None => {
                    return Err(if rest.starts_with("&#") {
                        "unterminated numeric entity".to_string()
                    } else {
                        "unrecognized entity reference".to_string()
                    });
                }
            }
        } else {
            out.push(ch);
            index += ch.len_utf8();
        }
    }
    Ok(out)
}

/// Decode a complete entity token such as `&amp;`, `&#65;`, or `&#x4E2D;`.
fn decode_entity_token(entity: &str) -> Result<String, String> {
    let inner = entity
        .strip_prefix('&')
        .and_then(|rest| rest.strip_suffix(';'))
        .ok_or_else(|| "unrecognized entity reference".to_string())?;
    match inner {
        "lt" => return Ok("<".to_string()),
        "gt" => return Ok(">".to_string()),
        "amp" => return Ok("&".to_string()),
        "quot" => return Ok("\"".to_string()),
        "apos" => return Ok("'".to_string()),
        _ => {}
    }
    if let Some(numeric) = inner.strip_prefix('#') {
        let (is_hex, digits) = if let Some(hex) = numeric
            .strip_prefix('x')
            .or_else(|| numeric.strip_prefix('X'))
        {
            (true, hex)
        } else {
            (false, numeric)
        };
        if digits.is_empty() {
            return Err("empty numeric entity".to_string());
        }
        let code_point = if is_hex {
            if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("invalid numeric entity".to_string());
            }
            u32::from_str_radix(digits, 16).map_err(|_| "invalid numeric entity".to_string())?
        } else {
            if !digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid numeric entity".to_string());
            }
            digits
                .parse::<u32>()
                .map_err(|_| "invalid numeric entity".to_string())?
        };
        return char::from_u32(code_point)
            .map(|ch| ch.to_string())
            .ok_or_else(|| "invalid Unicode code point in numeric entity".to_string());
    }
    Err("unrecognized entity reference".to_string())
}

/// Lookup a prefix (or `None` for default namespace) in active scopes.
fn lookup_ns(scope: &[(Option<String>, String)], prefix: Option<&str>) -> Option<String> {
    let wanted = prefix.map(str::to_string);
    scope
        .iter()
        .rev()
        .find(|(p, _)| *p == wanted)
        .map(|(_, uri)| uri.clone())
        .filter(|uri| !uri.is_empty())
}

/// Resolve an element's qualified name against active namespace declarations.
fn resolve_element_qname(
    qname: &str,
    scope: &[(Option<String>, String)],
) -> (Option<String>, String) {
    if let Some((prefix, local)) = qname.split_once(':') {
        let uri = lookup_ns(scope, Some(prefix)).or_else(|| Some(prefix.to_string()));
        (uri, local.to_string())
    } else {
        (lookup_ns(scope, None), qname.to_string())
    }
}

/// Resolve an attribute's qualified name (default namespace does not apply to attributes).
fn resolve_attr_qname(qname: &str, scope: &[(Option<String>, String)]) -> (Option<String>, String) {
    if let Some((prefix, local)) = qname.split_once(':') {
        let uri = lookup_ns(scope, Some(prefix)).or_else(|| Some(prefix.to_string()));
        (uri, local.to_string())
    } else {
        (None, qname.to_string())
    }
}

/// Compare two elements recursively under the given options.
fn compare_elements(
    left: &XmlElement,
    right: &XmlElement,
    path: &str,
    options: &XmlDiffOptions,
    differences: &mut Vec<XmlDifference>,
) -> Result<(), XmlError> {
    // Check namespace and local name match.
    if left.local_name != right.local_name || left.namespace_uri != right.namespace_uri {
        differences.push(XmlDifference {
            path: path.to_string(),
            namespace_uri: left
                .namespace_uri
                .clone()
                .or_else(|| right.namespace_uri.clone()),
            left_value: Some(left.local_name.clone()),
            right_value: Some(right.local_name.clone()),
            left_span: Some(left.full_span),
            right_span: Some(right.full_span),
            description: format!(
                "element name mismatch: `{}{}` vs `{}{}`",
                left.namespace_uri.as_deref().unwrap_or(""),
                left.local_name,
                right.namespace_uri.as_deref().unwrap_or(""),
                right.local_name
            ),
        });
        return Ok(());
    }

    // Compare attributes.
    compare_attributes(left, right, path, options, differences)?;

    // Compare text content.
    if left.text_content != right.text_content {
        differences.push(XmlDifference {
            path: format!("{path}/text()"),
            namespace_uri: left.namespace_uri.clone(),
            left_value: Some(left.text_content.clone()),
            right_value: Some(right.text_content.clone()),
            left_span: Some(left.text_span),
            right_span: Some(right.text_span),
            description: format!(
                "text content mismatch: `{}` vs `{}`",
                left.text_content, right.text_content
            ),
        });
    }

    // Compare children.
    compare_children(left, right, path, options, differences)?;

    Ok(())
}

/// Compare attributes of two elements.
fn compare_attributes(
    left: &XmlElement,
    right: &XmlElement,
    path: &str,
    options: &XmlDiffOptions,
    differences: &mut Vec<XmlDifference>,
) -> Result<(), XmlError> {
    let is_xmlns =
        |attr: &&XmlAttribute| attr.raw_name == "xmlns" || attr.raw_name.starts_with("xmlns:");
    // Build deterministic ordered maps of (namespace, local) -> attribute.
    let left_map: std::collections::BTreeMap<_, _> = left
        .attributes
        .iter()
        .filter(|attr| !(options.ignore_namespace_prefix_only && is_xmlns(attr)))
        .map(|attr| ((attr.namespace_uri.clone(), attr.local_name.clone()), attr))
        .collect();
    let right_map: std::collections::BTreeMap<_, _> = right
        .attributes
        .iter()
        .filter(|attr| !(options.ignore_namespace_prefix_only && is_xmlns(attr)))
        .map(|attr| ((attr.namespace_uri.clone(), attr.local_name.clone()), attr))
        .collect();

    // Check for removed or changed attributes.
    for (key, left_attr) in &left_map {
        let attr_path = format!("{path}/@{}", key.1);
        match right_map.get(key) {
            Some(right_attr) => {
                if left_attr.value != right_attr.value {
                    differences.push(XmlDifference {
                        path: attr_path,
                        namespace_uri: key.0.clone(),
                        left_value: Some(left_attr.value.clone()),
                        right_value: Some(right_attr.value.clone()),
                        left_span: Some(left_attr.value_span),
                        right_span: Some(right_attr.value_span),
                        description: format!(
                            "attribute `{}{}` changed from `{}` to `{}`",
                            key.0.as_deref().unwrap_or(""),
                            key.1,
                            left_attr.value,
                            right_attr.value
                        ),
                    });
                }
            }
            None => {
                differences.push(XmlDifference {
                    path: attr_path,
                    namespace_uri: key.0.clone(),
                    left_value: Some(left_attr.value.clone()),
                    right_value: None,
                    left_span: Some(left_attr.name_span),
                    right_span: None,
                    description: format!(
                        "attribute `{}{}` removed",
                        key.0.as_deref().unwrap_or(""),
                        key.1
                    ),
                });
            }
        }
    }

    // Check for added attributes.
    for (key, right_attr) in &right_map {
        if !left_map.contains_key(key) {
            differences.push(XmlDifference {
                path: format!("{path}/@{}", key.1),
                namespace_uri: key.0.clone(),
                left_value: None,
                right_value: Some(right_attr.value.clone()),
                left_span: None,
                right_span: Some(right_attr.name_span),
                description: format!(
                    "attribute `{}{}` added",
                    key.0.as_deref().unwrap_or(""),
                    key.1
                ),
            });
        }
    }

    Ok(())
}

/// Compare child elements respecting sibling order options.
fn compare_children(
    left: &XmlElement,
    right: &XmlElement,
    path: &str,
    options: &XmlDiffOptions,
    differences: &mut Vec<XmlDifference>,
) -> Result<(), XmlError> {
    match options.sibling_order {
        SiblingOrder::StrictOrder => {
            // Strict positional comparison.
            let max_len = left.children.len().max(right.children.len());
            for i in 0..max_len {
                match (left.children.get(i), right.children.get(i)) {
                    (Some(l), Some(r)) => {
                        let child_path = format!("{path}/{}[{i}]", l.local_name);
                        compare_elements(l, r, &child_path, options, differences)?;
                    }
                    (Some(l), None) => {
                        differences.push(XmlDifference {
                            path: format!("{path}/{}[{i}]", l.local_name),
                            namespace_uri: l.namespace_uri.clone(),
                            left_value: Some(l.local_name.clone()),
                            right_value: None,
                            left_span: Some(l.full_span),
                            right_span: None,
                            description: format!(
                                "child element `{}{}` removed",
                                l.namespace_uri.as_deref().unwrap_or(""),
                                l.local_name
                            ),
                        });
                    }
                    (None, Some(r)) => {
                        differences.push(XmlDifference {
                            path: format!("{path}/{}[{i}]", r.local_name),
                            namespace_uri: r.namespace_uri.clone(),
                            left_value: None,
                            right_value: Some(r.local_name.clone()),
                            left_span: None,
                            right_span: Some(r.full_span),
                            description: format!(
                                "child element `{}{}` added",
                                r.namespace_uri.as_deref().unwrap_or(""),
                                r.local_name
                            ),
                        });
                    }
                    (None, None) => {}
                }
            }
        }
        SiblingOrder::IgnoreSiblingOrder => {
            // Multiset comparison.
            compare_children_unordered(left, right, path, options, differences)?;
        }
    }
    Ok(())
}

/// Deterministic FNV-1a offset basis.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
/// Deterministic FNV-1a prime.
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Maximum rows handled by the cubic Hungarian solver before falling back to
/// deterministic greedy assignment.
const HUNGARIAN_MAX_ROWS: usize = 128;
/// Maximum similarity cost-matrix cells before switching to streaming greedy
/// assignment to keep memory bounded.
const MAX_COST_MATRIX_CELLS: usize = 262_144;

/// Tag grouping key used for unordered sibling pairing.
type TagKey = (Option<String>, String);

/// Write bytes into an FNV-1a hash state.
fn fnv_write_bytes(hash: &mut u64, bytes: &[u8]) {
    for &byte in bytes {
        *hash ^= u64::from(byte);
        *hash = hash.wrapping_mul(FNV_PRIME);
    }
}

/// Write a `u64` into an FNV-1a hash state.
fn fnv_write_u64(hash: &mut u64, value: u64) {
    fnv_write_bytes(hash, &value.to_le_bytes());
}

/// Write a length-prefixed string into an FNV-1a hash state.
fn fnv_write_str(hash: &mut u64, value: &str) {
    fnv_write_u64(hash, value.len() as u64);
    fnv_write_bytes(hash, value.as_bytes());
}

/// Write a length-prefixed optional string into an FNV-1a hash state.
fn fnv_write_opt_str(hash: &mut u64, value: Option<&str>) {
    match value {
        Some(value) => {
            fnv_write_bytes(hash, &[1]);
            fnv_write_str(hash, value);
        }
        None => fnv_write_bytes(hash, &[0]),
    }
}

/// Whether an attribute is an XML namespace declaration.
fn is_xmlns_attribute(attr: &XmlAttribute) -> bool {
    attr.raw_name == "xmlns" || attr.raw_name.starts_with("xmlns:")
}

/// Hash the element's qualified-name identity according to options.
fn hash_element_tag(hash: &mut u64, el: &XmlElement, ignore_ns_prefix_only: bool) {
    fnv_write_opt_str(hash, el.namespace_uri.as_deref());
    if ignore_ns_prefix_only {
        fnv_write_str(hash, &el.local_name);
    } else {
        fnv_write_str(hash, &el.raw_name);
    }
}

/// Hash the element's effective attributes in deterministic key order.
fn hash_element_attributes(hash: &mut u64, el: &XmlElement, ignore_ns_prefix_only: bool) {
    let mut attrs: Vec<&XmlAttribute> = el
        .attributes
        .iter()
        .filter(|attr| !(ignore_ns_prefix_only && is_xmlns_attribute(attr)))
        .collect();
    attrs.sort_by(|a, b| {
        (a.namespace_uri.as_deref(), a.local_name.as_str())
            .cmp(&(b.namespace_uri.as_deref(), b.local_name.as_str()))
    });
    fnv_write_u64(hash, attrs.len() as u64);
    for attr in attrs {
        fnv_write_opt_str(hash, attr.namespace_uri.as_deref());
        fnv_write_str(hash, &attr.local_name);
        fnv_write_str(hash, &attr.value);
    }
}

/// Compute a deterministic bottom-up structural signature for an element.
fn element_signature(el: &XmlElement, ignore_ns_prefix_only: bool) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    hash_element_tag(&mut hash, el, ignore_ns_prefix_only);
    hash_element_attributes(&mut hash, el, ignore_ns_prefix_only);
    fnv_write_str(&mut hash, &el.text_content);
    let mut child_sigs: Vec<u64> = el
        .children
        .iter()
        .map(|child| element_signature(child, ignore_ns_prefix_only))
        .collect();
    child_sigs.sort_unstable();
    fnv_write_u64(&mut hash, child_sigs.len() as u64);
    for child_sig in child_sigs {
        fnv_write_u64(&mut hash, child_sig);
    }
    hash
}

/// Compute the local token hash for one element without its descendants.
fn node_local_token(el: &XmlElement, ignore_ns_prefix_only: bool) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    hash_element_tag(&mut hash, el, ignore_ns_prefix_only);
    hash_element_attributes(&mut hash, el, ignore_ns_prefix_only);
    fnv_write_str(&mut hash, &el.text_content);
    fnv_write_u64(&mut hash, el.children.len() as u64);
    hash
}

/// Compare attributes order-independently the same way comparison does.
fn attributes_structurally_equal(
    left: &XmlElement,
    right: &XmlElement,
    ignore_ns_prefix_only: bool,
) -> bool {
    let left_map: std::collections::BTreeMap<(&Option<String>, &str), &str> = left
        .attributes
        .iter()
        .filter(|attr| !(ignore_ns_prefix_only && is_xmlns_attribute(attr)))
        .map(|attr| {
            (
                (&attr.namespace_uri, attr.local_name.as_str()),
                attr.value.as_str(),
            )
        })
        .collect();
    let right_map: std::collections::BTreeMap<(&Option<String>, &str), &str> = right
        .attributes
        .iter()
        .filter(|attr| !(ignore_ns_prefix_only && is_xmlns_attribute(attr)))
        .map(|attr| {
            (
                (&attr.namespace_uri, attr.local_name.as_str()),
                attr.value.as_str(),
            )
        })
        .collect();
    left_map == right_map
}

/// Exact structural equality for unordered subtrees, including multiset
/// matching of children. Used to verify hash-bucket matches.
fn elements_structurally_equal(
    left: &XmlElement,
    right: &XmlElement,
    ignore_ns_prefix_only: bool,
) -> bool {
    if left.local_name != right.local_name || left.namespace_uri != right.namespace_uri {
        return false;
    }
    if !ignore_ns_prefix_only && left.raw_name != right.raw_name {
        return false;
    }
    if !attributes_structurally_equal(left, right, ignore_ns_prefix_only) {
        return false;
    }
    if left.text_content != right.text_content {
        return false;
    }
    children_multiset_equal(&left.children, &right.children, ignore_ns_prefix_only)
}

/// Check whether two child lists are equal as unordered multisets without
/// recomputing hashes.
fn children_multiset_equal(
    left: &[XmlElement],
    right: &[XmlElement],
    ignore_ns_prefix_only: bool,
) -> bool {
    if left.len() != right.len() {
        return false;
    }
    if left.is_empty() {
        return true;
    }
    let mut right_used = vec![false; right.len()];
    for left_child in left {
        let mut matched = false;
        for (ri, right_child) in right.iter().enumerate() {
            if right_used[ri] {
                continue;
            }
            if elements_structurally_equal(left_child, right_child, ignore_ns_prefix_only) {
                right_used[ri] = true;
                matched = true;
                break;
            }
        }
        if !matched {
            return false;
        }
    }
    true
}

/// Priority-ordered identity attribute kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum IdentityKind {
    /// `xml:id` or the `id` attribute in the XML namespace.
    XmlId,
    /// Unqualified `id`.
    Id,
    /// Unqualified `key`.
    Key,
    /// Unqualified `name`.
    Name,
}

/// Standard identity attribute kinds in priority order.
const IDENTITY_KINDS: [IdentityKind; 4] = [
    IdentityKind::XmlId,
    IdentityKind::Id,
    IdentityKind::Key,
    IdentityKind::Name,
];

/// Extract the value of one identity attribute kind from an element.
fn identity_value(el: &XmlElement, kind: IdentityKind) -> Option<&str> {
    const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";
    for attr in &el.attributes {
        let matched = match kind {
            IdentityKind::XmlId => {
                attr.raw_name == "xml:id"
                    || (attr.namespace_uri.as_deref() == Some(XML_NS) && attr.local_name == "id")
            }
            IdentityKind::Id => attr.raw_name == "id" && attr.namespace_uri.is_none(),
            IdentityKind::Key => attr.raw_name == "key" && attr.namespace_uri.is_none(),
            IdentityKind::Name => attr.raw_name == "name" && attr.namespace_uri.is_none(),
        };
        if matched {
            return Some(attr.value.as_str());
        }
    }
    None
}

/// Tag grouping key for sibling pairing under the given options.
fn sibling_tag_key(el: &XmlElement, ignore_ns_prefix_only: bool) -> TagKey {
    if ignore_ns_prefix_only {
        (el.namespace_uri.clone(), el.local_name.clone())
    } else {
        (el.namespace_uri.clone(), el.raw_name.clone())
    }
}

/// Flat subtree feature summary used for bounded similarity scoring.
struct SimilaritySummary {
    /// Sorted multiset of local node token hashes across the subtree.
    tokens: Vec<u64>,
    /// Number of direct children.
    child_count: usize,
    /// Local token hash of the root of the subtree.
    self_token: u64,
}

/// Recursively collect local node tokens and return the root token.
fn collect_similarity_tokens(
    el: &XmlElement,
    ignore_ns_prefix_only: bool,
    tokens: &mut Vec<u64>,
) -> u64 {
    let token = node_local_token(el, ignore_ns_prefix_only);
    tokens.push(token);
    for child in &el.children {
        collect_similarity_tokens(child, ignore_ns_prefix_only, tokens);
    }
    token
}

/// Build a flat similarity summary for an element subtree.
fn similarity_summary(el: &XmlElement, ignore_ns_prefix_only: bool) -> SimilaritySummary {
    let mut tokens = Vec::new();
    let self_token = collect_similarity_tokens(el, ignore_ns_prefix_only, &mut tokens);
    tokens.sort_unstable();
    SimilaritySummary {
        tokens,
        child_count: el.children.len(),
        self_token,
    }
}

/// Compute a bounded, deterministic similarity cost between two summaries.
fn similarity_cost(left: &SimilaritySummary, right: &SimilaritySummary) -> u64 {
    let mut i = 0;
    let mut j = 0;
    let mut shared = 0u64;
    while i < left.tokens.len() && j < right.tokens.len() {
        match left.tokens[i].cmp(&right.tokens[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                shared += 1;
                i += 1;
                j += 1;
            }
        }
    }
    let symmetric_difference = (left.tokens.len() + right.tokens.len()) as u64 - 2 * shared;
    let child_delta = left.child_count.abs_diff(right.child_count) as u64;
    let self_delta = u64::from(left.self_token != right.self_token);
    symmetric_difference
        .saturating_mul(8)
        .saturating_add(child_delta.saturating_mul(4))
        .saturating_add(self_delta)
}

/// Solve a rectangular assignment where each row is matched to a unique column.
fn hungarian_min_cost(cost: &[Vec<u64>], n: usize, m: usize) -> Vec<usize> {
    let mut u = vec![0i64; n + 1];
    let mut v = vec![0i64; m + 1];
    let mut p = vec![0usize; m + 1];
    let mut way = vec![0usize; m + 1];
    const INF: i64 = i64::MAX / 4;

    for i in 1..=n {
        p[0] = i;
        let mut j0 = 0usize;
        let mut minv = vec![INF; m + 1];
        let mut used = vec![false; m + 1];
        loop {
            used[j0] = true;
            let i0 = p[j0];
            let mut delta = INF;
            let mut j1 = 0usize;
            for j in 1..=m {
                if used[j] {
                    continue;
                }
                let cur = cost[i0 - 1][j - 1] as i64 - u[i0] - v[j];
                if cur < minv[j] {
                    minv[j] = cur;
                    way[j] = j0;
                }
                if minv[j] < delta {
                    delta = minv[j];
                    j1 = j;
                }
            }
            for j in 0..=m {
                if used[j] {
                    u[p[j]] += delta;
                    v[j] -= delta;
                } else {
                    minv[j] -= delta;
                }
            }
            j0 = j1;
            if p[j0] == 0 {
                break;
            }
        }
        loop {
            let j1 = way[j0];
            p[j0] = p[j1];
            j0 = j1;
            if j0 == 0 {
                break;
            }
        }
    }

    let mut assignment = vec![0usize; n];
    for j in 1..=m {
        if p[j] != 0 {
            assignment[p[j] - 1] = j - 1;
        }
    }
    assignment
}

/// Deterministic greedy assignment used only for very large groups.
fn greedy_min_cost(cost: &[Vec<u64>], n: usize, m: usize) -> Vec<usize> {
    let mut used = vec![false; m];
    let mut assignment = vec![0usize; n];
    for row in 0..n {
        let mut best: Option<usize> = None;
        for col in 0..m {
            if used[col] {
                continue;
            }
            if best.is_none_or(|current| cost[row][col] < cost[row][current]) {
                best = Some(col);
            }
        }
        let col = best.unwrap_or(0);
        used[col] = true;
        assignment[row] = col;
    }
    assignment
}

/// Solve assignment on `n <= m` rows, choosing optimal or greedy by size.
fn assign_rows(cost: &[Vec<u64>], n: usize, m: usize) -> Vec<usize> {
    if n > HUNGARIAN_MAX_ROWS {
        greedy_min_cost(cost, n, m)
    } else {
        hungarian_min_cost(cost, n, m)
    }
}

/// Compute a minimum-cost matching returning `(row, col)` pairs covering the
/// smaller side of the matrix.
fn min_cost_pairs(cost: &[Vec<u64>]) -> Vec<(usize, usize)> {
    let rows = cost.len();
    if rows == 0 {
        return Vec::new();
    }
    let cols = cost[0].len();
    if cols == 0 {
        return Vec::new();
    }
    if rows <= cols {
        let assignment = assign_rows(cost, rows, cols);
        assignment.into_iter().enumerate().collect()
    } else {
        let mut transposed = vec![vec![0u64; rows]; cols];
        for (row, row_costs) in cost.iter().enumerate() {
            for (col, &value) in row_costs.iter().enumerate() {
                transposed[col][row] = value;
            }
        }
        let assignment = assign_rows(&transposed, cols, rows);
        assignment
            .into_iter()
            .enumerate()
            .map(|(col, row)| (row, col))
            .collect()
    }
}

/// Pair remaining unmatched same-tag siblings by identity attributes first and
/// structural similarity second.
fn pair_same_tag_group(
    left_children: &[XmlElement],
    right_children: &[XmlElement],
    left_indices: &[usize],
    right_indices: &[usize],
    ignore_ns_prefix_only: bool,
    right_matched: &mut [bool],
    pairs: &mut [Option<usize>],
) {
    // Identity pairing: try standard identity attributes in priority order and
    // only match keys unique on each side among still-unmatched elements.
    for kind in IDENTITY_KINDS {
        let mut left_by_value: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (pos, &li) in left_indices.iter().enumerate() {
            if pairs[li].is_some() {
                continue;
            }
            if let Some(value) = identity_value(&left_children[li], kind) {
                left_by_value.entry(value).or_default().push(pos);
            }
        }
        let mut right_by_value: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (pos, &ri) in right_indices.iter().enumerate() {
            if right_matched[ri] {
                continue;
            }
            if let Some(value) = identity_value(&right_children[ri], kind) {
                right_by_value.entry(value).or_default().push(pos);
            }
        }
        for (value, left_positions) in &left_by_value {
            if left_positions.len() != 1 {
                continue;
            }
            let Some(right_positions) = right_by_value.get(*value) else {
                continue;
            };
            if right_positions.len() != 1 {
                continue;
            }
            let li = left_indices[left_positions[0]];
            let ri = right_indices[right_positions[0]];
            if pairs[li].is_none() && !right_matched[ri] {
                pairs[li] = Some(ri);
                right_matched[ri] = true;
            }
        }
    }

    let remaining_left: Vec<usize> = left_indices
        .iter()
        .copied()
        .filter(|&li| pairs[li].is_none())
        .collect();
    let remaining_right: Vec<usize> = right_indices
        .iter()
        .copied()
        .filter(|&ri| !right_matched[ri])
        .collect();
    if remaining_left.is_empty() || remaining_right.is_empty() {
        return;
    }
    if remaining_left.len() == 1 && remaining_right.len() == 1 {
        let li = remaining_left[0];
        let ri = remaining_right[0];
        pairs[li] = Some(ri);
        right_matched[ri] = true;
        return;
    }

    if remaining_left.len().saturating_mul(remaining_right.len()) <= MAX_COST_MATRIX_CELLS {
        let left_summaries: Vec<SimilaritySummary> = remaining_left
            .iter()
            .map(|&li| similarity_summary(&left_children[li], ignore_ns_prefix_only))
            .collect();
        let right_summaries: Vec<SimilaritySummary> = remaining_right
            .iter()
            .map(|&ri| similarity_summary(&right_children[ri], ignore_ns_prefix_only))
            .collect();
        let mut cost = vec![vec![0u64; right_summaries.len()]; left_summaries.len()];
        for (row, left_summary) in left_summaries.iter().enumerate() {
            for (col, right_summary) in right_summaries.iter().enumerate() {
                cost[row][col] = similarity_cost(left_summary, right_summary);
            }
        }
        for (row, col) in min_cost_pairs(&cost) {
            let li = remaining_left[row];
            let ri = remaining_right[col];
            pairs[li] = Some(ri);
            right_matched[ri] = true;
        }
    } else {
        // Large group: stream similarity costs with bounded memory.
        let right_summaries: Vec<SimilaritySummary> = remaining_right
            .iter()
            .map(|&ri| similarity_summary(&right_children[ri], ignore_ns_prefix_only))
            .collect();
        for &li in &remaining_left {
            let left_summary = similarity_summary(&left_children[li], ignore_ns_prefix_only);
            let mut best: Option<(usize, u64)> = None;
            for (col, &ri) in remaining_right.iter().enumerate() {
                if right_matched[ri] {
                    continue;
                }
                let score = similarity_cost(&left_summary, &right_summaries[col]);
                if best.is_none_or(|(_, best_score)| score < best_score) {
                    best = Some((col, score));
                }
            }
            if let Some((col, _)) = best {
                let ri = remaining_right[col];
                pairs[li] = Some(ri);
                right_matched[ri] = true;
            }
        }
    }
}

/// Compare children ignoring order, using exact-match-first multiset matching.
fn compare_children_unordered(
    left: &XmlElement,
    right: &XmlElement,
    path: &str,
    options: &XmlDiffOptions,
    differences: &mut Vec<XmlDifference>,
) -> Result<(), XmlError> {
    let left_children = &left.children;
    let right_children = &right.children;
    let n_left = left_children.len();
    let n_right = right_children.len();
    if n_left == 0 && n_right == 0 {
        return Ok(());
    }
    let ignore_ns_prefix_only = options.ignore_namespace_prefix_only;

    let left_sigs: Vec<u64> = left_children
        .iter()
        .map(|child| element_signature(child, ignore_ns_prefix_only))
        .collect();
    let right_sigs: Vec<u64> = right_children
        .iter()
        .map(|child| element_signature(child, ignore_ns_prefix_only))
        .collect();

    let mut right_buckets: BTreeMap<(TagKey, u64), Vec<usize>> = BTreeMap::new();
    for (ri, right_child) in right_children.iter().enumerate() {
        let key = (
            sibling_tag_key(right_child, ignore_ns_prefix_only),
            right_sigs[ri],
        );
        right_buckets.entry(key).or_default().push(ri);
    }

    let mut left_matched = vec![false; n_left];
    let mut right_matched = vec![false; n_right];
    let mut pairs: Vec<Option<usize>> = vec![None; n_left];

    // Pass 1: exact structurally identical subtrees via verified hash buckets.
    for (li, left_child) in left_children.iter().enumerate() {
        let key = (
            sibling_tag_key(left_child, ignore_ns_prefix_only),
            left_sigs[li],
        );
        let Some(candidates) = right_buckets.get(&key) else {
            continue;
        };
        for &ri in candidates {
            if right_matched[ri] {
                continue;
            }
            if elements_structurally_equal(left_child, &right_children[ri], ignore_ns_prefix_only) {
                left_matched[li] = true;
                right_matched[ri] = true;
                break;
            }
        }
    }

    // Pass 2: group remaining unmatched siblings by tag for identity and
    // similarity pairing.
    let mut left_by_tag: BTreeMap<TagKey, Vec<usize>> = BTreeMap::new();
    let mut right_by_tag: BTreeMap<TagKey, Vec<usize>> = BTreeMap::new();
    for (li, left_child) in left_children.iter().enumerate() {
        if !left_matched[li] {
            left_by_tag
                .entry(sibling_tag_key(left_child, ignore_ns_prefix_only))
                .or_default()
                .push(li);
        }
    }
    for (ri, right_child) in right_children.iter().enumerate() {
        if !right_matched[ri] {
            right_by_tag
                .entry(sibling_tag_key(right_child, ignore_ns_prefix_only))
                .or_default()
                .push(ri);
        }
    }
    for (tag_key, left_indices) in &left_by_tag {
        let Some(right_indices) = right_by_tag.get(tag_key) else {
            continue;
        };
        pair_same_tag_group(
            left_children,
            right_children,
            left_indices,
            right_indices,
            ignore_ns_prefix_only,
            &mut right_matched,
            &mut pairs,
        );
    }

    // Emit located differences once per finalized pair, preserving left then
    // right document ordering.
    for (li, left_child) in left_children.iter().enumerate() {
        if left_matched[li] {
            continue;
        }
        let child_path = format!("{path}/{}[{li}]", left_child.local_name);
        if let Some(ri) = pairs[li] {
            compare_elements(
                left_child,
                &right_children[ri],
                &child_path,
                options,
                differences,
            )?;
        } else {
            differences.push(XmlDifference {
                path: child_path,
                namespace_uri: left_child.namespace_uri.clone(),
                left_value: Some(left_child.local_name.clone()),
                right_value: None,
                left_span: Some(left_child.full_span),
                right_span: None,
                description: format!(
                    "child element `{}{}` removed",
                    left_child.namespace_uri.as_deref().unwrap_or(""),
                    left_child.local_name
                ),
            });
        }
    }

    for (ri, right_child) in right_children.iter().enumerate() {
        if !right_matched[ri] {
            differences.push(XmlDifference {
                path: format!("{path}/{}[{ri}]", right_child.local_name),
                namespace_uri: right_child.namespace_uri.clone(),
                left_value: None,
                right_value: Some(right_child.local_name.clone()),
                left_span: None,
                right_span: Some(right_child.full_span),
                description: format!(
                    "child element `{}{}` added",
                    right_child.namespace_uri.as_deref().unwrap_or(""),
                    right_child.local_name
                ),
            });
        }
    }

    Ok(())
}

/// Create an [`XmlError`] at a given offset in the input.
fn make_error(input: &[u8], message: &str, offset: usize) -> XmlError {
    let mut line = 1;
    let mut column = 1;
    let prefix = &input[..offset.min(input.len())];
    for ch in String::from_utf8_lossy(prefix).chars() {
        if ch == '\n' {
            line += 1;
            column = 1;
        } else {
            column += 1;
        }
    }
    XmlError {
        message: message.to_string(),
        offset,
        line,
        column,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::time::{Duration, Instant};

    #[test]
    fn chinese_utf8_names_text_attributes_and_spans() {
        let left_xml =
            "<根目录 属性=\"中文值\"><节点 键=\"甲\">你好世界<![CDATA[数据块：测试]]></节点></根目录>";
        let right_xml =
            "<根目录 属性=\"中文值改\"><节点 键=\"乙\">你好世界改<![CDATA[数据块：测试改]]></节点></根目录>";
        let left = left_xml.as_bytes();
        let right = right_xml.as_bytes();

        let root = parse_xml(left).expect("parse Chinese XML");
        assert_eq!(root.raw_name, "根目录");
        assert_eq!(root.local_name, "根目录");
        assert_eq!(root.attributes.len(), 1);
        let root_attr = &root.attributes[0];
        assert_eq!(root_attr.raw_name, "属性");
        assert_eq!(root_attr.local_name, "属性");
        assert_eq!(root_attr.value, "中文值");
        assert_eq!(
            &left[root_attr.value_span.start as usize..root_attr.value_span.end as usize],
            "中文值".as_bytes()
        );
        assert_eq!(
            &left[root_attr.name_span.start as usize..root_attr.name_span.end as usize],
            "属性".as_bytes()
        );

        assert_eq!(root.children.len(), 1);
        let child = &root.children[0];
        assert_eq!(child.raw_name, "节点");
        assert_eq!(child.local_name, "节点");
        assert_eq!(child.attributes.len(), 1);
        assert_eq!(child.attributes[0].raw_name, "键");
        assert_eq!(child.attributes[0].value, "甲");
        assert_eq!(
            &left[child.attributes[0].value_span.start as usize
                ..child.attributes[0].value_span.end as usize],
            "甲".as_bytes()
        );
        assert_eq!(child.text_content, "你好世界数据块：测试");
        let left_text_bytes = &left[child.text_span.start as usize..child.text_span.end as usize];
        assert_eq!(
            left_text_bytes,
            "你好世界<![CDATA[数据块：测试]]>".as_bytes()
        );
        assert!(std::str::from_utf8(left_text_bytes).is_ok());
        assert!(std::str::from_utf8(
            &left[root.open_span.start as usize..root.open_span.end as usize]
        )
        .is_ok());
        assert!(std::str::from_utf8(
            &left[root.full_span.start as usize..root.full_span.end as usize]
        )
        .is_ok());

        let options = XmlDiffOptions {
            sibling_order: SiblingOrder::IgnoreSiblingOrder,
            ignore_namespace_prefix_only: false,
        };
        let comparison = compare_xml(left, right, &options).expect("compare Chinese XML");
        assert!(!comparison.equivalent);
        assert_eq!(comparison.differences.len(), 3);

        let root_attr_diff = comparison
            .differences
            .iter()
            .find(|diff| diff.path == "/根目录/@属性")
            .expect("root attribute difference");
        assert_eq!(root_attr_diff.left_value.as_deref(), Some("中文值"));
        assert_eq!(root_attr_diff.right_value.as_deref(), Some("中文值改"));
        let span = root_attr_diff.left_span.expect("left value span");
        assert_eq!(
            &left[span.start as usize..span.end as usize],
            "中文值".as_bytes()
        );
        let span = root_attr_diff.right_span.expect("right value span");
        assert_eq!(
            &right[span.start as usize..span.end as usize],
            "中文值改".as_bytes()
        );

        let child_attr_diff = comparison
            .differences
            .iter()
            .find(|diff| diff.path == "/根目录/节点[0]/@键")
            .expect("child attribute difference");
        assert_eq!(child_attr_diff.left_value.as_deref(), Some("甲"));
        assert_eq!(child_attr_diff.right_value.as_deref(), Some("乙"));
        let span = child_attr_diff.left_span.expect("left value span");
        assert_eq!(
            &left[span.start as usize..span.end as usize],
            "甲".as_bytes()
        );
        let span = child_attr_diff.right_span.expect("right value span");
        assert_eq!(
            &right[span.start as usize..span.end as usize],
            "乙".as_bytes()
        );

        let text_diff = comparison
            .differences
            .iter()
            .find(|diff| diff.path == "/根目录/节点[0]/text()")
            .expect("text difference");
        assert_eq!(
            text_diff.left_value.as_deref(),
            Some("你好世界数据块：测试")
        );
        assert_eq!(
            text_diff.right_value.as_deref(),
            Some("你好世界改数据块：测试改")
        );
        let span = text_diff.left_span.expect("left text span");
        assert_eq!(
            &left[span.start as usize..span.end as usize],
            "你好世界<![CDATA[数据块：测试]]>".as_bytes()
        );
        let span = text_diff.right_span.expect("right text span");
        assert_eq!(
            &right[span.start as usize..span.end as usize],
            "你好世界改<![CDATA[数据块：测试改]]>".as_bytes()
        );

        for diff in &comparison.differences {
            if let Some(span) = diff.left_span {
                let bytes = &left[span.start as usize..span.end as usize];
                assert!(std::str::from_utf8(bytes).is_ok());
            }
            if let Some(span) = diff.right_span {
                let bytes = &right[span.start as usize..span.end as usize];
                assert!(std::str::from_utf8(bytes).is_ok());
            }
        }
    }

    const WIDE_BRANCHING: usize = 6;
    const WIDE_DEPTH: usize = 6;

    /// Join a sibling-index path into a stable identifier string.
    fn wide_path_key(path: &[usize]) -> String {
        path.iter()
            .map(|index| index.to_string())
            .collect::<Vec<_>>()
            .join("-")
    }

    /// Build one wide-tree node at the given path.
    fn build_wide_node(
        path: &mut Vec<usize>,
        right: bool,
        reverse: bool,
        changed_leaves: &[String],
        changed_attr_path: &str,
    ) -> String {
        let level = path.len();
        if level == WIDE_DEPTH {
            let key = wide_path_key(path);
            let text = if right && changed_leaves.contains(&key) {
                "y"
            } else {
                "x"
            };
            return format!("<a>{text}</a>");
        }

        let key = wide_path_key(path);
        let mut out = String::new();
        out.push_str("<a id=\"");
        out.push_str(&key);
        out.push('"');
        if key == changed_attr_path {
            out.push_str(if right { " k=\"b\"" } else { " k=\"a\"" });
        }
        out.push('>');
        let mut order: Vec<usize> = (0..WIDE_BRANCHING).collect();
        if reverse {
            order.reverse();
        }
        for original_index in order {
            path.push(original_index);
            out.push_str(&build_wide_node(
                path,
                right,
                reverse,
                changed_leaves,
                changed_attr_path,
            ));
            path.pop();
        }
        out.push_str("</a>");
        out
    }

    /// Build a depth-6 branching-6 unordered XML document.
    fn build_wide_doc(
        right: bool,
        reverse: bool,
        changed_leaves: &[String],
        changed_attr_path: &str,
    ) -> String {
        let mut path = Vec::new();
        let mut out = String::from("<r>");
        let mut order: Vec<usize> = (0..WIDE_BRANCHING).collect();
        if reverse {
            order.reverse();
        }
        for original_index in order {
            path.push(original_index);
            out.push_str(&build_wide_node(
                &mut path,
                right,
                reverse,
                changed_leaves,
                changed_attr_path,
            ));
            path.pop();
        }
        out.push_str("</r>");
        out
    }

    #[test]
    fn unordered_similarity_pairs_minimal_edits_without_ids() {
        let left = b"<root>\
            <item><a>alpha</a><b>beta</b></item>\
            <item><a>gamma</a><b>delta</b></item>\
            </root>";
        let right = b"<root>\
            <item><a>gamma</a><b>deltaX</b></item>\
            <item><a>alphaX</a><b>beta</b></item>\
            </root>";
        let options = XmlDiffOptions {
            sibling_order: SiblingOrder::IgnoreSiblingOrder,
            ignore_namespace_prefix_only: false,
        };

        let comparison = compare_xml(left, right, &options).expect("compare similar siblings");
        assert!(!comparison.equivalent);
        assert_eq!(comparison.differences.len(), 2);
        assert!(comparison
            .differences
            .iter()
            .any(|diff| diff.path == "/root/item[0]/a[0]/text()"
                && diff.left_value.as_deref() == Some("alpha")
                && diff.right_value.as_deref() == Some("alphaX")));
        assert!(comparison
            .differences
            .iter()
            .any(|diff| diff.path == "/root/item[1]/b[1]/text()"
                && diff.left_value.as_deref() == Some("delta")
                && diff.right_value.as_deref() == Some("deltaX")));
    }

    #[test]
    fn wide_deep_unordered_performance_and_pairing() {
        let changed_attr_path = "3-2-1-0-4";
        let changed_leaves = vec!["0-0-0-0-0-0".to_string(), "0-0-0-0-0-1".to_string()];
        let left = build_wide_doc(false, false, &changed_leaves, changed_attr_path);
        let right = build_wide_doc(true, true, &changed_leaves, changed_attr_path);
        let options = XmlDiffOptions {
            sibling_order: SiblingOrder::IgnoreSiblingOrder,
            ignore_namespace_prefix_only: false,
        };

        let started = Instant::now();
        let first = compare_xml(left.as_bytes(), right.as_bytes(), &options)
            .expect("wide comparison must succeed");
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(1),
            "wide unordered comparison took {elapsed:?}"
        );

        // Strict determinism across repeated runs.
        let second = compare_xml(left.as_bytes(), right.as_bytes(), &options)
            .expect("second wide comparison must succeed");
        assert_eq!(first, second);
        assert!(!first.equivalent);
        assert_eq!(first.differences.len(), 3);
        assert!(first.differences.iter().all(
            |diff| !diff.description.contains("removed") && !diff.description.contains("added")
        ));

        let paths: BTreeSet<&str> = first
            .differences
            .iter()
            .map(|diff| diff.path.as_str())
            .collect();
        let expected_paths: BTreeSet<&str> = [
            "/r/a[0]/a[0]/a[0]/a[0]/a[0]/a[4]/text()",
            "/r/a[0]/a[0]/a[0]/a[0]/a[0]/a[5]/text()",
            "/r/a[3]/a[2]/a[1]/a[0]/a[4]/@k",
        ]
        .into_iter()
        .collect();
        assert_eq!(paths, expected_paths);

        for diff in &first.differences {
            if let Some(span) = diff.left_span {
                let bytes = &left.as_bytes()[span.start as usize..span.end as usize];
                assert!(std::str::from_utf8(bytes).is_ok());
            }
            if let Some(span) = diff.right_span {
                let bytes = &right.as_bytes()[span.start as usize..span.end as usize];
                assert!(std::str::from_utf8(bytes).is_ok());
            }
        }
    }

    #[test]
    fn entity_references_decode_with_exact_spans() {
        let xml =
            "<根 a=\"&amp;&lt;&gt;&quot;&apos;&#123;&#x4E2D;\">&amp;&lt;&gt;&quot;&apos;&#123;&#x4E2D;</根>";
        let root = parse_xml(xml.as_bytes()).expect("parse entity references");
        let expected = "&<>\"'{中";
        assert_eq!(root.attributes.len(), 1);
        assert_eq!(root.attributes[0].value, expected);
        assert_eq!(
            &xml[root.attributes[0].name_span.start as usize
                ..root.attributes[0].name_span.end as usize],
            "a"
        );
        assert_eq!(
            &xml[root.attributes[0].value_span.start as usize
                ..root.attributes[0].value_span.end as usize],
            "&amp;&lt;&gt;&quot;&apos;&#123;&#x4E2D;"
        );
        assert_eq!(root.text_content, expected);
        assert_eq!(
            &xml[root.text_span.start as usize..root.text_span.end as usize],
            "&amp;&lt;&gt;&quot;&apos;&#123;&#x4E2D;"
        );
        assert_eq!(
            &xml[root.open_span.start as usize..root.open_span.end as usize],
            "<根 a=\"&amp;&lt;&gt;&quot;&apos;&#123;&#x4E2D;\">"
        );
        assert_eq!(
            &xml[root.full_span.start as usize..root.full_span.end as usize],
            xml
        );
    }

    #[test]
    fn invalid_entity_references_fail_closed() {
        assert!(parse_xml(b"<root>&bogus;</root>").is_err());
        assert!(parse_xml(b"<root a=\"&bogus;\"/>").is_err());
        assert!(parse_xml(b"<root>&amp</root>").is_err());
        assert!(parse_xml(b"<root>&#xZZZZ;</root>").is_err());
    }

    #[test]
    fn text_span_covers_direct_text_cdata_and_entities() {
        let xml = "<r>a&amp;b<![CDATA[<c>]]>&#x4E2D;</r>";
        let root = parse_xml(xml.as_bytes()).expect("parse mixed text");
        assert_eq!(root.text_content, "a&b<c>中");
        assert_eq!(
            &xml[root.text_span.start as usize..root.text_span.end as usize],
            "a&amp;b<![CDATA[<c>]]>&#x4E2D;"
        );
    }

    #[test]
    fn depth_257_fails_and_depth_256_parses() {
        let mut too_deep = String::new();
        for _ in 0..257 {
            too_deep.push_str("<n>");
        }
        for _ in 0..257 {
            too_deep.push_str("</n>");
        }
        let error = parse_xml(too_deep.as_bytes()).expect_err("depth 257 must fail");
        assert!(
            error.message.contains("depth"),
            "unexpected error: {}",
            error.message
        );

        let mut at_limit = String::new();
        for _ in 0..256 {
            at_limit.push_str("<n>");
        }
        for _ in 0..256 {
            at_limit.push_str("</n>");
        }
        let root = parse_xml(at_limit.as_bytes()).expect("depth 256 must parse");
        assert_eq!(root.local_name, "n");
    }

    #[test]
    fn unclosed_and_mismatched_tags_report_positions() {
        let mismatched = b"<root>\n  <child></other>\n</root>";
        let error = parse_xml(mismatched).expect_err("mismatched tags must fail");
        assert!(
            error.message.contains("mismatched"),
            "unexpected error: {}",
            error.message
        );
        assert_eq!(error.line, 2);
        assert!(error.column > 0);
        assert!(error.offset > 0);

        let unclosed = b"<root>\n  <child>";
        let error = parse_xml(unclosed).expect_err("unclosed element must fail");
        assert!(
            error.message.contains("unclosed") || error.message.contains("mismatched"),
            "unexpected error: {}",
            error.message
        );
        assert_eq!(error.line, 2);
        assert!(error.column > 0);
        assert!(error.offset > 0);
    }
}
