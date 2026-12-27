//! Strict allowlist SVG sanitizer for AI-authored canvas diagrams.
//!
//! Neutralizes active content, event handlers, external references, CSS
//! injection, DTD/entity attacks, XML comments, processing instructions, and
//! element-count denial-of-service payloads using pure Rust with zero unsafe
//! code and zero external dependencies.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Maximum number of SVG elements emitted per sanitized diagram.
pub const MAX_SVG_ELEMENTS: usize = 500;

/// Strict allowlist of permitted SVG element names (all lowercase).
const ALLOWED_TAGS: &[&str] = &[
    "svg", "g", "path", "rect", "circle", "ellipse", "line", "polyline", "polygon", "text",
    "tspan", "defs", "marker", "title",
];

/// Dangerous element names whose entire subtrees are dropped.
const DROP_SUBTREE_TAGS: &[&str] = &[
    "script",
    "foreignobject",
    "iframe",
    "style",
    "image",
    "object",
    "embed",
    "applet",
    "audio",
    "video",
    "canvas",
    "template",
    "noscript",
    "textarea",
    "math",
    "noembed",
    "noframes",
    "xmp",
    "animate",
    "set",
    "animatetransform",
    "animatemotion",
    "feimage",
    "link",
    "meta",
    "base",
    "frame",
    "frameset",
    "form",
    "handler",
    "use",
];

/// Strict allowlist of safe geometric/presentation SVG attribute names.
///
/// Lookup is ASCII case-insensitive; emitted attributes use the canonical
/// spelling listed here.
const ALLOWED_ATTRS: &[&str] = &[
    "d",
    "x",
    "y",
    "dx",
    "dy",
    "width",
    "height",
    "cx",
    "cy",
    "r",
    "rx",
    "ry",
    "x1",
    "y1",
    "x2",
    "y2",
    "points",
    "fill",
    "fill-opacity",
    "fill-rule",
    "stroke",
    "stroke-width",
    "stroke-linecap",
    "stroke-linejoin",
    "stroke-dasharray",
    "stroke-opacity",
    "opacity",
    "transform",
    "viewBox",
    "preserveAspectRatio",
    "font-size",
    "font-family",
    "font-weight",
    "text-anchor",
    "dominant-baseline",
    "id",
    "marker-end",
    "marker-start",
    "markerWidth",
    "markerHeight",
    "refX",
    "refY",
    "orient",
    "xmlns",
    "clip-rule",
];

/// Canonical SVG XML namespace allowed exclusively on the `xmlns` attribute.
const SVG_XMLNS: &str = "http://www.w3.org/2000/svg";

/// Dangerous URI scheme substrings checked after entity decoding and
/// stripping ASCII whitespace/control characters.
const FORBIDDEN_SCHEMES: &[&str] = &[
    "javascript:",
    "vbscript:",
    "data:",
    "http://",
    "https://",
    "file://",
];

/// Result of sanitizing one raw SVG payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedSvg {
    /// Sanitized SVG markup containing only allowlisted tags and attributes.
    pub sanitized_svg: String,
    /// Unique lowercase names of tags stripped or dropped (in first-seen order).
    pub removed_tags: Vec<String>,
    /// Count of attributes stripped due to allowlist or value-safety checks.
    pub removed_attrs: usize,
    /// True when the element cap ([`MAX_SVG_ELEMENTS`]) stopped emission.
    pub truncated: bool,
}

/// Sanitize untrusted SVG markup against a strict tag/attribute allowlist.
///
/// Drops entire subtrees of dangerous elements (`<script>`, `<foreignObject>`,
/// `<iframe>`, `<style>`, `<image>`, `<object>`, `<embed>`, etc.), removes
/// unknown tags, strips all `on*` and `style` attributes, blocks forbidden URI
/// schemes and non-local `url(...)` values, discards XML comments, DTD/ENTITY
/// declarations, CDATA sections, and processing instructions, and caps emitted
/// elements at [`MAX_SVG_ELEMENTS`].
#[must_use]
pub fn sanitize_svg(input: &str) -> SanitizedSvg {
    let mut sanitizer = Sanitizer::new(input);
    sanitizer.run();
    SanitizedSvg {
        sanitized_svg: sanitizer.out,
        removed_tags: sanitizer.removed_tags,
        removed_attrs: sanitizer.removed_attrs,
        truncated: sanitizer.truncated,
    }
}

struct Sanitizer<'a> {
    src: &'a str,
    pos: usize,
    out: String,
    removed_tags: Vec<String>,
    removed_attrs: usize,
    truncated: bool,
    element_count: usize,
    /// Stack of open emitted canonical SVG tag names.
    open_stack: Vec<&'static str>,
    /// Stack of dropped-subtree lowercase tag names (active when non-empty).
    drop_stack: Vec<String>,
    /// Nesting depth of allowed tags skipped after hitting [`MAX_SVG_ELEMENTS`].
    truncated_depth: usize,
}

impl<'a> Sanitizer<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            pos: 0,
            out: String::with_capacity(src.len().min(65_536)),
            removed_tags: Vec::new(),
            removed_attrs: 0,
            truncated: false,
            element_count: 0,
            open_stack: Vec::new(),
            drop_stack: Vec::new(),
            truncated_depth: 0,
        }
    }

    fn record_removed_tag(&mut self, tag_lower: &str) {
        if !tag_lower.is_empty()
            && !self.removed_tags.iter().any(|t| t == tag_lower)
            && self.removed_tags.len() < 128
        {
            self.removed_tags.push(tag_lower.to_string());
        }
    }

    fn remaining(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn in_dropped_region(&self) -> bool {
        !self.drop_stack.is_empty() || self.truncated_depth > 0
    }

    fn run(&mut self) {
        let len = self.src.len();
        while self.pos < len {
            let rem = self.remaining();
            let Some(lt_rel) = rem.find('<') else {
                if !self.in_dropped_region() {
                    self.emit_escaped_text(rem);
                }
                self.pos = len;
                break;
            };
            if lt_rel > 0 {
                let text = &rem[..lt_rel];
                if !self.in_dropped_region() {
                    self.emit_escaped_text(text);
                }
                self.pos += lt_rel;
            }
            self.consume_markup();
        }
        // Close any still-open allowlisted tags so emitted XML stays balanced.
        while let Some(tag) = self.open_stack.pop() {
            self.out.push_str("</");
            self.out.push_str(tag);
            self.out.push('>');
        }
    }

    fn consume_markup(&mut self) {
        let rem = self.remaining();
        if rem.starts_with("<!--") {
            self.skip_until("-->", 4);
            return;
        }
        if rem.starts_with("<![CDATA[") {
            self.skip_until("]]>", 9);
            return;
        }
        if rem.starts_with("<?") {
            self.skip_until("?>", 2);
            return;
        }
        if rem.starts_with("<!") {
            self.skip_doctype_or_decl();
            return;
        }
        if rem.starts_with("</") {
            self.consume_end_tag();
            return;
        }
        if let Some(next_ch) = rem[1..].chars().next() {
            if next_ch.is_ascii_alphabetic() {
                self.consume_start_tag();
                return;
            }
        }
        // Stray '<' not starting a valid tag: discard the character safely.
        self.pos += 1;
    }

    fn skip_until(&mut self, terminator: &str, prefix_len: usize) {
        let after = &self.src[self.pos + prefix_len..];
        if let Some(end_rel) = after.find(terminator) {
            self.pos += prefix_len + end_rel + terminator.len();
        } else {
            self.pos = self.src.len();
        }
    }

    fn skip_doctype_or_decl(&mut self) {
        let mut i = self.pos + 2;
        let bytes = self.src.as_bytes();
        let mut bracket_depth: usize = 0;
        let mut quote: Option<u8> = None;
        while i < bytes.len() {
            let b = bytes[i];
            match quote {
                Some(q) => {
                    if b == q {
                        quote = None;
                    }
                }
                None => match b {
                    b'"' | b'\'' => quote = Some(b),
                    b'[' => bracket_depth += 1,
                    b']' => bracket_depth = bracket_depth.saturating_sub(1),
                    b'>' if bracket_depth == 0 => {
                        self.pos = i + 1;
                        return;
                    }
                    _ => {}
                },
            }
            i += 1;
        }
        self.pos = self.src.len();
    }

    fn consume_end_tag(&mut self) {
        let start = self.pos + 2;
        let rem = &self.src[start..];
        let Some(gt_rel) = rem.find('>') else {
            self.pos = self.src.len();
            return;
        };
        let raw_name = rem[..gt_rel].trim();
        self.pos = start + gt_rel + 1;
        let lower = raw_name.to_ascii_lowercase();

        if !self.drop_stack.is_empty() {
            if let Some(idx) = self.drop_stack.iter().rposition(|t| t == &lower) {
                self.drop_stack.truncate(idx);
            }
            return;
        }
        if self.truncated_depth > 0 {
            if canonical_allowed_tag(&lower).is_some() {
                self.truncated_depth -= 1;
            }
            return;
        }
        if let Some(canonical) = canonical_allowed_tag(&lower) {
            if let Some(idx) = self.open_stack.iter().rposition(|&t| t == canonical) {
                while self.open_stack.len() > idx {
                    if let Some(open) = self.open_stack.pop() {
                        self.out.push_str("</");
                        self.out.push_str(open);
                        self.out.push('>');
                    }
                }
            }
        }
    }

    fn consume_start_tag(&mut self) {
        let bytes = self.src.as_bytes();
        let mut i = self.pos + 1;
        while i < bytes.len() && is_tag_name_byte(bytes[i]) {
            i += 1;
        }
        let raw_name = &self.src[self.pos + 1..i];
        let lower = raw_name.to_ascii_lowercase();

        // Parse raw attributes up to matching unquoted '>' (or EOF).
        let (attrs, self_closing, next_pos) = parse_tag_attrs(self.src, i);
        self.pos = next_pos;

        // If already inside a dropped dangerous subtree, track matching nested dangerous tags.
        if !self.drop_stack.is_empty() {
            if is_drop_subtree_tag(&lower) && !self_closing {
                self.drop_stack.push(lower.clone());
            }
            if is_drop_subtree_tag(&lower) || canonical_allowed_tag(&lower).is_none() {
                self.record_removed_tag(&lower);
            }
            self.removed_attrs += attrs.len();
            return;
        }

        // Namespace-prefixed tags (e.g. svg:script, xhtml:iframe) are never allowed.
        if lower.contains(':') {
            let local = lower.rsplit_once(':').map_or(lower.as_str(), |(_, l)| l);
            self.record_removed_tag(&lower);
            self.removed_attrs += attrs.len();
            if is_drop_subtree_tag(local) && !self_closing {
                self.drop_stack.push(lower);
            }
            return;
        }

        if is_drop_subtree_tag(&lower) {
            self.record_removed_tag(&lower);
            self.removed_attrs += attrs.len();
            if !self_closing {
                self.drop_stack.push(lower);
            }
            return;
        }

        let Some(canonical) = canonical_allowed_tag(&lower) else {
            self.record_removed_tag(&lower);
            self.removed_attrs += attrs.len();
            return;
        };

        // Already skipping excess nodes after hitting MAX_SVG_ELEMENTS.
        if self.truncated_depth > 0 {
            self.truncated = true;
            if !self_closing {
                self.truncated_depth += 1;
            }
            return;
        }

        if self.element_count >= MAX_SVG_ELEMENTS {
            self.truncated = true;
            if !self_closing {
                self.truncated_depth = 1;
            }
            return;
        }

        self.element_count += 1;
        self.out.push('<');
        self.out.push_str(canonical);
        for (raw_attr_name, raw_attr_val) in attrs {
            match sanitize_attr(&raw_attr_name, &raw_attr_val) {
                Some((canon_attr, escaped_val)) => {
                    self.out.push(' ');
                    self.out.push_str(canon_attr);
                    self.out.push_str("=\"");
                    self.out.push_str(&escaped_val);
                    self.out.push('"');
                }
                None => {
                    self.removed_attrs += 1;
                }
            }
        }
        if self_closing {
            self.out.push_str("/>");
        } else {
            self.out.push('>');
            self.open_stack.push(canonical);
        }
    }

    fn emit_escaped_text(&mut self, text: &str) {
        if self.open_stack.is_empty() && text.chars().all(char::is_whitespace) {
            // Ignore raw stray whitespace outside root SVG elements.
            return;
        }
        let decoded = decode_entities(text);
        escape_xml_text(&decoded, &mut self.out);
    }
}

fn canonical_allowed_tag(lower: &str) -> Option<&'static str> {
    ALLOWED_TAGS.iter().copied().find(|&t| t == lower)
}

fn is_drop_subtree_tag(lower: &str) -> bool {
    DROP_SUBTREE_TAGS.contains(&lower)
}

fn canonical_allowed_attr(name: &str) -> Option<&'static str> {
    if name.contains(':') {
        return None;
    }
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("on") || lower == "style" {
        return None;
    }
    ALLOWED_ATTRS
        .iter()
        .copied()
        .find(|&allowed| allowed.eq_ignore_ascii_case(&lower))
}

fn is_tag_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':')
}

fn is_attr_name_byte(b: u8) -> bool {
    !b.is_ascii_whitespace() && !matches!(b, b'=' | b'>' | b'/' | b'"' | b'\'' | b'<')
}

/// Parse attributes starting at `pos` right after the tag name until `>` or EOF.
fn parse_tag_attrs(src: &str, mut pos: usize) -> (Vec<(String, String)>, bool, usize) {
    let bytes = src.as_bytes();
    let mut attrs = Vec::new();
    let mut self_closing = false;

    while pos < bytes.len() {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        if bytes[pos] == b'>' {
            pos += 1;
            break;
        }
        if bytes[pos] == b'/' {
            pos += 1;
            while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos < bytes.len() && bytes[pos] == b'>' {
                self_closing = true;
                pos += 1;
                break;
            }
            continue;
        }
        let name_start = pos;
        while pos < bytes.len() && is_attr_name_byte(bytes[pos]) {
            pos += 1;
        }
        if pos == name_start {
            pos += 1;
            continue;
        }
        let attr_name = src[name_start..pos].to_string();
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        let attr_val = if pos < bytes.len() && bytes[pos] == b'=' {
            pos += 1;
            while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos < bytes.len() && matches!(bytes[pos], b'"' | b'\'') {
                let q = bytes[pos];
                pos += 1;
                let val_start = pos;
                while pos < bytes.len() && bytes[pos] != q {
                    pos += 1;
                }
                let val = src[val_start..pos].to_string();
                if pos < bytes.len() && bytes[pos] == q {
                    pos += 1;
                }
                val
            } else {
                let val_start = pos;
                while pos < bytes.len() && !bytes[pos].is_ascii_whitespace() && bytes[pos] != b'>' {
                    pos += 1;
                }
                // Trim trailing '/' only for unquoted `attr=val/>`.
                let mut end = pos;
                if end > val_start
                    && bytes[end - 1] == b'/'
                    && pos < bytes.len()
                    && bytes[pos] == b'>'
                {
                    end -= 1;
                    self_closing = true;
                }
                src[val_start..end].to_string()
            }
        } else {
            String::new()
        };
        attrs.push((attr_name, attr_val));
    }

    (attrs, self_closing, pos)
}

fn sanitize_attr(raw_name: &str, raw_value: &str) -> Option<(&'static str, String)> {
    let canon_name = canonical_allowed_attr(raw_name)?;
    let decoded = decode_entities(raw_value);
    if canon_name == "xmlns" {
        if decoded.trim() == SVG_XMLNS {
            return Some((canon_name, SVG_XMLNS.to_string()));
        }
        return None;
    }
    if canon_name == "id" {
        let trimmed = decoded.trim();
        if trimmed.is_empty()
            || trimmed.len() > 128
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
        {
            return None;
        }
        return Some((canon_name, trimmed.to_string()));
    }
    if !is_safe_attr_value(&decoded) {
        return None;
    }
    let mut escaped = String::with_capacity(decoded.len());
    escape_xml_attr(&decoded, &mut escaped);
    Some((canon_name, escaped))
}

/// Validate that a decoded attribute value contains no forbidden URI schemes,
/// control characters, or non-local `url(...)` references.
fn is_safe_attr_value(decoded: &str) -> bool {
    // Reject ASCII control characters other than standard tab/newline/CR.
    if decoded
        .bytes()
        .any(|b| b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r') || b == 0x7f)
    {
        return false;
    }
    let compacted: String = decoded
        .chars()
        .filter(|ch| !ch.is_ascii_whitespace() && !ch.is_control())
        .map(|ch| ch.to_ascii_lowercase())
        .collect();
    if FORBIDDEN_SCHEMES
        .iter()
        .any(|scheme| compacted.contains(scheme))
    {
        return false;
    }
    if compacted.contains("expression(") {
        return false;
    }
    if compacted.contains("url(") {
        return is_strict_local_url_ref(decoded);
    }
    true
}

/// Accept only an exact local fragment reference `url(#[A-Za-z0-9_-]+)`.
fn is_strict_local_url_ref(decoded: &str) -> bool {
    let trimmed = decoded.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() < 7
        || !bytes[..4].eq_ignore_ascii_case(b"url(")
        || bytes[bytes.len() - 1] != b')'
    {
        return false;
    }
    let inner = &bytes[4..bytes.len() - 1];
    let Some(frag) = inner.strip_prefix(b"#") else {
        return false;
    };
    !frag.is_empty()
        && frag
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Decode common XML/HTML named and numeric character references.
fn decode_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let Some(semi) = after.find(';') else {
            out.push('&');
            rest = after;
            continue;
        };
        if semi > 12 {
            out.push('&');
            rest = after;
            continue;
        }
        let ent = &after[..semi];
        let decoded = if let Some(hex) = ent.strip_prefix("#x").or_else(|| ent.strip_prefix("#X")) {
            u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
        } else if let Some(dec) = ent.strip_prefix('#') {
            dec.parse::<u32>().ok().and_then(char::from_u32)
        } else {
            match ent.to_ascii_lowercase().as_str() {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "colon" => Some(':'),
                "tab" => Some('\t'),
                "newline" => Some('\n'),
                "nbsp" => Some(' '),
                _ => None,
            }
        };
        if let Some(ch) = decoded {
            out.push(ch);
            rest = &after[semi + 1..];
        } else {
            out.push('&');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn escape_xml_text(text: &str, out: &mut String) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') => {}
            c => out.push(c),
        }
    }
}

fn escape_xml_attr(text: &str, out: &mut String) {
    escape_xml_text(text, out);
}

/// Strip raw HTML tags and neutralize dangerous URI schemes inside a markdown note.
#[must_use]
pub fn sanitize_markdown_note(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    let bytes = input.as_bytes();
    let mut drop_html_stack: Vec<String> = Vec::new();

    while pos < bytes.len() {
        let rem = &input[pos..];
        let Some(lt_rel) = rem.find('<') else {
            if drop_html_stack.is_empty() {
                out.push_str(rem);
            }
            break;
        };
        if drop_html_stack.is_empty() {
            out.push_str(&rem[..lt_rel]);
        }
        pos += lt_rel;
        let tag_rem = &input[pos..];
        if let Some(anchor_len) = match_ds_anchor_prefix(tag_rem) {
            if drop_html_stack.is_empty() {
                out.push_str(&tag_rem[..anchor_len]);
            }
            pos += anchor_len;
            continue;
        }
        if let Some(after_comment) = tag_rem.strip_prefix("<!--") {
            if let Some(end) = after_comment.find("-->") {
                pos += 4 + end + 3;
            } else {
                break;
            }
            continue;
        }
        if let Some(end_rel) = tag_rem.find('>') {
            let inner = tag_rem[1..end_rel].trim();
            let is_end = inner.starts_with('/');
            let name_src = inner.trim_start_matches('/').trim();
            let name: String = name_src
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .collect::<String>()
                .to_ascii_lowercase();
            let self_closing = inner.ends_with('/');
            if is_drop_subtree_tag(&name) {
                if is_end {
                    if let Some(idx) = drop_html_stack.iter().rposition(|t| t == &name) {
                        drop_html_stack.truncate(idx);
                    }
                } else if !self_closing {
                    drop_html_stack.push(name);
                }
            }
            pos += end_rel + 1;
        } else {
            // Unclosed '<': emit escaped literal.
            if drop_html_stack.is_empty() {
                out.push_str("&lt;");
            }
            pos += 1;
        }
    }

    neutralize_markdown_uri_schemes(&out)
}

/// Match a syntactically valid `<<DS:[A-Z0-9_]+>>` session anchor prefix and
/// return its byte length so markdown HTML stripping preserves `@ds` anchors.
fn match_ds_anchor_prefix(input: &str) -> Option<usize> {
    let rest = input.strip_prefix("<<DS:")?;
    let end = rest.find(">>")?;
    let inner = &rest[..end];
    if inner.is_empty()
        || !inner
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return None;
    }
    Some(5 + end + 2)
}

/// Neutralize dangerous URI schemes inside markdown links or inline text.
fn neutralize_markdown_uri_schemes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    const BAD_PREFIXES: &[&str] = &["javascript:", "vbscript:", "data:", "file://"];
    while !rest.is_empty() {
        let lower = rest.to_ascii_lowercase();
        let next_bad = BAD_PREFIXES
            .iter()
            .filter_map(|p| lower.find(p).map(|idx| (idx, p.len())))
            .min_by_key(|&(idx, _)| idx);
        let Some((idx, _len)) = next_bad else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..idx]);
        out.push_str("[blocked-uri:]");
        // Skip scheme token up to whitespace or closing delimiter.
        let after = &rest[idx..];
        let skip = after
            .find(|c: char| c.is_ascii_whitespace() || matches!(c, ')' | ']' | '"' | '\'' | '>'))
            .unwrap_or(after.len());
        rest = &after[skip..];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_valid_svg_and_local_url_ref() {
        let raw = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><defs><marker id="localArrow" markerWidth="10" markerHeight="10" refX="8" refY="3" orient="auto"><path d="M0,0 L0,6 L9,3 z" fill="#334155"/></marker></defs><line x1="0" y1="0" x2="80" y2="80" stroke="#334155" stroke-width="2" marker-end="url(#localArrow)"/><text x="10" y="20" font-size="12">OK</text></svg>"##;
        let res = sanitize_svg(raw);
        assert!(res.removed_tags.is_empty(), "{:?}", res.removed_tags);
        assert_eq!(res.removed_attrs, 0);
        assert!(!res.truncated);
        assert!(res.sanitized_svg.contains("url(#localArrow)"));
        assert!(res
            .sanitized_svg
            .contains("xmlns=\"http://www.w3.org/2000/svg\""));
    }

    #[test]
    fn strips_dangerous_subtrees_and_attrs() {
        let raw = r#"<svg><script>alert(1)</script><rect x="0" y="0" width="10" height="10" onclick="evil()" style="fill:red"/><foreignObject><div>boom</div></foreignObject></svg>"#;
        let res = sanitize_svg(raw);
        assert!(!res.sanitized_svg.contains("script"));
        assert!(!res.sanitized_svg.contains("alert(1)"));
        assert!(!res.sanitized_svg.contains("foreignObject"));
        assert!(!res.sanitized_svg.contains("boom"));
        assert!(!res.sanitized_svg.contains("onclick"));
        assert!(!res.sanitized_svg.contains("style="));
        assert!(res.removed_tags.contains(&"script".to_string()));
        assert!(res.removed_tags.contains(&"foreignobject".to_string()));
        assert!(res.removed_attrs >= 2);
    }

    #[test]
    fn strips_markdown_html_and_dangerous_schemes() {
        let raw = "# Title\n<script>alert(1)</script>Click [x](javascript:alert(2)) or file:///etc/passwd";
        let clean = sanitize_markdown_note(raw);
        assert!(!clean.contains("script"));
        assert!(!clean.contains("alert(1)"));
        assert!(!clean.to_ascii_lowercase().contains("javascript:"));
        assert!(!clean.to_ascii_lowercase().contains("file://"));
        assert!(clean.contains("# Title"));
    }

    #[test]
    fn markdown_sanitizer_preserves_valid_ds_anchors_only() {
        let raw = "Token <<DS:SECRET_001>> for <<DS:ENTITY_002>> and <DS:BAD> <b>bold</b> <script><<DS:SECRET_003>></script>";
        let clean = sanitize_markdown_note(raw);
        assert!(clean.contains("<<DS:SECRET_001>>"));
        assert!(clean.contains("<<DS:ENTITY_002>>"));
        assert!(!clean.contains("<DS:BAD>"));
        assert!(!clean.contains("<b>"));
        assert!(!clean.contains("<<DS:SECRET_003>>"));
    }
}
