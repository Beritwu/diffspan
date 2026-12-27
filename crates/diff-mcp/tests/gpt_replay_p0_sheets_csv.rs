//! Offline replay integration tests for `diffspan_diff` lean Markdown output on
//! multi-sheet `.xlsx` workbooks and keyed/sensitive `.csv` inputs.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use diff_mcp::stdio_tools::{StdioToolServer, MCP_PROTOCOL_VERSION};
use serde_json::{json, Value};

static UNIQUE: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = UNIQUE.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "diff_mcp_gpt_replay_p0_{tag}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_file(root: &Path, rel: &str, contents: impl AsRef<[u8]>) -> PathBuf {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    fs::write(&path, contents.as_ref()).expect("write fixture");
    path
}

fn send(server: &mut StdioToolServer, id: i64, method: &str, params: Value) -> Value {
    let line = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    })
    .to_string();
    let reply = server
        .handle_line(&line)
        .unwrap_or_else(|| panic!("request `{method}` must produce a reply"));
    serde_json::from_str(&reply)
        .unwrap_or_else(|error| panic!("invalid reply JSON: {error}: {reply}"))
}

fn initialize(server: &mut StdioToolServer) -> Value {
    send(
        server,
        1,
        "initialize",
        json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "gpt-replay-p0-tests", "version": "0.1.0"},
        }),
    )
}

fn call_tool(server: &mut StdioToolServer, id: i64, name: &str, arguments: Value) -> Value {
    send(
        server,
        id,
        "tools/call",
        json!({"name": name, "arguments": arguments}),
    )
}

fn tool_text(reply: &Value) -> String {
    reply["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("missing content[0].text: {reply}"))
        .to_string()
}

fn structured(reply: &Value) -> &Value {
    &reply["result"]["structuredContent"]
}

const EOCD_SIGNATURE: u32 = 0x0605_4b50;
const CENTRAL_HEADER_SIGNATURE: u32 = 0x0201_4b50;
const LOCAL_HEADER_SIGNATURE: u32 = 0x0403_4b50;

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            let lsb = crc & 1;
            crc >>= 1;
            if lsb == 1 {
                crc ^= 0xEDB8_8320;
            }
        }
    }
    !crc
}

/// Build a valid stored (method 0) ZIP archive in memory for `.xlsx` fixtures.
fn build_stored_zip(members: &[(&str, &[u8])]) -> Vec<u8> {
    struct EntryMeta {
        name: String,
        crc: u32,
        size: u32,
        local_offset: u32,
    }

    let mut out = Vec::new();
    let mut entries = Vec::with_capacity(members.len());
    for &(name, content) in members {
        let name_bytes = name.as_bytes();
        let crc = crc32(content);
        let size = content.len() as u32;
        let local_offset = out.len() as u32;
        out.extend_from_slice(&LOCAL_HEADER_SIGNATURE.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0x0021u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(content);
        entries.push(EntryMeta {
            name: name.to_string(),
            crc,
            size,
            local_offset,
        });
    }
    let cd_start = out.len() as u32;
    for m in &entries {
        out.extend_from_slice(&CENTRAL_HEADER_SIGNATURE.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0x0021u16.to_le_bytes());
        out.extend_from_slice(&m.crc.to_le_bytes());
        out.extend_from_slice(&m.size.to_le_bytes());
        out.extend_from_slice(&m.size.to_le_bytes());
        out.extend_from_slice(&(m.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&m.local_offset.to_le_bytes());
        out.extend_from_slice(m.name.as_bytes());
    }
    let cd_size = (out.len() - cd_start as usize) as u32;
    out.extend_from_slice(&EOCD_SIGNATURE.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_start.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// Build a minimal valid OOXML `.xlsx` package from per-sheet `(cell_ref, value)` pairs.
fn build_xlsx_with_sheets(sheets: &[(&str, &[(&str, &str)])]) -> Vec<u8> {
    let mut workbook_sheets = String::new();
    let mut workbook_rels = String::new();
    let mut sheet_overrides = String::new();
    let mut parts: Vec<(String, Vec<u8>)> = Vec::new();
    for (index, &(name, cells)) in sheets.iter().enumerate() {
        let sheet_id = index + 1;
        let rid = format!("rId{sheet_id}");
        let path = format!("xl/worksheets/sheet{sheet_id}.xml");
        workbook_sheets.push_str(&format!(
            r#"<sheet name="{name}" sheetId="{sheet_id}" r:id="{rid}"/>"#
        ));
        workbook_rels.push_str(&format!(
            r#"<Relationship Id="{rid}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{sheet_id}.xml"/>"#
        ));
        sheet_overrides.push_str(&format!(
            r#"<Override PartName="/{path}" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>"#
        ));
        let mut rows: BTreeMap<u32, String> = BTreeMap::new();
        for &(reference, value) in cells {
            let row_number: u32 = reference
                .chars()
                .filter(|ch| ch.is_ascii_digit())
                .collect::<String>()
                .parse()
                .expect("cell ref must contain a row number");
            let cell_xml = if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
                format!(r#"<c r="{reference}"><v>{value}</v></c>"#)
            } else {
                format!(r#"<c r="{reference}" t="inlineStr"><is><t>{value}</t></is></c>"#)
            };
            rows.entry(row_number).or_default().push_str(&cell_xml);
        }
        let sheet_data: String = rows
            .into_iter()
            .map(|(row_number, cells_xml)| format!(r#"<row r="{row_number}">{cells_xml}</row>"#))
            .collect();
        let sheet_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>{sheet_data}</sheetData></worksheet>"#
        );
        parts.push((path, sheet_xml.into_bytes()));
    }
    let content_types = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>{sheet_overrides}</Types>"#
    );
    let workbook_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>{workbook_sheets}</sheets></workbook>"#
    );
    let rels_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">{workbook_rels}</Relationships>"#
    );
    const ROOT_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"#;
    let mut members: Vec<(&str, &[u8])> = vec![
        ("[Content_Types].xml", content_types.as_bytes()),
        ("_rels/.rels", ROOT_RELS.as_bytes()),
        ("xl/workbook.xml", workbook_xml.as_bytes()),
        ("xl/_rels/workbook.xml.rels", rels_xml.as_bytes()),
    ];
    for (path, bytes) in &parts {
        members.push((path.as_str(), bytes.as_slice()));
    }
    build_stored_zip(&members)
}

#[test]
fn replay_1_multisheet_xlsx_right_attribution_overview_and_stratified_top20() {
    let temp = TempDir::new("xlsx");
    let left_owned: Vec<(String, String)> = (1..=22)
        .map(|index| (format!("A{index}"), format!("left-{index:02}")))
        .collect();
    let left_cells: Vec<(&str, &str)> = left_owned
        .iter()
        .map(|(reference, value)| (reference.as_str(), value.as_str()))
        .collect();
    let right_owned: Vec<(String, String)> = (1..=22)
        .map(|index| (format!("A{index}"), format!("right-{index:02}")))
        .collect();
    let right_cells: Vec<(&str, &str)> = right_owned
        .iter()
        .map(|(reference, value)| (reference.as_str(), value.as_str()))
        .collect();
    let summary_before = [("A1", "v1")];
    let summary_after = [("A1", "v2")];
    let only_right = [
        ("A1", "100"),
        ("A2", "200"),
        ("B1", "new-alpha"),
        ("B2", "new-beta"),
    ];
    let before = build_xlsx_with_sheets(&[
        ("Shared A", left_cells.as_slice()),
        ("Summary", summary_before.as_slice()),
    ]);
    let after = build_xlsx_with_sheets(&[
        ("SharedA", right_cells.as_slice()),
        ("Summary", summary_after.as_slice()),
        ("Only Right", only_right.as_slice()),
    ]);
    write_file(temp.path(), "sheets/before.xlsx", before);
    write_file(temp.path(), "sheets/after.xlsx", after);

    let mut server =
        StdioToolServer::new_high_leverage(temp.path().to_path_buf(), 1_048_576, vec![], None)
            .expect("server");
    initialize(&mut server);

    let reply = call_tool(
        &mut server,
        2,
        "diffspan_diff",
        json!({
            "left": "sheets/before.xlsx",
            "right": "sheets/after.xlsx",
            "mode": "semantic"
        }),
    );
    assert!(reply.get("error").is_none(), "xlsx diff reply: {reply}");
    let markdown = tool_text(&reply);

    let mut saw_right_attributed = false;
    let mut saw_left_attributed = false;
    for line in markdown.lines().filter(|line| line.starts_with("- ")) {
        if line.contains("Only Right!") || line.contains("SharedA!") {
            assert!(
                line.starts_with("- sheets/after.xlsx:"),
                "right-only sheet cell must attribute to after.xlsx: {line}"
            );
            assert!(
                !line.contains("sheets/before.xlsx:"),
                "right-only sheet cell must never attribute to before.xlsx: {line}"
            );
            saw_right_attributed = true;
        }
        if line.contains("Shared A!") {
            assert!(
                line.starts_with("- sheets/before.xlsx:"),
                "left-only sheet cell must attribute to before.xlsx: {line}"
            );
            assert!(
                !line.contains("sheets/after.xlsx:"),
                "left-only sheet cell must never attribute to after.xlsx: {line}"
            );
            saw_left_attributed = true;
        }
    }
    assert!(
        saw_right_attributed,
        "expected right-only cell lines: {markdown}"
    );
    assert!(
        saw_left_attributed,
        "expected left-only cell lines: {markdown}"
    );

    let first_cell_line = markdown
        .lines()
        .position(|line| line.starts_with("- sheets/"))
        .expect("lean markdown must contain cell lines");
    for (index, line) in markdown.lines().enumerate() {
        if line.starts_with("! sheet overview (") || line.starts_with("! sheet ") {
            assert!(
                index < first_cell_line,
                "sheet overview line must precede cell lines: {line}"
            );
        }
    }

    assert!(markdown.contains("! sheet overview ("), "{markdown}");
    assert!(
        markdown.contains("! sheet Only Right [right-only, 4 diffs]"),
        "{markdown}"
    );
    assert!(
        markdown.contains("! sheet Shared A [left-only, 22 diffs, rename-candidate <-> SharedA]"),
        "{markdown}"
    );
    assert!(
        markdown.contains("! sheet SharedA [right-only, 22 diffs, rename-candidate <-> Shared A]"),
        "{markdown}"
    );
    assert!(
        markdown.contains("! sheet Summary [changed, 1 diffs]"),
        "{markdown}"
    );

    let only_right_lines: Vec<&str> = markdown
        .lines()
        .filter(|line| line.starts_with("- ") && line.contains("Only Right!"))
        .collect();
    assert_eq!(only_right_lines.len(), 4, "{markdown}");
    assert!(
        only_right_lines
            .iter()
            .any(|line| line.contains("Only Right!A1") && line.contains("100")),
        "{markdown}"
    );
    assert!(
        only_right_lines
            .iter()
            .any(|line| line.contains("Only Right!A2") && line.contains("200")),
        "{markdown}"
    );
    assert!(
        markdown.contains("more changes omitted from lean view"),
        "{markdown}"
    );

    let summary = structured(&reply);
    assert_eq!(summary["format"], json!("markdown"));
    assert!(
        summary.get("outcome").is_none(),
        "must omit outcome: {summary}"
    );
    assert!(
        summary.get("changes").is_none(),
        "must omit changes: {summary}"
    );
    let summary_text = serde_json::to_string(summary).expect("serialize structuredContent");
    assert!(
        summary_text.len() < 1024,
        "markdown structuredContent must stay compact ({} bytes): {summary_text}",
        summary_text.len()
    );

    let json_reply = call_tool(
        &mut server,
        3,
        "diffspan_diff",
        json!({
            "left": "sheets/before.xlsx",
            "right": "sheets/after.xlsx",
            "mode": "semantic",
            "format": "json"
        }),
    );
    assert!(
        json_reply.get("error").is_none(),
        "xlsx json reply: {json_reply}"
    );
    let json_text = tool_text(&json_reply);
    let json_value: Value = serde_json::from_str(&json_text).expect("json output parses");
    let changes = json_value["outcome"]["result"]["changes"]
        .as_array()
        .unwrap_or_else(|| panic!("expected outcome.result.changes array: {json_text}"));
    assert_eq!(
        changes.len(),
        49,
        "full changes array expected: {json_text}"
    );
    assert!(
        structured(&json_reply)["outcome"]["result"]["changes"].is_array(),
        "json structuredContent must carry full changes"
    );
}

#[test]
fn replay_2_keyed_csv_preserves_row_key_and_masks_sensitive_key() {
    let temp = TempDir::new("csv");
    write_file(
        temp.path(),
        "left.csv",
        b"package,version,notes\nserde,1.0.0,ok\ntokio,1.0.0,ok\nhyper,0.14.0,ok\n",
    );
    write_file(
        temp.path(),
        "right.csv",
        b"package,version,notes\nserde,1.0.1,ok\ntokio,1.0.0,ok\ntower,0.4.0,ok\n",
    );
    let mut server =
        StdioToolServer::new_high_leverage(temp.path().to_path_buf(), 1_048_576, vec![], None)
            .expect("server");
    initialize(&mut server);

    let reply = call_tool(
        &mut server,
        2,
        "diffspan_diff",
        json!({"left": "left.csv", "right": "right.csv", "key": "package"}),
    );
    assert!(reply.get("error").is_none(), "keyed csv reply: {reply}");
    let markdown = tool_text(&reply);
    assert!(
        markdown.contains("row=serde"),
        "keyed CSV must preserve row_key: {markdown}"
    );
    assert!(
        markdown.contains("version"),
        "keyed CSV must preserve column name: {markdown}"
    );
    assert!(
        markdown.contains("1.0.0 -> 1.0.1"),
        "keyed CSV must render value transition: {markdown}"
    );
    assert!(
        markdown.contains("right.csv:") || markdown.contains("left.csv:"),
        "keyed CSV markdown must carry a file:line anchor: {markdown}"
    );

    let sensitive_temp = TempDir::new("csv_sensitive");
    write_file(
        sensitive_temp.path(),
        "left.csv",
        b"package,version,notes\nsecret-key-val,1.0.0,ok\n",
    );
    write_file(
        sensitive_temp.path(),
        "right.csv",
        b"package,version,notes\nsecret-key-val,1.0.1,ok\n",
    );
    let mut sensitive_server = StdioToolServer::new_high_leverage(
        sensitive_temp.path().to_path_buf(),
        1_048_576,
        vec!["package".to_string(), "notes".to_string()],
        None,
    )
    .expect("sensitive server");
    initialize(&mut sensitive_server);

    let sensitive_reply = call_tool(
        &mut sensitive_server,
        2,
        "diffspan_diff",
        json!({"left": "left.csv", "right": "right.csv", "key": "package"}),
    );
    assert!(
        sensitive_reply.get("error").is_none(),
        "sensitive csv reply: {sensitive_reply}"
    );
    let sensitive_markdown = tool_text(&sensitive_reply);
    assert!(
        sensitive_markdown.contains("row=[REDACTED]"),
        "sensitive key column must mask row_key: {sensitive_markdown}"
    );
    assert!(
        !sensitive_markdown.contains("secret-key-val"),
        "sensitive row_key must never appear in markdown: {sensitive_markdown}"
    );
    let sensitive_structured = structured(&sensitive_reply);
    let sensitive_structured_text =
        serde_json::to_string(sensitive_structured).expect("serialize structuredContent");
    assert!(
        !sensitive_structured_text.contains("secret-key-val"),
        "sensitive row_key must never appear in structuredContent: {sensitive_structured_text}"
    );
}
