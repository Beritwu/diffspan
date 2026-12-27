//! Exercise the README examples through the public CLI.
use std::io::Write;
use std::process::{Command, Stdio};

fn compare(request: &[u8]) -> serde_json::Value {
    let mut child = Command::new(env!("CARGO_BIN_EXE_diff-cli"))
        .arg("compare")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start diff-cli");
    child.stdin.take().unwrap().write_all(request).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(response["status"], "completed");
    assert_eq!(response["read_only"], true);
    assert_eq!(response["applicable"], false);
    response
}

#[test]
fn same_size_edit_has_two_source_locations() {
    let response = compare(include_bytes!("../../../fixtures/request.json"));
    assert_eq!(response["request_id"], "budget-change");
    let result = &response["outcome"]["result"];
    assert_eq!(result["bytes"]["verdict"], "different");
    assert_eq!(result["semantic"]["verdict"], "different");
    assert_eq!(result["coverage"]["state"], "complete");
    let edits = result["changes"].as_array().unwrap();
    assert_eq!(edits.len(), 1);
    for side in ["left", "right"] {
        assert_eq!(edits[0][side]["line"], 2);
        assert_eq!(
            edits[0][side]["span"],
            serde_json::json!({"start":12, "end":22})
        );
    }
}

#[test]
fn reordered_rows_preserve_evidence_of_a_within_tolerance_change() {
    let response = compare(include_bytes!("../../../fixtures/csv.json"));
    let result = &response["outcome"]["result"];
    assert_eq!(result["coverage"]["state"], "complete");
    assert_eq!(result["bytes"]["verdict"], "different");
    assert_eq!(result["semantic"]["verdict"], "equivalent");
    let changes = result["changes"].as_array().unwrap();
    assert_eq!(changes.len(), 1);
    let edit = &changes[0];
    assert_eq!(edit["row_key"], "1");
    assert_eq!(edit["column"], "score");
    assert_eq!(edit["left_value"], "10.00");
    assert_eq!(edit["right_value"], "10.04");
    assert_eq!(edit["left_record"], 1);
    assert_eq!(edit["right_record"], 2);
    assert_eq!(edit["importance"], "minor");
}
