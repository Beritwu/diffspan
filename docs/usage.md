# DiffSpan CLI and Rust SDK

[Overview](../README.md) · [简体中文协议](protocol.md) · [CLI tests](../crates/diff-cli/tests/wire/main.rs)

The CLI accepts JSON on stdin. All commands below run from the repository root after `cargo build --locked -p diff-cli`. On Windows the executable is `target\debug\diff-cli.exe`. Check `capabilities` before selecting a mode or directory adapter.

```sh
./target/debug/diff-cli capabilities --pretty
```

## Compare files

Start with [a complete request](../fixtures/request.json). The `request` object defines the comparison rules, resource limits and labels. The `input` object supplies the actual bytes or paths. For a file pair, replace the entire `input` value with the following object.

```json
{
  "kind": "files",
  "left_path": "before/settings.txt",
  "right_path": "after/settings.txt"
}
```

Use paths relative to the CLI's working directory or absolute paths. Update the labels under `request.left.locator`, `request.right.locator` and `request.scope` to match your own files. Save the complete request as `pair.json`.

```sh
./target/debug/diff-cli compare --pretty < pair.json
```

For directories set the top-level `format` to `"local_directory"` and supply `{"kind":"local_directory","left_root":"before","right_root":"after"}` as the input. Keep the report's coverage and per-file errors when aggregating results. Only pass paths the caller is permitted to read. Paths supplied by an untrusted request should not be forwarded to the CLI unchecked.

### Which answer do you need?

| Question | Inspect |
| --- | --- |
| Was the pair processed? | Check `status` and `outcome.kind` before accessing `outcome.result`. |
| Do the bytes differ? | `bytes.verdict`, its basis and coverage. Quick mode can leave content unverified. |
| Do the differences matter to my rules? | `semantic.verdict`, the profile and its rule revision. A missing verdict is inconclusive. |
| Where is the edit? | `changes[].left` and `changes[].right` contain locations when known. Spans are zero-based and end-exclusive. |
| Did I get the whole result? | Check `coverage`, `errors`, `changes_truncated` and `has_more`. A short list of edits can be incomplete. |

The [CSV example](../fixtures/csv.json) treats row order as irrelevant, matches on `id` and applies an absolute tolerance of `0.05` to `score`. CSV record numbers start at 1 after the header. Change `10.04` to `10.06` in a copy of the request to see the rule verdict change.

Use `request.rules.csv.type` with `"text"` or `"decimal"` (the default). With text, `10.00` and `10.0` differ. With decimal they are equivalent. The parser accepts the old example's `value_type` only as an input alias. Providing both names, even with the same value, is invalid. This single-key, single-value-column version rejects the reserved fields `keys`, `columns`, `ignore_columns` and `relative_tolerance`. Older binaries may silently ignore them. Verify the text example when mixing versions.

## Batches and streams

Use `batch` for one document containing `schema_version: "diff-engine/1"` and a `requests` array of complete requests. Use `jsonl` for one compact request per input line. Choose a distinct `request_id` for each request. The following example uses the Python standard library to generate two input lines.

```sh
python -c "import json; [print(json.dumps(json.load(open(p)))) for p in ['fixtures/request.json','fixtures/csv.json']]" | ./target/debug/diff-cli jsonl
```

A request produces `started`, `item` and `finished` events. Use `request_id` to associate each event with its input. Treat an interrupted stream as incomplete. A valid request that fails during comparison can still have exit code 0. Read each response. Exit 1 indicates a framing or I/O problem and exit 2 indicates invalid CLI usage.

## Rust SDK

Run the [walkthrough](../crates/diff-sdk/examples/review.rs) from the workspace.

```sh
cargo run --locked -p diff-sdk --example review
```

For another Rust project, add `diff-sdk` as a path dependency pointing at the checkout's `crates/diff-sdk` and use `serde_json` version 1. This minimal example expects the complete configuration request in `fixtures/request.json` under your project root.

```rust
use diff_sdk::{compare, SdkRequest};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let input = std::fs::read("fixtures/request.json")?;
    let request: SdkRequest = serde_json::from_slice(&input)?;
    let response = compare(&request);
    println!("{}", serde_json::to_string_pretty(&response)?);
    Ok(())
}
```

The SDK's optional `directory` feature enables local traversal. The CLI includes it by default. If you embed the directory backend in a different Cargo workspace, review the pinned dependency override in the [workspace manifest](../Cargo.toml).

## Page through a comparison

Keep one `diff-cli session` process open and send one JSON object per line. Each command uses `protocol_version: "diff-sdk/2"` and `schema_version: "diff-engine/1"`. For `job.create`, put [the sample input](../fixtures/request.json) in `request`. Use the returned `job_id` for `job.status`, `next_page`, `cancel` and `release`.

Omit the first cursor. While `data.page.has_more` is true, send `data.page.next_cursor` as `cursor` on the next request. Check `data.changes_truncated` and `data.coverage_state` even on the last page. Once released, a job returns `job_released` on further reads. Handles and cursors belong to one runtime. See the [session example](protocol.md#8-进程内任务).

## Versioning

The comparison schema is `diff-engine/1`. The SDK capability protocol is `diff-sdk/1`. Keep both labels intact when integrating with DiffSpan. Only depend on features advertised by the running build.
