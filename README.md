<p align="center">
  <img src="assets/banner.svg" width="100%" alt="DiffSpan">
</p>

<p align="center">
  <a href="https://github.com/Beritwu/diffspan/actions/workflows/ci.yml"><img src="https://github.com/Beritwu/diffspan/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.94%2B-ff896d?logo=rust&amp;logoColor=white" alt="Rust 1.94+"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-46dfb7" alt="MIT"></a>
</p>

<p align="center">
  <b>English</b> · <a href="README.zh-CN.md">简体中文</a> · <a href="#quick-start">Quick start</a> · <a href="#review-a-batch">Batch</a> · <a href="docs/usage.md">SDK</a>
</p>

**DiffSpan** is a read-only Rust library and CLI for comparing files and directories. It reports what changed, where to find it in both versions, and what it couldn't verify.

### A row moved. Did the value change?

An agent regenerated a CSV. Both versions are 25 bytes. Match by `id`, ignore row order and allow a difference of up to `0.05` in `score`.

![Record 1 moved from the first row to the second. Its score changed from 10.00 to 10.04.](assets/csv-spans.svg)

The bytes are **different**. The scores are **equivalent under this rule**. You still get the original values and their byte ranges, `[11, 16)` and `[19, 24)`. [Inspect the input](fixtures/csv.json) or [see the full results](fixtures/review-batch.output.json).

## Quick start

Build with Git, Cargo and Rust 1.94+. The first build fetches dependencies from GitHub and crates.io. The comparison runs locally.

```sh
git clone https://github.com/Beritwu/diffspan.git
cd diffspan
cargo build --locked -p diff-cli
```

**Bash**

```sh
./target/debug/diff-cli compare --pretty < fixtures/csv.json
```

**PowerShell**

```powershell
Get-Content -Raw fixtures/csv.json | .\target\debug\diff-cli.exe compare --pretty
```

In `outcome.result`, inspect `bytes.verdict`, `semantic.verdict`, `coverage.state` and `changes[0]`. Try changing `10.04` to `10.06` in a copy of the request. The rule verdict becomes `different`.

## Review a batch

A single [batch request](fixtures/review-batch.json) covers six cases. The command exits with **0**, yet **two comparisons fail**. Check the individual responses before acting on any result.

```sh
./target/debug/diff-cli batch --pretty < fixtures/review-batch.json
```

<details>
<summary>PowerShell</summary>

```powershell
Get-Content -Raw fixtures/review-batch.json | .\target\debug\diff-cli.exe batch --pretty
```

</details>

| Case | Bytes | Under the rules | Coverage |
| --- | --- | --- | --- |
| Score changes to 10.04 | different | equivalent | complete |
| Exactly at 10.05 | different | equivalent | complete |
| Above tolerance at 10.06 | different | different | complete |
| Duplicate row key | different | unknown | partial · `ambiguous_key` |
| Zero read budget | unknown | unknown | none · `limit_exceeded` |
| [Same-size text edit](fixtures/request.json) | different | different | complete · line 2 |

Exit status describes protocol handling. Inspect each response's `status`, the relevant coverage, errors and truncation flags. An empty change list can mean there was too little evidence to decide.

## Integrate

| Task | Entry point |
| --- | --- |
| Compare files or directories on disk | [File and directory requests](docs/usage.md#compare-files) |
| Stream a queue of comparisons | [JSONL events and batch responses](docs/usage.md#batches-and-streams) |
| Embed in a Rust app | [SDK example](docs/usage.md#rust-sdk) · [Runnable walkthrough](crates/diff-sdk/examples/review.rs) |
| Check the current build | `diff-cli capabilities --pretty` |

The current interface is read-only. It does not write back changes or delete files. The [roadmap](ROADMAP.md) lists planned work.

## Development and licensing

```sh
cargo test --locked -p diff-cli --test quickstart
cargo run --locked -p diff-sdk --example review
```

[Contributing](CONTRIBUTING.md) · [Report an issue](https://github.com/Beritwu/diffspan/issues/new/choose)

DiffSpan is available under the [MIT License](LICENSE). Dependencies retain their [own licenses](THIRD_PARTY_NOTICES.md).
