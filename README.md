<p align="center">
  <img src="assets/banner.svg" width="100%" alt="DiffSpan">
</p>

<p align="center">
  <a href="https://github.com/Beritwu/diffspan/actions/workflows/ci.yml"><img src="https://github.com/Beritwu/diffspan/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.94%2B-ff896d?logo=rust&amp;logoColor=white" alt="Rust 1.94+"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-46dfb7" alt="MIT"></a>
</p>

<p align="center">
  <b>English</b> · <a href="README.zh-CN.md">简体中文</a> · <a href="skills/README.md">Skills</a> · <a href="#quick-start">Quick start</a> · <a href="#mcp-server">MCP</a> · <a href="ARCHITECTURE.md">Architecture</a>
</p>

**DiffSpan** is a deterministic Rust engine for two high-frequency agent jobs:

- **Read-only storage & cleanup preview** for AI agent workspaces (`.codex`,
  `.claude`, linked Git worktrees, caches) and cross-platform app residuals,
  with hard credential protection. CLI: `diffspan storage`,
  `diffspan clean --preview`. MCP: `diffspan_storage`, `diffspan_cleanup`.
- **Deterministic structured diff & verification** for real-world files,
  documents, CSV, XLSX, JSON, and directories. CLI: `diffspan`. MCP:
  `diffspan_diff`, `diffspan_investigate`, `diffspan_drafts`.

It compares bytes and structured content, reports where evidence is
incomplete, and exposes a native MCP stdio server. Upper layers add fail-closed
draft review, Office media coverage checks, work-product guards, cross-platform
residual app-cache scanning, and transactional archive/quarantine/undo for
cleaning agent work directories.

Comparison and storage/cleanup previews themselves are read-only. Writes
happen only through explicit journaled operations (plan commit/undo,
quarantine restore, organizer apply, vault sessions). A partial scan is never
treated as proof that two inputs are equal.

### A row moved. Did the value change?

An agent regenerated a CSV. Both versions are 25 bytes. Match by `id`, ignore
row order, and allow a difference of up to `0.05` in `score`.

![Record 1 moved from the first row to the second. Its score changed from 10.00 to 10.04.](assets/csv-spans.svg)

The bytes are **different**. The scores are **equivalent under this rule**.
Original values and byte ranges `[11, 16)` and `[19, 24)` are preserved.
[Inspect the input](fixtures/csv.json) or [see the full results](fixtures/review-batch.output.json).

## Quick start

Build with Git, Cargo, and Rust 1.94+.

```sh
git clone https://github.com/Beritwu/diffspan.git
cd diffspan
cargo build --locked -p diff-cli
```

This produces `target/debug/diffspan` and `target/debug/diff-cli`
(`diffspan.exe` / `diff-cli.exe` on Windows).

### Positional compare (`diffspan`)

```sh
./target/debug/diffspan LICENSE LICENSE --mode exact
printf 'id,score\n1,10.00\n2,11.00\n' > /tmp/scores-left.csv
printf 'id,score\n2,11.00\n1,10.04\n' > /tmp/scores-right.csv
./target/debug/diffspan /tmp/scores-left.csv /tmp/scores-right.csv --format csv --key id --tol score=0.05
```

`diffspan --help` lists formats: `bytes`, `text`, `csv`, `compound_csv`,
`document`, `xlsx`, `json`, `jsonl`, `xml`, `html_table`, `syntax`, `image`,
`sqlite`, `archive`, `parquet`, `records`, `media`, `local_directory`.
Modes are `quick`, `exact`, and `semantic`. Exit `0` means equivalent, `1`
means different/partial/failed, `2` means usage error.

### Read-only storage & cleanup preview

```sh
./target/debug/diffspan storage . --agent-dirs --worktrees --residuals --json
./target/debug/diffspan clean --preview . --agent-dirs --worktrees --residuals --json
```

`diffspan clean` without `--preview` is refused and modifies nothing. Both
commands are strictly read-only previews.

### JSON protocol (`diff-cli`)

```sh
./target/debug/diff-cli compare --pretty < fixtures/csv.json
./target/debug/diff-cli batch --pretty < fixtures/review-batch.json
./target/debug/diff-cli capabilities --pretty
```

`compare` and `batch` read one JSON document from stdin. `jsonl` reads one
request per line. `session` speaks `diff-sdk/2` job commands. Inspect each
response's `status`, `bytes.verdict`, `semantic.verdict`, and coverage; a
process exit of `0` does not mean every item succeeded.

`diff-cli local-op` is present in help but disabled unless the crate is built
with `--features cli-legacy`.

## Use with AI Agents (1-line setup)

Copy-paste MCP setup, `SKILL.md` templates, CLI fallbacks, and the pre-delete
guard hook live in [`skills/README.md`](skills/README.md).

One-line MCP setup for Claude Code, Codex, and Pi (Cursor uses
`~/.cursor/mcp.json` or a project `.cursor/mcp.json`; see
[`skills/README.md`](skills/README.md) for the JSON block):

```sh
# Claude Code
claude mcp add diffspan -- diffspan mcp --root "$PWD" --state-dir "$HOME/.diffspan" --tool-profile high-leverage-5

# Codex
codex mcp add diffspan -- diffspan mcp --root "$PWD" --state-dir "$HOME/.diffspan" --tool-profile high-leverage-5

# Pi
pi mcp add diffspan -- diffspan mcp --root "$PWD" --state-dir "$HOME/.diffspan" --tool-profile high-leverage-5
```

- **Skill templates:** [`skills/diffspan-storage-cleanup/SKILL.md`](skills/diffspan-storage-cleanup/SKILL.md)
  for read-only storage/cleanup previews, and
  [`skills/diffspan-verify/SKILL.md`](skills/diffspan-verify/SKILL.md) for
  structured comparisons, stale-value investigation, and draft-safety checks.
- **Pre-delete hook:** [`skills/hooks/pre-delete-guard.sh`](skills/hooks/pre-delete-guard.sh)
  blocks risky recursive deletes in Claude Code (`PreToolUse`) or a plain
  shell until a read-only preview runs; see
  [`skills/hooks/claude-code-settings.example.json`](skills/hooks/claude-code-settings.example.json).
- **Embed in Rust:** call `diff_sdk::storage_scan::scan_storage_readonly` (or
  its `scan_storage` alias) with `StorageScanConfig` in your own product; the
  module requires the `directory` feature of `diff-sdk`.

## MCP server

```sh
./target/debug/diffspan mcp --root .
```

The server speaks MCP over stdio and confines paths to `--root` (repeatable).
Optional flags: `--state-dir`, `--max-response-bytes`, `--sensitive-col` /
`--redact-column`, `--tool-profile` (also accepted as `--profile`).

| `--tool-profile` | Tools |
| --- | --- |
| `legacy` (default without `--state-dir`) | `compare_files`, `compare_csv`, `compare_directories`, `capabilities`, `next_page`, `cancel`, `release`, `context_pack`, `context_pack_continue`, `search_candidates`, `impact_trace` |
| `high-leverage` | `diffspan_diff`, `diffspan_investigate`, `diffspan_drafts`, `diffspan_storage`, `diffspan_cleanup` |
| `high-leverage-5` (default with `--state-dir`) | the five high-leverage tools plus `diffspan_canvas_render`, `diffspan_canvas_read_annotations` |
| `full` | all 11 legacy tools plus the five high-leverage tools and both canvas tools |
| `ds-gateway` | the five high-leverage tools plus `ds_redact_context`, `write_rehydrated`, `undo_rehydrated_hunks`, and both canvas tools |

Unknown tool names are rejected. Write tools exist only on the `ds-gateway`
profile and still require the gateway's approval path.

`diffspan_storage` and `diffspan_cleanup` are strictly **read-only previews**
inside the authorized roots. They return one-call compact conclusions with
grouped bucket counts/bytes (`clearable`, `keep`/protected, `history`, `work`,
`unknown`/needs_review), `estimated_reclaimable_bytes`, linked git worktree
safety states, optional app residual preview, and a `concise_next_step`.
`diffspan_cleanup` defaults to `mode: "preview"` and refuses any non-preview or
destructive mode without modifying files. The same facade is available from the
CLI and SDK:

```sh
./target/debug/diffspan storage . --agent-dirs --worktrees --residuals --json
./target/debug/diffspan clean --preview . --agent-dirs --worktrees --residuals --json
```

`diffspan clean` without `--preview` is refused. In Rust, embedders can call
`diff_sdk::storage_scan::scan_storage_readonly` (or its `scan_storage` alias)
with `StorageScanConfig`; it is available when the `directory` feature is
enabled. Both CLI and MCP return a clean structured error when the `directory`
feature is missing.

Companion agent skills, copy-paste MCP/CLI configs, and a pre-delete hook
template live in [`skills/`](skills/README.md) (Claude Code, Codex, Cursor, Pi).

## Supported formats and safety guarantees

Advertised comparison formats (`diff-cli capabilities`) include `bytes`,
`text`, `csv`, `compound_csv`, `json`, `jsonl`, `xml`, `xlsx`, `html_table`,
`image`, `records`, `document`, `archive`, `syntax`, `media`, `parquet`,
`sqlite`, and `local_directory` when the `directory` feature is enabled.

Implementation coverage behind those adapters:

- Text: strict UTF-8, UTF-16 with BOM, GB18030. Lossy decoding is not used to claim equality.
- Tables: keyed CSV with exact decimal tolerance; XLSX/XLSM cell and formula comparison; HTML tables; Parquet; SQLite snapshots.
- Documents: DOCX, PPTX, PDF, and legacy `.doc`. Visible text and original package bytes are independent verdicts.
- Images: PNG, JPEG, WebP, GIF, TIFF, BMP, PPM, QOI.
- Archives: ZIP, TAR, TAR.GZ.
- Media: bounded MP4/MOV inspection and timeline/digest coverage.
- OCR: optional, local `ocrs`/RTen models. Set `DIFFSPAN_OCR_MODEL_DIR` to a directory that contains the detection and recognition models. Missing models fail closed; they do not invent text.

Safety rules that callers can rely on:

- `same` / `equivalent` require complete coverage for that layer.
- Duplicate CSV keys yield `unknown` with `ambiguous_key`.
- Formula differences that cannot be evaluated are reported as uncovered, not equivalent.
- Draft removal is blocked when unique paragraphs, line order, or multiplicity would be lost, or when a `SubstantiveRewrite` slot is unconfirmed.
- Office cleanup coverage inspects `word/media/`, `xl/media/`, `ppt/media/`, drawings, charts, macros, and formulas. Incomplete structural coverage blocks automated deletion.
- Organizer and quarantine flows refuse symlink/reparse traversal, journal mutations, and restore bytes through undo.
- Work-product guards protect model/checkpoint weights, experiment outputs, design/CAD/source assets, and generated media before cache rules; candidate cache directories are audited and re-verified before cleanup.
- Exact duplicate detection prefers content revisions and physical file identity, accounting hardlinked aliases once.
- The residual app-cache scanner covers Windows, macOS, and Linux app-cache conventions read-only, redacts all host paths, and never preselects active app data or protected system/personal directories.
- Storage scan and cleanup preview classify paths without opening credentials/auth/config files, exclude `.git/` internals from duplicate scanning, and never delete, quarantine, or mutate user files.
- Quarantine verifies file revisions and directory tree manifests on restore (including alternate destinations). Permanent purge requires a digest-bound confirmation token and records logical bytes, hardlink-aware allocated bytes, and observed volume free-space delta separately in the savings ledger.
- Git-style organize exempts roots that contain `.git`, `Cargo.toml`, `package.json`, `pyproject.toml`, or a `*.sln` file.

## Architecture

| Layer | Crates / modules |
| --- | --- |
| Core engine | `diff-core`, `diff-formats`, `diff-local`, `diff-plan`, `diff-mcp` |
| Workflow / host integration | `diff-sdk` modules such as `ai_draft_groups`, `multi_draft_composer`, `desktop_organizer_flows`, `git_style_organizer`, `work_product_guard`, `app_residual`, `storage_scan`, `cleanup_quarantine`, vault/sync helpers, workbench/pilot |
| Front ends | `diff-cli`, `diffspan` (`mcp`, `storage`, `clean --preview`), `diff-plan-cli` |
| Agent companions | `skills/` (`diffspan-storage-cleanup`, `diffspan-verify`, pre-delete hook, client setup snippets) |

Details, feature flags, and the write/read split are in [ARCHITECTURE.md](ARCHITECTURE.md).
Protocol fields are in [docs/usage.md](docs/usage.md) and [docs/protocol.md](docs/protocol.md).

## Other commands

```sh
./target/debug/diffspan vault --help
./target/debug/diffspan --open notes.dsvault
cargo build --locked -p diff-plan --bin diff-plan-cli
```

`diff-plan-cli` reads one JSON object `{ "op", "payload" }` from stdin.
Supported `op` values: `merge_preview`, `patch_preview`, `plan_approval`,
`preflight`, `commit`, `reconcile`, `undo`.

## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test --workspace --all-features --locked
```

[Contributing](CONTRIBUTING.md) · [Architecture](ARCHITECTURE.md) · [Report an issue](https://github.com/Beritwu/diffspan/issues/new/choose)

## License

DiffSpan is licensed under the [MIT License](LICENSE). Dependencies retain
their [own licenses](THIRD_PARTY_NOTICES.md).
