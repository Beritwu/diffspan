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

- **Read-only storage, duplicate & quarantine preview** for AI agent
  workspaces (`.codex`, `.claude`, linked Git worktrees, caches) and
  cross-platform app residuals, with hard credential protection. CLI:
  `diffspan storage`, `diffspan clean --preview`, `diffspan dup`,
  `diffspan quarantine`; MCP: `diffspan_storage`, `diffspan_cleanup`,
  `diffspan_dup`, and opt-in `diffspan_quarantine` on the `full` /
  `ds-gateway` profiles.
- **Deterministic structured diff, search, drafts, backup/restore &
  outbound leak check** for real-world files, documents, CSV, XLSX, JSON,
  and directories. CLI: `diffspan compare`, `diffspan batch`,
  `diffspan merge`, `diffspan drafts`, `diffspan search`,
  `diffspan watch`, `diffspan backup`, `diffspan restore`,
  `diffspan outbound`; MCP: `diffspan_diff`, `diffspan_investigate`,
  `diffspan_drafts`, `diffspan_search`, `diffspan_outbound_check`, and
  opt-in `diffspan_restore` on the `full` / `ds-gateway` profiles.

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

This produces `./target/debug/diffspan` and `./target/debug/diff-cli`
(`diffspan.exe` / `diff-cli.exe` on Windows). Release binaries under
`./target/release/diffspan` (`diffspan.exe` on Windows) require
`cargo build --release --locked -p diff-cli`.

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

#### Full `diffspan` CLI subcommand matrix

| Subcommand | Purpose | Safety gate |
| --- | --- | --- |
| `compare <left> <right>` (or positional `<left> <right>`) | Structured diff of files, documents, CSV, XLSX, JSON | Read-only (default) |
| `storage` | Scan agent dirs, worktrees, residuals | Read-only |
| `clean --preview` | Preview cleanup buckets | Read-only; without `--preview` refused |
| `dup` | Bounded exact duplicate discovery | Read-only |
| `drafts` | Group competing drafts and block unsafe removal | Read-only |
| `batch` | Batch comparison jobs | Read-only (writes JSON to stdout) |
| `merge` | Three-way merge with conflict report | Read-only unless write gate |
| `search` | Authorized workspace FTS5 search | Query is read-only; `--register` / `--sync` / `--remove` write index state and require `--confirm` |
| `watch` | Watch paths and report changes | `status` is read-only; `poll` / `reverify` update derived index state under `--state-dir` |
| `backup` | Create / list / verify / prune backups | `list` / `verify` are read-only; `create` / `prune` require `--confirm` (never deletes sole usable anchor) |
| `restore` | Preview or restore backup | Preview is read-only; `apply` requires `--confirm` (and `--authorize <rel=rev>` to overwrite existing files) |
| `quarantine` | List / stage / restore / purge quarantine | Read-only `list`; `stage` / `restore` / `purge` require `--confirm`; `restore` overwriting occupied targets requires `--authorize <rel=rev>`; `purge` requires `--token` |
| `outbound` | Pre-share leak & hidden-content scan | `scan` is read-only (exits 1 fail-closed on findings); `sanitize` writes a separate clean copy and requires `--confirm` (never modifies input) |
| `vault` / `run` / `--open` | Vault-backed execution / open helper | Local encrypted vault operations; `run` / `--open` unseal in memory without writing plaintext to disk |
| `mcp` | Start MCP server (stdio) | Read-only tools by default |
| `ui` / `serve` | Start Localhost Gateway web review workbench (4 fixed views: Review, Outbound Check, Search & Time Machine, Storage & Quarantine) | Loopback-only (`127.0.0.1`), 256-bit session token, strict `Host`/`Origin`/CSP, one-time digest-bound `confirm_token` for every write/delete/restore; Views 3 & 4 require `directory` |

Commands that operate on directories require the `directory` Cargo feature.

### Localhost Gateway web review workbench (`diffspan ui` / `diffspan serve`)

```sh
# Default interactive launch (auto-opens the browser unless --no-open or CI is truthy):
./target/debug/diffspan ui --root . --state-dir "$HOME/.diffspan"

# Explicit flags, no browser auto-open, single-line JSON handshake on stdout:
./target/debug/diffspan ui --root . --state-dir "$HOME/.diffspan" --no-open --print-url-json
# Alias with --no-open enabled by default:
./target/debug/diffspan serve --root . --state-dir "$HOME/.diffspan" --print-url-json
```

Key startup flags:
- `--port <u16>` — default `0` (ephemeral OS-assigned port; the actual port is reported in the handshake output).
- `--session-ttl-secs <u64>` — default `1800`, valid range `60..=86400`; out-of-range values exit with code `2`.
- `--review-session <id>` — optional validated review session ID; malformed values exit with code `2`.
- `--no-open` — do not invoke the system browser (`serve` defaults to `true`; `ui` defaults to `false`).
- `--print-url-json` — emit one compact JSON line on stdout (logs go to stderr); without it, stdout prints a human-readable listening URL and one-time open link.

The server binds strictly to `127.0.0.1` (`--host 0.0.0.0` exits with code `2`), authenticates with a 256-bit session token, and serves zero-dependency static assets embedded in the single binary. It supports MCP one-time review links (`GET /review?ticket=...`) and requires a preview plus a one-time `confirm_token` for every mutating action.

Default `diffspan ui` auth flow:
1. Start `diffspan ui --root . --state-dir "$HOME/.diffspan"`. By default it tries to open the system browser to the one-time `bootstrap_url` (or `review_url`), unless `--no-open` is passed or `CI` is truthy (`1`/`true`/`yes`). Without `--print-url-json`, stdout prints the human-readable listening URL and the one-time open link.
2. Visit `bootstrap_url`. It is redeemed exactly once, responding with `303 See Other` to `/` and setting the `HttpOnly; SameSite=Strict` `ds_session` cookie; replaying the same link returns `403`.
3. The SPA hydrates its in-memory `session_token` via `GET /api/session/bootstrap` and sends `X-DiffSpan-Token` on every `POST` request.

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
| `legacy` (default without `--state-dir`) | 11 tools: `compare_files`, `compare_csv`, `compare_directories`, `capabilities`, `next_page`, `cancel`, `release`, `context_pack`, `context_pack_continue`, `search_candidates`, `impact_trace` |
| `high-leverage` | 8 read-only tools: `diffspan_diff`, `diffspan_investigate`, `diffspan_drafts`, `diffspan_storage`, `diffspan_cleanup`, `diffspan_dup`, `diffspan_search`, `diffspan_outbound_check` |
| `high-leverage-5` (default with `--state-dir`) | 10 tools: all 8 read-only high-leverage tools plus `diffspan_canvas_render`, `diffspan_canvas_read_annotations` (minimum-privilege default, zero write/delete tools) |
| `full` | 23 tools: all 11 legacy tools + 8 high-leverage read-only tools + 2 canvas tools + 2 controlled write tools (`diffspan_quarantine`, `diffspan_restore`) |
| `ds-gateway` | 15 tools: 8 high-leverage read-only tools + 3 `@ds` gateway tools (`ds_redact_context`, `write_rehydrated`, `undo_rehydrated_hunks`) + 2 canvas tools + 2 controlled write tools (`diffspan_quarantine`, `diffspan_restore`) |

Unknown tool names are rejected. `--profile` and `--tool-profile` are
equivalent aliases; passing both together exits with code `2`. `tools/list`
and `tools/call` enforce the exact same allowlist (`-32601`
`tool_profile_denied` otherwise). Write tools (`diffspan_quarantine`,
`diffspan_restore`, `write_rehydrated`, `undo_rehydrated_hunks`) are excluded
from `legacy`, `high-leverage`, and `high-leverage-5`, and require explicit
confirmation (`confirm: true`, digest-bound `confirmation_token` for purge,
per-path `expected_revisions` for overwrite restore, or host-signed approval
for `@ds` gateway). `diffspan_outbound_check` works in both default and
`--no-default-features` builds and never returns raw secret plaintext.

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
- Organizer and quarantine flows refuse symlink/reparse traversal; they journal mutations before moving files and verify restored bytes through undo.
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
| Front ends | `diffspan` (`compare`, `storage`, `clean --preview`, `dup`, `drafts`, `batch`, `merge`, `search`, `watch`, `backup`, `restore`, `quarantine`, `outbound`, `vault`/`run`/`--open`, `mcp`, `ui`/`serve`), protocol frontend `diff-cli`, `diff-plan-cli` |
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
cargo check --workspace --locked
cargo clippy --no-deps --locked -p diff-mcp -p diff-cli -p diff-sdk --all-targets -- -D warnings
rustfmt --edition 2021 --check --config skip_children=true <changed-file.rs>
cargo test --workspace --locked
cargo test --workspace --no-default-features --locked
```

`-- -D warnings` is enforced on touched crates/files while pre-existing workspace warnings remain tracked.

[Contributing](CONTRIBUTING.md) · [Architecture](ARCHITECTURE.md) · [Report an issue](https://github.com/Beritwu/diffspan/issues/new/choose)

## License

DiffSpan is licensed under the [MIT License](LICENSE). Dependencies retain
their [own licenses](THIRD_PARTY_NOTICES.md).
