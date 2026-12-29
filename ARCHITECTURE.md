# DiffSpan architecture

DiffSpan is a Cargo workspace. The crates split into a **core deterministic
engine** and **upper-level workflow / host integration**. Comparison verdicts
always come from the core. Workflow modules may organize, archive, or write
only through explicit, journaled operations.

## Core engine

| Crate | Role |
| --- | --- |
| `diff-core` | Byte, text, and CSV/compound-CSV comparison. Fail-closed verdicts: incomplete coverage stays `unknown`. Text decoding covers UTF-8, UTF-16 with BOM, and GB18030. |
| `diff-formats` | Structural parsers for JSON, JSONL, XML, XLSX/XLSM, HTML tables, DOCX/PPTX/PDF/legacy DOC, archives, images, media, SQLite, Parquet, source syntax, and optional local OCR (`DIFFSPAN_OCR_MODEL_DIR`). |
| `diff-local` | Directory enumeration, pairing, snapshots, watch, history, physical-identity/allocated-size probes, exact duplicate detection, cloud-placeholder guards, and space-timeline accounting. Enabled by the `directory` feature. |
| `diff-plan` | Three-way merge preview, patch preview, approval binding, preflight, single-file commit, reconcile, and undo. |
| `diff-mcp` | MCP stdio server used by `diffspan mcp`. The compact JSON-RPC dispatcher exposes `capabilities`, `compare`, `next_page`, `cancel`, and `release`. The stdio server adds profile-selected tools across 5 profiles and 26 unique tools: `legacy` (11 legacy tools); `high-leverage` (8 read-only tools: `diffspan_diff`, `diffspan_investigate`, `diffspan_drafts`, `diffspan_storage`, `diffspan_cleanup`, `diffspan_dup`, `diffspan_search`, `diffspan_outbound_check`); `high-leverage-5` (10 tools: the 8 high-leverage read-only tools + 2 canvas tools `diffspan_canvas_render`, `diffspan_canvas_read_annotations`); `full` (23 tools: 11 legacy + 8 high-leverage + 2 canvas + 2 controlled write tools `diffspan_quarantine`, `diffspan_restore`); and `ds-gateway` (15 tools: 8 high-leverage + 3 `@ds` gateway tools `ds_redact_context`, `write_rehydrated`, `undo_rehydrated_hunks` + 2 canvas + 2 controlled write tools `diffspan_quarantine`, `diffspan_restore`). Storage/cleanup tools reuse `diff_sdk::storage_scan` under the `directory` feature and fail closed with a structured error otherwise. |

Safety properties that belong to this layer:

- Byte identity and semantic equivalence are independent.
- Partial scans, budget exhaustion, and parse failures never become proof of equality.
- Office/PDF extraction reports visible text separately from original package bytes.
- Draft and cleanup coverage checks inspect embedded Office media, drawings, charts, macros, and formulas; incomplete structural coverage blocks automated deletion.
- Writeback goes through staged, journaled commit/undo with read-back verification.

## Workflow and host integration

These modules live mainly in `diff-sdk` and are consumed by `diff-cli` /
`diffspan`. They are kept in the open-source tree.

| Surface | Role |
| --- | --- |
| `ai_draft_groups`, `multi_draft_composer` | Content-addressed draft grouping, unique-paragraph protection, and `SubstantiveRewrite` confirmation before Save-As. |
| `desktop_organizer_flows`, `git_style_organizer` | Offline space cleanup and Git-style draft folding with quarantine/archive and undo. Code-repository roots are exempted from rewrite. |
| `work_product_guard`, `app_residual` | Work-product auto-protection (models, experiment outputs, design/CAD/source assets, generated media), audited directory cleanup/re-verification, and read-only cross-platform residual app-cache scanning with host-path redaction. |
| `storage_scan` | Read-only embeddable storage scan and cleanup preview facade (`StorageScanConfig`, `scan_storage_readonly` / `scan_storage`, `StorageScanReport`) composing space, duplicate, work-product, agent-dir, worktree, and optional app residual scanners. Exposed through `diffspan storage`, `diffspan clean --preview`, and the MCP `diffspan_storage` / `diffspan_cleanup` tools. Requires the `directory` feature. |
| `cleanup_quarantine`, `workbench_hub` | Preflighted sandbox quarantine, tree-manifest and revision-verified restore (including alternate paths), digest-confirmed purge, and the idempotent long-term savings ledger with hardlink-aware release metrics. |
| `desktop_workbench_readonly`, `host_workspace_pilot`, `stale_recheck` | Desktop comparison shell and host workspace pilot. Gated by `legacy-enterprise`. |
| `secret_vault`, `dsvault_container`, `vault_cli` | Local encrypted vault and `.dsvault` edit sessions. |
| `sync_endpoint_engine`, `sync_conflict_soak` | Two-device sync engines. Gated by `multi-device-sync`. |
| `writeback_transaction`, `tree_restore_engine` | Journaled writeback, tree restore, and undo. |

Workflow safety properties:

- Quarantine never follows symlinks/reparse points, journals intent before moving, verifies restore bytes and directory manifests, and requires a digest-bound confirmation token before permanent purge. Release accounting reports logical bytes, hardlink-aware allocated bytes, and volume free-space delta as separate measurements.
- Work-product protection runs before any cache rule; candidate directory cleanup is audited and re-verified before selection, and residual app-cache scans redact all host paths with fail-closed read-only discovery.

`diff-cli` ships two binaries:

- `diff-cli` — JSON/JSONL protocol (`compare`, `batch`, `jsonl`, `session`, `facts`, `vault`, …).
- `diffspan` — positional compare (`diffspan <left> <right>`) and `diffspan compare`; the 10 formal CLI subcommands `batch`, `merge`, `drafts`, `dup`, `quarantine`, `search`, `watch`, `backup`, `restore`, `outbound`; `diffspan mcp` (profile names `legacy`, `high-leverage`, `high-leverage-5`, `full`, `ds-gateway`); read-only `diffspan storage`; read-only `diffspan clean --preview`; and vault/open/run.

Agent companion skills, client setup snippets, and the pre-delete guard hook
template live under `skills/` (`diffspan-storage-cleanup`, `diffspan-verify`,
`hooks/pre-delete-guard.sh`).

`diff-plan-cli` is a JSON dispatcher for plan operations (`merge_preview`, `patch_preview`, `plan_approval`, `preflight`, `commit`, `reconcile`, `undo`).

## Feature flags

| Feature | Default | Effect |
| --- | --- | --- |
| `directory` | on for `diff-cli` / `diff-mcp`; off for `diff-sdk` | Local directory comparison and related stores. |
| `cli-legacy` | off | Enables `diff-cli local-op`. |
| `cabi` | off | C ABI exports. |
| `eval-lab` | off | Evaluation/benchmark modules. |
| `multi-device-sync` | off | Sync engines. |
| `legacy-enterprise` | off | Enables `multi-device-sync` plus workbench/pilot/stale-recheck modules. |

See [README.md](README.md) for CLI and MCP usage.
