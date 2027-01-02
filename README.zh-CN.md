<p align="center">
  <img src="assets/banner.svg" width="100%" alt="DiffSpan">
</p>

<p align="center">
  <a href="https://github.com/Beritwu/diffspan/actions/workflows/ci.yml"><img src="https://github.com/Beritwu/diffspan/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.94%2B-ff896d?logo=rust&amp;logoColor=white" alt="Rust 1.94+"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-46dfb7" alt="MIT"></a>
</p>

<p align="center">
  <b>简体中文</b> · <a href="README.md">English</a> · <a href="skills/README.md">Skills</a> · <a href="#快速开始">快速开始</a> · <a href="#mcp-服务器">MCP</a> · <a href="ARCHITECTURE.md">架构</a>
</p>

**DiffSpan** 是面向两类高频 Agent 任务的确定性 Rust 引擎：

- **只读存储扫描、去重与隔离预览**：面向 AI Agent 工作区（`.codex`、`.claude`、关联 Git worktree、缓存）及跨平台应用残留，并硬性保护凭据。CLI：`diffspan storage`、`diffspan clean --preview`、`diffspan dup`、`diffspan quarantine`。MCP：`diffspan_storage`、`diffspan_cleanup`、`diffspan_dup`，以及在 `full` / `ds-gateway` profile 上按需启用的 `diffspan_quarantine`。
- **确定性结构化差异比对、搜索、草稿管理、备份恢复与外发泄漏检查**：面向真实文件、文档、CSV、XLSX、JSON 与目录。CLI：`diffspan compare`、`diffspan batch`、`diffspan merge`、`diffspan drafts`、`diffspan search`、`diffspan watch`、`diffspan backup`、`diffspan restore`、`diffspan outbound`。MCP：`diffspan_diff`、`diffspan_investigate`、`diffspan_drafts`、`diffspan_search`、`diffspan_outbound_check`，以及在 `full` / `ds-gateway` profile 上按需启用的 `diffspan_restore`。

它比较字节和结构化内容，标明证据不完整的范围，并提供原生 MCP stdio 服务。上层模块提供 fail-closed 草稿审阅、Office 媒体覆盖检查、工作成果保护、跨平台残留应用缓存扫描，以及用于清理 Agent 工作目录的事务化归档/隔离/撤销流程。

比对与存储/清理预览本身均为只读。写入只通过显式、带日志的事务操作发生（plan commit/undo、隔离恢复、organizer apply、vault 会话）。扫描不完整时，结果永远不能当作两个输入相等的证明。

### 行移动了，值变了吗？

Agent 重新生成了一份 CSV。两个版本都是 25 字节。按 `id` 匹配、忽略行顺序，并允许 `score` 的差值不超过 `0.05`。

![记录 1 从第一行移动到第二行，其 score 从 10.00 变为 10.04。](assets/csv-spans.svg)

字节是**不同的**。在本规则下这些分数**等价**。原始值与字节范围 `[11, 16)`、`[19, 24)` 均被保留。
[查看输入](fixtures/csv.json) 或 [查看完整结果](fixtures/review-batch.output.json)。

## 快速开始

需要 Git、Cargo 和 Rust 1.94+。

```sh
git clone https://github.com/Beritwu/diffspan.git
cd diffspan
cargo build --locked -p diff-cli
```

会生成 `./target/debug/diffspan` 和 `./target/debug/diff-cli`（Windows 下为 `diffspan.exe` / `diff-cli.exe`）。位于 `./target/release/diffspan`（Windows 为 `diffspan.exe`）的发布二进制需使用 `cargo build --release --locked -p diff-cli` 构建。

### 位置参数比对（`diffspan`）

```sh
./target/debug/diffspan LICENSE LICENSE --mode exact
printf 'id,score\n1,10.00\n2,11.00\n' > /tmp/scores-left.csv
printf 'id,score\n2,11.00\n1,10.04\n' > /tmp/scores-right.csv
./target/debug/diffspan /tmp/scores-left.csv /tmp/scores-right.csv --format csv --key id --tol score=0.05
```

`diffspan --help` 列出支持格式：`bytes`、`text`、`csv`、`compound_csv`、`document`、`xlsx`、`json`、`jsonl`、`xml`、`html_table`、`syntax`、`image`、`sqlite`、`archive`、`parquet`、`records`、`media`、`local_directory`。模式为 `quick`、`exact` 和 `semantic`。退出码 `0` 表示等价，`1` 表示不同/部分覆盖/失败，`2` 表示用法错误。

### 只读存储扫描与清理预览

```sh
./target/debug/diffspan storage . --agent-dirs --worktrees --residuals --json
./target/debug/diffspan clean --preview . --agent-dirs --worktrees --residuals --json
```

不带 `--preview` 的 `diffspan clean` 会被拒绝，并且不会修改任何文件。两条命令都是严格的只读预览。

#### 单二进制 `diffspan` 完整 CLI 子命令矩阵

| 子命令 | 用途 | 安全门控 |
| --- | --- | --- |
| `compare <left> <right>`（或位置参数 `<left> <right>`） | 文件、文档、CSV、XLSX、JSON 结构化差异 | 只读（默认） |
| `storage` | 扫描 Agent 目录、worktree、残留 | 只读 |
| `clean --preview` | 预览清理分桶 | 只读；不带 `--preview` 会被拒绝 |
| `dup` | 有界精确重复发现 | 只读 |
| `drafts` | 对竞争草稿分组并阻止不安全删除 | 只读 |
| `batch` | 批量比对任务 | 只读（将 JSON 写入 stdout） |
| `merge` | 三方合并与冲突报告 | 默认只读，写入需门控 |
| `search` | 授权工作区 FTS5 搜索 | 查询只读；`--register` / `--sync` / `--remove` 写入索引状态并需要 `--confirm` |
| `watch` | 监听路径并报告变更 | `status` 只读；`poll` / `reverify` 在 `--state-dir` 下更新派生索引状态（绝不写用户工作区文件） |
| `backup` | 创建 / 列出 / 校验 / 清理（prune）备份 | `list` / `verify` 只读；`create` / `prune` 需 `--confirm`（永不删除唯一可用恢复锚点） |
| `restore` | 预览或恢复备份 | `preview` 只读；`apply` 需要 `--confirm`（覆盖已有文件还须 `--authorize <rel=rev>`） |
| `quarantine` | 列出 / 暂存 / 恢复 / 清除隔离区 | `list` 只读；`stage` / `restore` / `purge` 需要 `--confirm`；`restore` 覆盖占用目标须 `--authorize <rel=rev>`；`purge` 需要 `--token` |
| `outbound` | 外发前泄漏与隐藏内容扫描 | `scan` 只读（发现阻断项时以退出码 1 fail-closed）；`sanitize` 写入独立净化副本并需要 `--confirm`（绝不修改输入） |
| `vault` / `run` / `--open` | Vault 支持的执行 / 打开辅助 | 本地加密密钥库操作；`run` / `--open` 仅在内存中解封，不将明文写入磁盘 |
| `mcp` | 启动 MCP 服务（stdio） | 默认只读工具 |
| `ui` / `serve` | 启动 Localhost Gateway 本地网页审阅台（固定 4 视图：审阅台、外发安检、搜索与时光机、空间清理） | 仅绑 `127.0.0.1`、256-bit 会话令牌、严格 `Host`/`Origin`/CSP、所有写/删/恢复操作均需预演 + 一次性摘要绑定 `confirm_token`；视图 ③④ 需 `directory` |

涉及目录的子命令需要 `directory` Cargo feature。

### 本地网页审阅台（`diffspan ui` / `diffspan serve`）

```sh
# 默认交互启动（除非 --no-open 或 CI 为真值，否则自动打开系统浏览器）：
./target/debug/diffspan ui --root . --state-dir "$HOME/.diffspan"

# 显式参数、不自动开浏览器、stdout 输出单行 JSON 握手：
./target/debug/diffspan ui --root . --state-dir "$HOME/.diffspan" --no-open --print-url-json
# 等价别名（默认开启 --no-open）：
./target/debug/diffspan serve --root . --state-dir "$HOME/.diffspan" --print-url-json
```

启动参数：
- `--port <u16>` — 默认 `0`（由操作系统分配临时端口，实际端口在握手输出中报告）。
- `--session-ttl-secs <u64>` — 默认 `1800`，合法范围 `60..=86400`；越界值以退出码 `2` 拒绝。
- `--review-session <id>` — 可选，已校验的审阅会话 ID；格式非法时以退出码 `2` 拒绝。
- `--no-open` — 不调用系统浏览器（`serve` 默认 `true`；`ui` 默认 `false`）。
- `--print-url-json` — 向 stdout 输出单行紧凑 JSON（日志走 stderr）；未启用时 stdout 输出人类可读的监听 URL 与一次性打开链接。

仅绑定 `127.0.0.1`（传入 `--host 0.0.0.0` 立即以退出码 `2` 拒绝启动），使用 256-bit 随机令牌、零外链单二进制内嵌 4 视图 SPA，支持 MCP 一次性审阅链接（`GET /review?ticket=...`），所有写/删/恢复均强制“先预演取一次性 `confirm_token`，再确认执行”。

默认 `diffspan ui` 鉴权步骤：
1. 启动 `diffspan ui --root . --state-dir "$HOME/.diffspan"`。默认自动尝试用系统浏览器打开一次性 `bootstrap_url`（或 `review_url`），除非传入 `--no-open` 或 `CI` 为真值（`1`/`true`/`yes`）；未使用 `--print-url-json` 时，stdout 打印人类可读的监听 URL 与一次性打开链接。
2. 在浏览器访问 `bootstrap_url`：一次性兑换并以 `303 See Other` 跳转到 `/`，同时设置 `HttpOnly; SameSite=Strict` 的 `ds_session` Cookie；重放同一链接返回 `403`。
3. SPA 经 `GET /api/session/bootstrap` 将 `session_token` 回填到内存，并在每个写请求（`POST`）携带 `X-DiffSpan-Token`。

### JSON 协议（`diff-cli`）

```sh
./target/debug/diff-cli compare --pretty < fixtures/csv.json
./target/debug/diff-cli batch --pretty < fixtures/review-batch.json
./target/debug/diff-cli capabilities --pretty
```

`compare` 和 `batch` 从 stdin 读取一个 JSON 文档。`jsonl` 每行读取一个请求。`session` 使用 `diff-sdk/2` 作业命令。请检查每个响应的 `status`、`bytes.verdict`、`semantic.verdict` 与覆盖范围；进程退出码为 `0` 并不代表每一项都成功。

`diff-cli local-op` 在 help 中存在，但除非使用 `--features cli-legacy` 构建，否则处于禁用状态。

## 配合 AI Agent 使用（一行接入）

可直接复制的 MCP 配置、`SKILL.md` 模板、CLI 回退命令与删除前保护 hook 见 [`skills/README.md`](skills/README.md)。

Claude Code、Codex、Pi 的一行 MCP 配置如下（Cursor 使用 `~/.cursor/mcp.json` 或项目内 `.cursor/mcp.json`，JSON 配置块见 [`skills/README.md`](skills/README.md)）：

```sh
# Claude Code
claude mcp add diffspan -- diffspan mcp --root "$PWD" --state-dir "$HOME/.diffspan" --tool-profile high-leverage-5

# Codex
codex mcp add diffspan -- diffspan mcp --root "$PWD" --state-dir "$HOME/.diffspan" --tool-profile high-leverage-5

# Pi
pi mcp add diffspan -- diffspan mcp --root "$PWD" --state-dir "$HOME/.diffspan" --tool-profile high-leverage-5
```

- **技能模板：** [`skills/diffspan-storage-cleanup/SKILL.md`](skills/diffspan-storage-cleanup/SKILL.md) 用于只读存储/清理预览，[`skills/diffspan-verify/SKILL.md`](skills/diffspan-verify/SKILL.md) 用于结构化比对、陈旧值排查与草稿删除安全校验。
- **删除前保护 hook：** [`skills/hooks/pre-delete-guard.sh`](skills/hooks/pre-delete-guard.sh) 可在 Claude Code（`PreToolUse`）或普通 shell 中拦截高风险递归删除，直到先执行只读预览；配置示例见 [`skills/hooks/claude-code-settings.example.json`](skills/hooks/claude-code-settings.example.json)。
- **嵌入 Rust 产品：** 使用 `StorageScanConfig` 调用 `diff_sdk::storage_scan::scan_storage_readonly`（或 `scan_storage` 别名）；该模块需要启用 `diff-sdk` 的 `directory` feature。

## MCP 服务器

```sh
./target/debug/diffspan mcp --root .
```

服务器通过 stdio 提供 MCP 服务，并将路径限制在 `--root` 内（可重复指定）。可选参数：`--state-dir`、`--max-response-bytes`、`--sensitive-col` / `--redact-column`、`--tool-profile`（也接受 `--profile`）。

| `--tool-profile` | 工具 |
| --- | --- |
| `legacy`（未指定 `--state-dir` 时的默认值） | 11 个工具：`compare_files`、`compare_csv`、`compare_directories`、`capabilities`、`next_page`、`cancel`、`release`、`context_pack`、`context_pack_continue`、`search_candidates`、`impact_trace` |
| `high-leverage` | 8 个只读工具：`diffspan_diff`、`diffspan_investigate`、`diffspan_drafts`、`diffspan_storage`、`diffspan_cleanup`、`diffspan_dup`、`diffspan_search`、`diffspan_outbound_check` |
| `high-leverage-5`（指定 `--state-dir` 时的默认值） | 10 个工具：全部 8 个 high-leverage 只读工具加上 `diffspan_canvas_render`、`diffspan_canvas_read_annotations`（最小权限默认值，零写入 / 删除工具） |
| `full` | 23 个工具：全部 11 个 legacy 工具 + 8 个 high-leverage 只读工具 + 2 个 canvas 工具 + 2 个受控写工具（`diffspan_quarantine`、`diffspan_restore`） |
| `ds-gateway` | 15 个工具：8 个 high-leverage 只读工具 + 3 个 `@ds` gateway 工具（`ds_redact_context`、`write_rehydrated`、`undo_rehydrated_hunks`）+ 2 个 canvas 工具 + 2 个受控写工具（`diffspan_quarantine`、`diffspan_restore`） |

未知工具名会被拒绝。`--profile` 与 `--tool-profile` 是等价别名，同时传入会以退出码 `2` 结束。`tools/list` 与 `tools/call` 执行完全相同的白名单（否则返回 `-32601` `tool_profile_denied`）。写工具（`diffspan_quarantine`、`diffspan_restore`、`write_rehydrated`、`undo_rehydrated_hunks`）不在 `legacy`、`high-leverage`、`high-leverage-5` 中，且必须显式确认（`confirm: true`、清除时摘要绑定的 `confirmation_token`、覆盖恢复时逐路径 `expected_revisions`，或 `@ds` gateway 的主机签名审批）。`diffspan_outbound_check` 在默认构型与 `--no-default-features` 构型下均可用，且绝不回传原始密钥明文。

`diffspan_storage` 与 `diffspan_cleanup` 在授权根目录内是严格的**只读预览**。它们一次调用返回紧凑结论，包含分组桶计数/字节数（`clearable`、`keep`/受保护、`history`、`work`、`unknown`/需复核）、`estimated_reclaimable_bytes`、关联 Git worktree 安全状态、可选的 App 残留预览，以及 `concise_next_step`。`diffspan_cleanup` 默认 `mode: "preview"`，对于任何非预览或破坏性模式都会拒绝且不修改文件。同一套门面也可从 CLI 和 SDK 使用：

```sh
./target/debug/diffspan storage . --agent-dirs --worktrees --residuals --json
./target/debug/diffspan clean --preview . --agent-dirs --worktrees --residuals --json
```

不带 `--preview` 的 `diffspan clean` 会被拒绝。在 Rust 中，嵌入方可在启用 `directory` feature 时使用 `StorageScanConfig` 调用 `diff_sdk::storage_scan::scan_storage_readonly`（或其 `scan_storage` 别名）。当缺少 `directory` feature 时，CLI 与 MCP 都会返回清晰的结构化错误。

配套 Agent 技能、可直接复制的 MCP/CLI 配置与删除前 hook 模板位于 [`skills/`](skills/README.md)（支持 Claude Code、Codex、Cursor、Pi）。

## 支持的格式与安全保证

对外声明的比对格式（`diff-cli capabilities`）包括 `bytes`、`text`、`csv`、`compound_csv`、`json`、`jsonl`、`xml`、`xlsx`、`html_table`、`image`、`records`、`document`、`archive`、`syntax`、`media`、`parquet`、`sqlite`，以及启用 `directory` feature 时的 `local_directory`。

这些适配器背后的实现覆盖：

- 文本：严格 UTF-8、带 BOM 的 UTF-16、GB18030。不使用有损解码来声称相等。
- 表格：按键的 CSV 与精确小数容差；XLSX/XLSM 单元格与公式比对；HTML 表格；Parquet；SQLite 快照。
- 文档：DOCX、PPTX、PDF 与旧版 `.doc`。可见文本与原始包字节是相互独立的判定。
- 图片：PNG、JPEG、WebP、GIF、TIFF、BMP、PPM、QOI。
- 归档：ZIP、TAR、TAR.GZ。
- 媒体：有界的 MP4/MOV 检查与时间线/摘要覆盖。
- OCR：可选的本地 `ocrs`/RTen 模型。将 `DIFFSPAN_OCR_MODEL_DIR` 设置为包含检测与识别模型的目录。缺少模型时 fail closed，不会编造文本。

调用方可依赖的安全规则：

- `same` / `equivalent` 要求该层具有完整覆盖。
- CSV 键重复时返回 `unknown` 与 `ambiguous_key`。
- 无法求值的公式差异会报告为未覆盖，而不是等价。
- 当删除草稿会丢失独有段落、行顺序或多重性，或 `SubstantiveRewrite` 槽位未确认时，会阻止删除。
- Office 清理覆盖会检查 `word/media/`、`xl/media/`、`ppt/media/`、绘图、图表、宏与公式。结构覆盖不完整会阻止自动删除。
- Organizer 与隔离流程拒绝符号链接/重解析点穿越；变更前先写日志，并在 undo 恢复时逐字节核验。
- 工作成果保护在缓存规则之前保护模型/检查点权重、实验结果输出、设计/CAD/源码资产与生成媒体；候选缓存目录在清理前会被审计并重新核验。
- 精确重复检测优先使用内容修订与物理文件身份，并将硬链接别名只计一次。
- 残留应用缓存扫描以只读方式覆盖 Windows、macOS 与 Linux 的应用缓存约定，脱敏所有主机路径，且绝不预选活跃应用数据或受保护的系统/个人目录。
- 存储扫描与清理预览只按路径分类，不打开凭据/认证/配置文件，重复扫描排除 `.git/` 内部，且绝不删除、隔离或修改用户文件。
- 隔离恢复会核验文件修订与目录树清单（包括替代目标路径）。永久清除需要绑定摘要的确认令牌，并在节省账本中分别记录逻辑字节、考虑硬链接的已分配字节与观测到的卷可用空间变化。
- Git 风格整理会豁免包含 `.git`、`Cargo.toml`、`package.json`、`pyproject.toml` 或 `*.sln` 文件的根目录。

## 架构

| 层 | Crate / 模块 |
| --- | --- |
| 核心引擎 | `diff-core`、`diff-formats`、`diff-local`、`diff-plan`、`diff-mcp` |
| 工作流 / 宿主集成 | `diff-sdk` 模块，如 `ai_draft_groups`、`multi_draft_composer`、`desktop_organizer_flows`、`git_style_organizer`、`work_product_guard`、`app_residual`、`storage_scan`、`cleanup_quarantine`、vault/sync 辅助模块、workbench/pilot |
| 前端 | `diffspan`（`compare`、`storage`、`clean --preview`、`dup`、`drafts`、`batch`、`merge`、`search`、`watch`、`backup`、`restore`、`quarantine`、`outbound`、`vault`/`run`/`--open`、`mcp`、`ui`/`serve`）、协议前端 `diff-cli`、`diff-plan-cli` |
| Agent 配套 | `skills/`（`diffspan-storage-cleanup`、`diffspan-verify`、删除前 hook、客户端配置片段） |

细节、feature flag 与读写边界见 [ARCHITECTURE.md](ARCHITECTURE.md)。协议字段见 [docs/usage.md](docs/usage.md) 与 [docs/protocol.md](docs/protocol.md)。

## 其他命令

```sh
./target/debug/diffspan vault --help
./target/debug/diffspan --open notes.dsvault
cargo build --locked -p diff-plan --bin diff-plan-cli
```

`diff-plan-cli` 从 stdin 读取一个 JSON 对象 `{ "op", "payload" }`。支持的 `op` 值：`merge_preview`、`patch_preview`、`plan_approval`、`preflight`、`commit`、`reconcile`、`undo`。

## 开发

```sh
cargo check --workspace --locked
cargo clippy --no-deps --locked -p diff-mcp -p diff-cli -p diff-sdk --all-targets -- -D warnings
rustfmt --edition 2021 --check --config skip_children=true <changed-file.rs>
cargo test --workspace --locked
cargo test --workspace --no-default-features --locked
```

`-- -D warnings` 在触及的 crate/文件上强制执行，既有工作区警告仍继续跟踪。

[贡献指南](CONTRIBUTING.md) · [架构](ARCHITECTURE.md) · [报告问题](https://github.com/Beritwu/diffspan/issues/new/choose)

## 许可证

DiffSpan 采用 [MIT 许可证](LICENSE)。依赖库保留[各自的许可](THIRD_PARTY_NOTICES.md)。
