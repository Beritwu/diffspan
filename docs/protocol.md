# DiffSpan Rust SDK、CLI、JSON/JSONL 与 MCP 协议

[简体中文](../README.zh-CN.md) · [English guide](usage.md) · [可执行样例](../fixtures/request.json)

当前 SDK 协议为 `diff-sdk/1`。底层比较结果、请求字段与错误码沿用
`diff-engine/1`（`diff-core` 的 `CompareRequest` / `CompareResult` /
`DirectoryReport`），本文件定义其上的只读 SDK 封装、轻量 CLI 协议与 MCP 工具面。

## 1. 边界与不变式

- `diff-sdk` 只包装已验收的 `diff-core` 与可选 `diff-local`（`directory` 特性）；
  不包含第二套比较算法或业务判定。
- `diff-cli` 只做参数/标准输入输出编解码并调用 `diff-sdk`；不依赖
  `diff-core`/`diff-local`，不维护判定逻辑。
- 比较/审计类操作只读。`CompareResponse.read_only` 恒为 `true`（SDK 不写入），
  `CompareResponse.applicable` 恒为 `false`（不提供写回）。目录报告内部的
  `DirectoryReport.read_only` 是输入未修改/摘要证明，和 SDK 操作只读含义不同，
  且 `content_hash_skipped` 时可为 `false`。
- 写/变更能力不在比较 SDK 内，按语义分为三类，默认路径不写盘：
  - **只读比较与审计**：`compare`、`batch`、`job`、`storage_scan`、`dup`、`drafts`、`outbound scan` 等，不修改输入。
  - **可回滚受控写操作**：`diff_plan`、`desktop_organizer_flows` 隔离暂存/恢复、
    `workbench_hub` / `tree_restore_engine`、`writeback_transaction`、
    `git_style_organizer`、`outbound_leak_gate` 净化副本、`secret_vault`、
    `workspace_search_hub` / `watch_monitor` / `index_watch` / `history_store`
    派生索引与历史库；需显式确认（`--confirm` / `confirm: true`）或对应授权与修订绑定。
  - **永久不可逆清理**：`backup prune`、`quarantine purge`；物理删除不可回滚，
    强制要求显式确认（且 `purge` 须先预览取得摘要绑定 `confirmation_token`，
    `backup prune` 永不删除任意项目唯一可用恢复锚点）。
- 失败或未知层不得被提升为 `same`/`equivalent`；结果保留 `validate()` 可验证的
  原契约字段。
- 相同构建、输入和区域设置下，同步比较的判定可复现。异步状态和取消时延取决于调度。
- 同步调用沿用 `diff-sdk/1`。进程内任务使用 [`diff-sdk/2`](#8-进程内任务)，支持分页、取消和释放。

## 2. Rust SDK 公共接口（`diff-sdk`）

Crate 依赖：`diff-core`（必需）、`diff-local`（可选，`directory` 特性）、
`serde`、`serde_json`。重新导出 `diff_core::*`；`#[cfg(feature = "directory")]`
可重新导出目录类型（`diff_local::scan::*`）。

```rust
pub use diff_core::*;

pub const SDK_VERSION: &str;              // env!("CARGO_PKG_VERSION") = "0.1.0"
pub const PROTOCOL_VERSION: &str;         // "diff-sdk/1"

pub fn capabilities() -> Capabilities;
pub fn compare(input: &SdkRequest) -> CompareResponse;
pub fn batch(requests: &[SdkRequest]) -> BatchResponse;

#[cfg(feature = "directory")]
pub fn compare_with_observer(
    input: &SdkRequest,
    observer: &dyn Fn(diff_local::scan::DirectoryEvent),
) -> CompareResponse;
```

`SdkRequest`（JSON 与 Rust API 同一结构）：

```rust
pub struct SdkRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,       // bytes | text | csv | local_directory；省略时推导
    pub request: CompareRequest,      // diff-engine/1 原契约（request_id、修订、规则、limits…）
    pub input: CompareInput,
}

#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CompareInput {
    Inline { left: ByteInput, right: ByteInput },
    Files { left_path: String, right_path: String },
    LocalDirectory {
        left_root: String,
        right_root: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        semantic_threshold_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quick_skip_on_metadata_match: Option<bool>,
    },
}

pub struct ByteInput {
    pub encoding: String, // "utf8" 或 "hex"（忽略大小写；hex 解码为原始字节）
    pub data: String,
}
```

`ByteInput` 构造辅助：`ByteInput::utf8(&str)`、`ByteInput::hex(&str)`、
`ByteInput::bytes(&[u8])`（编码为小写 hex）。解码失败、
未知 encoding、奇数/非法 hex 返回结构化 `InvalidRequest`。

格式推导与校验（`format` 显式给出时按显式校验）：

| 输入 | `format` 省略 | 允许显式 `format` |
|---|---|---|
| `inline` / `files` + `rules.csv` 存在 | `csv` | 仅 `csv`；显式 `text` 或 `bytes` 与 csv 规则冲突→`invalid_request` |
| `inline` / `files` + `rules.csv` 不存在 + `mode` Semantic | `text` | 仅 `text`；显式 `bytes` 不适用于语义模式→`invalid_request` |
| `inline` / `files` + `rules.csv` 不存在 + `mode` Quick/Exact | `bytes` | `bytes` 或 `text` |
| `local_directory` | `local_directory` | 仅 `local_directory`；其他显式格式冲突→`invalid_request` |
| 其他显式字符串（如 `json`/`xml`/`yaml`） | — | 不支持→`unsupported_format` |

- 显式未知格式（如 `json`、`xml`、`yaml`）→ `SdkError { code: UnsupportedFormat, format: Some(...) }`。
- `local_directory` 在未启用 `directory` 特性时 → `UnsupportedFormat`，能力查询给出
  `available: false` 与不可用原因；`directory` 开启时调用
  `diff_local::scan::compare_directories`（或 `compare_directories_observed`）。
- `files` 输入使用 `std::fs::read` 只读读取；失败返回
  `SdkError { code: ReadError, side, path }`，绝不产生相同/等价结果。
  `inline` 不访问文件系统。
- `request.validate()` 在调用内核前检查；失败返回结构化 `InvalidRequest`（保留可用
  `request_id`）。内核层失败（正则/CSV 规则、解码、重复键、limits、stale）原样保留在
  `CompareResult.state/errors/coverage` 中。

`CompareResponse`（SDK 返回值 = CLI JSON 输出 = JSONL `item.response`）：

```rust
pub struct CompareResponse {
    pub schema_version: String,        // "diff-engine/1"
    pub request_id: Option<String>,    // 有效请求为 Some；无法从畸形输入提取时 None
    pub format: Option<String>,        // 实际/请求的格式；未知或解析失败时 None 或请求值
    pub status: ResponseStatus,        // completed | partial | failed | cancelled | stale
    pub read_only: bool,               // 恒 true
    pub applicable: bool,              // 恒 false
    pub outcome: CompareOutcome,
}

#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CompareOutcome {
    Pair { result: CompareResult },
    #[cfg(feature = "directory")]
    Directory { report: DirectoryReport }, // feature 关闭时不编译该变体，目录请求返回 Error(UnsupportedFormat)
    Error { error: SdkError },
}

pub enum ResponseStatus { Completed, Partial, Failed, Cancelled, Stale }

pub struct SdkError {
    pub code: SdkErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub side: Option<Side>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub span: Option<ByteSpan>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub limit: Option<LimitKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub field: Option<String>,
}

#[serde(rename_all = "snake_case")]
pub enum SdkErrorCode {
    UnsupportedFormat, DecodeError, AmbiguousKey, LimitExceeded,
    ReadError, StaleRevision, InvalidCursor, InvalidRule, InvalidRequest,
    DuplicateRequestId, InvalidJson, IncompleteStream,
}
```

状态映射：`CompareResult`：`Completed` + coverage `Complete`/`None`（Quick）→
`Completed`，`Completed` + coverage `Partial` → `Partial`，`Failed`→`Failed`，
`Cancelled`→`Cancelled`，`Stale`→`Stale`。`DirectoryReport`：
`Complete`→`Completed`，`Partial`→`Partial`，`Failed`→`Failed`，
`Cancelled`→`Cancelled`，`Stale`→`Stale`。`Error` 结果恒 `Failed`。
合法请求但内核返回 `state=failed` 时 `outcome=Pair{result}`，其结构化原因保留在
`result.errors[]`；不会丢失已获得的字节层证据。

### 批量

`BatchRequest` 线上 JSON：`{"schema_version":"diff-engine/1","batch_id":可选字符串,"requests":[SdkRequest,...]}`。
`BatchResponse`：

```rust
pub struct BatchResponse {
    pub schema_version: String,        // "diff-engine/1"
    #[serde(default, skip_serializing_if = "Option::is_none")] pub batch_id: Option<String>,
    pub total: usize,
    pub succeeded: usize,              // status == Completed 或 Partial（results_valid）
    pub failed: usize,                 // status 为 Failed/Cancelled/Stale
    pub responses: Vec<CompareResponse>, // 与 requests 等长、同序、一一对应
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub errors: Vec<SdkError>, // 批次级错误
}
```

- 空批次 `requests: []`：合法，`total/succeeded/failed=0`、`responses=[]`、`errors=[]`。
- 每个子请求独立执行；单无效项/不支持格式/读取失败/规则错误不吞掉其他项，顺序和
  长度保持。线上 JSON 批量中单项畸形也产生一个 `CompareResponse` 错误占位保持一一对应。
- 重复 `request_id`（同一批次内成功解码的请求中，非空 ID 出现多次）：这些已解码的重复项均返回
  `SdkErrorCode::DuplicateRequestId`（`field="request_id"`），不执行比较；其他唯一 ID
  项正常执行，不任意选择第一条成功。
- 批量级结构错误（非法 JSON、缺 `requests`、顶层 schema 不匹配或 `batch_id` 既非字符串也非 null）：`responses=[]`、
  `errors=[SdkError]`，程序可识别。

### 2.1 Wire 编解码辅助（`diff_sdk::wire`）

CLI 只调用以下 `diff-sdk` 公共函数/类型完成编解码与调用：

```rust
pub mod wire {
    pub struct Decoded<T> { pub value: T, pub framing_ok: bool }
    pub struct LineOutcome { pub events: Vec<WireEvent>, pub framing_ok: bool }
    pub struct JsonlSession { /* private */ }
    impl JsonlSession {
        pub fn new() -> Self;
        pub fn process_line(&mut self, line: &str) -> LineOutcome;
    }
    pub fn compare_json(input: &str) -> Decoded<CompareResponse>;
    pub fn batch_json(input: &str) -> Decoded<BatchResponse>;
    pub fn events_for_response(response: &CompareResponse) -> Vec<WireEvent>;
    pub fn reassemble_events(events: &[WireEvent]) -> Result<Vec<CompareResponse>, SdkError>;
    pub fn reassemble_jsonl(input: &str) -> Result<Vec<CompareResponse>, SdkError>;
    pub fn error_response(request_id: Option<String>, format: Option<String>, error: SdkError) -> CompareResponse;
}
```

`WireEvent` 为 internally tagged（`event`）枚举，字段顺序固定：
`Started { schema_version, request_id, format }`、
`Item { schema_version, request_id, item_index, response }`、
`Finished { schema_version, request_id, status, item_count, error_count, framing_ok }`。
具体行格式见第 5 节。

### 2.2 Rust SDK v0.1 双构型公共契约（default vs --no-default-features）

Rust SDK 以 Cargo 特性 `directory`（默认开启）区分两种构型。下表中“核心可用”表示该域的主要类型与纯内存/只读 API 在 `--no-default-features` 下即可编译与使用；标为“需 `directory`”的项仅在 `default` 构型提供。所有公开接口在两个构型中保持同名类型与错误码语义一致，避免调用方按构型分叉。

| 能力域 | 公开模块 / API | `--no-default-features` | `default`（启用 `directory`） |
| --- | --- | --- | --- |
| 协议比较与批量/任务 | `diff_core::*`, `capabilities`, `compare`, `batch`, `job`, `page`, `wire`, `change_facts`, `html_report`, `proof_bundle`, `rule_contract`, `rule_receipt` | 全可用（`compare_with_observer` 除外） | 全可用；`compare_with_observer` 需 `directory` |
| 表格投影与三方合并 | `sheet_projection`, `sheet_projection_loaders`, `sheet_projection_text`, `sheet_projection_types`, `diff_plan`, `tree_three_way_merge`, `format_workbench`, `cross_format_alias` | 全可用 | 全可用 |
| 多稿聚合与事务写回 | `ai_draft_groups`, `draft_retain_merge`, `multi_draft_composer`, `writeback_transaction`, `action_pr_runner`, `ci_verdict_report` | 全可用 | 全可用 |
| 外发安检、脱敏与本地密钥库 | `outbound_leak_gate`, `leak_detectors`, `leak_text_scan`, `agent_context_guard`, `context_pack`, `secret_vault`, `secret_vault_store`, `dsvault_container` | 全可用 | 全可用 |
| 本地存储扫描、保护与隔离 | `work_product_guard`, `cleanup_quarantine`, `desktop_organizer_flows`, `app_residual`, `git_style_organizer` | 核心可用 | 核心可用；`storage_scan`, `space_dups` 需 `directory` |
| 全文检索、实时监听与时光机恢复 | `fts5_extract`, `fts5_search`, `bm25_index`, `searchable_segments`, `candidate_retrieval`, `multi_hop_impact`, `tree_restore_engine` | 核心可用 | 核心可用；`workspace_search_hub`, `workbench_hub`, `workspace_lifecycle`, `watch_monitor`, `index_watch`, `history_store`, `chunks` 需 `directory` |

> 约定：`--no-default-features` 构建仍暴露完整类型、错误码与只读核心算法，用于嵌入轻量环境；依赖目录遍历、监听、索引落盘与恢复锚点的能力统一由 `directory` 特性门控。调用方可通过 `capabilities` 查询当前构型实际启用的能力，而不应硬编码假设。

## 3. 能力查询（`Capabilities`）

`capabilities` / `diff-cli capabilities` 输出同一结构（无随机字段）：

- `schema_version`: `"diff-engine/1"`，`sdk_version`: `"0.1.0"`，
  `protocol_version`: `"diff-sdk/1"`。
- `read_only: true`、`applicable_always_false: true`、`write_back: false`。
- `features`: `batch: true`, `inline_inputs: true`, `file_inputs: true`,
  `directory_inputs: bool`, `jsonl_events: true`, `pagination: true`,
  `cancellation: true`, `job_release: true`, `job_status: true`, `persistence: false`。
- `formats`: 每项 `{id, available, input_kinds, modes, rules, adapters, locating,
  unavailable_reason}`，包含：
  - `bytes`（inline/files；quick/exact；rules=[]；locating=`byte_span`）
  - `text`（inline/files；quick/exact/semantic；rules=`text`；
    adapters=`text-rules/1`；locating=`byte_span`,`display_line`）
  - `csv`（inline/files；quick/exact/semantic；rules=`csv`；
    adapters=`csv-table/1`；locating=`byte_span`,`csv_row_key`,`csv_column`,`csv_record_number`）
  - `local_directory`（local_directory；quick/exact/semantic；rules=`text`,`csv`；
    adapters=`dir-local/1`；locating=`relative_path`,`per_file_result`,`directory_snapshot`；
    `available = cfg!(feature="directory")`，关闭时 `unavailable_reason` 明确说明
    需要启用 `directory` 特性重新构建）。
- `modes`: `["quick","exact","semantic"]` 及说明（quick 仅元数据，exact 逐字节，
  semantic 规则适配器）。
- `rules`: `text`（全部开关、regex replacements、算法列表与
  `text-rules/1`）与 `csv`（key_type=`text`、order=`ordered|unordered`、
  types=`decimal|text`、tolerance 精确十进制闭区间、duplicate_keys=`ambiguous`、
  delimiter 可选、`csv-table/1`）。
- `locating`: 半开零基字节区间、1-based 数据记录号（排除表头，保留排序前行号）、
  列名/主键、文本显示行号、目录相对路径与每文件结果。
- `limits`: 默认值（由 `Limits::default()` 提供）与单位/语义（`read_bytes` 每侧、
  `decode_item_bytes` 单条、`return_bytes` 返回跨度总和、`max_changes` 条数、
  `time_ms` 毫秒；`0` 表示零额度）。
- `adapters`: `text-rules/1`、`csv-table/1`、`dir-local/1` 的 `{id, version,
  available, unavailable_reason}`；目录关闭时 `dir-local/1` `available=false`。
- `unavailable_reasons`: `BTreeMap<String,String>`；关闭目录特性时包含
  `"local_directory"` 说明；不含随机文本。
- `deferred`: `[]`。查询 `job_protocol_version`、`jobs` 和 `limitations` 获取任务能力与限制。

## 4. CLI 约定（`diff-cli`）

增量构建（offline/locked）：

```powershell
cargo build --locked --offline -p diff-cli
# 默认启用 directory 特性，CLI 可执行文件： target/debug/diff-cli.exe
cargo build --locked --offline -p diff-cli --no-default-features  # 精简版，目录不可用
```

子命令：

| 命令 | 标准输入 | 标准输出 | 退出码 |
|---|---|---|---|
| `diff-cli capabilities [--pretty]` | 不读取 | 一个 JSON `Capabilities` 对象（默认紧凑单行；`--pretty` 美化） | 0 |
| `diff-cli compare [--pretty]` | 一个 JSON `SdkRequest` 对象 | 一个 JSON `CompareResponse` 对象 | 0 正常协议；1 框架/JSON/IO 错误（仍尽量输出协议错误对象） |
| `diff-cli batch [--pretty]` | 一个 JSON `BatchRequest` 对象 | 一个 JSON `BatchResponse` 对象 | 同上 |
| `diff-cli session` | 每行一个任务命令 | 每条命令一行回复 | 0 表示框架合法，1 表示框架或 I/O 错误 |
| `diff-cli jsonl` | 多行 JSONL，每行一个 `SdkRequest` | JSONL 事件流（`started`/`item`/`finished`） | 0 全部行框架合法（逐请求业务错误不改变 0）；1 任一行 JSON/框架非法或 IO 错误 |
| `diff-cli --help` / `-h` / `--version` / `-V` | 不读取 | 说明/版本文本（帮助可输出到 stdout，不属于协议模式） | 0 |

- 未知子命令/未知参数：诊断写 stderr，stdout 为空，退出码 2。
- **stdout 只包含协议消息**（JSON 对象或 JSONL 行）；所有诊断、copyleft/告警、IO
  错误说明写 stderr。不得向 stdout 打印日志或自然语言。
- 单请求/批量 JSON 输出为一个完整 JSON 文档（紧凑无多余空行，`--pretty` 时美化）。
- 无效 JSON / 缺必要字段 / 顶层类型错误：`compare` 输出一个
  `CompareResponse`（status=failed, outcome.kind=error, error.code=invalid_request，
  可提取 request_id 时保留否则 null）并退出 1；`batch` 输出 `BatchResponse` 且
  `errors=[InvalidRequest/InvalidJson]` 退出 1；`jsonl` 对该行输出同请求的错误
  `started/item/finished` 并继续处理后续行，最终退出 1。
- 有效请求但格式不支持、读取失败、内核失败：退出 0，错误在协议
  `outcome.kind=error` 或 `outcome.kind=pair{result.errors}` / `directory` 中，
  不得仅靠退出码表达。
- 空输入（0 字节）对 `compare`/`batch`/`jsonl`：视为 invalid_json（输出错误协议，
  退出 1）。`jsonl` 末尾/中间空行忽略，不产生事件、不改变退出码。

### 4.1 文本/字节/CSV 请求示例（JSON）

```json
{
  "format": "text",
  "request": {
    "schema_version": "diff-engine/1",
    "request_id": "text-1",
    "scope": "demo.txt",
    "left": {"locator": "left/demo.txt"},
    "right": {"locator": "right/demo.txt"},
    "mode": "semantic",
    "profile": {"id": "text/default", "rule_revision": "1"},
    "rules": {"text": {"ignore_case": false, "ignore_line_endings": true}},
    "options": {"include_changes": true},
    "limits": {"read_bytes": 67108864, "decode_item_bytes": 4194304, "return_bytes": 4194304, "max_changes": 10000, "time_ms": 60000},
    "fallbacks": {"allow_byte_fallback_on_decode_error": true}
  },
  "input": {
    "kind": "inline",
    "left": {"encoding": "utf8", "data": "alpha\nbeta\n"},
    "right": {"encoding": "utf8", "data": "alpha\ngamma\n"}
  }
}
```

CSV 示例使用 `"format": "csv"`、`rules.csv`（如 `key=id`, `column=score`,
`absolute_tolerance="0.05"`、`duplicate_keys="ambiguous"`），输入可用 `utf8` 或 `hex`
（无效 UTF-8 用 `hex`）。文件输入：
`{"kind":"files","left_path":"C:/...","right_path":"C:/..."}`。目录输入：
`{"kind":"local_directory","left_root":"...","right_root":"...", "semantic_threshold_bytes":4194304, "quick_skip_on_metadata_match":false}`
（后两项可省略，默认见 `DirectoryOptions`）。

## 5. JSONL 事件协议

输入：每行一个 `SdkRequest` JSON 对象（与 `compare` 同形），按行顺序处理；空行忽略。
畸形请求不占用 ID。同一流中成功解码的请求重复使用非空 `request_id`：后续重复行（出现第 2 次及以后）不执行比较，返回
`invalid_request` 类错误响应（`error.code="duplicate_request_id"`,
`field="request_id"`）；首个合法出现仍正常执行（确定性流内规则）。

输出：每个非空输入行恰好产生 3 条 JSON 对象行（紧凑单行，无跨行 JSON）：

```text
{"event":"started","schema_version":"diff-engine/1","request_id":<string|null>,"format":<string|null>}
{"event":"item","schema_version":"diff-engine/1","request_id":<string|null>,"item_index":0,"response":{CompareResponse}}
{"event":"finished","schema_version":"diff-engine/1","request_id":<string|null>,"status":<ResponseStatus>,"item_count":1,"error_count":<number>,"framing_ok":<bool>}
```

- `started` 必须出现在同一 `request_id` 的 `item`/`finished` 之前；`finished` 为终态且
  包含 `status`（与 `item.response.status` 一致）和 `item_count=1`。
- `error_count` = 1 当 `item.response.status == Failed` 或 `outcome.kind == error`，
  否则 0。
- `framing_ok=false` 表示该行 JSON/框架非法（此时仍发出 started/item/finished，
  `item.response` 为 `invalid_request`/`invalid_json` 错误对象）；合法请求即使比较失败
  也 `framing_ok=true`。
- 消费者重组：以 `request_id`（或行顺序）将 `started → item.response → finished`
  匹配；缺少 `finished`、缺少 `item`、重复终态、`status` 不一致或流在终态前结束时，
  必须判定该请求**不完整**，不得把已收到的 `item` 当作最终结果。
- SDK 提供 `wire::reassemble_events` / `wire::reassemble_jsonl` 辅助：完整则返回
  `Ok(Vec<CompareResponse>)`，任何不完整或非法结构返回
  `SdkError { code: IncompleteStream | InvalidRequest }`。
- CLI `batch` 仍使用 JSON 一整文档；若需要批量的逐请求事件，可将相同请求逐行交给
  `jsonl`，按以上规则重组，逐项与 `batch` JSON 数组一致。

## 6. 版本兼容、未知字段与错误码

- **CSV 规则**。请求 `rules.csv.type` 接受 `text` 或 `decimal`，缺省为 `decimal`。
  兼容旧样例的输入别名 `value_type`，序列化只写 `type`。两者同时出现（即使同值）、
  非法类型或空值均为 `invalid_request`。例如 10.00 和 10.0 按文本不同，按十进制等价。
  `csv-table/1` 已识别并保留 `keys`、`columns`、`ignore_columns`、`relative_tolerance`，
  当前不支持这些规则，显式传入即拒绝请求，含 null。其余未知字段仍按下述兼容策略处理。
  旧二进制可能忽略这些字段。跨版本接入应先用上述文本反例核验，不能凭读取覆盖率推断规则已生效。

- 协议请求/结果核心字段沿用 `schema_version="diff-engine/1"`。SDK 封装层版本为
  `diff-sdk/1`；不改变旧 `CompareRequest`/`CompareResult` JSON 的必需字段。
- **旧版读取**：旧版 `diff-engine/1` 请求（缺少 `options`/`fallbacks`/规则内新增可选
  字段）按 serde 默认值解析；`type_fallbacks`/`semantic_adapter_invoked` 等新增可选
  结果字段缺失时保持兼容；`schema_version` 不是 `diff-engine/1`（例如旧 `draft-1`）
  必须拒绝为 `invalid_request`，不得静默按新协议执行。
- **未知字段**：请求、结果与事件对象中未知 JSON 字段一律忽略（serde 默认，前向兼容），
  不改变已定义字段的判定；协议文档记录该策略。未知**事件类型**在重组时视为不完整/
  非法（`InvalidRequest`/`IncompleteStream`），不得静默跳过必需生命周期。
- 非法 JSON、缺失必要字段、错误类型 → `invalid_json` 或 `invalid_request`（带
  `field`/说明），不会产生 panic；stdout 不混入诊断。
- 错误码（snake_case，共 21 个）：
  - 内核/规则与输入级（9 个）：`unsupported_format`, `decode_error`, `ambiguous_key`,
    `limit_exceeded`, `read_error`, `stale_revision`, `invalid_cursor`, `invalid_rule`,
    `invalid_request`；其中 `invalid_cursor` 由游标校验实际产生（篡改、跨任务、绑定不匹配或越界位置）。
  - SDK / 帧协议级（3 个）：`duplicate_request_id`, `invalid_json`, `incomplete_stream`。
  - 作业与分页生命周期级（9 个）：`job_not_found`, `job_released`, `already_released`,
    `job_expired`, `cursor_expired`, `job_not_ready`, `job_cancelled`, `queue_full`,
    `worker_panicked`。
  - 所有错误对象含 `code` 与 `message`，可含 `side/span/limit/format/path/field`。
- 记录字段：`request_id`、输入 locator/修订/大小/mtime、`profile_id` 与
  `rule_revision`、`adapter_version`、`bytes/semantic` verdict+basis+coverage、
  `coverage` 区间、`changes` 顺序/原始 byte span/CSV `row_key`/`column`/
  `left_value`/`right_value`/`left_record`/`right_record`/`importance`、
  `changes_truncated`/`has_more`/`total_changes`、`errors`/`type_fallbacks` 全部保留
  原 `CompareResult`/`DirectoryReport` 字段。

## 7. 退出码汇总

| 情况 | stdout | 退出码 |
|---|---|---|
| 有效协议请求/响应（含逐请求 failed/unsupported/read_error） | 合法 JSON/JSONL 协议消息 | 0 |
| 无效 JSON、资源框架缺失、IO 读取标准输入失败（已输出错误协议时） | 合法协议错误消息 | 1 |
| CLI 用法/未知子命令/未知参数（不进入协议交换） | 空（诊断在 stderr） | 2 |
| 帮助/版本 | 人类可读帮助/版本文本 | 0 |

## 8. 进程内任务

运行 `diff-cli session`，在同一个进程的标准输入逐行发送 JSON，读取每行回复。标准输入关闭时结束会话。Rust 调用方也可直接使用 `JobRuntime`。同步命令的输入结构不变。

每条命令带 `"protocol_version":"diff-sdk/2"`、`"schema_version":"diff-engine/1"` 和 `op`，可用 `command_id` 关联回复。以下例子在仓库根目录运行，使用已有的[合成输入](../fixtures/request.json)。

```powershell
$request = Get-Content -Raw fixtures/request.json | ConvertFrom-Json
@(
  @{op="job.create"; request=$request}
  @{op="next_page"; job_id="job-1"; wait_ms=30000; limit=@{max_items=7; max_bytes=1048576}}
  @{op="release"; job_id="job-1"}
) | ForEach-Object {
  $_.protocol_version = "diff-sdk/2"
  $_.schema_version = "diff-engine/1"
  $_ | ConvertTo-Json -Depth 32 -Compress
} | diff-cli session
```

新进程首次创建成功后得到 `job-1`。实际客户端应读取返回的 `job_id`，仅在创建任务的运行时使用该标识和游标。不同进程可能复用同一编号。游标用于续读，不提供跨运行时身份验证。

- `job.status` 查询任务，`cancel` 请求协作取消，`release` 释放资源。三者均传入 `job_id`。释放后再次读页会返回 `job_released`。
- 首次 `next_page` 省略 `cursor`。成功时从 `data.page.items` 取变化。若 `data.page.has_more` 为真，下次传回 `data.page.next_cursor`。页内字节预算计算各项的 JSON 大小。首项放不下会返回 `limit_exceeded`，增大预算后用原游标重试。
- 分别核对 `data.status`、`data.coverage_state`、`data.changes_truncated` 和分页进度。读完现有条目时，原始计算仍可能只覆盖部分输入。
- `framing_ok=false` 表示命令格式有误。合法命令也可能返回 `ok=false`，例如任务尚未就绪、游标过期或输入发生变化。程序应检查每条回复的 `error.code`。
- 创建任务时可在 `options` 设置 `deadline_ms`、`max_total_read_bytes` 和 `max_snapshot_hash_bytes`。普通比较的单文件 `read_bytes` 和 `time_ms` 不约束整棵树的哈希工作量。目录分页不会逐页重扫，只有声明修订的文件无法核对内容漂移。即使 `read_only=true`，仍须检查覆盖缺口。

## 9. 单二进制 `diffspan` 全量 CLI 子命令矩阵

单一二进制 `diffspan` 同时提供只读比较/审计与受控写入子命令。凡涉及写盘、删除、覆盖或恢复的命令，均要求显式 `--confirm`（或先 `--preview` 取令牌再确认），默认不动盘。`diffspan <left> <right>` 为 `compare` 的顶层位置参数简写。`--json` 输出结构化结果；`--redact-paths` 对路径做脱敏。标注“需 `directory`”的子命令在 `--no-default-features` 构型下返回结构化错误并提示启用 `directory` 特性。

| 子命令 | 用法（摘要） | 读写语义 | 构型要求 |
| --- | --- | --- | --- |
| `compare` | `diffspan compare <left> <right>`，或 `diffspan <left> <right>`；`--format`, `--mode quick/exact/semantic`, `--key`, `--tol`, `--sheet <name>`, `--html-report <path> [--overwrite-html]`, `--json`, `--print-request` | 严格只读；`--html-report` 仅在显式参数下写报告文件，不修改输入 | 双构型 |
| `storage` | `diffspan storage [PATH] [--residuals] [--agent-dirs/--no-agent-dirs] [--worktrees/--no-worktrees] [--redact-paths] [--json]` | 严格只读 | 需 `directory` |
| `clean` | `diffspan clean --preview` | 严格只读；缺少 `--preview` 时退出码 `2` 且不执行任何删除 | 需 `directory` |
| `vault` | `diffspan vault <init/set/list/delete/rotate/open>`；`diffspan run [opts] -- <cmd>`；`diffspan --open <file.dsvault>` | 本地密钥库操作；`run` / `--open` 仅在进程内解封所需变量，不落盘明文 | 双构型 |
| `mcp` | `diffspan mcp --root <dir>... [--state-dir <dir>] [--max-response-bytes <n>] [--sensitive-col <col>] [--profile/--tool-profile <high-leverage-5/high-leverage/legacy/full/ds-gateway>]` | 只读工具为主；写工具须逐次 `confirm: true`（见第 10 节） | 双构型（部分工具需 `directory`） |
| `batch` | `diffspan batch --input <file 或 -> [--json] [--pretty] [--redact-paths]` | 只读批量比较 | 双构型 |
| `merge` | `diffspan merge <base> <left> <right> [--out <path>] [--mode text/tree] [--apply --confirm] [--json] [--redact-paths]` | 默认仅预览；只有 `--apply --confirm` 才写出合并结果 | 双构型 |
| `drafts` | `diffspan drafts <PATH...> [--root <dir>] [--json] [--redact-paths]` | 严格只读 | 双构型 |
| `dup` | `diffspan dup [PATH] [--min-bytes <n>] [--include-hidden] [--json] [--redact-paths]` | 严格只读 | 需 `directory` |
| `quarantine` | `diffspan quarantine <list/stage/restore/purge> --root <dir> --state-dir <dir> [--path <rel>...] [--id <id>...] [--preview] [--token <tok>] [--confirm] [--json] [--redact-paths]` | `list` 只读；`stage` / `restore` 需 `--confirm`；`restore` 覆盖占用目标须 `--authorize <rel=rev>`（MCP 为 `expected_revisions`），否则 fail closed 且不改盘；`purge` 需先 `--preview` 取令牌再 `--confirm --token <tok>` | 需 `directory` |
| `search` | `diffspan search <QUERY> --state-dir <dir> [--project <id>] [--register <id> <name> <root> --confirm] [--sync <id> --confirm] [--remove <id> --confirm] [--include-deleted] [--limit <n>] [--json] [--redact-paths]` | 查询只读；注册/同步/移除索引需 `--confirm` | 需 `directory` |
| `watch` | `diffspan watch <status/poll/reverify> --state-dir <dir> --project <id> [--json] [--redact-paths]` | `status` 只读；`poll` / `reverify` 在 `--state-dir` 下写派生索引状态（绝不写用户工作区文件） | 需 `directory` |
| `backup` | `diffspan backup <create/list/verify/prune> --state-dir <dir> [--root <dir>] [--anchor-id <id>] [--project <id>] [--label <text>] [--quota-mb <n>] [--confirm] [--json] [--redact-paths]` | `list` / `verify` 只读；`create` / `prune` 需 `--confirm`；永不删除唯一可用恢复锚点 | 需 `directory` |
| `restore` | `diffspan restore <preview/apply> --state-dir <dir> --anchor-id <id> --dest <dir> [--scope full/subtree/selected] [--prefix <rel>] [--path <rel>...] [--authorize <rel=rev>...] [--confirm] [--json] [--redact-paths]` | `preview` 只读；`apply` 需 `--confirm`；覆盖已有文件须 `--authorize <rel=rev>` | 需 `directory` |
| `outbound` | `diffspan outbound scan <PATH...> [...]`；`diffspan outbound sanitize <INPUT> --out <OUTPUT> --confirm [--overwrite] [--allow-hidden-content <cat> --reason <text>] [...]` | `scan` 严格只读，发现阻断项（`passed: false`）时 fail-closed：CLI 退出码 `1` 并报告 `"ok": false, "passed": false, "gate_passed": false`（MCP `diffspan_outbound_check` 报告 `"ok": false, "passed": false, "gate_passed": false` 且 `isError: true`）；`sanitize` 写独立脱敏副本、绝不改原件；密钥与 PII 永不可豁免 | 双构型 |
| `ui` / `serve` | `diffspan ui\|serve --root <dir>... [--state-dir <dir>] [--host 127.0.0.1] [--port <u16>] [--no-open] [--print-url-json] [--session-ttl-secs <u64>] [--review-session <id>]` | 本地网页审阅台（仅绑 `127.0.0.1`、256-bit 会话令牌、固定 4 视图；只读接口直接查询，所有写/删/恢复操作均需两阶段预演 + 一次性 `confirm_token` 确认） | 双构型（视图 ③④ 需 `directory`，精简构型返回 HTTP `501`） |

## 10. MCP 协议：26 个独立工具与 5 个 Profile 权限矩阵

`diffspan mcp` 通过 stdio 提供 JSON-RPC 2.0 MCP 服务。`tools/list` 与 `tools/call` 使用同一套 Profile 过滤，保证列出即许可、调用必一致；越权调用返回 JSON-RPC `-32601`，并在 `error.data` 中携带 `abort_reason: "tool_profile_denied"`。`--profile` 与 `--tool-profile` 等价，二者同时传入时退出码 `2`。各 Profile 的工具集合如下（同一工具可在多个 Profile 中出现，独立工具去重后共 **26 个**）：

| Profile | 工具数 | 工具集合 | 说明 |
| --- | --- | --- | --- |
| `legacy` | 11 | `compare_files`, `compare_csv`, `compare_directories`, `capabilities`, `next_page`, `cancel`, `release`, `context_pack`, `context_pack_continue`, `search_candidates`, `impact_trace` | 兼容旧客户端；无 `--state-dir` 时的默认 Profile |
| `high-leverage` | 8 | `diffspan_diff`, `diffspan_investigate`, `diffspan_drafts`, `diffspan_storage`, `diffspan_cleanup`, `diffspan_dup`, `diffspan_search`, `diffspan_outbound_check` | 全部为只读工具 |
| `high-leverage-5` | 10 | 上述 8 个只读工具 + `diffspan_canvas_render`, `diffspan_canvas_read_annotations` | 带 `--state-dir` 时的默认最小权限 Profile；绝不含任何写/删工具 |
| `full` | 23 | 11 个 legacy + 8 个 high-leverage + 2 个 canvas + 2 个受控写工具 `diffspan_quarantine`, `diffspan_restore` | 完整本机能力集 |
| `ds-gateway` | 15 | 8 个 high-leverage + 3 个 `@ds` 网关工具 `ds_redact_context`, `write_rehydrated`, `undo_rehydrated_hunks` + 2 个 canvas + 2 个受控写工具 `diffspan_quarantine`, `diffspan_restore` | 面向上下文脱敏与受控回填 |

> 全局独立工具总数：**26 个**（11 legacy + 8 high-leverage + 2 canvas + 3 `@ds` 网关 + 2 受控写工具）。

### 10.1 安全边界与通用约定

- 所有工具遵守 `allowed_roots` 边界，拒绝 symlink/reparse 点与 `..` 越界路径。
- 阻止访问 `.env`、`.dsvault`、`.pem`、`.key` 等敏感路径/文件。
- 支持 `redact_paths` 对返回路径脱敏，并以 `max_response_bytes` 限制单次响应体积。
- 输出格式统一支持 `format: "markdown"` 与 `format: "json"`。
- 任何工具都不得回传原始敏感值或密钥明文；命中只返回定位与分类。
- `diffspan_outbound_check` 在 `default` 与 `--no-default-features` 双构型下均可完整运行。
- `diffspan_storage`、`diffspan_cleanup`、`diffspan_dup`、`diffspan_search`、`diffspan_quarantine`、`diffspan_restore` 在 `--no-default-features` 下返回结构化 JSON-RPC `-32603`，`error.data` 携带 `abort_reason: "feature_disabled"` 与 `feature: "directory"`。

### 10.2 受控写工具确认协议

- `diffspan_quarantine`
  - `list`、`preview_stage`、`preview_purge` 为只读操作。
  - `stage`、`restore` 强制 `confirm: true`，未提供即拒绝。
  - `restore` 恢复至已占用目标时，必须为每个冲突路径提供逐路径匹配的 `expected_revisions`；否则 fail closed 且不改盘。
  - `purge` 强制 `confirm: true` 且必须携带 `preview_purge` 返回的 `confirmation_token`。
  - `stage`、`restore`、`purge` 成功执行后返回 `read_only: false, mutated: true`。
  - 返回三口径 `PurgeReceipt`（计划/已删/未删）。若发生 `ledger_write_failed`，在 `-32603` 的 `error.data.receipt` 中完整保留已删清单，避免状态丢失。
  - 混合保护目录整夹锁定，不做部分删除。
- `diffspan_restore`
  - `list_anchors`、`preview` 为只读；`preview` 返回 `conflict_revisions` 供后续授权使用。
  - 锚点所有权按 `allowed_roots` 校验；位于根外的锚点 fail closed 并返回 `anchor_outside_allowed_roots`。
  - `apply` 强制 `confirm: true`，且 `dest` 必须位于 `allowed_roots` 内；成功执行后返回 `read_only: false, mutated: true`。
  - 覆盖已有文件时，必须为每个冲突路径提供逐路径匹配的 `expected_revisions`。

### 10.3 调用示例（JSON-RPC `tools/call`）

示例 1：`diffspan_outbound_check`（只读，双构型可用）

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"diffspan_outbound_check","arguments":{"paths":["docs/notes.md"],"format":"json","redact_paths":true}}}
```

示例 2：`diffspan_quarantine` 先 `preview_purge` 取令牌，再 `purge` 确认

```json
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"diffspan_quarantine","arguments":{"action":"preview_purge","root":"<allowed-root>","state_dir":"<state-dir>"}}}
```

```json
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"diffspan_quarantine","arguments":{"action":"purge","root":"<allowed-root>","state_dir":"<state-dir>","confirm":true,"confirmation_token":"<token-from-preview>"}}}
```

示例 3：`diffspan_restore` 先 `preview` 获取冲突修订，再 `apply` 授权覆盖

```json
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"diffspan_restore","arguments":{"action":"preview","state_dir":"<state-dir>","anchor_id":"<anchor-id>","dest":"<dest-under-allowed-root>"}}}
```

```json
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"diffspan_restore","arguments":{"action":"apply","state_dir":"<state-dir>","anchor_id":"<anchor-id>","dest":"<dest-under-allowed-root>","confirm":true,"expected_revisions":{"relative/path.txt":"<rev-from-preview>"}}}}
```

### 10.4 响应体积预算、部分失败与脱敏裁定（K-01 书面裁定）

本节是 K-01 的规范性书面裁定，适用于全部 MCP 工具的成功响应与错误响应；与 10.1、10.2 的一般约定冲突时，以本节为准。其目标是确保预算、部分失败与脱敏三类事实在协议层可判定、可审计，且绝不因响应压缩或错误包装而失实。

**（1）`max_response_bytes` 的权威度量边界**

- 权威度量边界为 **JSON 工具载荷或错误数据体本身**（`body_output_bytes`）：成功时指 `result.structuredContent` 的 UTF-8 JSON 序列化字节数；失败时指 `error.data` 的 UTF-8 JSON 序列化字节数。
- 该边界 **不含** 外层 JSON-RPC 2.0 传输信封（`jsonrpc`、`id`、`result`/`error` 外壳）与 Markdown 摘要包装（`content[].text`）。客户端不得以整条报文长度判断是否超预算，服务端也不得以信封开销计入或逃避预算。
- 服务端须在发送前按此口径校验；`body_output_bytes <= max_response_bytes` 为通过条件。

**（2）写后超预算错误（`response_budget_exceeded_after_mutation`）**

当受控写操作（如 `diffspan_quarantine` / `diffspan_restore`）已在磁盘提交修改、但其完整响应体超过 `max_response_bytes` 时，服务端**不得回滚已提交修改，也不得伪称只读**，须按以下两级降级：

1. **紧凑信封裁剪**：先裁剪条目清单（保留总量、状态与代表性条目），使 `body_output_bytes <= max_response_bytes`，并附 `manifest_truncated: true`、`omitted_count`、`total_count`、`truncated: true`、`coverage_partial: true`。
2. **最小紧凑信封仍超预算**：返回 JSON-RPC `-32603`（Internal error），`error.data` **恒定携带改盘诚实字段**：
   - `abort_reason: "response_budget_exceeded_after_mutation"`
   - `read_only: false`
   - `no_files_modified: false`
   - `mutated: true`
   - `mutation_state: "committed"`
   - `truncated: true`
   - `coverage_partial: true`
   - `receipt_summary`：保留已提交操作的核心回执摘要（操作类型、目标计数、完成状态与必要标识），绝不伪称未改盘。

客户端收到上述错误时必须按“已改盘”处理，并以 `receipt_summary` 为准对账；不得因错误码而盲目重放写操作。

**（3）只读扫描的强制路径脱敏**

`diffspan_storage` 与 `diffspan_cleanup` 属于只读扫描面：无论调用方传入 `redact_paths: true` 还是 `redact_paths: false`，服务端均**强制脱敏**宿主路径，并在响应中恒定返回 `redact_paths: true` 与 `redact_paths_enforced: true`。调用方不得将 `redact_paths: false` 解释为可获取原始宿主路径。

**（4）部分清空失败契约**

`diffspan_quarantine` 执行 `purge` 时，若部分文件删除成功、剩余文件因 I/O 或权限失败，服务端返回 JSON-RPC `-32603`，且 `error.data` 必须如实报告：

- `read_only: false`
- `no_files_modified: false`
- `mutated: true`
- `mutation_state: "partial"`
- `partial_purged`：已删除文件清单（遵循当前脱敏策略）
- `remaining_items`：未删除文件清单（遵循当前脱敏策略）

此场景属于已发生部分改盘，禁止返回 `mutated: false`、`no_files_modified: true` 或“操作未生效”的笼统表述。

**（5）账本写失败的无条件脱敏（`ledger_write_failed`）**

当 `purge` 已删除磁盘文件但写回 `savings_ledger.json` 失败时，服务端返回 JSON-RPC `-32603`，`error.data` 至少携带 `abort_reason: "ledger_write_failed"`、`no_files_modified: false`、`mutated: true`（并如实标记文件删除已提交）。无论调用方传入 `redact_paths: true` 还是 `redact_paths: false`，服务端均对 `error.data.ledger_warning` 与 `error.data.receipt.ledger_warning` **无条件**执行宿主路径与用户名脱敏：

- 二者内容一致，且不含原始 `state_dir`、宿主用户名或 `\\?\` 扩展路径前缀；
- `redact_paths: true` 时，进一步折叠整段路径区间，仅保留脱敏占位符；
- 不得以账本写入失败为由掩盖文件已删除的事实，也不得泄露宿主机路径信息。

该裁定与 10.2 的脱敏原则、11.4 的 S-4 死线叠加适用。

## 11. Localhost Gateway HTTP 协议（`diffspan ui` / `diffspan serve`）

`diffspan ui` 与 `diffspan serve` 是同一本地审阅网关的两种入口：二者共享协议、路由与安全模型；`serve` 默认不自动打开浏览器（`--no-open` 默认 `true`），`ui` 默认尝试打开。网关只服务于本机回环地址，不提供任何远程访问或跨域能力。

### 11.1 CLI 启动参数与运行期握手

| 参数 | 默认值 / 约束 | 语义与拒绝条件 |
|---|---|---|
| `--root <dir>` | 可重复，必填；至少 1 个 | 授权根白名单。必须是真实目录；符号链接、重解析点或非法路径被拒绝，退出码 `2`。 |
| `--state-dir <dir>` | 可选 | 状态目录（运行期握手、票据与会话状态）。符号链接被拒绝。 |
| `--host <addr>` | `127.0.0.1` | 仅接受字面量 `127.0.0.1`；`0.0.0.0`、`::`、`::1`、`localhost`、局域网地址与公网地址一律在 `TcpListener::bind` 之前立即拒绝，退出码 `2`。 |
| `--port <u16>` | `0` | `0` 表示由操作系统分配临时端口；实际端口通过运行期握手输出。 |
| `--no-open` | `serve` 默认 `true`；`ui` 默认 `false` | 为 `true` 时不调用系统浏览器；不影响任何 HTTP 接口。 |
| `--print-url-json` | 关闭 | 启动成功后向 stdout 输出单行紧凑 JSON，stdout 仅此一行，日志走 stderr。 |
| `--session-ttl-secs <u64>` | `1800`，范围 `60..=86400` | 会话令牌有效期；越界值立即拒绝，退出码 `2`。 |
| `--review-session <id>` | 可选 | 已校验的审阅会话 ID；格式非法时拒绝，退出码 `2`。 |
| `--shutdown-on-stdin-eof` | 可选（默认关闭） | 关闭时，标准输入 EOF 触发优雅停机并清理 `gateway_runtime.json`。 |

**`merge_allowed_roots` 说明：** `diffspan mcp` 使用 `merge_allowed_roots` 将 CLI `--root` 目录与 `<state-dir>/workspace_registry.json` 中处于活动状态（未暂停、非 `NoScan`、未归档/离线）的已注册根目录合并；而 `diffspan ui` / `diffspan serve` 严格限定为显式传入的 `--root` 目录，不读取或合并注册表中的根目录。

握手顺序：校验全部参数并生成 256-bit CSPRNG 会话令牌 → 绑定 listener → 写 `gateway_runtime.json`（见 11.3）→ 可选打开浏览器 → 在 `--print-url-json` 时输出。输出对象固定包含 `ok`（恒为 `true`）、`host`（`"127.0.0.1"`）、`port`、`url`、`session_token`（64 位十六进制）与 `pid`，并包含 `bootstrap_url`（形如 `"bootstrap_url":"http://127.0.0.1:49321/review?ticket=<64hex>"`）；存在审阅会话时可附加可选字段 `review_url`。默认 `diffspan ui` 会尝试用系统浏览器自动打开一次性 `bootstrap_url`（或 `review_url`），除非传入 `--no-open` 或环境变量 `CI` 为真值（`1`/`true`/`yes`）；未使用 `--print-url-json` 时，stdout 输出人类可读的监听 URL 与一次性打开链接。访问 `bootstrap_url` 时一次性兑换，以 `303 See Other` 跳转到 `/` 并设置 `ds_session` Cookie；重放同一链接返回 `403`。形态示例：

```json
{"ok":true,"host":"127.0.0.1","port":49321,"url":"http://127.0.0.1:49321/","session_token":"<64hex>","pid":12345,"bootstrap_url":"http://127.0.0.1:49321/review?ticket=<64hex>"}
```

两种一次性票据的兑换行为对照如下：

- 普通引导票据（`bootstrap_url`）：一次性兑换返回 `303 See Other`，`Location: /`，并设置 `ds_session`（`HttpOnly; SameSite=Strict; Path=/`）与 `ds_boot=1`（`Path=/; SameSite=Strict; Max-Age=60`）；重放返回 `403`。
- MCP 审阅票据（`review_url`）：一次性兑换返回 `303 See Other`，`Location: /#/review/<sid>`，并设置 `ds_session`（`HttpOnly; SameSite=Strict; Path=/`）；重放返回 `403`。

若配置了审阅会话，附加字段形态为 `"review_url":"http://127.0.0.1:49321/review?ticket=<64hex>"`。失败启动不得输出伪造的成功握手。

### 11.2 固定 4 视图完整 HTTP 路由表（28 条后端路由 + 2 条内嵌静态资源，共 30 行）

**统一响应与错误信封**

- 成功响应：`{"ok": true, ...}`。
- 失败响应：`{"ok": false, "error": {"code": "<str>", "message": "<redacted>", "no_files_modified": true}, "no_files_modified": true}`。错误 `message` 与全部字段不得包含宿主路径、用户名或 `\\?\` 扩展前缀；只读或校验类失败时 `no_files_modified` 为 `true`。
- 若写操作已部分或全部改盘（参见 10.4），`error` 或顶层必须如实给出 `no_files_modified: false`、`mutated: true`、`mutation_state` 等字段，不得套用“未改盘”默认值。

**鉴权与 CSRF 前置条件**

- `GET /api/*`（`/api/health` 除外）接受 `X-DiffSpan-Token: <64hex>` 或 `Cookie: ds_session=<64hex>`。
- 所有 `POST` / `PUT` / `DELETE /api/*` 必须携带 `X-DiffSpan-Token: <64hex>` 请求头；仅携带 Cookie 返回 `401`，构成双重提交 CSRF 防御。
- 令牌比较使用常量时间算法；过期或无效令牌返回 `401`。

**构型与内嵌资源**

- 在 `--no-default-features`（精简构型）下，视图 ③ 与视图 ④ 的所有接口返回 HTTP `501`，且 `error.code == "feature_disabled"`。
- 静态资源通过 `include_str!` 内嵌于二进制：`GET /`、`GET /assets/app.css`、`GET /assets/app.js`；任何路径穿越请求返回 `404`。静态响应使用严格 CSP（与 `http.rs::STRICT_CSP` 逐字一致）：

  `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`

**全响应统一安全头**

以下安全头在**每一个** HTTP 响应（静态资源、`/api/*`、错误响应、`303` 与 `204` 响应）上恒定输出：

| 响应头 | 取值 | 说明 |
|---|---|---|
| `Content-Security-Policy` | `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'` | 严格 CSP；禁止内联脚本与内联样式。 |
| `X-Content-Type-Options` | `nosniff` | 禁止 MIME 嗅探。 |
| `X-Frame-Options` | `DENY` | 禁止任何站点内嵌网关页面。 |
| `Referrer-Policy` | `no-referrer` | 不向任何外部源发送 Referer（含一次性票据 URL）。 |
| `Cache-Control` | `no-store` | 响应不进入任何缓存层。 |
| `Connection` | `close` | 单连接单请求后关闭，避免连接复用。 |

**零 CORS 死线**：网关**绝不**输出 `Access-Control-Allow-Origin` 与 `Access-Control-Allow-Credentials`（任何取值，包括 `*`、`null` 与具体源），也不响应跨域预检 `OPTIONS`；二者为严格禁止项，任何扩展不得引入。

下表列出 28 条后端路由（含作为 SPA 入口的 `GET /`、`GET /favicon.ico` 与停机入口 `POST /api/session/shutdown`）与 2 条内嵌静态资源（`/assets/app.css`、`/assets/app.js`），共 30 行。

| 方法与路径 | 视图 / 分组 | 构型 | 行为与约束 |
|---|---|---|---|
| `GET /` | 静态入口 | 双构型 | 返回内嵌 SPA 壳（`include_str!`）；路径穿越 `404`；严格 CSP。 |
| `GET /assets/app.css` | 内嵌静态资源 | 双构型 | 内嵌样式资源（`include_str!`），不读取文件系统。 |
| `GET /assets/app.js` | 内嵌静态资源 | 双构型 | 内嵌脚本资源（`include_str!`），不读取文件系统。 |
| `GET /favicon.ico` | 通用 | 双构型 | 返回 `204 No Content`，不读取文件系统；无需令牌。 |
| `GET /review?ticket=<64hex>` | MCP 审阅链接 | 双构型 | 原子校验并作废一次性票据；成功设置 `ds_session` Cookie 后 `303 See Other` 到 `/#/review/<session_id>`；二次访问返回 `403`。 |
| `GET /api/health` | 通用 | 双构型 | 无需令牌；返回存活与最小运行信息，不含 `session_token`。 |
| `GET /api/session/bootstrap` | 通用 | 双构型 | 需 Cookie 或令牌；向同源 SPA 回填 `session_token`（仅 JS 内存），响应禁缓存。 |
| `GET /api/workspace/summary` | 通用 | 双构型 | 汇总授权根、状态目录与可用视图；只读。 |
| `POST /api/session/shutdown` | 通用 | 双构型 | 需 `X-DiffSpan-Token` 鉴权；触发优雅排空在途请求并退出网关进程，清理 `gateway_runtime.json`；返回 `ok: true, shutting_down: true, no_files_modified: true`。 |
| `POST /api/review/compare` | 视图① 审阅台 | 双构型 | 计算文件或修订差异；只读，直接响应，不需 `confirm_token`。 |
| `GET /api/review/sessions` | 视图① 审阅台 | 双构型 | 列出审阅会话；只读。 |
| `GET /api/review/session?id=<sid>` | 视图① 审阅台 | 双构型 | 获取单个审阅会话详情；只读。 |
| `POST /api/review/annotations` | 视图① 审阅台 | 双构型 | 新增或更新审阅批注；仅写审阅元数据，不改动被审阅文件。 |
| `POST /api/review/writeback/preview` | 视图① 审阅台 | 双构型 | 回写两阶段的第一阶段；计算预览与一次性 `confirm_token`，不写盘。 |
| `POST /api/review/writeback/apply` | 视图① 审阅台 | 双构型 | 回写两阶段的第二阶段；校验并消费 `confirm_token` 后写盘。 |
| `POST /api/review/ticket` | 视图① 审阅台 | 双构型 | 签发 256-bit 一次性审阅票据并返回 `review_url`；不改动工作区文件。 |
| `POST /api/outbound/scan` | 视图② 外发安检 | 双构型 | 外发扫描，只读；发现阻断项时 fail-closed（`passed: false`）。 |
| `POST /api/outbound/sanitize/preview` | 视图② 外发安检 | 双构型 | 预演脱敏副本；不写盘，返回一次性 `confirm_token`。 |
| `POST /api/outbound/sanitize/apply` | 视图② 外发安检 | 双构型 | 校验并消费 `confirm_token` 后写独立脱敏副本，绝不改原件。 |
| `POST /api/search/query` | 视图③ 搜索与时光机 | `directory` | 只读搜索查询；精简构型返回 `501 feature_disabled`。 |
| `GET /api/timemachine/anchors` | 视图③ 搜索与时光机 | `directory` | 列出时光机锚点；只读。 |
| `POST /api/timemachine/preview` | 视图③ 搜索与时光机 | `directory` | 预演恢复并签发一次性 `confirm_token`；不写盘。 |
| `POST /api/timemachine/restore` | 视图③ 搜索与时光机 | `directory` | 校验并消费 `confirm_token` 后执行恢复。 |
| `POST /api/storage/scan` | 视图④ 空间清理与隔离区 | `directory` | 只读空间扫描；返回强制脱敏路径。 |
| `POST /api/storage/dup` | 视图④ 空间清理与隔离区 | `directory` | 只读重复文件分析；返回强制脱敏路径。 |
| `GET /api/quarantine/list` | 视图④ 空间清理与隔离区 | `directory` | 列出隔离区条目；只读。 |
| `POST /api/quarantine/preview` | 视图④ 空间清理与隔离区 | `directory` | 预演隔离、恢复或清空操作并签发一次性 `confirm_token`；不写盘。 |
| `POST /api/quarantine/stage` | 视图④ 空间清理与隔离区 | `directory` | 校验并消费 `confirm_token` 后将目标移入隔离区。 |
| `POST /api/quarantine/restore` | 视图④ 空间清理与隔离区 | `directory` | 校验并消费 `confirm_token` 后从隔离区恢复。 |
| `POST /api/quarantine/purge` | 视图④ 空间清理与隔离区 | `directory` | 校验并消费 `confirm_token` 后永久清空；返回 3 项 `space_release_metrics`：`deleted_logical_bytes`、`freed_allocated_bytes`、`volume_free_delta_bytes`。 |

写操作统一约束：`writeback/apply`、`outbound/sanitize/apply`、`timemachine/restore`、`quarantine/stage`、`quarantine/restore`、`quarantine/purge` 均须先调用对应 `preview`，再携带其返回的一次性 `confirm_token`；缺少、重放或参数被篡改均返回 `403` 且 `no_files_modified: true`（S-3）。

**三类令牌的 TTL 与过期/清理规则**

| 令牌 | 形态与绑定 | TTL 与容量 | 过期 / 重放 / 清理语义 |
|---|---|---|---|
| `session_token` | 256-bit CSPRNG 十六进制（64 hex）；常量时间比较；仅在启动握手或 `session/bootstrap` 中回填，落盘握手文件绝不写入 | TTL = `--session-ttl-secs`（默认 `1800s`，范围 `60..=86400s`） | 过期后 API 返回 `401 session_expired`；进程退出即失效。 |
| `review_ticket` / `bootstrap_url` 票据 | 256-bit CSPRNG 十六进制，一次性；落盘 `gateway_tickets/ticket_<64hex>.json` | TTL = `min(300s, session_ttl_secs)`；最大容量 `256` 条；签发时清扫过期条目，满容时淘汰最旧条目 | 首次 `GET /review?ticket=...` 原子消费（内存条目与持久化文件同时移除）；重放或过期返回 `403 invalid_or_used_ticket`。 |
| `confirm_token` | 256-bit CSPRNG 十六进制，一次性；绑定 `BLAKE3` 规范化载荷（操作类型、参数、目标与当前内容摘要） | TTL = `min(300s, session_ttl_secs)`；最大容量 `256` 条；签发时清扫过期条目，满容时淘汰最旧条目 | 首次消费尝试即销毁（即使校验失败或已过期）；缺失返回 `400 missing_confirm_token`；错误或重放返回 `403 invalid_confirm_token`；过期返回 `403 expired_confirm_token`；参数被篡改返回 `403 confirm_payload_mismatch`。 |

**冲突目标的逐路径 `expected_revisions` 绑定**

`POST /api/timemachine/preview` / `restore` 与 `POST /api/quarantine/preview`（`action: "restore"`）/ `restore` 在检测到磁盘目标冲突时，返回 `conflict_revisions`、`blocked: true` 与 `confirm_token: null`（不签发可执行令牌），直到调用方显式提交与冲突集合逐一匹配的逐路径 `expected_revisions`（`<rel>=<rev>` 映射）后重新预演。提交冲突集合之外的路径返回 `403 overwrite_not_in_conflict_set`；磁盘修订在预演后发生漂移返回 `409 revision_mismatch`。上述失败均保持 `no_files_modified: true`。

**冻结的顶层回执字段**

| 操作 | 冻结顶层字段 | 说明 |
|---|---|---|
| `timemachine/restore` | `restored_count`、`total_bytes`、`skipped_count`、`conflict_count`、`status`、`status_label`、`no_files_modified` | 恢复计数与字节数；`conflict_count` 如实反映因冲突跳过的目标数。 |
| `quarantine/restore` | `restored_count`、`total_bytes`、`skipped_count`、`status`、`status_label`、`no_files_modified` | 从隔离区恢复的计数与字节数。 |
| `quarantine/stage` | `staged_count`、`total_bytes`、`status`、`status_label`、`manifest_digest` | 目录树清单摘要（drift protection）；清单元数据漂移时返回 `409`，不移动任何文件。 |
| `quarantine/purge` | `purged_count`、`deleted_logical_bytes`、`freed_allocated_bytes`、`volume_free_delta_bytes`、`status`、`status_label` | 3 项 `space_release_metrics` 语义不变：逻辑字节、硬链接感知分配字节与卷可用空间观测差值分别报告。 |
| `review/writeback/apply` | `applied_count`、`backup_created`、`status`、`status_label` | 回写计数与是否创建备份；未命中目标不改动。 |

这些顶层字段为冻结契约，后续版本只增不改；`status` 与 `status_label` 成对出现用于人类可读呈现。

### 11.3 MCP 一次性审阅链接联动流程

1. **运行期握手文件**：网关启动后向 `<state-dir>/gateway_runtime.json` 写入运行期信息，权限仅属主可读写。内容包含 `schema_version`、`pid`、`port`、`started_unix_ms` 与 `ticket_dir`（指向 `<state-dir>/gateway_tickets`）；**绝不写入 `session_token`**。网关正常退出时原子移除该文件。
2. **签发票据**：`diffspan_canvas_render`（`write_scene`）或 `POST /api/review/ticket` 生成 256-bit 一次性票据，落盘为 `gateway_tickets/ticket_<64hex>.json`，并返回 `review_url = http://127.0.0.1:<port>/review?ticket=<64hex>`；MCP 侧该值位于 `SceneWriteSummaryV1.review_url`。
3. **浏览器兑换**：浏览器打开 `GET /review?ticket=<64hex>`；服务端原子校验并作废票据，二次访问同一票据返回 `403`。成功后设置 `Set-Cookie: ds_session=<64hex>; HttpOnly; SameSite=Strict; Path=/`，并以 `303 See Other` 跳转到 `/#/review/<session_id>`，最终 URL 不含任何秘密 token。
4. **会话回填**：SPA 以 `credentials: 'same-origin'` 调用 `GET /api/session/bootstrap`，仅将 `session_token` 水合到 JS 内存（零 `localStorage`、零 `sessionStorage`）；此后每个 `POST` 请求均发送 `X-DiffSpan-Token` 请求头。页面刷新时重新执行回填。
5. **失效与重放**：票据只能兑换一次；会话令牌受 `--session-ttl-secs` 约束，过期后 API 返回 `401`，需重新走票据兑换。

### 11.4 四条安全攻防死线（S-1 ~ S-4）

| 编号 | 死线 | 协议强制要求 |
|---|---|---|
| S-1 | 仅绑 `127.0.0.1` | 只允许监听字面量 `127.0.0.1`；其他地址在绑定前拒绝，退出码 `2`；不提供任何远程监听模式。 |
| S-2 | 防 DNS Rebinding 与 CSRF | 256-bit CSPRNG 令牌并常量时间校验；严格校验 `Host`（必须为 `127.0.0.1:<port>`）、`Origin`（同源）与 `Sec-Fetch-Site`；零 CORS 通配（不返回 `Access-Control-Allow-Origin: *`，不响应跨域预检）；写请求强制双重提交 `X-DiffSpan-Token`；启用 11.2 的严格 CSP。 |
| S-3 | 写操作一次性 `BLAKE3` 摘要绑定 `confirm_token` | `preview` 对操作类型、参数、目标与当前内容摘要计算 `BLAKE3` 并签发一次性令牌；`apply`/`stage`/`restore`/`purge` 原子校验并消费。缺失令牌、重放、参数篡改或摘要不匹配均返回 `403` 且 `no_files_modified: true`。 |
| S-4 | 授权根白名单与 0 宿主路径泄露 | 仅允许 `--root` 声明的真实目录内路径；拒绝 `..`、越界路径、符号链接、重解析点与敏感文件（`.env`、`.dsvault`、`.pem`、`.key`）；响应、错误与日志零宿主路径、用户名、`\\?\` 扩展前缀泄露。 |

四条死线任一触发均 fail-closed；S-4 与 10.4 的强制脱敏共同构成零宿主信息泄露基线。
