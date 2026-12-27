<p align="center">
  <img src="assets/banner.svg" width="100%" alt="DiffSpan">
</p>

<p align="center">
  <a href="https://github.com/Beritwu/diffspan/actions/workflows/ci.yml"><img src="https://github.com/Beritwu/diffspan/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.94%2B-ff896d?logo=rust&amp;logoColor=white" alt="Rust 1.94+"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-46dfb7" alt="MIT"></a>
</p>

<p align="center">
  <a href="README.md">English</a> · <b>简体中文</b> · <a href="#快速开始">快速开始</a> · <a href="#批量复核">批量复核</a> · <a href="docs/protocol.md">接口协议</a>
</p>

**DiffSpan** 是一个只读文件比较引擎，提供 Rust SDK 和命令行。给它两版文件或目录，它会告诉你内容改了哪里、如何回到两边的原文，以及哪些地方还无法判断。

### 行顺序变了，分数也变了吗？

Agent 重新生成了一张 CSV 表，两版都是 25 字节。按 `id` 对齐记录，忽略行顺序，允许 `score` 的差值不超过 `0.05`。

![主键 1 从第 1 条记录移到第 2 条，分数从 10.00 变为 10.04。](assets/csv-spans.svg)

**字节不同，按规则等价。** 分数确实变了，差值 `0.04` 在容差内。两边的原值和字节位置 `[11, 16)`、`[19, 24)` 都会保留。[查看输入](fixtures/csv.json) · [查看完整结果](fixtures/review-batch.output.json)

## 快速开始

准备 Git、Cargo 和 Rust 1.94 或更新版本。首次构建需要从 GitHub 和 crates.io 获取依赖，比较过程在本机运行。

```sh
git clone https://github.com/Beritwu/diffspan.git
cd diffspan
cargo build --locked -p diff-cli
```

**PowerShell**

```powershell
Get-Content -Raw fixtures/csv.json | .\target\debug\diff-cli.exe compare --pretty
```

**Bash**

```sh
./target/debug/diff-cli compare --pretty < fixtures/csv.json
```

在 `outcome.result` 中查看 `bytes.verdict`、`semantic.verdict`、`coverage.state` 和 `changes[0]`。试着在请求副本中把 `10.04` 改成 `10.06`，规则判定就会变为 `different`。

## 批量复核

把下面六个案例放进[同一批请求](fixtures/review-batch.json)，命令退出码是 **0**，其中仍有 **2 项比较失败**。Agent 需要逐项读取状态和判定。

```powershell
Get-Content -Raw fixtures/review-batch.json | .\target\debug\diff-cli.exe batch --pretty
```

<details>
<summary>Bash</summary>

```sh
./target/debug/diff-cli batch --pretty < fixtures/review-batch.json
```

</details>

| 案例 | 字节判定 | 规则判定 | 检查范围 |
| --- | --- | --- | --- |
| 分数变为 10.04 | different | equivalent | 完整 |
| 分数恰好为 10.05 | different | equivalent | 完整 |
| 分数超出容差，变为 10.06 | different | different | 完整 |
| 主键重复 | different | unknown | 部分 · `ambiguous_key` |
| 读取预算为零 | unknown | unknown | 未读 · `limit_exceeded` |
| [同大小文本改写](fixtures/request.json) | different | different | 完整 · 第 2 行 |

退出码反映协议处理情况。自动化流程还应逐项检查 `status`、覆盖范围、错误和截断标记。变更列表为空也可能是证据不足，不能直接判定相同。

## 接入方式

| 任务 | 入口 |
| --- | --- |
| 比较本机文件或两个目录 | [文件与目录请求](docs/usage.md#compare-files) |
| 连续处理多个请求 | [JSONL 事件和批量响应](docs/usage.md#batches-and-streams) |
| 嵌入 Rust 程序 | [SDK 接入示例](docs/usage.md#rust-sdk) · [可运行的示例程序](crates/diff-sdk/examples/review.rs) |
| 确认当前构建支持的能力 | `diff-cli capabilities --pretty` |

当前接口只读，不会写回改动或删除文件。后续计划见[路线图](ROADMAP.md)。

## 开发与授权

```sh
cargo test --locked -p diff-cli --test quickstart
cargo run --locked -p diff-sdk --example review
```

[贡献指南](CONTRIBUTING.md) · [报告问题](https://github.com/Beritwu/diffspan/issues/new/choose)

DiffSpan 采用 [MIT 许可证](LICENSE) 开源。依赖库保留[各自的许可](THIRD_PARTY_NOTICES.md)。
