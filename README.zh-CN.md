<p align="center">
  <img src="assets/banner.svg" width="100%" alt="DiffSpan">
</p>

<p align="center">
  <a href="https://github.com/Beritwu/diffspan/actions/workflows/ci.yml"><img src="https://github.com/Beritwu/diffspan/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.94%2B-ff896d?logo=rust&amp;logoColor=white" alt="Rust 1.94+"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-46dfb7" alt="MIT"></a>
</p>

<p align="center">
  <a href="README.md">English</a> · <b>简体中文</b> · <a href="#快速开始">快速开始</a> · <a href="ARCHITECTURE.md">架构</a>
</p>

**DiffSpan** 是面向 AI Agent 与真实文档的确定性 Rust 差异比对与核验引擎。它比较字节和结构化内容，标明无法核验的范围，并提供原生 MCP stdio 服务。上层模块提供草稿审阅、Office 媒体覆盖检查、工作成果保护、跨平台残留应用缓存扫描，以及带日志与撤销的归档/隔离/清理流程。

比对本身只读。写入只通过显式、可核对的事务操作发生。扫描不完整时，结果不能当作“两者相同”的证明。

完整英文说明、命令、MCP 工具名和安全保证见 [README.md](README.md)。架构分层见 [ARCHITECTURE.md](ARCHITECTURE.md)。

## 快速开始

需要 Git、Cargo 和 Rust 1.94+。

```sh
git clone https://github.com/Beritwu/diffspan.git
cd diffspan
cargo build --locked -p diff-cli
```

```sh
./target/debug/diffspan LICENSE LICENSE --mode exact
./target/debug/diff-cli compare --pretty < fixtures/csv.json
./target/debug/diffspan mcp --root .
```

Windows 下可执行文件为 `target\debug\diffspan.exe` 与 `target\debug\diff-cli.exe`。

比对退出码 `0` 表示等价，`1` 表示不同、部分覆盖或失败，`2` 表示用法错误。批量请求即使进程退出 `0`，仍需逐项检查 `status` 与 coverage。

## 开发与授权

```sh
cargo fmt --all -- --check
cargo test --workspace --all-features --locked
```

[贡献指南](CONTRIBUTING.md) · [报告问题](https://github.com/Beritwu/diffspan/issues/new/choose)

DiffSpan 采用 [MIT 许可证](LICENSE)。依赖库保留[各自的许可](THIRD_PARTY_NOTICES.md)。
