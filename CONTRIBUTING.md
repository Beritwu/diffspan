# Contributing to DiffSpan

Please use synthetic samples small enough for a reviewer to verify by hand. Do not include personal files, absolute machine paths, customer data or service credentials.

1. Start with the [roadmap](ROADMAP.md) and [wire contract](docs/protocol.md). Describe the expected byte and semantic verdicts, coverage and source locations. Include a failure case.
2. Keep the core engine in `diff-core`, `diff-formats`, `diff-local`, `diff-plan`, and the MCP stdio server in `diff-mcp`. Keep workflow and host integration (`desktop_organizer_flows`, `git_style_organizer`, vault/sync helpers, workbench/pilot modules) in `diff-sdk`. Transport stays in `diff-cli`. A partial scan must never become proof of equality. See [ARCHITECTURE.md](ARCHITECTURE.md).
3. Run the following checks from the repository root. Include OS and Rust versions along with any skipped checks.

```sh
cargo fmt --all -- --check
cargo test --workspace --all-features --locked
cargo test --workspace --no-default-features --locked
```

4. Record third-party provenance, license and any changes to dependencies. Keep all license notices intact.
5. Contributions are accepted under the repository's [MIT License](LICENSE). Do not submit third-party code without compatible licensing and attribution.

For API changes include compatibility notes, the affected fixture and expected output. Keep billing, application-specific policy and access credentials outside this repository.
