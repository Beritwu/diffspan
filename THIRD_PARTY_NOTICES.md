# Third-party software notices

DiffSpan is open-source software distributed under the `MIT` License (see
`LICENSE`). That license covers original DiffSpan work only.
Third-party components incorporated into or distributed with DiffSpan remain
governed by their own licenses, as summarized in this notice.

The workspace manifest (`Cargo.toml`) and lockfile (`Cargo.lock`) identify the
dependency set for this source checkout. Builds use offline, locked dependency
resolution (`cargo build --locked --offline` and
`cargo tree --locked --offline --workspace --all-features`) against locally
vendored path crates and the crates.io registry entries recorded in
`Cargo.lock`; target-graph counts below were verified with
`cargo metadata --filter-platform x86_64-pc-windows-msvc --locked --offline`.
No dependency is fetched from a remote git checkout at build time.

## Locked graph summary

- `Cargo.lock` records **346** packages: **337** crates.io registry packages and
  **9** local path/workspace packages (`ca-diff`, `ca-table`, `diff-cli`,
  `diff-core`, `diff-formats`, `diff-local`, `diff-mcp`, `diff-plan`,
  `diff-sdk`).
- The Windows target graph (`x86_64-pc-windows-msvc`) resolves **296** packages
  (**287** registry packages and **9** local path/workspace packages);
  `bindings/c` (`cabi` feature on `diff-sdk`) resolves **289** packages
  (**282** registry packages and **7** local packages) under
  `x86_64-pc-windows-msvc`.
- Zero git-sourced packages and zero non-registry non-path sources are present.
- The resolved dependency graph contains no copyleft license expressions
  (`GPL`, `LGPL`, `AGPL`, `MPL`, `CDDL`, or `EPL`), zero `memmap2`, zero
  `onig`/`onig_sys`, zero `gix-odb`, zero `mp4parse`, zero
  `probminhash`, zero `ffi-sqlite-wasm-rs`, zero
  `ca-fs`/`ca-vfs`/`russh-sftp`/`trash`, and only a single `image` crate
  version (`0.25.10`). All third-party Rust crates are permissive,
  public-domain, or boost/royalty-free (`MIT`, `Apache-2.0`, `BSD-3-Clause`,
  `BSD-2-Clause`, `BSL-1.0`, `CC0-1.0`, `Unlicense`, `Zlib`, `0BSD`, `MIT-0`,
  `Unicode-3.0`).
- The SQLite C amalgamation compiled by `libsqlite3-sys` is Public Domain; the
  `libsqlite3-sys` binding crate itself is `MIT`.

## Vendored components

| Component | Version | License | Location / attribution |
| --- | --- | --- | --- |
| `ca-diff` | 0.0.0 | MIT | Local vendored crate at `vendor-crates/ca-diff`; MIT license text at `vendor-crates/LICENSE` (Copyright (c) 2026 Jason Ulbright). |
| `ca-table` | 0.0.0 | MIT | Local vendored crate at `vendor-crates/ca-table`; MIT license text at `vendor-crates/LICENSE` (Copyright (c) 2026 Jason Ulbright). |

The local vendored `ca-diff` and `ca-table` crates form the pure-Rust Phase 2
Compare All core subset. They are resolved by path from `vendor-crates/` and do
not require a remote checkout.

## Core direct permissive crates

| Component | Locked version | License expression | Notes |
| --- | --- | --- | --- |
| `blake3` | 1.8.9 | `CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception` | Content fingerprinting. |
| `regex` | 1.13.2 | MIT OR Apache-2.0 | Pattern matching. |
| `serde` | 1.0.230 | MIT OR Apache-2.0 | Serialization traits. |
| `serde_json` | 1.0.157 | MIT OR Apache-2.0 | JSON wire format. |
| `calamine` | 0.40.0 | MIT | Spreadsheet readers. |
| `quick-xml` | 0.42.0 | MIT | XML parsing. |
| `zip` | 9.9.0 | MIT | Archive extraction (Cargo.toml requirement `9.1.3`; locked at `9.9.0`). |
| `html5ever` | 0.40.1 | MIT OR Apache-2.0 | HTML parsing. |
| `image` | 0.25.10 | MIT OR Apache-2.0 | Image decoding. |
| `pdf_oxide` | 0.3.78 | MIT OR Apache-2.0 | PDF parsing; see PDFOxide NOTICE attribution below. |
| `office_oxide` | 0.1.17 | MIT OR Apache-2.0 | Document parsing resolved in `Cargo.lock` (via `pdf_oxide`); see OfficeOxide NOTICE attribution below. |
| `ignore` | 0.4.35 | Unlicense OR MIT | Directory traversal filters (Cargo.toml requirement `0.4.25`; locked at `0.4.35`). |
| `notify` | 9.0.0 | CC0-1.0 | File-watch event delivery. |
| `redb` | 2.6.4 | MIT OR Apache-2.0 | Embedded key-value storage. |
| `fs2` | 0.4.3 | MIT/Apache-2.0 | File locking and file-system helpers. |
| `winapi-util` | 0.1.11 | Unlicense OR MIT | Windows path/console utilities. |
| `flate2` | 1.1.11 | MIT OR Apache-2.0 | Deflate/zlib compression used by format adapters (with `zlib-rs` `0.6.10`). |
| `ed25519-dalek` | 3.0.0 | BSD-3-Clause | Pure Rust Ed25519 public-key signature verification. Locked in `Cargo.lock` alongside `curve25519-dalek` 5.1.0, `ed25519` 3.0.0, `signature` 3.0.0, `sha2` 0.11.3, and `subtle` 2.6.1; zero copyleft and zero `memmap2` dependency. |
| `base64` | 0.23.1 | `MIT OR Apache-2.0` | RFC 4648 Base64/Base64URL encoding and decoding (`diff-core`, `diff-formats`, `diff-sdk`, `diff-mcp`). |
| `crc32fast` | 1.5.6 | `MIT OR Apache-2.0` | Accelerated CRC-32 IEEE checksums (`diff-formats`). |
| `csv` | 1.4.0 | `Unlicense/MIT` | RFC 4180 CSV parser and serializer (`diff-core`, `diff-formats`, `diff-sdk`, `diff-mcp`; transitive `csv-core` 0.1.13). |
| `encoding_rs` | 0.8.44 | `(Apache-2.0 OR MIT) AND BSD-3-Clause` | WHATWG character encoding decoder (UTF-8/UTF-16/GB18030; `diff-core`, `diff-formats`). |
| `lz4_flex` | 0.14.2 | `MIT` | Pure-Rust safe LZ4 raw/block decompression for Parquet pages (Cargo.toml requirement `0.14.0`; locked at `0.14.2`). |
| `ruzstd` | 0.9.1 | `MIT` | Pure-Rust Zstandard decompression for Parquet pages (`diff-formats`). |
| `sha2` | 0.11.3 | `MIT OR Apache-2.0` | Pure-Rust SHA-256 cryptographic hashing (`diff-sdk`). |
| `snap` | 1.1.2 | `BSD-3-Clause` | Pure-Rust Snappy decompression for Parquet pages (`diff-formats`). |
| `syntect` | 5.3.0 | `MIT` | Pure-Rust Sublime syntax parser using `parsing`, `default-syntaxes`, and `regex-fancy` (zero `onig`/`onig_sys` C bindings; resolves `fancy-regex` 0.16.2, `bincode` 1.3.3, `bit-set` 0.8.0, `bit-vec` 0.8.0, `once_cell` 1.21.4). |
| `tar` | 0.4.47 | `MIT OR Apache-2.0` | Pure-Rust TAR archive reader (Cargo.toml requirement `0.4.46`; locked at `0.4.47`; `diff-formats`). |
| `fastcdc` | 5.0.0 | `MIT` | Pure-Rust v2020 content-defined rolling chunking for backup/history snapshots (`diff-local`; zero external transitive dependencies, `default-features = false`). |
| `unicode-normalization` | 0.1.26 | `(MIT OR Apache-2.0) AND Unicode-3.0` | Full Unicode canonical NFD normalization for path-identity collision detection across Latin, Cyrillic, Hangul, and Kana (`diff-local`; transitive `tinyvec` `1.13.3`). |
| `rusqlite` | 0.44.0 | `MIT` | Offline read-only SQLite3 reader and bundled FTS5 engine (`bundled`, `serialize`, `modern_sqlite`; compiles Public Domain SQLite C amalgamation via `libsqlite3-sys` 0.41.0 [`MIT`], alongside `fallible-iterator` 0.3.0 and `fallible-streaming-iterator` 0.1.9; `diff-formats`, zero `unsafe` in workspace crates). |
| `mp4` | 0.14.0 | `MIT` | Bounded read-only ISO-BMFF (`.mp4`/`.mov`) container, track, codec, and sample-table inspector (`diff-formats`; replaces external container guesswork with zero `mp4parse`/`MPL-2.0`). |
| `kondo-lib` | 0.9.0 | `MIT` | Read-only workspace project/build-cache directory discovery (`diff-sdk`). |
| `image_hasher` | 3.1.1 | `MIT OR Apache-2.0` | Perceptual image hashing for near-duplicate detection (`diff-local`; resolves `rustdct` 0.7.1 and `rustfft` 6.4.1, sharing workspace `image` 0.25.10). |
| `imara-diff` | 0.1.8 | `Apache-2.0` | Linear-space Histogram and Myers line/paragraph diffing (`ca-diff`, `diff-mcp`, `diff-sdk`). |
| `toml_edit` | 0.25.22+spec-1.1.0 | `MIT OR Apache-2.0` | Format-preserving TOML document mutator for Codex client configs (`diff-mcp`; Cargo.toml requirement `0.25.19`). |
| `globset` | 0.4.22 | `Unlicense OR MIT` | Compiled path glob matcher (`diff-sdk`, `ignore`). |
| `chacha20poly1305` | 0.11.0 | `Apache-2.0 OR MIT` | Pure-Rust XChaCha20-Poly1305 AEAD for the local secret vault and `.dsvault` encrypted containers (`diff-sdk`; alongside `aead` `0.6.1`, `chacha20` `0.10.2`, `poly1305` `0.9.1`). |
| `argon2` | 0.6.0 | `MIT OR Apache-2.0` | Pure-Rust Argon2id key derivation (`diff-sdk`; alongside `blake2` `0.11.0`, `password-hash` `0.6.1`, `phc` `0.6.1`). |
| `keyring` | 3.6.3 | `MIT OR Apache-2.0` | Native OS credential-store backend with `windows-native` (Windows Credential Manager via `windows-sys` `0.60.2` and `byteorder` `1.5.1`) and `apple-native` (macOS Keychain via `security-framework`) enabled; zero OpenSSL or D-Bus dependencies. Linux has no keyring crate backend enabled here and uses the external `secret-tool` command or an explicit opt-in local fallback. |
| `zeroize` | 1.9.2 | `Apache-2.0 OR MIT` | Guaranteed in-memory key/secret zeroization on drop (`diff-sdk`, `zeroize_derive` `1.5.0`). |
| `redact-core` | 0.13.1 | `Apache-2.0` | PII and credential detection in `diff-sdk` and `diff-mcp` (resolved offline cleanly with `aes-gcm`, `pbkdf2`, `uuid`, `anyhow`, `lazy_static`, `tracing`). |

## Document and OCR pure-Rust dependencies

The following pure-Rust OCR and document-parsing dependencies are used by
`diff-formats` for the document/OCR pipeline. All are permissively licensed
and resolved offline against `Cargo.lock`; no `mmap`/`memmap2`, `export-wasm`,
`raster`, `ffi`, or default-feature build of these crates is enabled.

| Component | Version | License | Repository | Role / feature configuration |
| --- | --- | --- | --- | --- |
| `hermit-abi` | 0.5.3 | `MIT OR Apache-2.0` | `https://github.com/hermit-os/hermit-rs` | Transitive dependency of `num_cpus` (Hermit OS target ABI). |
| `num_cpus` | 1.17.0 | `MIT OR Apache-2.0` | `https://github.com/seanmonstar/num_cpus` | Transitive dependency of `rten`. |
| `ocrs` | 0.14.0 | `MIT OR Apache-2.0` | `https://github.com/robertknight/ocrs` | Pure-Rust OCR pipeline (`default-features = false, features = ["onnx"]`; `export-wasm` not enabled). |
| `rten` | 0.28.0 | `MIT OR Apache-2.0` | `https://github.com/robertknight/rten` | Pure-Rust inference engine (`default-features = false, features = ["onnx_format"]`; `mmap`/`memmap2` not enabled). |
| `rten-base` | 0.28.0 | `MIT OR Apache-2.0` | `https://github.com/robertknight/rten` | Transitive dependency of `rten`. |
| `rten-gemm` | 0.28.0 | `MIT OR Apache-2.0` | `https://github.com/robertknight/rten` | Transitive dependency of `rten`. |
| `rten-imageproc` | 0.28.0 | `MIT OR Apache-2.0` | `https://github.com/robertknight/rten` | Transitive dependency of `ocrs`. |
| `rten-onnx` | 0.28.0 | `MIT OR Apache-2.0` | `https://github.com/robertknight/rten` | Transitive dependency of `rten`. |
| `rten-parallel` | 0.28.0 | `MIT OR Apache-2.0` | `https://github.com/robertknight/rten` | Transitive dependency of `rten`. |
| `rten-sequence` | 0.28.0 | `MIT OR Apache-2.0` | `https://github.com/robertknight/rten` | Transitive dependency of `ocrs`. |
| `rten-shape-inference` | 0.28.0 | `MIT OR Apache-2.0` | `https://github.com/robertknight/rten` | Transitive dependency of `rten`. |
| `rten-simd` | 0.28.0 | `MIT OR Apache-2.0` | `https://github.com/robertknight/rten` | Transitive dependency of `rten`. |
| `rten-tensor` | 0.28.0 | `MIT OR Apache-2.0` | `https://github.com/robertknight/rten` | Direct dependency of `diff-formats` (`rten-tensor = { workspace = true }`), and also transitive dependency of `ocrs` and `rten`. |
| `rten-vecmath` | 0.28.0 | `MIT OR Apache-2.0` | `https://github.com/robertknight/rten` | Transitive dependency of `rten`. |
| `typeid` | 1.0.3 | `MIT OR Apache-2.0` | `https://github.com/dtolnay/typeid` | Transitive dependency of `rten` and `rten-tensor`. |
| `undoc` | 0.36.0 | `MIT` | `https://github.com/iyulab/undoc` | Pure-Rust legacy `.doc` parser (`default-features = false, features = ["doc", "codepages"]`; no `raster`/`ffi`). |
| `unicode-width` | 0.2.3 | `MIT OR Apache-2.0` | `https://github.com/unicode-rs/unicode-width` | Transitive dependency of `undoc`. |
| `unparser-shared` | 0.13.1 | `MIT` | `https://github.com/iyulab/unparser-shared` | Transitive dependency of `undoc`. |

- **No embedded OCR model weights:** Pretrained OCR model weights are NOT
  embedded in or distributed with this repository or compiled binaries. They
  are strictly loaded offline at runtime from a local external directory
  provided by the user (`DIFFSPAN_OCR_MODEL_DIR` or a local cache directory),
  with zero `include_bytes!` embedding and zero model weights committed to Git.
  This includes `robertknight/ocrs-models` (`CC BY-SA 4.0`) and
  **`Apache-2.0`** PP-OCRv5 / PP-OCRv4 Chinese/English detection+recognition
  ONNX models and character dictionaries from `PaddlePaddle/PaddleOCR`
  (commit `5cf92330404ea5860077b488557bdce2268e980e`) and
  `RapidAI/RapidOCR` (`v3.10.0`, commit
  `7273a2a8f96ec140036b21888f7256e4d035078f`).

## Upstream attribution notices

- **PDFOxide NOTICE attribution:** DiffSpan includes `pdf_oxide` 0.3.78,
  licensed under MIT OR Apache-2.0. The upstream PDFOxide NOTICE and license
  files accompany the crate source in the offline cargo cache and must be
  reproduced in binary distributions as required by those licenses.
- **OfficeOxide NOTICE attribution:** DiffSpan includes `office_oxide` 0.1.17,
  licensed under MIT OR Apache-2.0. The upstream OfficeOxide NOTICE and license
  files accompany the crate source in the offline cargo cache and must be
  reproduced in binary distributions as required by those licenses.
- **Upstream license texts:** The upstream license texts (`COPYING`,
  `UNLICENSE`, `LICENSE.txt`, `LICENSE`, `LICENSE-APACHE`, `LICENSE-MIT`) for
  all resolved crates, including `csv` 1.4.0, `syntect` 5.3.0, `snap` 1.1.2,
  `ruzstd` 0.9.1, `lz4_flex` 0.14.2, `tar` 0.4.47, `fastcdc` 5.0.0,
  `unicode-normalization` 0.1.26, `rusqlite` 0.44.0 / `libsqlite3-sys` 0.41.0,
  `mp4` 0.14.0, `kondo-lib` 0.9.0, `image_hasher` 3.1.1, `imara-diff` 0.1.8,
  `toml_edit` 0.25.22+spec-1.1.0, and `globset` 0.4.22 (`LICENSE` /
  `LICENSE-MIT` / `LICENSE-APACHE` in the offline cargo cache), accompany the
  crate sources in the offline cargo cache and should be reproduced as required
  in binary distributions.
- **SQLite C amalgamation:** `libsqlite3-sys` 0.41.0, the `MIT`-licensed Rust
  binding crate, compiles the bundled SQLite C amalgamation, which is Public
  Domain. The SQLite amalgamation source and its public-domain dedication
  accompany the crate sources in the offline cargo cache and should be
  reproduced as required in binary distributions.

## Distribution checklist

Before distributing a binary, confirm the actual platform, feature set, and
offline feature resolution against `Cargo.lock`; reproduce all required license
texts and NOTICE attributions from the resolved crate sources, including
`vendor-crates/LICENSE`, the PDFOxide and OfficeOxide NOTICE files, and the
Public Domain SQLite amalgamation bundled by `libsqlite3-sys`. This notice
summarizes the workspace dependency policy and is not a substitute for the full
license texts shipped with the crates.

## Cross-platform residual & cache rule references

The cross-platform application residual and safe-cache rule tables in
`crates/diff-sdk/src/app_residual.rs` adapt declarative directory conventions
and safety blacklists from the following permissive upstream projects and open
specifications without adding any new third-party crate dependencies:

| Source | Pinned release / commit | License | Attribution / adapted scope |
| --- | --- | --- | --- |
| `BCUninstaller/Bulk-Crap-Uninstaller` | `v6.3` (`30da609384c98ba6e35c6530129541ea4ff3970a`) | `Apache-2.0` (https://www.apache.org/licenses/LICENSE-2.0) | Copyright (c) 2017 Marcin Szeniak (`Licence.txt`). Adapted Windows search-root conventions (`APPDATA`/`LOCALAPPDATA`/`LocalLow`/`ProgramData`), `DirectoryNameBlacklist`, `QuestionableDirectoryNames`, and active-use protection heuristics (no C#/.NET code or registry mutation imported). |
| `mac-cleanup/mac-cleanup-sh` | `v1.1.9` / `1d2c87d949b92c0c2221c93f1ad14b414c619175` | `MIT` | Copyright (c) 2020 Florian Wartner (`LICENSE`). Adapted read-only macOS app-cache and log path patterns; destructive system-cache/Trash/backup rules excluded. |
| `mac-cleanup/mac-cleanup-py` | `3.4.0` (`219ab40e95bba5fd0d88ac79623710e50151e031`) | `Apache-2.0` (https://www.apache.org/licenses/LICENSE-2.0) | Adapted read-only macOS app-cache taxonomy (`default_modules.py`); destructive Trash/system/backup actions excluded. |
| `lunacookies/etcetera` & `dirs/directories-rs` & XDG Base Dir Spec v0.8 | `v0.11.0` (`6afff5c7f2aa28784dc134e28d38a37df9f516c2`) / `6.0.0` (`1f285d9114176e7be8b85b354e3bfde7c3e6356e`) | `MIT OR Apache-2.0` (https://www.apache.org/licenses/LICENSE-2.0) / Open Standard | Path-layout conventions for Windows, macOS, and Linux XDG (`XDG_CACHE_HOME`, `XDG_DATA_HOME`, `XDG_CONFIG_HOME`, `XDG_STATE_HOME`), implemented with pure safe `std::env::var_os` and injectable `PlatformLayout`. |
