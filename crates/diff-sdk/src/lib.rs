//! DiffSpan SDK: comparison protocol plus upper-level workflow modules.
//!
//! The compare surface wraps `diff-core` (and the optional `diff-local`
//! directory backend behind the `directory` feature):
//!
//! * [`capabilities`] advertises formats, modes, limits and adapters.
//! * [`compare`] validates and executes one [`SdkRequest`].
//! * [`batch`] executes requests independently, preserving order and
//!   rejecting duplicate non-empty request ids.
//! * [`wire`] provides JSON/JSONL framing helpers, lifecycle events and
//!   stream reassembly for the CLI.
//! * `storage_scan` provides a read-only storage scan and cleanup preview
//!   facade when the `directory` feature is enabled.
//!
//! The read-only core comparison protocol (`compare`, `batch`, `job`,
//! `storage_scan`) never writes inputs: every `CompareResponse` carries
//! `read_only = true` and `applicable = false`. The explicit opt-in journaled
//! workflow modules listed below under *Stable Public Contract (v0.1)*
//! (`writeback_transaction`, `cleanup_quarantine`, `desktop_organizer_flows`,
//! `tree_restore_engine`, `history_store`, and their peers) may mutate state
//! only through staged, journaled operations that require explicit
//! confirmation/revision binding. [`CompareOutcome`] gains its `Directory`
//! variant only when the `directory` feature is enabled; in a build without
//! that feature, `local_directory` inputs are rejected with
//! `unsupported_format`.
//!
//! # Stable Public Contract (v0.1)
//!
//! The module layers listed below are the stable public surface for **Joi**
//! (the Slint frontend) and external Rust projects. They are grouped into six
//! capability domains:
//!
//! 1. **Protocol comparison, batching and job sessions**: `diff_core::*`,
//!    `capabilities`, `compare`, `batch`, `job`, `page`, `wire`,
//!    `change_facts`, `html_report`, `proof_bundle`, `rule_contract`,
//!    `rule_receipt`, plus `compare_with_observer` when the `directory`
//!    feature is enabled.
//! 2. **Tabular projection and three-way merge**: `sheet_projection`,
//!    `sheet_projection_loaders`, `sheet_projection_text`,
//!    `sheet_projection_types`, `diff_plan`, `tree_three_way_merge`,
//!    `format_workbench`, `cross_format_alias`.
//! 3. **Multi-draft grouping and writeback transactions**: `ai_draft_groups`,
//!    `draft_retain_merge`, `multi_draft_composer`, `writeback_transaction`,
//!    `action_pr_runner`, `ci_verdict_report`.
//! 4. **Outbound leak gate, agent redaction and local key vault**:
//!    `outbound_leak_gate`, `leak_detectors`, `leak_text_scan`,
//!    `agent_context_guard`, `context_pack`, `secret_vault`,
//!    `secret_vault_store`, `dsvault_container`.
//! 5. **Local storage scan, work-product protection and cleanup quarantine**:
//!    `work_product_guard`, `cleanup_quarantine`, `desktop_organizer_flows`,
//!    `app_residual`, `git_style_organizer`, plus `storage_scan` and
//!    `space_dups` when the `directory` feature is enabled.
//! 6. **Full-text search, live watch and time-machine restore**:
//!    `fts5_extract`, `fts5_search`, `bm25_index`, `searchable_segments`,
//!    `candidate_retrieval`, `multi_hop_impact`, `tree_restore_engine`, plus
//!    `workspace_search_hub`, `workbench_hub`, `workspace_lifecycle`,
//!    `watch_monitor`, `index_watch`, `history_store` and `chunks` when the
//!    `directory` feature is enabled.
//!
//! ## Build configurations
//!
//! * **Default (`directory` enabled)**: full local directory comparison,
//!   workspace search and watch, backup/restore hubs, storage scan, and
//!   streaming duplicate discovery.
//! * **Slim (`--no-default-features`)**: pure cross-platform core.
//!   `local_directory` inputs fail closed with structured
//!   `SdkErrorCode::UnsupportedFormat`, and the `directory`-gated modules
//!   (`storage_scan`, `workspace_search_hub`, `workbench_hub`,
//!   `workspace_lifecycle`, `space_dups`, `watch_monitor`, `index_watch`,
//!   `history_store`, `chunks`) are excluded at compile time.
//!
//! ## Open-core boundary
//!
//! The local-only `MIT` open-core boundary keeps the optional feature gates
//! (`legacy-enterprise`, `multi-device-sync`,
//! `eval-lab`, `cabi`, `cli-legacy`) disabled by default; they are never
//! exposed through the public open-core CLI or MCP surfaces.

#![forbid(unsafe_code)]
// `SdkError` is a stable public wire error type shared across the
// `diff-sdk/1` and `diff-sdk/2` protocols; boxing it would be a breaking API
// change, so its size is intentionally accepted.
#![allow(clippy::result_large_err)]
#![warn(missing_docs)]

/// Re-exported low-level diff, merge3, and patch primitives for Stage 1–3 composition.
pub use ca_diff;
/// Re-exported tabular detection, regional parsing, and patch primitives for Stage 1–3 composition.
pub use ca_table;
pub use diff_core::*;
#[cfg(all(feature = "directory", feature = "eval-lab"))]
pub use diff_local::read_amplification;
#[cfg(feature = "directory")]
pub use diff_local::scan;
#[cfg(feature = "directory")]
pub use diff_local::{
    chunks, fingerprint, git_input, history_store, identity, index_scope, index_store, index_watch,
    manifest, mirror_preview, space_dups, space_timeline, stream_page, stream_sort,
    tree_similarity, watch_monitor,
};
/// Re-exported three-way merge, patch preview, and atomic workspace commit planner.
pub use diff_plan;

#[cfg(feature = "cabi")]
pub mod abi_core;
pub mod action_pr_runner;
/// Live authorization, freshness verification, and sanitize-first agent redaction guard.
pub mod agent_context_guard;
pub mod ai_draft_groups;
pub mod app_residual;
pub mod bm25_index;
#[cfg(feature = "cabi")]
pub mod cabi_exports;
pub mod candidate_retrieval;
mod capabilities;
pub mod change_facts;
pub mod cross_format_alias;
pub mod job;
pub mod lineage_history;
#[cfg(feature = "cli-legacy")]
pub mod local_ops;
pub mod locators;
pub mod multi_hop_impact;
pub mod page;
mod runner;
mod types;

pub mod ci_verdict_report;
pub mod cleanup_quarantine;
pub mod context_pack;
pub mod desktop_organizer_flows;
#[cfg(feature = "legacy-enterprise")]
pub mod desktop_workbench_readonly;
pub mod draft_retain_merge;
/// Streaming authenticated `.dsvault` container and crash-recovery session ledger.
pub mod dsvault_container;
#[cfg(feature = "eval-lab")]
pub mod eval_baseline;
#[cfg(feature = "eval-lab")]
pub mod eval_ci_release;
#[cfg(feature = "eval-lab")]
pub mod eval_history_replay;
#[cfg(feature = "eval-lab")]
pub mod eval_thresholds;
pub mod format_workbench;
/// Persistent SQLite FTS5 chunk extractors and `.dsvault`/`.ds` privacy filter.
pub mod fts5_extract;
/// Persistent SQLite FTS5 workspace index and incremental search.
pub mod fts5_search;
/// Git-style workspace organizer with 4-edge association graph and atomic undo.
pub mod git_style_organizer;
#[cfg(feature = "legacy-enterprise")]
pub mod host_workspace_pilot;
/// Self-contained offline HTML comparison report exporter.
pub mod html_report;
/// Outbound leak gate data types, checksum validators, and masking.
pub mod leak_detectors;
/// Line-by-line outbound secret, PII, and local path scanner.
pub mod leak_text_scan;
pub mod multi_draft_composer;
/// Outbound leak gate across archives, Office docs, PDFs, and text.
pub mod outbound_leak_gate;
pub mod proof_bundle;
#[cfg(feature = "eval-lab")]
pub mod rerank_bench;
pub mod rule_contract;
pub mod rule_receipt;
pub mod searchable_segments;
/// `.env.ds` secret placeholder resolver and real-time concurrent child stream scrubber.
pub mod secret_vault;
/// Encrypted local Key Vault storage (`XChaCha20-Poly1305`, `Argon2id`, and Windows keyring).
pub mod secret_vault_store;
#[cfg(feature = "cli-legacy")]
pub mod session_report;
/// Cross-format tabular reconciliation, disk external sort, and cell editing.
pub mod sheet_projection;
/// Streaming binary projection loaders (`.xlsx`, `.sqlite`, `.parquet`) and detection.
pub mod sheet_projection_loaders;
/// Text-based projection loaders (`.csv`, `.tsv`, `.json`, `.jsonl`, HTML, fixed-width).
pub mod sheet_projection_text;
/// Format-neutral `SheetProjection` model types and regional number normalization.
pub mod sheet_projection_types;
#[cfg(feature = "legacy-enterprise")]
pub mod stale_recheck;
/// Read-only storage scan and cleanup preview facade.
#[cfg(feature = "directory")]
pub mod storage_scan;
#[cfg(feature = "multi-device-sync")]
pub mod sync_conflict_soak;
#[cfg(feature = "multi-device-sync")]
pub mod sync_endpoint_engine;
pub mod tree_restore_engine;
pub mod tree_three_way_merge;
pub mod wire;
pub mod work_product_guard;
#[cfg(feature = "directory")]
pub mod workbench_hub;
#[cfg(feature = "directory")]
pub mod workspace_lifecycle;
/// Workspace registry management, FTS5 synchronization, and commit guards.
#[cfg(feature = "directory")]
pub mod workspace_search_hub;
/// Writeback transaction types and execution engine.
pub mod writeback_transaction;

/// Version of this SDK crate (`env!("CARGO_PKG_VERSION")`).
pub const SDK_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Wire protocol version of the SDK/CLI messages (`diff-sdk/1`).
pub const PROTOCOL_VERSION: &str = "diff-sdk/1";

pub use capabilities::{
    capabilities, AdapterCapability, Capabilities, CsvRulesCapability, FeaturesCapability,
    FormatCapability, JobsCapability, LimitsCapability, LocatingCapability, ModeCapability,
    RulesCapability, TextRulesCapability,
};
pub use job::{
    session_framing_error, CancelOutcome, CancelReceipt, DeliveryState, JobClock, JobConfig,
    JobHandle, JobHooks, JobMetrics, JobOptions, JobPhase, JobRuntime, JobSession, JobState,
    JobStatus, JobStream, ManualClock, ReadPhase, ReleaseReceipt, RuntimeSnapshot, ShutdownReport,
    StreamEvent, StreamOptions, StreamRecvError, SystemClock, TerminalReason, JOB_PROTOCOL_VERSION,
};
pub use page::{
    ConsumptionProgress, ConsumptionState, CursorBinding, Page, PageItem, PageLimit, PageRequest,
    PageResponse, PagedResult, PAGE_ORDER_VERSION,
};
#[cfg(feature = "directory")]
pub use runner::compare_with_observer;
pub use runner::{batch, compare};
pub use types::{
    error_response, BatchRequest, BatchResponse, ByteInput, CompareInput, CompareOutcome,
    CompareResponse, ResponseStatus, SdkError, SdkErrorCode, SdkRequest,
};
pub use wire::{
    batch_json, compare_json, events_for_response, invalid_response_for_value, reassemble_events,
    reassemble_jsonl, Decoded, JsonlSession, LineOutcome, WireEvent,
};

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_inline(id: &str, mode: CompareMode) -> SdkRequest {
        SdkRequest {
            format: None,
            request: CompareRequest::new(
                id,
                "demo.txt",
                mode,
                SourceInput::new("left/demo.txt"),
                SourceInput::new("right/demo.txt"),
            ),
            input: CompareInput::Inline {
                left: ByteInput::utf8("alpha\nbeta\n"),
                right: ByteInput::utf8("alpha\ngamma\n"),
            },
        }
    }

    #[test]
    fn byte_input_constructors_and_decode() {
        assert_eq!(ByteInput::utf8("abc").decode().unwrap(), b"abc");
        assert_eq!(ByteInput::hex("4a4B").decode().unwrap(), b"JK");
        assert_eq!(ByteInput::hex("4A4b").decode().unwrap(), b"JK");
        assert_eq!(
            ByteInput::bytes(&[0x00, 0xff]).decode().unwrap(),
            vec![0, 255]
        );
        let upper = ByteInput {
            encoding: "HEX".to_string(),
            data: "00ff".to_string(),
        };
        assert_eq!(upper.decode().unwrap(), vec![0, 255]);
        for bad in [
            ByteInput::hex("abc"),
            ByteInput::hex("zz"),
            ByteInput {
                encoding: "base64".to_string(),
                data: String::new(),
            },
        ] {
            let err = bad.decode().unwrap_err();
            assert_eq!(err.code, SdkErrorCode::InvalidRequest);
        }
    }

    #[test]
    fn compare_inline_semantic_text() {
        let request = sample_inline("text-1", CompareMode::Semantic);
        let response = compare(&request);
        assert_eq!(response.schema_version, SCHEMA_VERSION);
        assert_eq!(response.request_id.as_deref(), Some("text-1"));
        assert_eq!(response.format.as_deref(), Some("text"));
        assert_eq!(response.status, ResponseStatus::Completed);
        assert!(response.read_only);
        assert!(!response.applicable);
        assert!(
            matches!(&response.outcome, CompareOutcome::Pair { result } if result.validate().is_ok())
        );
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["outcome"]["kind"], "pair");
        assert_eq!(json["read_only"], true);
        assert_eq!(json["applicable"], false);
    }

    #[test]
    fn format_conflicts_and_unknown_format() {
        let mut request = sample_inline("fmt-1", CompareMode::Semantic);
        request.format = Some("bytes".to_string());
        let response = compare(&request);
        assert_eq!(response.status, ResponseStatus::Failed);
        match &response.outcome {
            CompareOutcome::Error { error } => assert_eq!(error.code, SdkErrorCode::InvalidRequest),
            other => panic!("unexpected outcome {other:?}"),
        }

        let mut request = sample_inline("fmt-2", CompareMode::Exact);
        request.format = Some("yaml".to_string());
        let response = compare(&request);
        assert_eq!(response.format.as_deref(), Some("yaml"));
        match &response.outcome {
            CompareOutcome::Error { error } => {
                assert_eq!(error.code, SdkErrorCode::UnsupportedFormat);
                assert_eq!(error.format.as_deref(), Some("yaml"));
            }
            other => panic!("unexpected outcome {other:?}"),
        }

        let mut request = sample_inline("fmt-3", CompareMode::Exact);
        request.format = Some("csv".to_string());
        let response = compare(&request);
        match &response.outcome {
            CompareOutcome::Error { error } => assert_eq!(error.code, SdkErrorCode::InvalidRequest),
            other => panic!("unexpected outcome {other:?}"),
        }
    }

    #[test]
    fn decode_error_has_input_field() {
        let mut request = sample_inline("dec-1", CompareMode::Exact);
        request.input = CompareInput::Inline {
            left: ByteInput::hex("xyz"),
            right: ByteInput::utf8("ok"),
        };
        let response = compare(&request);
        assert_eq!(response.request_id.as_deref(), Some("dec-1"));
        match &response.outcome {
            CompareOutcome::Error { error } => {
                assert_eq!(error.code, SdkErrorCode::InvalidRequest);
                assert_eq!(error.field.as_deref(), Some("input.left"));
            }
            other => panic!("unexpected outcome {other:?}"),
        }
    }

    #[test]
    fn files_read_error_reports_side_and_path() {
        let mut request = sample_inline("file-1", CompareMode::Exact);
        request.input = CompareInput::Files {
            left_path: "definitely/not/here-left".to_string(),
            right_path: "definitely/not/here-right".to_string(),
        };
        let response = compare(&request);
        match &response.outcome {
            CompareOutcome::Error { error } => {
                assert_eq!(error.code, SdkErrorCode::ReadError);
                assert_eq!(error.side, Some(Side::Left));
                assert_eq!(error.path.as_deref(), Some("definitely/not/here-left"));
            }
            other => panic!("unexpected outcome {other:?}"),
        }
    }

    #[test]
    fn batch_duplicates_and_counts() {
        let empty = batch(&[]);
        assert_eq!((empty.total, empty.succeeded, empty.failed), (0, 0, 0));
        assert!(empty.responses.is_empty() && empty.errors.is_empty());

        let reqs = vec![
            sample_inline("dup", CompareMode::Exact),
            sample_inline("dup", CompareMode::Exact),
            sample_inline("ok", CompareMode::Exact),
        ];
        let response = batch(&reqs);
        assert_eq!(response.total, 3);
        assert_eq!(response.succeeded, 1);
        assert_eq!(response.failed, 2);
        for index in [0, 1] {
            let item = &response.responses[index];
            assert_eq!(item.status, ResponseStatus::Failed);
            match &item.outcome {
                CompareOutcome::Error { error } => {
                    assert_eq!(error.code, SdkErrorCode::DuplicateRequestId);
                    assert_eq!(error.field.as_deref(), Some("request_id"));
                }
                other => panic!("unexpected outcome {other:?}"),
            }
        }
        assert_eq!(response.responses[2].status, ResponseStatus::Completed);
    }

    #[test]
    fn capabilities_reflect_build_features() {
        let caps = capabilities();
        assert_eq!(caps.schema_version, SCHEMA_VERSION);
        assert_eq!(caps.sdk_version, SDK_VERSION);
        assert_eq!(caps.protocol_version, PROTOCOL_VERSION);
        assert!(caps.read_only && caps.applicable_always_false && !caps.write_back);
        let dir = caps
            .formats
            .iter()
            .find(|format| format.id == "local_directory")
            .unwrap();
        assert_eq!(dir.available, cfg!(feature = "directory"));
        assert_eq!(caps.features.directory_inputs, cfg!(feature = "directory"));
        if cfg!(feature = "directory") {
            assert!(caps.unavailable_reasons.is_empty());
            assert!(dir.unavailable_reason.is_none());
        } else {
            assert!(caps.unavailable_reasons.contains_key("local_directory"));
            assert!(dir.unavailable_reason.is_some());
        }
        assert_eq!(caps.limits.defaults, Limits::default());
        assert_eq!(caps.protocol_versions, vec!["diff-sdk/1", "diff-sdk/2"]);
        assert_eq!(caps.job_protocol_version, "diff-sdk/2");
        assert!(caps.deferred.is_empty());
        assert!(caps.features.pagination);
        assert!(caps.features.cancellation);
        assert!(caps.features.job_release);
        assert!(caps.features.job_status);
        assert!(!caps.features.persistence);
        assert!(caps.jobs.pagination && caps.jobs.cancellation && caps.jobs.release);
        for key in [
            "read_only_operation",
            "directory_read_only",
            "directory_quick_snapshot_io",
            "content_hash_skipped",
            "directory_budget_scope",
            "sdk_file_reads",
            "batch_partial_semantics",
            "determinism_scope",
            "job_session_scope",
            "job_state_timing",
            "job_input_verification",
            "job_page_budget",
            "job_stream_scope",
        ] {
            assert!(caps.limitations.contains_key(key), "missing {key}");
            assert!(!caps.limitations[key].is_empty());
        }
        let json = serde_json::to_string(&caps).unwrap();
        let roundtrip: Capabilities = serde_json::from_str(&json).unwrap();
        assert_eq!(roundtrip, caps);
    }

    #[test]
    fn wire_json_and_jsonl_roundtrip() {
        let request = sample_inline("wire-1", CompareMode::Exact);
        let text = serde_json::to_string(&request).unwrap();
        let decoded = compare_json(&text);
        assert!(decoded.framing_ok);
        assert_eq!(decoded.value.status, ResponseStatus::Completed);

        let empty = compare_json("  ");
        assert!(!empty.framing_ok);
        match &empty.value.outcome {
            CompareOutcome::Error { error } => assert_eq!(error.code, SdkErrorCode::InvalidJson),
            other => panic!("unexpected outcome {other:?}"),
        }

        let bad_shape = compare_json(r#"{"request":{"request_id":"raw-1"}}"#);
        assert!(!bad_shape.framing_ok);
        assert_eq!(bad_shape.value.request_id.as_deref(), Some("raw-1"));
        match &bad_shape.value.outcome {
            CompareOutcome::Error { error } => assert_eq!(error.code, SdkErrorCode::InvalidRequest),
            other => panic!("unexpected outcome {other:?}"),
        }

        let mut session = JsonlSession::new();
        let blank = session.process_line("   ");
        assert!(blank.framing_ok && blank.events.is_empty());

        let mut lines = String::new();
        for line in [text.as_str(), text.as_str(), "{not json"] {
            let outcome = session.process_line(line);
            for event in &outcome.events {
                lines.push_str(&serde_json::to_string(event).unwrap());
                lines.push('\n');
            }
        }
        let responses = reassemble_jsonl(&lines).unwrap();
        assert_eq!(responses.len(), 3);
        assert_eq!(responses[0].status, ResponseStatus::Completed);
        match &responses[1].outcome {
            CompareOutcome::Error { error } => {
                assert_eq!(error.code, SdkErrorCode::DuplicateRequestId)
            }
            other => panic!("unexpected outcome {other:?}"),
        }
        match &responses[2].outcome {
            CompareOutcome::Error { error } => assert_eq!(error.code, SdkErrorCode::InvalidJson),
            other => panic!("unexpected outcome {other:?}"),
        }

        let truncated = lines.lines().take(2).collect::<Vec<_>>().join("\n");
        let err = reassemble_jsonl(&truncated).unwrap_err();
        assert_eq!(err.code, SdkErrorCode::IncompleteStream);
    }

    #[test]
    fn batch_json_preserves_items_and_rejects_duplicates() {
        let req = serde_json::to_value(sample_inline("dup", CompareMode::Exact)).unwrap();
        let input = json!({
            "schema_version": "diff-engine/1",
            "batch_id": "b-1",
            "requests": [req, req, 5]
        });
        let decoded = batch_json(&input.to_string());
        assert!(decoded.framing_ok);
        assert_eq!(decoded.value.batch_id.as_deref(), Some("b-1"));
        assert_eq!(decoded.value.total, 3);
        assert_eq!(decoded.value.succeeded, 0);
        assert_eq!(decoded.value.failed, 3);
        assert!(decoded.value.errors.is_empty());
        for index in [0, 1] {
            match &decoded.value.responses[index].outcome {
                CompareOutcome::Error { error } => {
                    assert_eq!(error.code, SdkErrorCode::DuplicateRequestId)
                }
                other => panic!("unexpected outcome {other:?}"),
            }
        }
        match &decoded.value.responses[2].outcome {
            CompareOutcome::Error { error } => assert_eq!(error.code, SdkErrorCode::InvalidRequest),
            other => panic!("unexpected outcome {other:?}"),
        }

        let bad = batch_json(r#"{"schema_version":"draft-1","requests":[]}"#);
        assert!(!bad.framing_ok);
        assert_eq!(bad.value.total, 0);
        assert_eq!(bad.value.errors.len(), 1);
        assert_eq!(bad.value.errors[0].code, SdkErrorCode::InvalidRequest);

        let empty = batch_json(r#"{"schema_version":"diff-engine/1","requests":[]}"#);
        assert!(empty.framing_ok);
        assert_eq!(
            (empty.value.total, empty.value.succeeded, empty.value.failed),
            (0, 0, 0)
        );
    }

    #[test]
    fn reassemble_events_validates_lifecycle() {
        let response = compare(&sample_inline("r-1", CompareMode::Exact));
        let events = events_for_response(&response);
        assert_eq!(events.len(), 3);
        let rebuilt = reassemble_events(&events).unwrap();
        assert_eq!(rebuilt, vec![response.clone()]);

        // Duplicate item.
        let mut broken = events.clone();
        broken.insert(2, events[1].clone());
        assert_eq!(
            reassemble_events(&broken).unwrap_err().code,
            SdkErrorCode::InvalidRequest
        );

        // Missing item at end of stream.
        let mut broken = events.clone();
        broken.remove(1);
        assert_eq!(
            reassemble_events(&broken).unwrap_err().code,
            SdkErrorCode::IncompleteStream
        );

        // Status mismatch.
        let mut broken = events.clone();
        if let WireEvent::Finished { status, .. } = &mut broken[2] {
            *status = ResponseStatus::Cancelled;
        }
        assert_eq!(
            reassemble_events(&broken).unwrap_err().code,
            SdkErrorCode::InvalidRequest
        );
    }

    mod cr03_tests {
        use super::*;
        use crate::JobStream;

        /// `JobStream` is re-exported at the crate root (`diff_sdk::JobStream`).
        #[test]
        fn job_stream_is_reexported_at_crate_root() {
            fn assert_stream_importable(_: Option<JobStream>) {}
            assert_stream_importable(None);
            // The re-export resolves to the same type as `job::JobStream`.
            let _: Option<crate::job::JobStream> = None::<JobStream>;
        }

        /// A first-frame page request (`cursor: None`) on an expired job
        /// returns `job_expired` with field `job_id` before serving items.
        #[test]
        fn first_page_on_expired_job_returns_job_expired() {
            let mut progress = page::ConsumptionProgress::default();
            let request = page::PageRequest {
                job_id: "job-expired".to_string(),
                cursor: None,
                limit: Some(page::PageLimit {
                    max_items: 4,
                    max_bytes: 1_048_576,
                }),
                wait_ms: 0,
            };
            // Build a minimal paged result through the crate-internal builder.
            let sdk_request = sample_inline("cr03-expiry", CompareMode::Exact);
            let response = compare(&sdk_request);
            let paged = page::build_paged_result("job-expired", &sdk_request, &response);
            assert!(!paged.items.is_empty(), "fixture must have items");
            // now_ms == expires_at_ms is the inclusive expiry boundary.
            let error = page::next_page_from_result(&paged, &request, 5_000, 5_000, &mut progress)
                .expect_err("expired first frame must fail");
            assert_eq!(error.code, SdkErrorCode::JobExpired);
            assert_eq!(error.field.as_deref(), Some("job_id"));
        }

        /// A directory whose entries are only `LeftOnly`/`RightOnly` still
        /// yields non-empty, pageable items (no silently dropped entries).
        #[cfg(feature = "directory")]
        #[test]
        fn directory_with_only_presence_entries_yields_items() {
            let unique = format!(
                "diff-sdk-cr03-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            );
            let base = std::env::temp_dir().join(unique);
            let left = base.join("left");
            let right = base.join("right");
            std::fs::create_dir_all(&left).unwrap();
            std::fs::create_dir_all(&right).unwrap();
            std::fs::write(left.join("gone.txt"), b"alpha\n").unwrap();
            std::fs::write(right.join("new.txt"), b"beta\n").unwrap();

            let mut request = sample_inline("dir-presence", CompareMode::Exact);
            request.input = CompareInput::LocalDirectory {
                left_root: left.to_string_lossy().into_owned(),
                right_root: right.to_string_lossy().into_owned(),
                semantic_threshold_bytes: None,
                quick_skip_on_metadata_match: None,
            };
            let response = compare(&request);
            assert_eq!(response.status, ResponseStatus::Completed);

            // Flatten through the paging layer.
            let paged = page::build_paged_result("job-presence", &request, &response);
            assert!(!paged.items.is_empty(), "presence entries must page");
            let paths: Vec<&str> = paged.items.iter().map(|item| item.path.as_str()).collect();
            assert_eq!(paths, vec!["gone.txt", "new.txt"]);
            let kinds: Vec<ChangeKind> = paged.items.iter().map(|item| item.change.kind).collect();
            assert_eq!(kinds, vec![ChangeKind::LeftOnly, ChangeKind::RightOnly]);
            assert_eq!(paged.total_changes, Some(2));

            // Page through both items with the paging API.
            let mut progress = page::ConsumptionProgress::default();
            let page_limit = || page::PageLimit {
                max_items: 1,
                max_bytes: 1_048_576,
            };
            let first_request = page::PageRequest {
                job_id: "job-presence".to_string(),
                cursor: None,
                limit: Some(page_limit()),
                wait_ms: 0,
            };
            let first =
                page::next_page_from_result(&paged, &first_request, 0, u64::MAX, &mut progress)
                    .expect("first page");
            assert_eq!(first.page.items.len(), 1);
            assert!(first.page.has_more);
            let cursor = first.page.next_cursor.clone().expect("cursor");
            let second = page::next_page_from_result(
                &paged,
                &page::PageRequest {
                    job_id: "job-presence".to_string(),
                    cursor: Some(cursor),
                    limit: Some(page_limit()),
                    wait_ms: 0,
                },
                0,
                u64::MAX,
                &mut progress,
            )
            .expect("second page");
            assert_eq!(second.page.items.len(), 1);
            assert!(!second.page.has_more);

            let _ = std::fs::remove_dir_all(&base);
        }
    }

    #[cfg(not(feature = "directory"))]
    #[test]
    fn local_directory_without_feature_is_unsupported() {
        let mut request = sample_inline("dir-1", CompareMode::Exact);
        request.input = CompareInput::LocalDirectory {
            left_root: "left-root".to_string(),
            right_root: "right-root".to_string(),
            semantic_threshold_bytes: None,
            quick_skip_on_metadata_match: None,
        };
        let response = compare(&request);
        assert_eq!(response.format.as_deref(), Some("local_directory"));
        match &response.outcome {
            CompareOutcome::Error { error } => {
                assert_eq!(error.code, SdkErrorCode::UnsupportedFormat);
                assert_eq!(error.format.as_deref(), Some("local_directory"));
                assert!(error.message.contains("directory"));
            }
            other => panic!("unexpected outcome {other:?}"),
        }
    }

    #[cfg(feature = "directory")]
    #[test]
    fn local_directory_smoke_with_observer() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let unique = format!(
            "diff-sdk-unit-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let base = std::env::temp_dir().join(unique);
        let left = base.join("left");
        let right = base.join("right");
        std::fs::create_dir_all(&left).unwrap();
        std::fs::create_dir_all(&right).unwrap();
        std::fs::write(left.join("a.txt"), b"alpha\n").unwrap();
        std::fs::write(right.join("a.txt"), b"beta\n").unwrap();

        let mut request = sample_inline("dir-ok", CompareMode::Exact);
        request.input = CompareInput::LocalDirectory {
            left_root: left.to_string_lossy().into_owned(),
            right_root: right.to_string_lossy().into_owned(),
            semantic_threshold_bytes: None,
            quick_skip_on_metadata_match: None,
        };
        let count = Arc::new(AtomicUsize::new(0));
        let observer_count = Arc::clone(&count);
        let response = compare_with_observer(&request, &move |_event| {
            observer_count.fetch_add(1, Ordering::Relaxed);
        });
        assert_eq!(response.status, ResponseStatus::Completed);
        assert_eq!(response.format.as_deref(), Some("local_directory"));
        assert!(count.load(Ordering::Relaxed) >= 2);
        match &response.outcome {
            CompareOutcome::Directory { report } => {
                assert_eq!(report.state, diff_local::scan::DirectoryState::Complete);
                assert_eq!(report.entries.len(), 1);
            }
            other => panic!("unexpected outcome {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
