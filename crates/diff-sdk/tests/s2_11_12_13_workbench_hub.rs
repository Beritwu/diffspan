//! Integration coverage for Stage 2 workbench hub items.
#![cfg(feature = "directory")]

//! Detailed Stage 2 Items 11, 12 and 13 scenarios in
//! `diff_sdk::workbench_hub`.
//!
//! * Item 11: two-pass ingestion emits exact old/new transitions, unified
//!   search returns current and historical hits with 1-based source lines,
//!   missed updates flag stale sibling lines, and everything survives reload.
//! * Item 12: repeated snapshots deduplicate the protection denominator to
//!   `3/3` (then `3/4` with one gap), two distinct anchors yield distinct
//!   checkpoint previews (conflict paths and byte counts), and staged restores
//!   write exact bytes into fresh directories.
//! * Item 13: task registry progress is `None` without a real denominator,
//!   exact percentages use known totals, pause cursors survive reload, and
//!   silenced alerts survive reload and restore back to active.

#![cfg(feature = "directory")]
#![forbid(unsafe_code)]

use diff_core::ContentRevision;
use diff_sdk::fts5_search::Fts5WorkspaceIndex;
use diff_sdk::workbench_hub::{
    AlertState, MissedUpdateAlert, PersistedAlertHub, TaskKind, TaskStatus, TimelineKind,
    UnifiedTaskRegistry, UnifiedTimeMachine, WorkspaceChangeIndex,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

struct TempRoot {
    path: PathBuf,
}

impl TempRoot {
    fn new(tag: &str) -> Self {
        let mut path = std::env::temp_dir();
        let unique = format!(
            "workbench_hub_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        );
        path.push(unique);
        std::fs::create_dir_all(&path).expect("create temp root");
        Self { path }
    }

    fn join(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent directory");
    }
    std::fs::write(path, bytes).expect("write fixture file");
}

fn collect_files(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(directory) = stack.pop() {
        let read = std::fs::read_dir(&directory).expect("read directory");
        for item in read {
            let item = item.expect("read entry");
            let path = item.path();
            let file_type = item.file_type().expect("file type");
            if file_type.is_dir() {
                stack.push(path);
            } else if file_type.is_file() {
                let relative = path
                    .strip_prefix(root)
                    .expect("strip root")
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(relative, std::fs::read(&path).expect("read file"));
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Test 1: Item 11 unified search, line jump, missed updates and reload
// ---------------------------------------------------------------------------

#[test]
fn change_index_tracks_two_pass_changes_searches_old_values_and_persists() {
    let tmp = TempRoot::new("item11");
    let state_dir = tmp.join("state");
    let config_v1 = b"[server]\ntimeout = 30\nretries = 3\n".to_vec();
    let config_v2 = b"[server]\ntimeout = 90\nretries = 3\n".to_vec();
    let guide_v1 = b"# Guide\ntimeout = 30\n".to_vec();

    let mut index = WorkspaceChangeIndex::load_or_default(&state_dir);
    let first = index.ingest_project_files(
        "proj-a",
        &[
            ("config.toml".to_string(), config_v1.clone()),
            ("guide.md".to_string(), guide_v1.clone()),
        ],
        1_000,
    );
    assert!(
        first.is_empty(),
        "baseline ingestion records no transitions"
    );

    let emitted = index.ingest_project_files(
        "proj-a",
        &[
            ("config.toml".to_string(), config_v2.clone()),
            ("guide.md".to_string(), guide_v1.clone()),
        ],
        2_000,
    );
    assert_eq!(emitted.len(), 1, "only the changed key transitions");
    let change = &emitted[0];
    assert_eq!(change.project_id, "proj-a");
    assert_eq!(change.rel_path, "config.toml");
    assert_eq!(change.key_or_token, "timeout");
    assert_eq!(change.old_value, "30");
    assert_eq!(change.new_value, "90");
    assert_eq!(change.old_revision, ContentRevision::of_bytes(&config_v1));
    assert_eq!(change.new_revision, ContentRevision::of_bytes(&config_v2));
    assert_eq!(change.changed_line_1based, 2);
    assert_eq!(change.observed_at_unix_ms, 2_000);

    let workspace_dir = tmp.join("workspace");
    write_file(&workspace_dir.join("config.toml"), &config_v2);
    write_file(&workspace_dir.join("guide.md"), &guide_v1);
    let mut fts = Fts5WorkspaceIndex::open(&state_dir.join("fts5.db")).expect("open fts5 index");
    fts.sync_root_incremental(&workspace_dir)
        .expect("initial fts5 sync");

    let config_90_hits = fts
        .search("timeout 90", 10)
        .expect("fts5 search timeout 90");
    assert!(config_90_hits
        .iter()
        .any(|hit| hit.rel_path == "config.toml" && hit.snippet.contains("90")));
    let guide_30_hits = fts
        .search("timeout 30", 10)
        .expect("fts5 search timeout 30");
    assert!(guide_30_hits.iter().all(|hit| hit.rel_path == "guide.md"));
    assert!(guide_30_hits.iter().any(|hit| hit.rel_path == "guide.md"));

    // Reload from disk: transitions, current lines and missed updates persist.
    let reloaded = WorkspaceChangeIndex::load_or_default(&state_dir);
    let hits = reloaded.search_current_and_old("timeout", Some("proj-a"), None);
    assert_eq!(hits.len(), 1, "only the historical config hit is returned");
    for hit in &hits {
        assert_eq!(
            hit.line_number_1based, 2,
            "all matches are on 1-based line 2"
        );
        assert!(hit.is_historical_old_value);
    }

    let historical_config = hits
        .iter()
        .find(|hit| hit.rel_path == "config.toml" && hit.is_historical_old_value)
        .expect("historical config hit");
    assert_eq!(
        historical_config.revision,
        ContentRevision::of_bytes(&config_v1)
    );
    assert!(historical_config.excerpt.contains("30"));
    assert!(historical_config
        .transition_note
        .as_deref()
        .is_some_and(|note| note.contains("30") && note.contains("90")));

    // Format and project filters.
    let toml_hits = reloaded.search_current_and_old("timeout", Some("proj-a"), Some("toml"));
    assert_eq!(toml_hits.len(), 1);
    assert!(toml_hits.iter().all(|hit| hit.rel_path == "config.toml"));
    assert!(reloaded
        .search_current_and_old("timeout", Some("other-project"), None)
        .is_empty());

    // Sibling guide.md still pairs timeout with the old value.
    let missed = reloaded.find_missed_updates(Some("proj-a"));
    assert_eq!(missed.len(), 1);
    assert_eq!(missed[0].project_id, "proj-a");
    assert_eq!(missed[0].rel_path, "guide.md");
    assert_eq!(missed[0].line_number_1based, 2);
    assert_eq!(missed[0].excerpt, "timeout = 30");
    assert_eq!(missed[0].expected_new_value, "90");
    assert_eq!(missed[0].source_change_file, "config.toml");
    assert!(reloaded
        .find_missed_updates(Some("other-project"))
        .is_empty());

    // Failure/edge scenario: update guide.md too and the gap disappears.
    let mut writer = reloaded;
    let guide_v2 = b"# Guide\ntimeout = 90\n".to_vec();
    let guide_changes = writer.ingest_project_files(
        "proj-a",
        &[
            ("config.toml".to_string(), config_v2.clone()),
            ("guide.md".to_string(), guide_v2),
        ],
        3_000,
    );
    assert_eq!(guide_changes.len(), 1);
    assert_eq!(guide_changes[0].rel_path, "guide.md");
    assert!(writer.find_missed_updates(Some("proj-a")).is_empty());
    write_file(&workspace_dir.join("guide.md"), b"# Guide\ntimeout = 90\n");
    fts.sync_root_incremental(&workspace_dir)
        .expect("second fts5 sync");
    let both_90_hits = fts
        .search("timeout 90", 10)
        .expect("fts5 search timeout 90");
    assert!(both_90_hits
        .iter()
        .any(|hit| hit.rel_path == "config.toml" && hit.snippet.contains("90")));
    assert!(both_90_hits
        .iter()
        .any(|hit| hit.rel_path == "guide.md" && hit.snippet.contains("90")));
    assert!(fts
        .search("timeout 30", 10)
        .expect("fts5 search timeout 30")
        .is_empty());
    let final_reload = WorkspaceChangeIndex::load_or_default(&state_dir);
    assert!(final_reload.find_missed_updates(None).is_empty());
}

#[test]
fn change_index_parses_quoted_json_assignments_with_exact_line_jump() {
    let tmp = TempRoot::new("item11_json");
    let state_dir = tmp.join("state");
    let json_v1 = b"{\n  \"timeout\": 30,\n  \"retries\": 3\n}\n".to_vec();
    let json_v2 = b"{\n  \"timeout\": 90,\n  \"retries\": 3\n}\n".to_vec();

    let mut index = WorkspaceChangeIndex::load_or_default(&state_dir);
    assert!(index
        .ingest_project_files(
            "proj-json",
            &[("settings.json".to_string(), json_v1.clone())],
            10
        )
        .is_empty());
    let changes = index.ingest_project_files(
        "proj-json",
        &[("settings.json".to_string(), json_v2.clone())],
        20,
    );
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].key_or_token, "timeout");
    assert_eq!(changes[0].old_value, "30");
    assert_eq!(changes[0].new_value, "90");
    assert_eq!(changes[0].changed_line_1based, 2);
    assert_eq!(changes[0].old_revision, ContentRevision::of_bytes(&json_v1));
    assert_eq!(changes[0].new_revision, ContentRevision::of_bytes(&json_v2));
    assert!(changes[0].event_id.starts_with("evt-"));

    let reloaded = WorkspaceChangeIndex::load_or_default(&state_dir);
    let hits = reloaded.search_current_and_old("timeout", None, Some(".json"));
    assert_eq!(hits.len(), 1);
    assert!(hits.iter().all(|hit| hit.line_number_1based == 2));
    assert!(hits[0].is_historical_old_value);
    assert_eq!(hits[0].revision, changes[0].old_revision);
    // Failure edge: the only file was updated, so no sibling remains stale.
    assert!(reloaded.find_missed_updates(None).is_empty());

    let workspace_dir = tmp.join("workspace");
    write_file(&workspace_dir.join("settings.json"), &json_v2);
    let mut fts = Fts5WorkspaceIndex::open(&state_dir.join("fts5.db")).expect("open fts5 index");
    fts.sync_root_incremental(&workspace_dir)
        .expect("fts5 sync settings.json");
    let json_90_hits = fts
        .search("timeout 90", 10)
        .expect("fts5 search timeout 90");
    assert!(json_90_hits
        .iter()
        .any(|hit| hit.rel_path == "settings.json" && hit.snippet.contains("90")));
    assert!(fts
        .search("timeout 30", 10)
        .expect("fts5 search timeout 30")
        .is_empty());
}

// ---------------------------------------------------------------------------
// Test 2: Item 12 deduplicated protection denominator, previews and restore
// ---------------------------------------------------------------------------

#[test]
fn time_machine_deduplicates_protection_and_previews_or_restores_distinct_anchors() {
    let tmp = TempRoot::new("item12");
    let state_dir = tmp.join("state");
    let src_a = tmp.join("src_a");
    let src_b = tmp.join("src_b");

    write_file(&src_a.join("a.txt"), b"alpha");
    write_file(&src_a.join("sub/b.txt"), b"bravo-bravo");
    write_file(&src_a.join("c.txt"), b"charlie");
    write_file(&src_b.join("z.txt"), b"zulu-zulu-zulu");
    write_file(&src_b.join("notes.md"), b"notes");

    let mut timeline = UnifiedTimeMachine::load_or_default(&state_dir);
    let mut anchor_a_id = String::new();
    for round in 0..4u64 {
        let entry = timeline
            .create_manual_anchor(
                "proj",
                "Project",
                &format!("anchor {round}"),
                &src_a,
                1_000 + round,
            )
            .expect("create manual anchor");
        assert_eq!(entry.kind, TimelineKind::ManualAnchor);
        assert_eq!(entry.verified_object_count, 3);
        assert_eq!(entry.total_bytes, 23);
        assert_eq!(
            entry.covered_object_keys,
            vec![
                "proj::a.txt".to_string(),
                "proj::c.txt".to_string(),
                "proj::sub/b.txt".to_string(),
            ]
        );
        let blob = state_dir.join("anchors").join(format!("{}.json", entry.id));
        assert!(blob.is_file(), "snapshot blob persisted under anchors/");
        if round == 0 {
            anchor_a_id = entry.id;
        }
    }

    // Four snapshots of the same 3 files must deduplicate to 3/3.
    let eligible = vec![
        "proj::a.txt".to_string(),
        "proj::sub/b.txt".to_string(),
        "proj::c.txt".to_string(),
        "proj::a.txt".to_string(),
    ];
    let summary = timeline.protection_summary(&eligible);
    assert_eq!(summary.protected_unique_objects, 3);
    assert_eq!(summary.eligible_unique_objects, 3);
    assert!(summary.gap_object_keys.is_empty());

    // Adding an unanchored 4th file yields 3/4 with exactly that gap.
    let mut eligible_with_gap = eligible.clone();
    eligible_with_gap.push("proj::d.txt".to_string());
    let summary_gap = timeline.protection_summary(&eligible_with_gap);
    assert_eq!(summary_gap.protected_unique_objects, 3);
    assert_eq!(summary_gap.eligible_unique_objects, 4);
    assert_eq!(summary_gap.gap_object_keys, vec!["proj::d.txt".to_string()]);

    // Quarantine receipt joins the same timeline without inflating protection.
    let receipt = timeline.register_quarantine_receipt(
        "proj",
        "Project",
        "quarantined cache",
        vec!["proj::cache.bin".to_string()],
        99,
        tmp.join("quarantine-journal.json"),
        2_000,
    );
    assert_eq!(receipt.kind, TimelineKind::QuarantineReceipt);
    assert_eq!(
        receipt.covered_object_keys,
        vec!["proj::cache.bin".to_string()]
    );
    assert_eq!(
        receipt.quarantine_journal_path,
        Some(tmp.join("quarantine-journal.json"))
    );
    let summary_after_receipt = timeline.protection_summary(&eligible_with_gap);
    assert_eq!(summary_after_receipt.protected_unique_objects, 3);
    assert_eq!(summary_after_receipt.eligible_unique_objects, 4);

    // Reload timeline metadata and create a distinct second anchor.
    let mut reloaded = UnifiedTimeMachine::load_or_default(&state_dir);
    assert_eq!(reloaded.entries().len(), 5);
    let reloaded_summary = reloaded.protection_summary(&eligible_with_gap);
    assert_eq!(reloaded_summary, summary_gap);
    let anchor_b = reloaded
        .create_manual_anchor("proj", "Project", "anchor b", &src_b, 3_000)
        .expect("create second anchor");
    assert_eq!(anchor_b.verified_object_count, 2);
    assert_eq!(anchor_b.total_bytes, 19);

    // Distinct previews: different byte counts and conflict paths.
    let fresh_a = tmp.join("fresh_a");
    let preview_a = reloaded
        .preview_checkpoint_restore(&anchor_a_id, &fresh_a, Some(0))
        .expect("preview anchor a");
    assert_eq!(preview_a.checkpoint_id, anchor_a_id);
    assert_eq!(preview_a.file_count, 3);
    assert_eq!(preview_a.required_bytes, 23);
    assert_eq!(preview_a.available_disk_bytes, Some(0));
    assert_eq!(preview_a.disk_space_sufficient, Some(false));
    assert!(preview_a.conflict_paths.is_empty());
    assert!(preview_a.can_restore_to_new_dir);

    let preview_b = reloaded
        .preview_checkpoint_restore(&anchor_b.id, &fresh_a, None)
        .expect("preview anchor b");
    assert_eq!(preview_b.file_count, 2);
    assert_eq!(preview_b.required_bytes, 19);
    assert_eq!(preview_b.available_disk_bytes, None);
    assert_eq!(preview_b.disk_space_sufficient, None);
    assert_ne!(preview_a.required_bytes, preview_b.required_bytes);
    let enough = reloaded
        .preview_checkpoint_restore(&anchor_a_id, &fresh_a, Some(23))
        .expect("preview with enough disk");
    assert_eq!(enough.disk_space_sufficient, Some(true));

    let conflict_dest = tmp.join("conflict_dest");
    write_file(&conflict_dest.join("a.txt"), b"existing a");
    let preview_a_conflict = reloaded
        .preview_checkpoint_restore(&anchor_a_id, &conflict_dest, None)
        .expect("preview anchor a with conflict");
    assert_eq!(preview_a_conflict.conflict_paths, vec!["a.txt".to_string()]);
    let preview_b_conflict = reloaded
        .preview_checkpoint_restore(&anchor_b.id, &conflict_dest, None)
        .expect("preview anchor b without conflict");
    assert!(preview_b_conflict.conflict_paths.is_empty());
    assert_ne!(
        preview_a_conflict.conflict_paths,
        preview_b_conflict.conflict_paths
    );

    // Failure edges: unknown checkpoint ids and incomplete/missing blobs fail.
    assert!(reloaded
        .preview_checkpoint_restore("missing-anchor", &fresh_a, None)
        .is_err());
    assert!(reloaded
        .restore_checkpoint_to_dir("missing-anchor", &fresh_a)
        .is_err());

    // Both anchors restore cleanly byte-for-byte into fresh directories.
    let restore_a = tmp.join("restore_a");
    let outcome_a = reloaded
        .restore_checkpoint_to_dir(&anchor_a_id, &restore_a)
        .expect("restore anchor a");
    assert!(outcome_a.verified_complete);
    assert_eq!(outcome_a.verified_entries.len(), 3);
    assert_eq!(collect_files(&restore_a), collect_files(&src_a));

    let restore_b = tmp.join("restore_b");
    let outcome_b = reloaded
        .restore_checkpoint_to_dir(&anchor_b.id, &restore_b)
        .expect("restore anchor b");
    assert!(outcome_b.verified_complete);
    assert_eq!(outcome_b.verified_entries.len(), 2);
    assert_eq!(collect_files(&restore_b), collect_files(&src_b));
}

// ---------------------------------------------------------------------------
// Test 3: Item 13 task registry and persisted alert hub
// ---------------------------------------------------------------------------

#[test]
fn task_registry_progress_pause_resume_and_alert_silence_persist_across_reload() {
    let tmp = TempRoot::new("item13");
    let state_dir = tmp.join("state");

    let mut registry = UnifiedTaskRegistry::load_or_default(&state_dir);
    let unknown = registry.start_or_update_task(
        "scan-pages",
        TaskKind::SpaceScan,
        "Scan pages",
        "pagination page 3",
        3,
        None,
    );
    assert_eq!(unknown.status, TaskStatus::Running);
    assert_eq!(
        unknown.progress_percent(),
        None,
        "unknown denominator never fabricates progress from page index"
    );

    let zero = registry.start_or_update_task(
        "zero-total",
        TaskKind::FormatCompare,
        "Zero total",
        "zero denominator",
        4,
        Some(0),
    );
    assert_eq!(zero.progress_percent(), None);

    let known = registry.start_or_update_task(
        "dup-verify",
        TaskKind::DuplicateVerify,
        "Verify duplicates",
        "hashing groups",
        50,
        Some(200),
    );
    assert_eq!(known.progress_percent(), Some(25));
    let clamped = registry.start_or_update_task(
        "clamped",
        TaskKind::AnchorCapture,
        "Capture anchor",
        "over-complete",
        500,
        Some(200),
    );
    assert_eq!(clamped.progress_percent(), Some(100));

    let paused = registry
        .pause_task("dup-verify", "page-7")
        .expect("pause known task");
    assert_eq!(paused.status, TaskStatus::Paused);
    assert_eq!(paused.resume_cursor.as_deref(), Some("page-7"));
    assert_eq!(paused.progress_percent(), Some(25));
    assert!(registry.pause_task("no-such-task", "cursor").is_none());

    // Reload: paused task, cursor and progress persist exactly.
    let mut reloaded = UnifiedTaskRegistry::load_or_default(&state_dir);
    let persisted = reloaded.task("dup-verify").expect("paused task persisted");
    assert_eq!(persisted.status, TaskStatus::Paused);
    assert_eq!(persisted.resume_cursor.as_deref(), Some("page-7"));
    assert_eq!(persisted.progress_percent(), Some(25));
    assert_eq!(
        reloaded
            .task("scan-pages")
            .expect("unknown-denominator task persisted")
            .progress_percent(),
        None
    );
    assert_eq!(
        reloaded
            .task("zero-total")
            .expect("zero-denominator task persisted")
            .progress_percent(),
        None
    );

    let resumed = reloaded
        .resume_last_paused()
        .expect("resume most recent paused task");
    assert_eq!(resumed.task_id, "dup-verify");
    assert_eq!(resumed.status, TaskStatus::Running);
    assert_eq!(resumed.resume_cursor.as_deref(), Some("page-7"));
    assert_eq!(resumed.progress_percent(), Some(25));
    assert!(
        reloaded.resume_last_paused().is_none(),
        "no paused task remains"
    );

    assert_eq!(
        reloaded
            .complete_task("dup-verify")
            .expect("complete task")
            .status,
        TaskStatus::Completed
    );
    assert_eq!(
        reloaded
            .cancel_task("scan-pages")
            .expect("cancel task")
            .status,
        TaskStatus::Cancelled
    );
    assert!(reloaded.complete_task("no-such-task").is_none());

    let final_registry = UnifiedTaskRegistry::load_or_default(&state_dir);
    assert_eq!(
        final_registry.task("dup-verify").map(|task| task.status),
        Some(TaskStatus::Completed)
    );
    assert_eq!(
        final_registry.task("scan-pages").map(|task| task.status),
        Some(TaskStatus::Cancelled)
    );
    assert_eq!(
        final_registry
            .task("dup-verify")
            .and_then(|task| task.resume_cursor.clone()),
        Some("page-7".to_string())
    );

    // --- PersistedAlertHub -------------------------------------------------
    let missed = MissedUpdateAlert {
        project_id: "proj-a".to_string(),
        rel_path: "guide.md".to_string(),
        line_number_1based: 2,
        excerpt: "timeout = 30".to_string(),
        expected_new_value: "90".to_string(),
        source_change_file: "config.toml".to_string(),
    };
    let mut hub = PersistedAlertHub::load_or_default(&state_dir);
    let first = hub.upsert_missed_update_alerts(std::slice::from_ref(&missed));
    assert_eq!(first.len(), 1);
    let alert_id = first[0].alert_id.clone();
    assert_eq!(first[0].state, AlertState::Active);
    assert_eq!(first[0].project_id, "proj-a");
    assert_eq!(first[0].file_path, "guide.md");
    assert_eq!(first[0].line_1based, 2);
    assert!(first[0].key.contains("guide.md"));
    assert!(alert_id.starts_with("alert-"));

    // Re-upsert deduplicates and preserves identity.
    let second = hub.upsert_missed_update_alerts(&[missed]);
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].alert_id, alert_id);
    assert_eq!(hub.alerts().len(), 1);

    let silenced = hub
        .set_state(&alert_id, AlertState::Silenced)
        .expect("silence alert");
    assert_eq!(silenced.state, AlertState::Silenced);
    assert!(hub
        .set_state("missing-alert", AlertState::Snoozed)
        .is_none());

    // Reload: silenced state persists exactly.
    let mut reloaded_hub = PersistedAlertHub::load_or_default(&state_dir);
    assert_eq!(reloaded_hub.alerts().len(), 1);
    let persisted_alert = reloaded_hub.alert(&alert_id).expect("alert persisted");
    assert_eq!(persisted_alert.state, AlertState::Silenced);
    assert_eq!(persisted_alert.file_path, "guide.md");
    assert_eq!(persisted_alert.line_1based, 2);
    assert_eq!(persisted_alert.detail, first[0].detail);

    // Restore silenced -> Active, then a non-silenced restore is a no-op None.
    let restored = reloaded_hub
        .restore_silenced(&alert_id)
        .expect("restore silenced alert");
    assert_eq!(restored.state, AlertState::Active);
    assert!(
        reloaded_hub.restore_silenced(&alert_id).is_none(),
        "non-silenced alert is not restored again"
    );
    assert!(reloaded_hub.restore_silenced("missing-alert").is_none());

    let final_hub = PersistedAlertHub::load_or_default(&state_dir);
    assert_eq!(
        final_hub.alert(&alert_id).map(|alert| alert.state),
        Some(AlertState::Active)
    );
    assert_eq!(final_hub.alerts().len(), 1);
}
