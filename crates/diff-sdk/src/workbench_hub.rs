//! Workbench hub: unified change search, missed-update tracking, a unified
//! time-machine timeline with a deduplicated protection denominator, and
//! persisted task/alert registries.
//!
//! The module has three self-contained surfaces that share the same
//! atomic-rename persistence discipline (pure `std::fs` + `serde_json`):
//!
//! * [`WorkspaceChangeIndex`] stores the latest observed text lines of every
//!   indexed project file plus every recorded key/value transition. It answers
//!   historical old-value searches over the lightweight recorded transitions
//!   (full-text search is unified in SQLite FTS5) and reports remaining old
//!   values in sibling files as missed updates.
//! * [`UnifiedTimeMachine`] joins manual tree anchors, active snapshots and
//!   quarantine receipts on one timeline. Manual anchors persist a compact
//!   metadata-only manifest under `anchors/<id>.json` whose file bytes are
//!   streamed into `<state_dir>/history_vault`; legacy [`TreeSnapshot`] blobs
//!   with inline bytes remain loadable and restore through
//!   [`crate::tree_restore_engine`]. The protection summary deduplicates by
//!   canonical object key, so repeated snapshots of the same files never
//!   inflate the denominator.
//! * [`UnifiedTaskRegistry`] and [`PersistedAlertHub`] persist cross-module
//!   task state (including pause cursors) and deduplicated alert lifecycle
//!   state across reloads.
//!
//! All state files live under a caller-supplied `state_dir`:
//! `change_index.json`, `time_machine.json`, `anchors/<id>.json`,
//! `task_registry.json` and `alerts_store.json`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use diff_core::ContentRevision;
use diff_local::history_store::{
    HistoryVault, SnapshotFileEntry, StoredEntryKind, CHUNK_SIZE_DEFAULT,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::tree_restore_engine::{
    create_unique_stage_file, destination_state, ensure_no_symlink_or_reparse_ancestors,
    execute_staged_restore, is_link_or_reparse, preview_restore, validate_compact_rel_path,
    EntryMode, FaultInjection, PreviewError, RestoreAuthorization, RestoreOutcome, RestoreScope,
    SnapshotEntryKind, TargetState, TreeSnapshot, RESTORE_SCHEMA_VERSION,
};

/// Schema version of workbench-hub persisted records.
pub const WORKBENCH_HUB_SCHEMA_VERSION: &str = "diff-sdk/workbench-hub/1";

/// File name of the persisted [`WorkspaceChangeIndex`].
pub const CHANGE_INDEX_FILE_NAME: &str = "change_index.json";

/// File name of the persisted [`UnifiedTimeMachine`] metadata.
pub const TIME_MACHINE_FILE_NAME: &str = "time_machine.json";

/// Directory name holding one anchor manifest (or legacy [`TreeSnapshot`]
/// JSON blob) per anchor id.
pub const ANCHORS_DIR_NAME: &str = "anchors";

/// Directory name holding staged-restore checkpoints.
pub const RESTORE_CHECKPOINTS_DIR_NAME: &str = "restore_checkpoints";

/// File name of the persisted [`UnifiedTaskRegistry`].
pub const TASK_REGISTRY_FILE_NAME: &str = "task_registry.json";

/// File name of the persisted [`PersistedAlertHub`].
pub const ALERTS_STORE_FILE_NAME: &str = "alerts_store.json";

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// Current wall-clock time in Unix milliseconds.
fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Slash-normalized relative path of `path`.
fn canonical_rel_string(path: &Path) -> String {
    path.components()
        .filter_map(|component| match component {
            Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Whether `rel_path` carries the requested format extension.
///
/// An empty or whitespace-only filter matches every path; a leading dot is
/// accepted (`".toml"` and `"toml"` are equivalent) and comparison is
/// case-insensitive.
fn format_ext_matches(rel_path: &str, format_ext: Option<&str>) -> bool {
    let Some(filter) = format_ext else {
        return true;
    };
    let normalized = filter.trim().trim_start_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return true;
    }
    Path::new(rel_path)
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case(&normalized))
}

/// Reject snapshot identifiers that could escape the anchors directory.
fn validate_anchor_id(anchor_id: &str) -> Result<(), String> {
    if anchor_id.is_empty()
        || anchor_id == "."
        || anchor_id == ".."
        || anchor_id.contains('/')
        || anchor_id.contains('\\')
        || !anchor_id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.')
    {
        return Err(format!("invalid checkpoint identifier `{anchor_id}`"));
    }
    Ok(())
}

/// Atomically persist `value` as pretty JSON at `path` (sibling temp file then
/// rename, so a crash never leaves a half-written target).
fn atomic_write_json<T>(path: &Path, value: &T) -> Result<(), String>
where
    T: Serialize + ?Sized,
{
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)
            .map_err(|error| format!("create directory {}: {error}", parent.display()))?;
    }
    let encoded =
        serde_json::to_vec_pretty(value).map_err(|error| format!("encode JSON: {error}"))?;
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "state".to_string());
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp"));
    fs::write(&tmp_path, &encoded)
        .map_err(|error| format!("write {}: {error}", tmp_path.display()))?;
    fs::rename(&tmp_path, path).map_err(|error| {
        let _ = fs::remove_file(&tmp_path);
        format!("rename {}: {error}", path.display())
    })
}

/// Read and decode a JSON file, or return `T::default()` when it is missing or
/// unparsable.
fn read_json_or_default<T>(path: &Path) -> T
where
    T: DeserializeOwned + Default,
{
    match fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str(&raw).unwrap_or_default(),
        Err(_) => T::default(),
    }
}

/// Read and decode a required JSON file.
fn read_json_required<T>(path: &Path) -> Result<T, String>
where
    T: DeserializeOwned,
{
    let raw =
        fs::read_to_string(path).map_err(|error| format!("read {}: {error}", path.display()))?;
    serde_json::from_str(&raw).map_err(|error| format!("decode {}: {error}", path.display()))
}

/// Strip one matching pair of surrounding single or double quotes.
fn strip_quotes(text: &str) -> &str {
    let trimmed = text.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 {
        let first = bytes[0];
        let last = bytes[bytes.len() - 1];
        if (first == b'"' && last == b'"') || (first == b'\'' && last == b'\'') {
            return trimmed[1..trimmed.len() - 1].trim();
        }
    }
    trimmed
}

/// Parse one key/value assignment line.
///
/// Accepted shapes include `timeout = 30`, `timeout: 30` and JSON-style
/// `"timeout": 30,`. Comment lines (`#`, `//`), blank lines, bracketed section
/// headers and lines whose key contains whitespace or unsupported punctuation
/// are ignored.
fn parse_line_assignment(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
        return None;
    }
    let mut body = trimmed.trim_end();
    while body.ends_with(',') || body.ends_with(';') {
        body = body[..body.len() - 1].trim_end();
    }
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut separator: Option<usize> = None;
    for (index, ch) in body.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && quote.is_some() {
            escaped = true;
            continue;
        }
        match quote {
            Some(active) => {
                if ch == active {
                    quote = None;
                }
            }
            None => {
                if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                } else if ch == '=' || ch == ':' {
                    separator = Some(index);
                    break;
                }
            }
        }
    }
    let separator = separator?;
    let key = strip_quotes(&body[..separator]);
    if key.is_empty()
        || !key
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.')
    {
        return None;
    }
    let mut value = body[separator + 1..].trim().to_string();
    while value.ends_with(',') || value.ends_with(';') {
        value.pop();
        value = value.trim_end().to_string();
    }
    let value = strip_quotes(&value).trim().to_string();
    if value.is_empty() {
        return None;
    }
    Some((key.to_string(), value))
}

/// Extract the last assignment of every key from a line list, recording the
/// 1-based line number of the winning assignment.
fn parse_assignments(lines: &[String]) -> BTreeMap<String, (String, usize)> {
    let mut assignments = BTreeMap::new();
    for (index, line) in lines.iter().enumerate() {
        if let Some((key, value)) = parse_line_assignment(line) {
            assignments.insert(key, (value, index + 1));
        }
    }
    assignments
}

// ---------------------------------------------------------------------------
// Item 11: unified search, missed updates and source line jump
// ---------------------------------------------------------------------------

/// Latest observed text lines of one indexed project file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedTextFile {
    /// Content revision of the ingested bytes.
    pub revision: ContentRevision,
    /// File lines in source order (without trailing line terminators).
    pub lines: Vec<String>,
}

/// One recorded value transition observed while ingesting a changed file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedValueChange {
    /// Stable identifier of this transition record.
    pub event_id: String,
    /// Project the transition belongs to.
    pub project_id: String,
    /// Slash-normalized path of the file that changed.
    pub rel_path: String,
    /// Assignment key or token whose value transitioned.
    pub key_or_token: String,
    /// Value before the observed change.
    pub old_value: String,
    /// Value after the observed change.
    pub new_value: String,
    /// Content revision of the file before the change.
    pub old_revision: ContentRevision,
    /// Content revision of the file after the change.
    pub new_revision: ContentRevision,
    /// 1-based line number of the assignment in the new revision.
    pub changed_line_1based: usize,
    /// Observation time in Unix milliseconds.
    pub observed_at_unix_ms: u64,
}

/// One unified search hit over current lines and historical old values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchLineHit {
    /// Project the hit belongs to.
    pub project_id: String,
    /// Slash-normalized path of the file.
    pub rel_path: String,
    /// Content revision the hit refers to (current for `false`, old for
    /// historical hits).
    pub revision: ContentRevision,
    /// 1-based source line number for direct source line jump.
    pub line_number_1based: usize,
    /// Matching line excerpt (or `key = old_value` for historical hits).
    pub excerpt: String,
    /// `true` when the hit comes from a recorded `old_value` transition.
    pub is_historical_old_value: bool,
    /// Human-readable transition note for historical hits.
    pub transition_note: Option<String>,
}

/// One sibling file line that still carries a superseded value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissedUpdateAlert {
    /// Project the stale occurrence belongs to.
    pub project_id: String,
    /// Slash-normalized path of the stale sibling file.
    pub rel_path: String,
    /// 1-based line number of the stale occurrence.
    pub line_number_1based: usize,
    /// Exact trimmed stale line.
    pub excerpt: String,
    /// Value the line should now carry.
    pub expected_new_value: String,
    /// File that recorded the source transition.
    pub source_change_file: String,
}

/// Persisted searchable change index with historical value transitions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceChangeIndex {
    /// State directory; not serialized into the index file itself.
    #[serde(skip)]
    state_dir: PathBuf,
    /// Project id -> relative path -> latest observed text file.
    #[serde(default)]
    indexed_files: BTreeMap<String, BTreeMap<String, IndexedTextFile>>,
    /// Historical value transitions, in observation order.
    #[serde(default)]
    recorded_changes: Vec<RecordedValueChange>,
}

impl WorkspaceChangeIndex {
    /// Load the persisted index from `<state_dir>/change_index.json`, or an
    /// empty index when the file is missing or unreadable.
    #[must_use]
    pub fn load_or_default(state_dir: &Path) -> Self {
        let path = state_dir.join(CHANGE_INDEX_FILE_NAME);
        let mut index: Self = read_json_or_default(&path);
        index.state_dir = state_dir.to_path_buf();
        index
    }

    /// Persist the index atomically to `<state_dir>/change_index.json`.
    ///
    /// # Errors
    ///
    /// Returns an error when `state_dir` is not configured or the write or
    /// rename fails.
    pub fn save_atomic(&self) -> Result<(), String> {
        if self.state_dir.as_os_str().is_empty() {
            return Err("change index state_dir is not configured".to_string());
        }
        atomic_write_json(&self.state_dir.join(CHANGE_INDEX_FILE_NAME), self)
    }

    /// Ingest the current file set of `project_id`, returning every new value
    /// transition observed against the previously ingested revision.
    ///
    /// Non-UTF-8 files are skipped. A file seen for the first time establishes
    /// the baseline without emitting transitions; a later ingestion whose
    /// revision differs emits one [`RecordedValueChange`] per assignment key
    /// whose value changed, carrying exact old/new revisions and the 1-based
    /// line of the new assignment. The index is persisted after ingestion.
    pub fn ingest_project_files(
        &mut self,
        project_id: &str,
        files: &[(String, Vec<u8>)],
        now_unix_ms: u64,
    ) -> Vec<RecordedValueChange> {
        let incoming_paths: BTreeSet<String> =
            files.iter().map(|(rel_path, _)| rel_path.clone()).collect();
        let mut emitted = Vec::new();
        for (rel_path, bytes) in files {
            let Ok(text) = std::str::from_utf8(bytes) else {
                continue;
            };
            let new_revision = ContentRevision::of_bytes(bytes);
            let lines: Vec<String> = text.lines().map(str::to_string).collect();
            let new_assignments = parse_assignments(&lines);
            if let Some(previous) = self
                .indexed_files
                .get(project_id)
                .and_then(|files| files.get(rel_path))
                .cloned()
                .filter(|previous| previous.revision != new_revision)
            {
                let old_assignments = parse_assignments(&previous.lines);
                for (key, (new_value, new_line)) in &new_assignments {
                    let Some((old_value, _)) = old_assignments.get(key) else {
                        continue;
                    };
                    if old_value == new_value {
                        continue;
                    }
                    let seed = format!(
                        "{project_id}\u{1f}{rel_path}\u{1f}{key}\u{1f}{old_value}\u{1f}\
                         {new_value}\u{1f}{}\u{1f}{}\u{1f}{now_unix_ms}",
                        previous.revision.as_str(),
                        new_revision.as_str()
                    );
                    let digest = ContentRevision::of_bytes(seed.as_bytes());
                    let event_id = format!("evt-{}", digest.as_str().trim_start_matches("blake3:"));
                    if self
                        .recorded_changes
                        .iter()
                        .any(|existing| existing.event_id == event_id)
                    {
                        continue;
                    }
                    let change = RecordedValueChange {
                        event_id,
                        project_id: project_id.to_string(),
                        rel_path: rel_path.clone(),
                        key_or_token: key.clone(),
                        old_value: old_value.clone(),
                        new_value: new_value.clone(),
                        old_revision: previous.revision.clone(),
                        new_revision: new_revision.clone(),
                        changed_line_1based: *new_line,
                        observed_at_unix_ms: now_unix_ms,
                    };
                    self.recorded_changes.push(change.clone());
                    emitted.push(change);
                }
            }
            self.indexed_files
                .entry(project_id.to_string())
                .or_default()
                .insert(
                    rel_path.clone(),
                    IndexedTextFile {
                        revision: new_revision,
                        lines,
                    },
                );
        }
        if let Some(existing) = self.indexed_files.get_mut(project_id) {
            existing.retain(|remaining_path, _| incoming_paths.contains(remaining_path));
        }
        let _ = self.save_atomic();
        emitted
    }

    /// Remove a project's indexed files and recorded transitions, propagating persistence errors.
    ///
    /// Returns `true` when any entry was removed from either collection.
    pub fn remove_project_persisted(&mut self, project_id: &str) -> Result<bool, String> {
        let removed_files = self.indexed_files.remove(project_id).is_some();
        let before = self.recorded_changes.len();
        self.recorded_changes
            .retain(|change| change.project_id != project_id);
        let removed_changes = self.recorded_changes.len() != before;
        let removed = removed_files || removed_changes;
        if removed && !self.state_dir.as_os_str().is_empty() {
            self.save_atomic()?;
        }
        Ok(removed)
    }

    /// Remove a project's indexed files and recorded transitions.
    ///
    /// Returns `true` when any entry was removed from either collection.
    pub fn remove_project(&mut self, project_id: &str) -> bool {
        self.remove_project_persisted(project_id).unwrap_or(false)
    }

    /// Search recorded historical `old_value` transitions.
    ///
    /// Full-text search is unified in SQLite FTS5; this lightweight search
    /// matches `key_or_token`, `old_value` or file path on the recorded
    /// `old_value -> new_value` transitions only. `scope_project_id` limits the
    /// search to one project and `format_ext` to one file extension. Results
    /// are deterministic and deduplicated, with `is_historical_old_value` set.
    #[must_use]
    pub fn search_current_and_old(
        &self,
        query: &str,
        scope_project_id: Option<&str>,
        format_ext: Option<&str>,
    ) -> Vec<SearchLineHit> {
        let query_lower = query.trim().to_lowercase();
        if query_lower.is_empty() {
            return Vec::new();
        }
        let tokens: Vec<&str> = query_lower.split_whitespace().collect();
        let mut hits: Vec<SearchLineHit> = Vec::new();
        for change in &self.recorded_changes {
            if scope_project_id.is_some_and(|scope| change.project_id != scope) {
                continue;
            }
            if !format_ext_matches(&change.rel_path, format_ext) {
                continue;
            }
            let haystack = format!(
                "{} {} {}",
                change.key_or_token, change.old_value, change.rel_path
            )
            .to_lowercase();
            let matched = haystack.contains(&query_lower)
                || tokens.iter().all(|token| haystack.contains(*token));
            if !matched {
                continue;
            }
            hits.push(SearchLineHit {
                project_id: change.project_id.clone(),
                rel_path: change.rel_path.clone(),
                revision: change.old_revision.clone(),
                line_number_1based: change.changed_line_1based,
                excerpt: format!("{} = {}", change.key_or_token, change.old_value),
                is_historical_old_value: true,
                transition_note: Some(format!(
                    "{} changed from `{}` to `{}` in `{}` at line {}",
                    change.key_or_token,
                    change.old_value,
                    change.new_value,
                    change.rel_path,
                    change.changed_line_1based
                )),
            });
        }

        hits.sort_by(|left, right| {
            left.project_id
                .cmp(&right.project_id)
                .then_with(|| left.rel_path.cmp(&right.rel_path))
                .then_with(|| left.line_number_1based.cmp(&right.line_number_1based))
                .then_with(|| {
                    left.is_historical_old_value
                        .cmp(&right.is_historical_old_value)
                })
                .then_with(|| left.revision.cmp(&right.revision))
                .then_with(|| left.excerpt.cmp(&right.excerpt))
        });
        hits.dedup();
        hits
    }

    /// Find current sibling lines that still pair a transitioned key with its
    /// old value.
    ///
    /// Every recorded `old_value -> new_value` transition is replayed against
    /// the latest indexed files of its project (or all projects when
    /// `project_id` is `None`). Each matching assignment line yields one
    /// [`MissedUpdateAlert`] carrying the exact file, 1-based line, excerpt,
    /// expected new value and the file that recorded the source change.
    /// Alerts are sorted and deduplicated deterministically.
    #[must_use]
    pub fn find_missed_updates(&self, project_id: Option<&str>) -> Vec<MissedUpdateAlert> {
        let mut alerts: Vec<MissedUpdateAlert> = Vec::new();
        for change in &self.recorded_changes {
            if project_id.is_some_and(|scope| change.project_id != scope) {
                continue;
            }
            let Some(files) = self.indexed_files.get(&change.project_id) else {
                continue;
            };
            for (rel_path, file) in files {
                for (index, line) in file.lines.iter().enumerate() {
                    let Some((key, value)) = parse_line_assignment(line) else {
                        continue;
                    };
                    if key == change.key_or_token && value == change.old_value {
                        alerts.push(MissedUpdateAlert {
                            project_id: change.project_id.clone(),
                            rel_path: rel_path.clone(),
                            line_number_1based: index + 1,
                            excerpt: line.trim().to_string(),
                            expected_new_value: change.new_value.clone(),
                            source_change_file: change.rel_path.clone(),
                        });
                    }
                }
            }
        }
        alerts.sort_by(|left, right| {
            left.project_id
                .cmp(&right.project_id)
                .then_with(|| left.rel_path.cmp(&right.rel_path))
                .then_with(|| left.line_number_1based.cmp(&right.line_number_1based))
                .then_with(|| left.source_change_file.cmp(&right.source_change_file))
                .then_with(|| left.expected_new_value.cmp(&right.expected_new_value))
                .then_with(|| left.excerpt.cmp(&right.excerpt))
        });
        alerts.dedup();
        alerts
    }
}

// ---------------------------------------------------------------------------
// Item 12: unified time-machine timeline and protection denominator
// ---------------------------------------------------------------------------

/// Kind of an entry on the unified time-machine timeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TimelineKind {
    /// A manual anchor capturing a project tree as a real snapshot.
    ManualAnchor,
    /// An active automatic snapshot.
    ActiveSnapshot,
    /// A quarantine isolation receipt backed by a real journal.
    QuarantineReceipt,
}

/// One entry on the unified time-machine timeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnifiedTimelineEntry {
    /// Stable anchor/receipt identifier (also the snapshot blob file stem).
    pub id: String,
    /// Project identifier the entry belongs to.
    pub project_id: String,
    /// Human-readable project name.
    pub project_name: String,
    /// Entry kind.
    pub kind: TimelineKind,
    /// Human-readable label supplied by the caller.
    pub label: String,
    /// Creation time in Unix milliseconds.
    pub created_unix_ms: u64,
    /// Canonical covered object keys (`<project_id>::<rel_path>`).
    pub covered_object_keys: Vec<String>,
    /// Number of objects verified when the entry was captured/registered.
    pub verified_object_count: usize,
    /// Total captured or quarantined bytes.
    pub total_bytes: u64,
    /// Quarantine journal path for [`TimelineKind::QuarantineReceipt`] entries.
    pub quarantine_journal_path: Option<PathBuf>,
}

/// Deduplicated protection coverage summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionDenominatorSummary {
    /// Count of unique eligible objects covered by a complete anchor/snapshot.
    pub protected_unique_objects: usize,
    /// Count of unique eligible objects in the current scope.
    pub eligible_unique_objects: usize,
    /// Eligible object keys not covered by any complete anchor/snapshot.
    pub gap_object_keys: Vec<String>,
}

/// Preview of restoring one checkpoint into a destination directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointRestorePreview {
    /// Checkpoint/anchor identifier previewed.
    pub checkpoint_id: String,
    /// Number of file entries captured by the checkpoint.
    pub file_count: usize,
    /// Bytes the restore engine reports as required at the destination.
    pub required_bytes: u64,
    /// Caller-supplied available disk bytes, when known.
    pub available_disk_bytes: Option<u64>,
    /// Whether the available disk space covers `required_bytes`.
    pub disk_space_sufficient: Option<bool>,
    /// Existing destination files sharing a relative path with the snapshot.
    pub conflict_paths: Vec<String>,
    /// Whether the complete checkpoint can restore into a fresh directory.
    pub can_restore_to_new_dir: bool,
    /// Anchor payload format that produced this preview.
    #[serde(default)]
    pub format: String,
    /// Restore scope applied to the preview.
    #[serde(default)]
    pub scope: Option<RestoreScope>,
    /// Whether the restore is blocked by a safety check.
    #[serde(default)]
    pub blocked: bool,
    /// Human-readable reasons the restore is blocked.
    #[serde(default)]
    pub blocking_reasons: Vec<String>,
    /// Destination paths already present that match the checkpoint.
    #[serde(default)]
    pub already_present: Vec<String>,
    /// Destination paths the restore plans to write.
    #[serde(default)]
    pub planned_paths: Vec<String>,
}

/// Schema tag written into compact anchor manifests.
const ANCHOR_MANIFEST_SCHEMA: &str = "diff-sdk/anchor-manifest/1";

/// Directory under `state_dir` holding the content-addressed history vault.
const HISTORY_VAULT_DIR_NAME: &str = "history_vault";

/// Compact anchor manifest stored at `anchors/<id>.json`.
///
/// File bytes are never embedded here: chunk bytes live under
/// `<state_dir>/history_vault/chunks/` and the chunk layout lives in
/// `<state_dir>/history_vault/manifests/<vault_snapshot_id>.manifest`.
fn canonical_root_path_string(root: &Path) -> String {
    let canonical = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let text = canonical.to_string_lossy().into_owned();
    if let Some(stripped) = text.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{stripped}");
    }
    if let Some(stripped) = text.strip_prefix("//?/UNC/") {
        return format!("//{stripped}");
    }
    if let Some(stripped) = text.strip_prefix(r"\\?\") {
        return stripped.to_string();
    }
    if let Some(stripped) = text.strip_prefix("//?/") {
        return stripped.to_string();
    }
    text
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AnchorManifest {
    /// Manifest schema identifier, always [`ANCHOR_MANIFEST_SCHEMA`].
    schema: String,
    /// Snapshot generation counter.
    generation: u64,
    /// Human-readable label supplied by the caller.
    label: String,
    /// Capture time in whole Unix seconds.
    captured_unix_seconds: i64,
    /// Whether the whole tree was captured without interruption.
    complete: bool,
    /// Identifier of the backing snapshot inside the history vault.
    vault_snapshot_id: String,
    /// Compact per-entry metadata, sorted by `path` byte order.
    entries: Vec<AnchorManifestEntry>,
    /// Whether the checkpoint was explicitly revoked by the caller.
    #[serde(default)]
    revoked: bool,
    /// Canonicalized anchor root path with any Windows verbatim prefix removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    root_path: Option<String>,
}

/// One entry of a compact anchor manifest; carries metadata only, never bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AnchorManifestEntry {
    /// Slash-normalized path relative to the anchor root.
    path: String,
    /// Object kind.
    kind: SnapshotEntryKind,
    /// Size in bytes of the captured file.
    size_bytes: u64,
    /// Content revision of the captured file.
    revision: Option<ContentRevision>,
    /// Permission classification.
    mode: EntryMode,
    /// Raw POSIX mode bits when captured on Unix.
    posix_mode_bits: Option<u32>,
    /// Modification time in whole Unix seconds, when known.
    modified_unix_seconds: Option<i64>,
    /// Symlink target path for link entries; `None` for files.
    link_target: Option<String>,
}

/// Anchor payload loaded from `anchors/<id>.json`, supporting both compact
/// manifests and legacy full-blob [`TreeSnapshot`] files.
enum LoadedAnchor {
    /// Compact manifest backed by the history vault.
    Compact(AnchorManifest),
    /// Legacy snapshot with inline file bytes.
    Legacy(TreeSnapshot),
}

/// Whether metadata describes a symlink, reparse point or cloud placeholder
/// whose contents must never be read.
fn is_link_or_placeholder(meta: &fs::Metadata) -> bool {
    is_link_or_reparse(meta) || diff_local::is_cloud_placeholder(meta)
}

/// POSIX permission bits captured for a regular file, when available.
#[cfg(unix)]
fn captured_posix_mode_bits(meta: &fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt as _;
    Some(meta.permissions().mode() & 0o777)
}

/// POSIX permission bits are unavailable on non-Unix platforms.
#[cfg(not(unix))]
fn captured_posix_mode_bits(_meta: &fs::Metadata) -> Option<u32> {
    None
}

/// Join already-validated normal path segments onto `base`.
fn join_compact_segments(base: &Path, segments: &[String]) -> PathBuf {
    let mut path = base.to_path_buf();
    for segment in segments {
        path.push(segment);
    }
    path
}

/// Inspect existing components of every compact restore path without writing.
fn preflight_compact_destination(
    dest_root: &Path,
    entry: &AnchorManifestEntry,
    segments: &[String],
) -> Result<(), String> {
    if entry.kind == SnapshotEntryKind::Symlink {
        return Err(format!(
            "restore checkpoint entry `{}` is a symlink reference and cannot be restored",
            entry.path
        ));
    }
    let mut current = dest_root.to_path_buf();
    for (index, segment) in segments.iter().enumerate() {
        current.push(segment);
        let is_last = index + 1 == segments.len();
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if is_link_or_reparse(&meta) {
                    return Err(format!(
                        "refusing to restore '{}' through symlink or reparse point '{}'",
                        entry.path,
                        current.display()
                    ));
                }
                if !is_last && !meta.is_dir() {
                    return Err(format!(
                        "restore path '{}' has non-directory ancestor '{}'",
                        entry.path,
                        current.display()
                    ));
                }
                if is_last {
                    if entry.kind == SnapshotEntryKind::File
                        && diff_local::is_cloud_placeholder(&meta)
                    {
                        return Err(format!(
                            "cannot restore file '{}': destination '{}' is a dehydrated cloud placeholder and will not be opened",
                            entry.path,
                            current.display()
                        ));
                    }
                    match entry.kind {
                        SnapshotEntryKind::File if meta.is_dir() => {
                            return Err(format!(
                                "cannot restore file '{}': destination '{}' is a directory",
                                entry.path,
                                current.display()
                            ));
                        }
                        SnapshotEntryKind::Directory if !meta.is_dir() => {
                            return Err(format!(
                                "cannot restore directory '{}': destination '{}' is not a directory",
                                entry.path,
                                current.display()
                            ));
                        }
                        _ => {}
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) => {
                return Err(format!(
                    "cannot inspect restore path '{}': {error}",
                    current.display()
                ));
            }
        }
    }
    Ok(())
}

fn verify_compact_manifest_vault_bijection(
    checkpoint_id: &str,
    manifest: &AnchorManifest,
    point: &diff_local::history_store::RestorePoint,
) -> Result<(), String> {
    if manifest.entries.len() != point.entries.len() {
        return Err(format!(
            "integrity_failed: manifest and vault restore point mismatch for checkpoint `{checkpoint_id}`: manifest has {} entries, vault has {}",
            manifest.entries.len(),
            point.entries.len()
        ));
    }
    let mut manifest_map: BTreeMap<&str, &AnchorManifestEntry> = BTreeMap::new();
    for entry in &manifest.entries {
        validate_compact_rel_path(&entry.path)?;
        if manifest_map.insert(entry.path.as_str(), entry).is_some() {
            return Err(format!(
                "integrity_failed: manifest and vault restore point mismatch for checkpoint `{checkpoint_id}`: duplicate manifest entry `{}`",
                entry.path
            ));
        }
    }
    let mut vault_map: BTreeMap<&str, &SnapshotFileEntry> = BTreeMap::new();
    for entry in &point.entries {
        if vault_map.insert(entry.rel_path.as_str(), entry).is_some() {
            return Err(format!(
                "integrity_failed: manifest and vault restore point mismatch for checkpoint `{checkpoint_id}`: duplicate vault entry `{}`",
                entry.rel_path
            ));
        }
    }
    if manifest_map.len() != vault_map.len() {
        return Err(format!(
            "integrity_failed: manifest and vault restore point mismatch for checkpoint `{checkpoint_id}`: manifest map has {} entries, vault map has {}",
            manifest_map.len(),
            vault_map.len()
        ));
    }
    for (path, manifest_entry) in &manifest_map {
        let Some(vault_entry) = vault_map.get(*path) else {
            return Err(format!(
                "integrity_failed: manifest and vault restore point mismatch for checkpoint `{checkpoint_id}`: manifest entry `{path}` is missing from the vault restore point"
            ));
        };
        if manifest_entry.kind == SnapshotEntryKind::File {
            if vault_entry.kind != StoredEntryKind::RegularFile {
                return Err(format!(
                    "integrity_failed: manifest and vault restore point mismatch for checkpoint `{checkpoint_id}`: manifest entry `{path}` is a file but the vault entry is not a regular file"
                ));
            }
            if manifest_entry.size_bytes != vault_entry.byte_len {
                return Err(format!(
                    "integrity_failed: manifest and vault restore point mismatch for checkpoint `{checkpoint_id}`: manifest entry `{path}` size does not match the vault entry"
                ));
            }
            if manifest_entry.revision.is_none()
                || manifest_entry.revision != vault_entry.content_revision
            {
                return Err(format!(
                    "integrity_failed: manifest and vault restore point mismatch for checkpoint `{checkpoint_id}`: manifest entry `{path}` revision does not match the vault entry"
                ));
            }
        } else if manifest_entry.kind == SnapshotEntryKind::Directory {
            if vault_entry.kind != StoredEntryKind::EmptyDirectory {
                return Err(format!(
                    "integrity_failed: manifest and vault restore point mismatch for checkpoint `{checkpoint_id}`: manifest entry `{path}` is a directory but the vault entry is not an empty directory"
                ));
            }
        } else {
            return Err(format!(
                "integrity_failed: manifest and vault restore point mismatch for checkpoint `{checkpoint_id}`: manifest entry `{path}` has an unsupported kind"
            ));
        }
    }
    for path in vault_map.keys() {
        if !manifest_map.contains_key(*path) {
            return Err(format!(
                "integrity_failed: manifest and vault restore point mismatch for checkpoint `{checkpoint_id}`: vault entry `{path}` is missing from the manifest"
            ));
        }
    }
    Ok(())
}

fn clear_compact_readonly_for_replace(path: &Path, meta: &fs::Metadata) -> std::io::Result<()> {
    let mut permissions = meta.permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = permissions.mode();
        permissions.set_mode(mode | 0o200);
    }
    #[cfg(not(unix))]
    {
        #[allow(clippy::permissions_set_readonly_false)]
        {
            permissions.set_readonly(false);
        }
    }
    fs::set_permissions(path, permissions)
}

/// Ensure `dest_root` and every directory in `segments` exist as real
/// directories, refusing to traverse or create through symlink/reparse points.
fn ensure_compact_dir_chain(dest_root: &Path, segments: &[String]) -> Result<(), String> {
    match fs::symlink_metadata(dest_root) {
        Ok(meta) => {
            if is_link_or_reparse(&meta) {
                return Err(format!(
                    "refusing to restore inside symlink or reparse target directory '{}'",
                    dest_root.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "restore target '{}' is not a directory",
                    dest_root.display()
                ));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dest_root)
                .map_err(|e| format!("cannot create {}: {e}", dest_root.display()))?;
        }
        Err(error) => {
            return Err(format!(
                "cannot inspect restore target '{}': {error}",
                dest_root.display()
            ));
        }
    }
    let mut current = dest_root.to_path_buf();
    for segment in segments {
        current.push(segment);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if is_link_or_reparse(&meta) || !meta.is_dir() {
                    return Err(format!(
                        "refusing to restore through unsafe directory '{}'",
                        current.display()
                    ));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                match fs::create_dir(&current) {
                    Ok(()) => {}
                    Err(create_error)
                        if create_error.kind() == std::io::ErrorKind::AlreadyExists =>
                    {
                        let meta = fs::symlink_metadata(&current).map_err(|e| {
                            format!("cannot inspect directory '{}': {e}", current.display())
                        })?;
                        if is_link_or_reparse(&meta) || !meta.is_dir() {
                            return Err(format!(
                                "refusing to restore through unsafe directory '{}'",
                                current.display()
                            ));
                        }
                    }
                    Err(create_error) => {
                        return Err(format!(
                            "cannot create {}: {create_error}",
                            current.display()
                        ));
                    }
                }
            }
            Err(error) => {
                return Err(format!(
                    "cannot inspect directory '{}': {error}",
                    current.display()
                ));
            }
        }
    }
    Ok(())
}

/// Atomically publish a fully-written staging file at `dest_path` without
/// overwriting an existing destination.
///
/// Uses a hard link when supported so an existing destination is never
/// clobbered, falling back to `create_new` plus copy on filesystems without
/// hard-link support.
fn publish_compact_stage_no_overwrite(
    stage_path: &Path,
    dest_path: &Path,
    rel_path: &str,
) -> Result<(), String> {
    match fs::symlink_metadata(dest_path) {
        Ok(_) => {
            let _ = fs::remove_file(stage_path);
            return Err(format!(
                "destination `{rel_path}` already exists (refusing to overwrite without authorization)"
            ));
        }
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            let _ = fs::remove_file(stage_path);
            return Err(format!("cannot inspect destination `{rel_path}`: {error}"));
        }
        Err(_) => {}
    }

    match fs::hard_link(stage_path, dest_path) {
        Ok(()) => {
            let _ = fs::remove_file(stage_path);
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(stage_path);
            Err(format!(
                "destination `{rel_path}` already exists (refusing to overwrite without authorization)"
            ))
        }
        Err(_) => {
            let mut dest_file = match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(dest_path)
            {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    let _ = fs::remove_file(stage_path);
                    return Err(format!(
                        "destination `{rel_path}` already exists (refusing to overwrite without authorization)"
                    ));
                }
                Err(error) => {
                    let _ = fs::remove_file(stage_path);
                    return Err(format!("create destination `{rel_path}`: {error}"));
                }
            };
            let mut source = match fs::File::open(stage_path) {
                Ok(file) => file,
                Err(error) => {
                    drop(dest_file);
                    let _ = fs::remove_file(dest_path);
                    let _ = fs::remove_file(stage_path);
                    return Err(format!("open staging file: {error}"));
                }
            };
            if let Err(error) = std::io::copy(&mut source, &mut dest_file) {
                drop(source);
                drop(dest_file);
                let _ = fs::remove_file(dest_path);
                let _ = fs::remove_file(stage_path);
                return Err(format!("copy into `{rel_path}`: {error}"));
            }
            drop(source);
            if let Err(error) = dest_file.sync_all() {
                drop(dest_file);
                let _ = fs::remove_file(dest_path);
                let _ = fs::remove_file(stage_path);
                return Err(format!("sync `{rel_path}`: {error}"));
            }
            drop(dest_file);
            let _ = fs::remove_file(stage_path);
            Ok(())
        }
    }
}

/// Apply the recorded POSIX mode and readonly attribute to a restored file.
fn apply_compact_file_permissions(
    dest_path: &Path,
    entry: &AnchorManifestEntry,
    vault_readonly: bool,
) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Some(bits) = entry.posix_mode_bits {
            let mut permissions = fs::metadata(dest_path)
                .map_err(|error| format!("stat {}: {error}", dest_path.display()))?
                .permissions();
            permissions.set_mode(bits & 0o777);
            fs::set_permissions(dest_path, permissions)
                .map_err(|error| format!("set mode on {}: {error}", dest_path.display()))?;
        }
    }
    if entry.mode == EntryMode::ReadOnly || vault_readonly {
        let mut permissions = fs::metadata(dest_path)
            .map_err(|error| format!("stat {}: {error}", dest_path.display()))?
            .permissions();
        permissions.set_readonly(true);
        fs::set_permissions(dest_path, permissions)
            .map_err(|error| format!("set readonly on {}: {error}", dest_path.display()))?;
    }
    Ok(())
}

/// Re-verify a restored destination file against the manifest metadata.
fn verify_restored_compact_file(
    dest_path: &Path,
    entry: &AnchorManifestEntry,
) -> Result<(), String> {
    let meta = fs::symlink_metadata(dest_path)
        .map_err(|error| format!("stat {}: {error}", dest_path.display()))?;
    if is_link_or_reparse(&meta) || !meta.is_file() {
        return Err(format!(
            "restored path `{}` is not a regular file",
            entry.path
        ));
    }
    if meta.len() != entry.size_bytes {
        return Err(format!(
            "readback length mismatch at `{}`: expected {} bytes, got {}",
            entry.path,
            entry.size_bytes,
            meta.len()
        ));
    }
    let reader = fs::File::open(dest_path)
        .map_err(|error| format!("readback open {}: {error}", dest_path.display()))?;
    let actual_revision = ContentRevision::of_reader(reader)
        .map_err(|error| format!("readback {}: {error}", dest_path.display()))?;
    match &entry.revision {
        Some(expected) if &actual_revision != expected => {
            return Err(format!(
                "readback revision mismatch at `{}`: expected {}, got {}",
                entry.path, expected.0, actual_revision.0
            ));
        }
        _ => {}
    }
    Ok(())
}

/// Normalize and validate a caller-supplied restore scope.
fn normalize_restore_scope(scope: &RestoreScope) -> Result<RestoreScope, String> {
    match scope {
        RestoreScope::FullTree => Ok(RestoreScope::FullTree),
        RestoreScope::Subtree { prefix } => {
            if prefix.trim().is_empty() {
                return Err("restore subtree prefix must not be empty".to_string());
            }
            if prefix.chars().any(char::is_control) {
                return Err(
                    "restore subtree prefix must not contain control characters".to_string()
                );
            }
            if prefix.starts_with('/') || prefix.contains("//") {
                return Err("restore subtree prefix must be a normalized relative path".to_string());
            }
            let trimmed = prefix.trim_end_matches('/');
            if trimmed.is_empty() {
                return Err("restore subtree prefix must not be empty".to_string());
            }
            validate_compact_rel_path(trimmed)?;
            Ok(RestoreScope::Subtree {
                prefix: trimmed.to_string(),
            })
        }
        RestoreScope::SelectedPaths { paths } => {
            if paths.is_empty() {
                return Err("restore selected paths must not be empty".to_string());
            }
            for p in paths {
                if p.trim().is_empty() {
                    return Err("restore selected path must not be empty".to_string());
                }
                if p.chars().any(char::is_control) {
                    return Err(
                        "restore selected path must not contain control characters".to_string()
                    );
                }
                if p.starts_with('/') || p.ends_with('/') {
                    return Err(
                        "restore selected path must be a normalized relative path".to_string()
                    );
                }
                validate_compact_rel_path(p)?;
            }
            Ok(RestoreScope::SelectedPaths {
                paths: paths.clone(),
            })
        }
    }
}

/// Validate that `scope` matches at least one path in `all_paths`.
fn validate_scope_against_paths(scope: &RestoreScope, all_paths: &[&str]) -> Result<(), String> {
    match scope {
        RestoreScope::FullTree => Ok(()),
        RestoreScope::Subtree { .. } => {
            if !all_paths.iter().any(|p| scope.matches(p)) {
                return Err("restore subtree scope matches no checkpoint paths".to_string());
            }
            Ok(())
        }
        RestoreScope::SelectedPaths { paths } => {
            for p in paths {
                let prefix = format!("{p}/");
                if !all_paths
                    .iter()
                    .any(|e| *e == p.as_str() || e.starts_with(&prefix))
                {
                    return Err(format!(
                        "restore selected path matches no checkpoint path: {p}"
                    ));
                }
            }
            Ok(())
        }
    }
}

/// Unified timeline of manual anchors, active snapshots and quarantine
/// receipts, backed by compact vault manifests and legacy [`TreeSnapshot`]
/// blobs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnifiedTimeMachine {
    /// State directory; not serialized into the metadata file itself.
    #[serde(skip)]
    state_dir: PathBuf,
    /// Timeline entries in creation order.
    #[serde(default)]
    entries: Vec<UnifiedTimelineEntry>,
    /// Monotonic sequence used to mint unique entry identifiers.
    #[serde(default)]
    next_sequence: u64,
    /// Checkpoint identifiers explicitly revoked by the caller.
    #[serde(default)]
    revoked_checkpoint_ids: BTreeSet<String>,
}

impl UnifiedTimeMachine {
    /// Load persisted timeline metadata from `<state_dir>/time_machine.json`,
    /// or an empty timeline when the file is missing or unreadable.
    #[must_use]
    pub fn load_or_default(state_dir: &Path) -> Self {
        let path = state_dir.join(TIME_MACHINE_FILE_NAME);
        let mut timeline: Self = read_json_or_default(&path);
        timeline.state_dir = state_dir.to_path_buf();
        timeline.next_sequence = timeline
            .next_sequence
            .max(u64::try_from(timeline.entries.len()).unwrap_or(u64::MAX))
            .max(1);
        timeline
    }

    /// Persist timeline metadata atomically to `<state_dir>/time_machine.json`.
    ///
    /// # Errors
    ///
    /// Returns an error when `state_dir` is not configured or the write or
    /// rename fails.
    pub fn save_atomic(&self) -> Result<(), String> {
        if self.state_dir.as_os_str().is_empty() {
            return Err("time machine state_dir is not configured".to_string());
        }
        atomic_write_json(&self.state_dir.join(TIME_MACHINE_FILE_NAME), self)
    }

    /// All timeline entries in creation order.
    #[must_use]
    pub fn entries(&self) -> &[UnifiedTimelineEntry] {
        &self.entries
    }

    /// Relative slash-normalized file paths captured by `checkpoint_id`.
    ///
    /// # Errors
    ///
    /// Returns an error when the anchor identifier is invalid or the anchor
    /// payload cannot be loaded.
    pub fn checkpoint_files(&self, checkpoint_id: &str) -> Result<Vec<String>, String> {
        let anchor = self.load_anchor(checkpoint_id)?;
        let mut paths: Vec<String> = match anchor {
            LoadedAnchor::Compact(manifest) => manifest
                .entries
                .into_iter()
                .filter(|entry| entry.kind == SnapshotEntryKind::File)
                .map(|entry| entry.path)
                .collect(),
            LoadedAnchor::Legacy(snapshot) => snapshot
                .entries
                .into_iter()
                .filter(|entry| entry.kind == SnapshotEntryKind::File)
                .map(|entry| entry.path)
                .collect(),
        };
        paths.sort();
        paths.dedup();
        Ok(paths)
    }

    /// Revoke `checkpoint_id` from protection summaries and the backing vault.
    ///
    /// Returns `Ok(true)` when the checkpoint transitioned from active to
    /// revoked and `Ok(false)` when it was already revoked.
    ///
    /// # Errors
    ///
    /// Returns an error when the identifier is invalid, the anchor or vault
    /// point cannot be loaded, or persistence fails.
    pub fn revoke_checkpoint(&mut self, checkpoint_id: &str) -> Result<bool, String> {
        validate_anchor_id(checkpoint_id)?;
        let loaded = self.load_anchor(checkpoint_id)?;
        let mut was_already_revoked = self.is_checkpoint_revoked(checkpoint_id, &loaded);
        if let LoadedAnchor::Compact(mut manifest) = loaded {
            let vault = HistoryVault::open(self.vault_path(), CHUNK_SIZE_DEFAULT)?;
            let point = vault.load_restore_point(&manifest.vault_snapshot_id)?;
            was_already_revoked |= point.revoked;
            vault.revoke_snapshot(&manifest.vault_snapshot_id)?;
            manifest.revoked = true;
            atomic_write_json(&self.snapshot_path(checkpoint_id)?, &manifest)?;
        }
        self.revoked_checkpoint_ids
            .insert(checkpoint_id.to_string());
        self.save_atomic()?;
        Ok(!was_already_revoked)
    }

    /// Whether `checkpoint_id` is revoked according to local state or anchor.
    fn is_checkpoint_revoked(&self, checkpoint_id: &str, loaded: &LoadedAnchor) -> bool {
        if self.revoked_checkpoint_ids.contains(checkpoint_id) {
            return true;
        }
        matches!(loaded, LoadedAnchor::Compact(manifest) if manifest.revoked)
    }

    /// Filesystem path of one snapshot blob under `anchors/<id>.json`.
    fn snapshot_path(&self, checkpoint_id: &str) -> Result<PathBuf, String> {
        validate_anchor_id(checkpoint_id)?;
        Ok(self
            .state_dir
            .join(ANCHORS_DIR_NAME)
            .join(format!("{checkpoint_id}.json")))
    }

    /// Filesystem path of the history vault under `state_dir`.
    fn vault_path(&self) -> PathBuf {
        self.state_dir.join(HISTORY_VAULT_DIR_NAME)
    }

    /// Load one persisted anchor payload, accepting both compact manifests and
    /// legacy [`TreeSnapshot`] blobs.
    fn load_anchor(&self, checkpoint_id: &str) -> Result<LoadedAnchor, String> {
        let path = self.snapshot_path(checkpoint_id)?;
        let raw = fs::read_to_string(&path)
            .map_err(|error| format!("read {}: {error}", path.display()))?;
        let value: serde_json::Value = serde_json::from_str(&raw)
            .map_err(|error| format!("decode {}: {error}", path.display()))?;
        let is_compact = value.get("schema").and_then(serde_json::Value::as_str)
            == Some(ANCHOR_MANIFEST_SCHEMA)
            || value.get("vault_snapshot_id").is_some();
        if is_compact {
            let manifest: AnchorManifest = serde_json::from_value(value)
                .map_err(|error| format!("decode {}: {error}", path.display()))?;
            Ok(LoadedAnchor::Compact(manifest))
        } else {
            let snapshot: TreeSnapshot = serde_json::from_value(value)
                .map_err(|error| format!("decode {}: {error}", path.display()))?;
            Ok(LoadedAnchor::Legacy(snapshot))
        }
    }

    /// Mint the next unique identifier for a kind prefix.
    fn mint_id(&mut self, prefix: &str, now_unix_ms: u64) -> String {
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);
        format!("{prefix}-{now_unix_ms}-{sequence}")
    }

    /// Capture every readable regular file under `root` as a manual anchor.
    ///
    /// Files are streamed into the content-addressed [`HistoryVault`] under
    /// `<state_dir>/history_vault` (bounded memory, never `fs::read`), and a
    /// compact [`AnchorManifest`] recording only metadata is written atomically
    /// to `<state_dir>/anchors/<id>.json`. A [`TimelineKind::ManualAnchor`]
    /// entry covering canonical keys `<project_id>::<rel_path>` is appended and
    /// persisted. The walk prunes `.git`, `node_modules` and `target`
    /// directories, symlinks and cloud placeholder files; unreadable entries
    /// yield an error; `root` must be a directory.
    ///
    /// # Errors
    ///
    /// Returns an error when `root` is not a directory, the walk fails, a file
    /// cannot be streamed into the vault, or manifest/metadata persistence
    /// fails.
    pub fn create_manual_anchor(
        &mut self,
        project_id: &str,
        project_name: &str,
        label: &str,
        root: &Path,
        now_unix_ms: u64,
    ) -> Result<UnifiedTimelineEntry, String> {
        if !root.is_dir() {
            return Err(format!("anchor root {} is not a directory", root.display()));
        }
        let mut walker = ignore::WalkBuilder::new(root);
        walker
            .follow_links(false)
            .standard_filters(false)
            .hidden(false)
            .parents(false)
            .git_ignore(false)
            .git_global(false)
            .git_exclude(false)
            .ignore(false)
            .threads(1)
            .filter_entry(|entry| {
                if entry.depth() == 0 {
                    return true;
                }
                let Some(file_type) = entry.file_type() else {
                    return false;
                };
                if file_type.is_symlink() {
                    return false;
                }
                if file_type.is_dir() {
                    if let Some(name) = entry.path().file_name().and_then(|n| n.to_str()) {
                        if matches!(name, ".git" | "node_modules" | "target") {
                            return false;
                        }
                    }
                }
                match fs::symlink_metadata(entry.path()) {
                    Ok(meta) => !is_link_or_placeholder(&meta),
                    Err(_) => false,
                }
            });
        let mut discovered: Vec<(String, PathBuf, fs::Metadata)> = Vec::new();
        for item in walker.build() {
            let item = item.map_err(|error| format!("walk {}: {error}", root.display()))?;
            if item.depth() == 0 {
                continue;
            }
            let path = item.path().to_path_buf();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if is_link_or_placeholder(&meta) || !meta.is_file() {
                continue;
            }
            let Ok(relative) = path.strip_prefix(root) else {
                continue;
            };
            let rel_path = canonical_rel_string(relative);
            if rel_path.is_empty() {
                continue;
            }
            discovered.push((rel_path, path, meta));
        }
        discovered.sort_by(|left, right| left.0.cmp(&right.0));

        let vault = HistoryVault::open(self.vault_path(), CHUNK_SIZE_DEFAULT)?;
        let id = self.mint_id("anchor", now_unix_ms);
        let generation = self.next_sequence;
        let captured_unix_seconds = i64::try_from(now_unix_ms / 1_000).unwrap_or(i64::MAX);
        let epoch_secs = u64::try_from(captured_unix_seconds.max(0)).unwrap_or(0);

        let mut vault_entries: Vec<SnapshotFileEntry> = Vec::with_capacity(discovered.len());
        let mut manifest_entries: Vec<AnchorManifestEntry> = Vec::with_capacity(discovered.len());
        let mut covered_object_keys: Vec<String> = Vec::with_capacity(discovered.len());
        let mut total_bytes: u64 = 0;
        for (rel_path, path, meta) in discovered {
            let readonly = meta.permissions().readonly();
            let vault_entry = vault.ingest_regular_file_streaming(&rel_path, &path, readonly)?;
            let mode = if readonly {
                EntryMode::ReadOnly
            } else {
                EntryMode::ReadWrite
            };
            let posix_mode_bits = captured_posix_mode_bits(&meta);
            let modified_unix_seconds = meta
                .modified()
                .ok()
                .and_then(|modified| modified.duration_since(UNIX_EPOCH).ok())
                .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX));
            let size_bytes = vault_entry.byte_len;
            total_bytes = total_bytes.saturating_add(size_bytes);
            covered_object_keys.push(format!("{project_id}::{rel_path}"));
            manifest_entries.push(AnchorManifestEntry {
                path: rel_path.clone(),
                kind: SnapshotEntryKind::File,
                size_bytes,
                revision: vault_entry.content_revision.clone(),
                mode,
                posix_mode_bits,
                modified_unix_seconds,
                link_target: None,
            });
            vault_entries.push(vault_entry);
        }
        covered_object_keys.sort();
        covered_object_keys.dedup();
        let verified_object_count = manifest_entries.len();
        vault.save_entries_snapshot(&id, epoch_secs, vault_entries, true)?;
        let manifest = AnchorManifest {
            schema: ANCHOR_MANIFEST_SCHEMA.to_string(),
            generation,
            label: label.to_string(),
            captured_unix_seconds,
            complete: true,
            vault_snapshot_id: id.clone(),
            entries: manifest_entries,
            revoked: false,
            root_path: Some(canonical_root_path_string(root)),
        };
        let blob_path = self.snapshot_path(&id)?;
        atomic_write_json(&blob_path, &manifest)?;
        let timeline_entry = UnifiedTimelineEntry {
            id,
            project_id: project_id.to_string(),
            project_name: project_name.to_string(),
            kind: TimelineKind::ManualAnchor,
            label: label.to_string(),
            created_unix_ms: now_unix_ms,
            covered_object_keys,
            verified_object_count,
            total_bytes,
            quarantine_journal_path: None,
        };
        self.entries.push(timeline_entry.clone());
        self.save_atomic()?;
        Ok(timeline_entry)
    }

    /// Attach a real quarantine isolation receipt to the same timeline.
    ///
    /// `objects` are canonicalized to `<project_id>::<object>` when they do
    /// not already carry the canonical prefix. Receipts never count toward
    /// [`Self::protection_summary`] protection coverage. The metadata file is
    /// persisted after the entry is appended.
    #[allow(clippy::too_many_arguments)]
    pub fn register_quarantine_receipt(
        &mut self,
        project_id: &str,
        project_name: &str,
        label: &str,
        objects: Vec<String>,
        total_bytes: u64,
        journal_path: PathBuf,
        now_unix_ms: u64,
    ) -> UnifiedTimelineEntry {
        let covered_object_keys: Vec<String> = objects
            .into_iter()
            .map(|object| {
                if object.contains("::") {
                    object
                } else {
                    format!("{project_id}::{object}")
                }
            })
            .collect();
        let id = self.mint_id("quarantine", now_unix_ms);
        let verified_object_count = covered_object_keys.len();
        let entry = UnifiedTimelineEntry {
            id,
            project_id: project_id.to_string(),
            project_name: project_name.to_string(),
            kind: TimelineKind::QuarantineReceipt,
            label: label.to_string(),
            created_unix_ms: now_unix_ms,
            verified_object_count,
            covered_object_keys,
            total_bytes,
            quarantine_journal_path: Some(journal_path),
        };
        self.entries.push(entry.clone());
        let _ = self.save_atomic();
        entry
    }

    /// Compute the deduplicated protection denominator.
    ///
    /// `current_eligible_objects` is deduplicated into a `BTreeSet`. A
    /// canonical object key is protected when ANY complete non-quarantine
    /// anchor/snapshot on the timeline covers it; coverage is never summed per
    /// snapshot, so ten snapshots of three files still report `3/3` (and
    /// `3/4` with one unanchored file in `gap_object_keys`).
    #[must_use]
    pub fn protection_summary(
        &self,
        current_eligible_objects: &[String],
    ) -> ProtectionDenominatorSummary {
        let eligible: BTreeSet<String> = current_eligible_objects.iter().cloned().collect();
        let mut covered_by_complete_anchors: BTreeSet<String> = BTreeSet::new();
        for entry in &self.entries {
            if entry.kind == TimelineKind::QuarantineReceipt {
                continue;
            }
            if self.revoked_checkpoint_ids.contains(&entry.id) {
                continue;
            }
            let complete = match self.load_anchor(&entry.id) {
                Ok(LoadedAnchor::Compact(manifest)) => !manifest.revoked && manifest.complete,
                Ok(LoadedAnchor::Legacy(snapshot)) => snapshot.complete,
                Err(_) => false,
            };
            if complete {
                covered_by_complete_anchors.extend(entry.covered_object_keys.iter().cloned());
            }
        }
        let mut gap_object_keys: Vec<String> = Vec::new();
        let mut protected_unique_objects = 0usize;
        for key in &eligible {
            if covered_by_complete_anchors.contains(key) {
                protected_unique_objects += 1;
            } else {
                gap_object_keys.push(key.clone());
            }
        }
        ProtectionDenominatorSummary {
            protected_unique_objects,
            eligible_unique_objects: eligible.len(),
            gap_object_keys,
        }
    }

    /// Preview restoring `checkpoint_id` into `dest_root` without writing.
    ///
    /// Compact manifests verify every selected file against the vault and
    /// compute planned writes from observed destination revisions; legacy
    /// [`TreeSnapshot`] blobs build a real [`TargetState`] and run
    /// [`crate::tree_restore_engine::preview_restore`] in full-tree scope.
    /// Existing destination files sharing a relative path are reported as
    /// `conflict_paths`, including newer-edit overwrite blocks. Disk
    /// sufficiency is computed only when `available_disk_bytes` is supplied.
    ///
    /// # Errors
    ///
    /// Returns an error when the checkpoint id is invalid or missing, its
    /// anchor payload cannot be decoded, or the snapshot is incomplete.
    pub fn preview_checkpoint_restore(
        &self,
        checkpoint_id: &str,
        dest_root: &Path,
        available_disk_bytes: Option<u64>,
    ) -> Result<CheckpointRestorePreview, String> {
        self.preview_checkpoint_restore_with_scope(
            checkpoint_id,
            dest_root,
            &RestoreScope::FullTree,
            None,
            available_disk_bytes,
        )
    }

    /// Scoped restore preview for `checkpoint_id` into `dest_root`.
    ///
    /// `scope` restricts the previewed entries and `authorization` supplies
    /// explicit per-path overwrite approvals. Compact manifests verify every
    /// selected file against the vault by streaming chunks into
    /// [`std::io::sink`] with bounded memory; legacy snapshots delegate to
    /// [`crate::tree_restore_engine::preview_restore`]. Integrity tamper and
    /// blocking conditions are surfaced as errors or `blocking_reasons`.
    ///
    /// # Errors
    ///
    /// Returns an error when the checkpoint id is invalid, missing, or revoked,
    /// when the scope cannot be normalized or matched, when the destination
    /// contains unsafe links, or when integrity verification fails.
    pub fn preview_checkpoint_restore_with_scope(
        &self,
        checkpoint_id: &str,
        dest_root: &Path,
        scope: &RestoreScope,
        authorization: Option<&RestoreAuthorization>,
        available_disk_bytes: Option<u64>,
    ) -> Result<CheckpointRestorePreview, String> {
        let loaded = self.load_anchor(checkpoint_id)?;
        if self.is_checkpoint_revoked(checkpoint_id, &loaded) {
            return Err(format!(
                "checkpoint `{checkpoint_id}` has been revoked and cannot restore"
            ));
        }
        let normalized_scope = normalize_restore_scope(scope)?;
        let auth = authorization.cloned().unwrap_or_default();
        match loaded {
            LoadedAnchor::Compact(manifest) => self.preview_compact_manifest_with_scope(
                checkpoint_id,
                &manifest,
                dest_root,
                &normalized_scope,
                &auth,
                available_disk_bytes,
            ),
            LoadedAnchor::Legacy(snapshot) => {
                if !snapshot.complete {
                    return Err(format!(
                        "checkpoint `{checkpoint_id}` snapshot is incomplete and cannot restore"
                    ));
                }
                let all_paths: Vec<&str> = snapshot
                    .entries
                    .iter()
                    .map(|entry| entry.path.as_str())
                    .collect();
                validate_scope_against_paths(&normalized_scope, &all_paths)?;
                let selected_entries: Vec<_> = snapshot
                    .entries
                    .iter()
                    .filter(|entry| normalized_scope.matches(&entry.path))
                    .collect();
                for entry in &selected_entries {
                    validate_compact_rel_path(&entry.path)?;
                    ensure_no_symlink_or_reparse_ancestors(dest_root, &entry.path)?;
                }
                if dest_root.exists() {
                    let meta = fs::symlink_metadata(dest_root).map_err(|error| {
                        format!(
                            "failed to inspect destination root `{}`: {error}",
                            dest_root.display()
                        )
                    })?;
                    if is_link_or_reparse(&meta) || !meta.is_dir() {
                        return Err(format!(
                            "destination root `{}` must be a regular directory",
                            dest_root.display()
                        ));
                    }
                }
                let target = if dest_root.exists() {
                    destination_state(dest_root)
                } else {
                    TargetState {
                        root: dest_root.to_path_buf(),
                        entries: Vec::new(),
                    }
                };
                let report = match preview_restore(&snapshot, &target, &normalized_scope, &auth) {
                    Ok(report) => report,
                    Err(PreviewError::IncompleteSnapshot) => {
                        return Err(format!(
                            "checkpoint `{checkpoint_id}` snapshot is incomplete and cannot restore"
                        ));
                    }
                    Err(PreviewError::EmptyScope) => {
                        if !matches!(normalized_scope, RestoreScope::FullTree) {
                            return Err(format!(
                                "checkpoint `{checkpoint_id}` restore scope selects no entries"
                            ));
                        }
                        return Ok(CheckpointRestorePreview {
                            checkpoint_id: checkpoint_id.to_string(),
                            file_count: 0,
                            required_bytes: 0,
                            available_disk_bytes,
                            disk_space_sufficient: available_disk_bytes.map(|_| true),
                            conflict_paths: Vec::new(),
                            can_restore_to_new_dir: false,
                            format: "legacy".to_string(),
                            scope: Some(normalized_scope),
                            blocked: false,
                            blocking_reasons: Vec::new(),
                            already_present: Vec::new(),
                            planned_paths: Vec::new(),
                        });
                    }
                };
                if report.blocking_reasons.iter().any(|reason| {
                    reason.contains("manifest digest mismatch")
                        || reason.contains("manifest content mismatch")
                }) {
                    return Err(format!(
                        "checkpoint `{checkpoint_id}` integrity check failed: {}",
                        report.blocking_reasons.join("; ")
                    ));
                }
                let selected_file_paths: BTreeSet<String> = selected_entries
                    .iter()
                    .filter(|entry| entry.kind == SnapshotEntryKind::File)
                    .map(|entry| entry.path.clone())
                    .collect();
                let mut blocking_reasons = report.blocking_reasons;
                let mut conflict_paths: BTreeSet<String> = report
                    .overwrite_blocks
                    .iter()
                    .map(|block| block.path.clone())
                    .collect();
                for entry in &selected_entries {
                    if entry.kind != SnapshotEntryKind::File {
                        continue;
                    }
                    let dest_path = dest_root.join(&entry.path);
                    if let Ok(meta) = fs::symlink_metadata(&dest_path) {
                        if diff_local::is_cloud_placeholder(&meta) {
                            conflict_paths.insert(entry.path.clone());
                            blocking_reasons.push(format!(
                                "destination `{}` is a dehydrated cloud placeholder and will not be opened",
                                entry.path
                            ));
                        } else if is_link_or_reparse(&meta) || meta.is_dir() {
                            conflict_paths.insert(entry.path.clone());
                            blocking_reasons.push(format!(
                                "destination `{}` is a directory, symlink, or reparse point",
                                entry.path
                            ));
                        }
                    }
                }
                let blocked = !blocking_reasons.is_empty() || !conflict_paths.is_empty();
                let planned_paths: Vec<String> = report
                    .planned_entries
                    .into_iter()
                    .map(|entry| entry.path)
                    .collect();
                let already_present = report.already_present;
                let required_bytes = report.required_bytes;
                let disk_space_sufficient =
                    available_disk_bytes.map(|available| available >= required_bytes);
                Ok(CheckpointRestorePreview {
                    checkpoint_id: checkpoint_id.to_string(),
                    file_count: selected_file_paths.len(),
                    required_bytes,
                    available_disk_bytes,
                    disk_space_sufficient,
                    conflict_paths: conflict_paths.into_iter().collect(),
                    can_restore_to_new_dir: snapshot.complete && !selected_entries.is_empty(),
                    format: "legacy".to_string(),
                    scope: Some(normalized_scope),
                    blocked,
                    blocking_reasons,
                    already_present,
                    planned_paths,
                })
            }
        }
    }

    /// Scoped metadata-only preview for a compact [`AnchorManifest`].
    ///
    /// Verifies every selected file against the vault by streaming chunks into
    /// [`std::io::sink`] with bounded memory, then compares observed
    /// destination revisions before planning writes or conflicts.
    ///
    /// # Errors
    ///
    /// Returns an error when the manifest is incomplete or revoked, when the
    /// vault restore point is incomplete or revoked, when the scope cannot be
    /// matched, when path validation fails, or when vault verification fails.
    fn preview_compact_manifest_with_scope(
        &self,
        checkpoint_id: &str,
        manifest: &AnchorManifest,
        dest_root: &Path,
        scope: &RestoreScope,
        authorization: &RestoreAuthorization,
        available_disk_bytes: Option<u64>,
    ) -> Result<CheckpointRestorePreview, String> {
        if !manifest.complete || manifest.revoked {
            return Err(format!(
                "checkpoint `{checkpoint_id}` snapshot is incomplete or revoked and cannot restore"
            ));
        }
        let vault = HistoryVault::open(self.vault_path(), CHUNK_SIZE_DEFAULT)?;
        let point = vault.load_restore_point(&manifest.vault_snapshot_id)?;
        if !point.complete || point.revoked {
            return Err(format!(
                "checkpoint `{checkpoint_id}` vault restore point is incomplete or revoked"
            ));
        }
        verify_compact_manifest_vault_bijection(checkpoint_id, manifest, &point)?;
        let all_paths: Vec<&str> = manifest
            .entries
            .iter()
            .map(|entry| entry.path.as_str())
            .collect();
        validate_scope_against_paths(scope, &all_paths)?;
        let selected_entries: Vec<&AnchorManifestEntry> = manifest
            .entries
            .iter()
            .filter(|entry| scope.matches(&entry.path))
            .collect();
        if dest_root.exists() {
            let meta = fs::symlink_metadata(dest_root).map_err(|error| {
                format!(
                    "failed to inspect destination root `{}`: {error}",
                    dest_root.display()
                )
            })?;
            if is_link_or_reparse(&meta) || !meta.is_dir() {
                return Err(format!(
                    "destination root `{}` must be a regular directory",
                    dest_root.display()
                ));
            }
        }
        let vault_by_path: BTreeMap<&str, &SnapshotFileEntry> = point
            .entries
            .iter()
            .map(|entry| (entry.rel_path.as_str(), entry))
            .collect();
        let mut conflict_paths: BTreeSet<String> = BTreeSet::new();
        let mut blocking_reasons: Vec<String> = Vec::new();
        let mut already_present: Vec<String> = Vec::new();
        let mut planned_paths: Vec<String> = Vec::new();
        let mut required_bytes: u64 = 0;
        let mut file_count: usize = 0;
        for entry in &selected_entries {
            let segments = validate_compact_rel_path(&entry.path)?;
            ensure_no_symlink_or_reparse_ancestors(dest_root, &entry.path)?;
            if entry.kind == SnapshotEntryKind::Symlink {
                return Err(format!(
                    "compact manifest symlink entry `{}` is not restorable",
                    entry.path
                ));
            }
            if entry.kind != SnapshotEntryKind::File {
                continue;
            }
            file_count += 1;
            let vault_entry = vault_by_path.get(entry.path.as_str()).ok_or_else(|| {
                format!(
                    "compact manifest entry `{}` is missing from the vault restore point",
                    entry.path
                )
            })?;
            if vault_entry.kind != StoredEntryKind::RegularFile {
                return Err(format!(
                    "compact manifest entry `{}` is not a regular file in the vault",
                    entry.path
                ));
            }
            if vault_entry.byte_len != entry.size_bytes
                || entry.revision != vault_entry.content_revision
            {
                return Err(format!(
                    "compact manifest entry `{}` does not match vault metadata",
                    entry.path
                ));
            }
            let _verified =
                vault.stream_entry_chunks_to_writer(vault_entry, &mut std::io::sink())?;
            let dest_path = join_compact_segments(dest_root, &segments);
            match fs::symlink_metadata(&dest_path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    required_bytes = required_bytes.saturating_add(entry.size_bytes);
                    planned_paths.push(entry.path.clone());
                }
                Ok(meta) => {
                    if diff_local::is_cloud_placeholder(&meta) {
                        conflict_paths.insert(entry.path.clone());
                        blocking_reasons.push(format!(
                            "destination `{}` is a dehydrated cloud placeholder and will not be opened",
                            entry.path
                        ));
                    } else if is_link_or_reparse(&meta) || meta.is_dir() {
                        conflict_paths.insert(entry.path.clone());
                        blocking_reasons.push(format!(
                            "destination `{}` is a directory, symlink, or reparse point",
                            entry.path
                        ));
                    } else {
                        let file = fs::File::open(&dest_path).map_err(|error| {
                            format!(
                                "failed to open destination `{}`: {error}",
                                dest_path.display()
                            )
                        })?;
                        let observed_rev = ContentRevision::of_reader(file).map_err(|error| {
                            format!(
                                "failed to hash destination `{}`: {error}",
                                dest_path.display()
                            )
                        })?;
                        if entry.revision.as_ref() == Some(&observed_rev)
                            && meta.len() == entry.size_bytes
                        {
                            already_present.push(entry.path.clone());
                        } else if authorization
                            .is_overwrite_authorized(&entry.path, Some(&observed_rev))
                        {
                            required_bytes = required_bytes.saturating_add(entry.size_bytes);
                            planned_paths.push(entry.path.clone());
                        } else {
                            conflict_paths.insert(entry.path.clone());
                            blocking_reasons.push(format!(
                                "overwrite requires explicit per-path target revision authorization: {}",
                                entry.path
                            ));
                        }
                    }
                }
                Err(error) => {
                    return Err(format!(
                        "failed to inspect destination `{}`: {error}",
                        dest_path.display()
                    ));
                }
            }
        }
        let disk_space_sufficient =
            available_disk_bytes.map(|available| available >= required_bytes);
        Ok(CheckpointRestorePreview {
            checkpoint_id: checkpoint_id.to_string(),
            file_count,
            required_bytes,
            available_disk_bytes,
            disk_space_sufficient,
            conflict_paths: conflict_paths.into_iter().collect(),
            can_restore_to_new_dir: manifest.complete
                && !manifest.revoked
                && !selected_entries.is_empty(),
            format: "compact".to_string(),
            scope: Some(scope.clone()),
            blocked: !blocking_reasons.is_empty(),
            blocking_reasons,
            already_present,
            planned_paths,
        })
    }

    /// Execute a restore of `checkpoint_id` into `dest_root`.
    ///
    /// Delegates to [`Self::restore_checkpoint_with_scope`] with
    /// [`RestoreScope::FullTree`] and no overwrite authorization. Compact
    /// manifests stream each verified vault file chunk-by-chunk into a
    /// uniquely named staging file, publish it atomically without overwriting
    /// existing destinations, and re-read the destination with
    /// [`ContentRevision::of_reader`] to verify exact digest and byte length.
    /// Legacy [`TreeSnapshot`] blobs delegate to
    /// [`crate::tree_restore_engine::execute_staged_restore`] plus a bytewise
    /// readback.
    ///
    /// # Errors
    ///
    /// Returns an error when the checkpoint snapshot is missing/corrupt or
    /// incomplete, the checkpoint is revoked, the vault snapshot is not
    /// restorable, a path/symlink safety check fails, a chunk fails
    /// verification, a write fails, completion is not verified, or final
    /// readback differs.
    pub fn restore_checkpoint_to_dir(
        &self,
        checkpoint_id: &str,
        dest_root: &Path,
    ) -> Result<RestoreOutcome, String> {
        self.restore_checkpoint_with_scope(checkpoint_id, dest_root, &RestoreScope::FullTree, None)
    }

    /// Execute a restore of one selected relative path from `checkpoint_id`
    /// into `dest_root`.
    ///
    /// # Errors
    ///
    /// Returns an error under the same conditions as
    /// [`Self::restore_checkpoint_with_scope`].
    pub fn restore_checkpoint_file(
        &self,
        checkpoint_id: &str,
        rel_path: &str,
        dest_root: &Path,
        authorization: Option<&RestoreAuthorization>,
    ) -> Result<RestoreOutcome, String> {
        if rel_path.trim().is_empty()
            || rel_path.chars().any(char::is_control)
            || rel_path.starts_with('/')
            || rel_path.ends_with('/')
            || validate_compact_rel_path(rel_path).is_err()
        {
            return Err(format!(
                "invalid_scope: invalid single-file path `{rel_path}`"
            ));
        }
        validate_anchor_id(checkpoint_id)?;
        let loaded = self.load_anchor(checkpoint_id)?;
        if self.is_checkpoint_revoked(checkpoint_id, &loaded) {
            return Err(format!(
                "checkpoint `{checkpoint_id}` has been revoked and cannot restore"
            ));
        }
        let files = self.checkpoint_files(checkpoint_id)?;
        if !files.iter().any(|f| f.as_str() == rel_path) {
            return Err(
                "invalid_scope: restore_checkpoint_file requires an exact file path, not a directory prefix"
                    .to_string(),
            );
        }
        self.restore_checkpoint_with_scope(
            checkpoint_id,
            dest_root,
            &RestoreScope::SelectedPaths {
                paths: vec![rel_path.to_string()],
            },
            authorization,
        )
    }

    /// Execute a scoped restore of `checkpoint_id` into `dest_root`.
    ///
    /// # Errors
    ///
    /// Returns an error when the checkpoint id is invalid, the checkpoint is
    /// missing, revoked or incomplete, the scope matches no entries, a
    /// path/symlink safety check fails, a vault chunk fails verification, a
    /// write fails, completion is not verified, or final readback differs.
    pub fn restore_checkpoint_with_scope(
        &self,
        checkpoint_id: &str,
        dest_root: &Path,
        scope: &RestoreScope,
        authorization: Option<&RestoreAuthorization>,
    ) -> Result<RestoreOutcome, String> {
        validate_anchor_id(checkpoint_id)?;
        let loaded = self.load_anchor(checkpoint_id)?;
        if self.is_checkpoint_revoked(checkpoint_id, &loaded) {
            return Err(format!(
                "checkpoint `{checkpoint_id}` has been revoked and cannot restore"
            ));
        }
        let normalized_scope = normalize_restore_scope(scope)?;
        let auth = authorization.cloned().unwrap_or_default();
        match loaded {
            LoadedAnchor::Compact(manifest) => self.restore_compact_anchor_with_scope(
                checkpoint_id,
                &manifest,
                dest_root,
                &normalized_scope,
                &auth,
            ),
            LoadedAnchor::Legacy(snapshot) => {
                if !snapshot.complete {
                    return Err(format!(
                        "checkpoint `{checkpoint_id}` snapshot is incomplete and cannot restore"
                    ));
                }
                let all_paths: Vec<&str> = snapshot
                    .entries
                    .iter()
                    .map(|entry| entry.path.as_str())
                    .collect();
                validate_scope_against_paths(&normalized_scope, &all_paths)?;
                let dest_invalid = fs::symlink_metadata(dest_root)
                    .map(|meta| is_link_or_reparse(&meta) || !meta.is_dir())
                    .unwrap_or(false);
                if dest_invalid {
                    return Err(format!(
                        "restore destination `{}` is not a regular directory",
                        dest_root.display()
                    ));
                }
                for entry in &snapshot.entries {
                    if !normalized_scope.matches(&entry.path) {
                        continue;
                    }
                    validate_compact_rel_path(&entry.path)?;
                    ensure_no_symlink_or_reparse_ancestors(dest_root, &entry.path)?;
                }
                let checkpoint_dir = self
                    .state_dir
                    .join(RESTORE_CHECKPOINTS_DIR_NAME)
                    .join(checkpoint_id);
                let outcome = execute_staged_restore(
                    &snapshot,
                    dest_root,
                    &checkpoint_dir,
                    &normalized_scope,
                    &auth,
                    &FaultInjection::default(),
                )
                .map_err(|error| format!("restore checkpoint `{checkpoint_id}` failed: {error}"))?;
                if !outcome.verified_complete {
                    return Err(format!(
                        "restore checkpoint `{checkpoint_id}` did not verify complete"
                    ));
                }
                for entry in &snapshot.entries {
                    if entry.kind != SnapshotEntryKind::File
                        || !normalized_scope.matches(&entry.path)
                    {
                        continue;
                    }
                    let Some(expected) = entry.content.as_deref() else {
                        continue;
                    };
                    let path = dest_root.join(&entry.path);
                    let actual = fs::read(&path).map_err(|error| {
                        format!("bytewise readback {}: {error}", path.display())
                    })?;
                    if actual != expected {
                        return Err(format!(
                            "bytewise readback mismatch at `{}` after restore",
                            entry.path
                        ));
                    }
                }
                let _ = fs::remove_file(
                    checkpoint_dir.join(crate::tree_restore_engine::CHECKPOINT_FILE_NAME),
                );
                Ok(outcome)
            }
        }
    }

    /// Streaming scoped restore for a compact [`AnchorManifest`].
    fn restore_compact_anchor_with_scope(
        &self,
        checkpoint_id: &str,
        manifest: &AnchorManifest,
        dest_root: &Path,
        scope: &RestoreScope,
        authorization: &RestoreAuthorization,
    ) -> Result<RestoreOutcome, String> {
        if !manifest.complete {
            return Err(format!(
                "checkpoint `{checkpoint_id}` snapshot is incomplete and cannot restore"
            ));
        }
        if manifest.revoked {
            return Err(format!(
                "checkpoint `{checkpoint_id}` has been revoked and cannot restore"
            ));
        }
        let all_paths: Vec<&str> = manifest
            .entries
            .iter()
            .map(|entry| entry.path.as_str())
            .collect();
        validate_scope_against_paths(scope, &all_paths)?;
        let selected_entries: Vec<&AnchorManifestEntry> = manifest
            .entries
            .iter()
            .filter(|entry| scope.matches(&entry.path))
            .collect();
        if selected_entries.is_empty() {
            return Err(format!(
                "restore checkpoint `{checkpoint_id}` failed: scope matches no snapshot entries"
            ));
        }
        let vault = HistoryVault::open(self.vault_path(), CHUNK_SIZE_DEFAULT)?;
        let point = vault.load_restore_point(&manifest.vault_snapshot_id)?;
        if !point.complete || point.revoked {
            return Err(format!(
                "restore checkpoint `{checkpoint_id}` snapshot is not restorable \
                 (incomplete or revoked)"
            ));
        }
        verify_compact_manifest_vault_bijection(checkpoint_id, manifest, &point)?;
        let dest_invalid = fs::symlink_metadata(dest_root)
            .map(|meta| is_link_or_reparse(&meta) || !meta.is_dir())
            .unwrap_or(false);
        if dest_invalid {
            return Err(format!(
                "restore destination `{}` is not a regular directory",
                dest_root.display()
            ));
        }
        let vault_by_path: BTreeMap<&str, &SnapshotFileEntry> = point
            .entries
            .iter()
            .map(|entry| (entry.rel_path.as_str(), entry))
            .collect();

        // Phase zero: 100% read-only. Never create a directory or write a byte
        // in `dest_root` until every selected entry passes preflight.
        enum CompactPlanAction {
            Create,
            SkipAlreadyPresent,
            AuthorizedReplace,
            EnsureDir,
        }
        struct CompactPlanItem<'a> {
            entry: &'a AnchorManifestEntry,
            segments: Vec<String>,
            vault_entry: Option<&'a SnapshotFileEntry>,
            action: CompactPlanAction,
        }
        let mut plan: Vec<CompactPlanItem<'_>> = Vec::with_capacity(selected_entries.len());
        for &entry in &selected_entries {
            let segments = validate_compact_rel_path(&entry.path)?;
            ensure_no_symlink_or_reparse_ancestors(dest_root, &entry.path)?;
            preflight_compact_destination(dest_root, entry, &segments)?;
            match entry.kind {
                SnapshotEntryKind::Symlink => {
                    return Err(format!(
                        "restore checkpoint entry `{}` is a symlink reference and cannot be restored",
                        entry.path
                    ));
                }
                SnapshotEntryKind::Directory => {
                    plan.push(CompactPlanItem {
                        entry,
                        segments,
                        vault_entry: None,
                        action: CompactPlanAction::EnsureDir,
                    });
                }
                SnapshotEntryKind::File => {
                    let Some(vault_entry) = vault_by_path.get(entry.path.as_str()).copied() else {
                        return Err(format!(
                            "restore checkpoint `{checkpoint_id}` entry `{}` is missing from vault snapshot `{}`",
                            entry.path, manifest.vault_snapshot_id
                        ));
                    };
                    if vault_entry.kind != StoredEntryKind::RegularFile {
                        return Err(format!(
                            "restore checkpoint `{checkpoint_id}` entry `{}` is not a regular file \
                             in the vault manifest",
                            entry.path
                        ));
                    }
                    if vault_entry.byte_len != entry.size_bytes
                        || vault_entry.content_revision != entry.revision
                    {
                        return Err(format!(
                            "restore checkpoint `{checkpoint_id}` entry `{}` metadata disagrees \
                             with vault snapshot `{}`",
                            entry.path, manifest.vault_snapshot_id
                        ));
                    }
                    vault
                        .stream_entry_chunks_to_writer(vault_entry, &mut std::io::sink())
                        .map_err(|error| {
                            format!(
                                "restore checkpoint `{checkpoint_id}` entry `{}` failed verification: {error}",
                                entry.path
                            )
                        })?;
                    let dest_path = join_compact_segments(dest_root, &segments);
                    let action = match fs::symlink_metadata(&dest_path) {
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            CompactPlanAction::Create
                        }
                        Ok(meta) => {
                            if is_link_or_reparse(&meta) || meta.is_dir() {
                                return Err(format!(
                                    "restore checkpoint `{checkpoint_id}` blocked: destination `{}` is not a regular file",
                                    entry.path
                                ));
                            }
                            if diff_local::is_cloud_placeholder(&meta) {
                                return Err(format!(
                                    "restore checkpoint `{checkpoint_id}` blocked: destination `{}` is a cloud placeholder; refusing to hydrate it during restore",
                                    entry.path
                                ));
                            }
                            let reader = fs::File::open(&dest_path).map_err(|error| {
                                format!("inspect destination `{}`: {error}", dest_path.display())
                            })?;
                            let observed_rev =
                                ContentRevision::of_reader(reader).map_err(|error| {
                                    format!(
                                        "inspect destination `{}`: {error}",
                                        dest_path.display()
                                    )
                                })?;
                            if entry.revision.as_ref() == Some(&observed_rev)
                                && meta.len() == entry.size_bytes
                            {
                                CompactPlanAction::SkipAlreadyPresent
                            } else if authorization
                                .is_overwrite_authorized(&entry.path, Some(&observed_rev))
                            {
                                CompactPlanAction::AuthorizedReplace
                            } else {
                                return Err(format!(
                                    "restore checkpoint `{checkpoint_id}` blocked: destination `{}` differs and lacks explicit target-revision overwrite authorization",
                                    entry.path
                                ));
                            }
                        }
                        Err(error) => {
                            return Err(format!(
                                "inspect destination `{}`: {error}",
                                dest_path.display()
                            ));
                        }
                    };
                    plan.push(CompactPlanItem {
                        entry,
                        segments,
                        vault_entry: Some(vault_entry),
                        action,
                    });
                }
            }
        }

        // Phase one: stream verified payloads into unique staging files and
        // publish them atomically.
        let checkpoint_dir = self
            .state_dir
            .join(RESTORE_CHECKPOINTS_DIR_NAME)
            .join(checkpoint_id);
        let mut verified_entries: Vec<String> = Vec::new();
        let mut skipped_already_present: Vec<String> = Vec::new();
        let planned_file_paths: Vec<String> = plan
            .iter()
            .filter(|item| {
                matches!(
                    &item.action,
                    CompactPlanAction::Create | CompactPlanAction::AuthorizedReplace
                )
            })
            .map(|item| item.entry.path.clone())
            .collect();
        let phase_one_result = (|| -> Result<(), String> {
            for CompactPlanItem {
                entry,
                segments,
                vault_entry,
                action,
            } in plan
            {
                match action {
                    CompactPlanAction::EnsureDir => {
                        ensure_compact_dir_chain(dest_root, &segments)?;
                    }
                    CompactPlanAction::SkipAlreadyPresent => {
                        skipped_already_present.push(entry.path.clone());
                    }
                    CompactPlanAction::Create => {
                        let Some(vault_entry) = vault_entry else {
                            return Err(format!(
                            "restore checkpoint `{checkpoint_id}` entry `{}` has no vault payload",
                            entry.path
                        ));
                        };
                        let parent_segments = &segments[..segments.len().saturating_sub(1)];
                        ensure_compact_dir_chain(dest_root, parent_segments)?;
                        let dest_path = join_compact_segments(dest_root, &segments);
                        let (stage_path, mut stage_file) = create_unique_stage_file(&dest_path)
                            .map_err(|error| {
                                format!("create staging file for `{}`: {error}", entry.path)
                            })?;
                        if let Err(error) =
                            vault.stream_entry_chunks_to_writer(vault_entry, &mut stage_file)
                        {
                            drop(stage_file);
                            let _ = fs::remove_file(&stage_path);
                            return Err(format!(
                                "restore checkpoint `{checkpoint_id}` entry `{}` failed: {error}",
                                entry.path
                            ));
                        }
                        if let Err(error) = stage_file.sync_all() {
                            drop(stage_file);
                            let _ = fs::remove_file(&stage_path);
                            return Err(format!(
                                "sync staging file {}: {error}",
                                stage_path.display()
                            ));
                        }
                        drop(stage_file);
                        publish_compact_stage_no_overwrite(&stage_path, &dest_path, &entry.path)?;
                        verify_restored_compact_file(&dest_path, entry)?;
                        apply_compact_file_permissions(&dest_path, entry, vault_entry.readonly)?;
                        verified_entries.push(entry.path.clone());
                    }
                    CompactPlanAction::AuthorizedReplace => {
                        let Some(vault_entry) = vault_entry else {
                            return Err(format!(
                            "restore checkpoint `{checkpoint_id}` entry `{}` has no vault payload",
                            entry.path
                        ));
                        };
                        let parent_segments = &segments[..segments.len().saturating_sub(1)];
                        ensure_compact_dir_chain(dest_root, parent_segments)?;
                        let dest_path = join_compact_segments(dest_root, &segments);
                        let (stage_path, mut stage_file) = create_unique_stage_file(&dest_path)
                            .map_err(|error| {
                                format!("create staging file for `{}`: {error}", entry.path)
                            })?;
                        if let Err(error) =
                            vault.stream_entry_chunks_to_writer(vault_entry, &mut stage_file)
                        {
                            drop(stage_file);
                            let _ = fs::remove_file(&stage_path);
                            return Err(format!(
                                "restore checkpoint `{checkpoint_id}` entry `{}` failed: {error}",
                                entry.path
                            ));
                        }
                        if let Err(error) = stage_file.sync_all() {
                            drop(stage_file);
                            let _ = fs::remove_file(&stage_path);
                            return Err(format!(
                                "sync staging file {}: {error}",
                                stage_path.display()
                            ));
                        }
                        drop(stage_file);

                        // Drift re-check immediately before replacing `dest_path`.
                        match fs::symlink_metadata(&dest_path) {
                            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                                publish_compact_stage_no_overwrite(
                                    &stage_path,
                                    &dest_path,
                                    &entry.path,
                                )?;
                            }
                            Ok(meta) => {
                                if is_link_or_reparse(&meta) || meta.is_dir() {
                                    let _ = fs::remove_file(&stage_path);
                                    return Err(format!(
                                    "restore checkpoint `{checkpoint_id}` blocked: destination `{}` is not a regular file",
                                    entry.path
                                ));
                                }
                                if diff_local::is_cloud_placeholder(&meta) {
                                    let _ = fs::remove_file(&stage_path);
                                    return Err(format!(
                                    "restore checkpoint `{checkpoint_id}` blocked: destination `{}` is a cloud placeholder; refusing to hydrate it during restore",
                                    entry.path
                                ));
                                }
                                let reader = fs::File::open(&dest_path).map_err(|error| {
                                    let _ = fs::remove_file(&stage_path);
                                    format!(
                                        "inspect destination `{}`: {error}",
                                        dest_path.display()
                                    )
                                })?;
                                let current_rev =
                                    ContentRevision::of_reader(reader).map_err(|error| {
                                        let _ = fs::remove_file(&stage_path);
                                        format!(
                                            "inspect destination `{}`: {error}",
                                            dest_path.display()
                                        )
                                    })?;
                                if !authorization
                                    .is_overwrite_authorized(&entry.path, Some(&current_rev))
                                {
                                    let _ = fs::remove_file(&stage_path);
                                    return Err(format!(
                                    "restore checkpoint `{checkpoint_id}` blocked: destination `{}` drifted from authorized revision",
                                    entry.path
                                ));
                                }
                                let original_permissions = meta.permissions();
                                let was_readonly = original_permissions.readonly();
                                let clear_result: std::io::Result<()> = if was_readonly {
                                    clear_compact_readonly_for_replace(&dest_path, &meta)
                                } else {
                                    Ok(())
                                };
                                if let Err(error) = clear_result {
                                    let _ = fs::remove_file(&stage_path);
                                    return Err(format!(
                                        "clear read-only attribute on `{}`: {error}",
                                        dest_path.display()
                                    ));
                                }
                                if let Err(error) = fs::rename(&stage_path, &dest_path) {
                                    let _ = fs::remove_file(&stage_path);
                                    if was_readonly && fs::symlink_metadata(&dest_path).is_ok() {
                                        let _ =
                                            fs::set_permissions(&dest_path, original_permissions);
                                    }
                                    return Err(format!(
                                        "rename {} -> {}: {error}",
                                        stage_path.display(),
                                        dest_path.display()
                                    ));
                                }
                            }
                            Err(error) => {
                                let _ = fs::remove_file(&stage_path);
                                return Err(format!(
                                    "inspect destination `{}`: {error}",
                                    dest_path.display()
                                ));
                            }
                        }
                        verify_restored_compact_file(&dest_path, entry)?;
                        apply_compact_file_permissions(&dest_path, entry, vault_entry.readonly)?;
                        verified_entries.push(entry.path.clone());
                    }
                }
            }
            Ok(())
        })();
        if let Err(err) = phase_one_result {
            let unresolved: Vec<String> = planned_file_paths
                .iter()
                .filter(|p| !verified_entries.contains(*p))
                .cloned()
                .collect();
            return Err(format!(
                "{err} (partial_changed=[{}] unresolved=[{}])",
                verified_entries.join(","),
                unresolved.join(",")
            ));
        }

        Ok(RestoreOutcome {
            schema_version: RESTORE_SCHEMA_VERSION.to_string(),
            snapshot_generation: manifest.generation,
            verified_complete: true,
            verified_entries,
            skipped_already_present,
            missing_originals: Vec::new(),
            degraded_links: Vec::new(),
            destination_root: dest_root.to_path_buf(),
            checkpoint_dir,
        })
    }
}

// ---------------------------------------------------------------------------
// Item 13: cross-module task registry and persisted alert hub
// ---------------------------------------------------------------------------

/// Kind of a cross-module workbench task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TaskKind {
    /// A space scan task.
    SpaceScan,
    /// A duplicate verification task.
    DuplicateVerify,
    /// A format comparison task.
    FormatCompare,
    /// An anchor capture task.
    AnchorCapture,
}

/// Lifecycle status of a task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TaskStatus {
    /// Queued and waiting to start.
    Queued,
    /// Currently running.
    Running,
    /// Paused with an optional resume cursor.
    Paused,
    /// Completed.
    Completed,
    /// Cancelled.
    Cancelled,
    /// Failed.
    Failed,
}

/// One persisted cross-module task entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskEntry {
    /// Stable task identifier.
    pub task_id: String,
    /// Task kind.
    pub kind: TaskKind,
    /// Human-readable title.
    pub title: String,
    /// Human-readable detail.
    pub detail: String,
    /// Current lifecycle status.
    pub status: TaskStatus,
    /// Completed work units.
    pub completed_units: u64,
    /// Total work units when the true denominator is known.
    pub total_units: Option<u64>,
    /// Opaque resume cursor captured when paused.
    pub resume_cursor: Option<String>,
    /// Last update time in Unix milliseconds.
    pub updated_unix_ms: u64,
}

impl TaskEntry {
    /// Exact progress percentage, or `None` when the denominator is unknown or
    /// zero.
    ///
    /// Progress is never fabricated from a pagination page index: if
    /// `total_units` is `None` or `0`, this returns `None`. Otherwise it
    /// returns `((completed_units.min(total) * 100) / total)` clamped to `u8`.
    #[must_use]
    pub fn progress_percent(&self) -> Option<u8> {
        let total = self.total_units?;
        if total == 0 {
            return None;
        }
        let clamped = self.completed_units.min(total) as u128;
        Some(((clamped * 100) / u128::from(total)) as u8)
    }
}

/// Persisted cross-module task registry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnifiedTaskRegistry {
    /// State directory; not serialized into the registry file itself.
    #[serde(skip)]
    state_dir: PathBuf,
    /// Tasks keyed by task id.
    #[serde(default)]
    tasks: BTreeMap<String, TaskEntry>,
}

impl UnifiedTaskRegistry {
    /// Load the persisted registry from `<state_dir>/task_registry.json`, or an
    /// empty registry when missing or unreadable.
    #[must_use]
    pub fn load_or_default(state_dir: &Path) -> Self {
        let path = state_dir.join(TASK_REGISTRY_FILE_NAME);
        let mut registry: Self = read_json_or_default(&path);
        registry.state_dir = state_dir.to_path_buf();
        registry
    }

    /// Persist the registry atomically.
    ///
    /// # Errors
    ///
    /// Returns an error when `state_dir` is not configured or writing fails.
    pub fn save_atomic(&self) -> Result<(), String> {
        if self.state_dir.as_os_str().is_empty() {
            return Err("task registry state_dir is not configured".to_string());
        }
        atomic_write_json(&self.state_dir.join(TASK_REGISTRY_FILE_NAME), self)
    }

    /// Start a task or update an existing task's fields and progress.
    ///
    /// The task moves to [`TaskStatus::Running`]. Any previously captured
    /// `resume_cursor` is preserved so an interrupted pause sequence is not
    /// lost by an ordinary progress update.
    pub fn start_or_update_task(
        &mut self,
        task_id: &str,
        kind: TaskKind,
        title: &str,
        detail: &str,
        completed_units: u64,
        total_units: Option<u64>,
    ) -> TaskEntry {
        let resume_cursor = self
            .tasks
            .get(task_id)
            .and_then(|entry| entry.resume_cursor.clone());
        let entry = TaskEntry {
            task_id: task_id.to_string(),
            kind,
            title: title.to_string(),
            detail: detail.to_string(),
            status: TaskStatus::Running,
            completed_units,
            total_units,
            resume_cursor,
            updated_unix_ms: now_unix_ms(),
        };
        self.tasks.insert(task_id.to_string(), entry.clone());
        let _ = self.save_atomic();
        entry
    }

    /// Pause `task_id` and store its resume cursor.
    ///
    /// Returns the updated entry, or `None` when the task is unknown.
    pub fn pause_task(&mut self, task_id: &str, cursor: impl Into<String>) -> Option<TaskEntry> {
        let cursor = cursor.into();
        let updated = {
            let entry = self.tasks.get_mut(task_id)?;
            entry.status = TaskStatus::Paused;
            entry.resume_cursor = Some(cursor);
            entry.updated_unix_ms = now_unix_ms();
            entry.clone()
        };
        let _ = self.save_atomic();
        Some(updated)
    }

    /// Resume the most recently updated paused task.
    ///
    /// The resumed task moves to [`TaskStatus::Running`] and keeps its
    /// `resume_cursor` so the caller can continue from the stored cursor. The
    /// updated state is persisted.
    pub fn resume_last_paused(&mut self) -> Option<TaskEntry> {
        let task_id = self
            .tasks
            .values()
            .filter(|entry| entry.status == TaskStatus::Paused)
            .max_by(|left, right| {
                left.updated_unix_ms
                    .cmp(&right.updated_unix_ms)
                    .then_with(|| left.task_id.cmp(&right.task_id))
            })?
            .task_id
            .clone();
        let updated = {
            let entry = self.tasks.get_mut(&task_id)?;
            entry.status = TaskStatus::Running;
            entry.updated_unix_ms = now_unix_ms();
            entry.clone()
        };
        let _ = self.save_atomic();
        Some(updated)
    }

    /// Set an arbitrary lifecycle status on a known task.
    pub fn set_task_status(&mut self, task_id: &str, status: TaskStatus) -> Option<TaskEntry> {
        let updated = {
            let entry = self.tasks.get_mut(task_id)?;
            entry.status = status;
            entry.updated_unix_ms = now_unix_ms();
            entry.clone()
        };
        let _ = self.save_atomic();
        Some(updated)
    }

    /// Mark `task_id` completed and persist.
    pub fn complete_task(&mut self, task_id: &str) -> Option<TaskEntry> {
        self.set_task_status(task_id, TaskStatus::Completed)
    }

    /// Cancel `task_id` and persist.
    pub fn cancel_task(&mut self, task_id: &str) -> Option<TaskEntry> {
        self.set_task_status(task_id, TaskStatus::Cancelled)
    }

    /// Look up one task by id.
    #[must_use]
    pub fn task(&self, task_id: &str) -> Option<&TaskEntry> {
        self.tasks.get(task_id)
    }

    /// Every task in deterministic task-id order.
    #[must_use]
    pub fn tasks(&self) -> Vec<TaskEntry> {
        self.tasks.values().cloned().collect()
    }
}

/// Lifecycle state of a persisted alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AlertState {
    /// Live and visible.
    Active,
    /// Acknowledged by the user.
    Acknowledged,
    /// Snoozed until later.
    Snoozed,
    /// Silenced (hidden) by the user.
    Silenced,
    /// Closed because the underlying issue was fixed.
    ClosedFixed,
}

/// One persisted, deduplicated alert record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertRecord {
    /// Stable deterministic alert identifier.
    pub alert_id: String,
    /// Deduplication key.
    pub key: String,
    /// Project the alert belongs to.
    pub project_id: String,
    /// Human-readable title.
    pub title: String,
    /// Human-readable detail.
    pub detail: String,
    /// Relative path of the affected file.
    pub file_path: String,
    /// 1-based line number of the affected assignment.
    pub line_1based: usize,
    /// Current lifecycle state.
    pub state: AlertState,
    /// Last update time in Unix milliseconds.
    pub updated_unix_ms: u64,
}

/// Deterministic alert id derived from its deduplication key.
fn alert_id_for_key(key: &str) -> String {
    let digest = ContentRevision::of_bytes(key.as_bytes());
    format!("alert-{}", digest.as_str().trim_start_matches("blake3:"))
}

/// Persisted deduplicated alert hub.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedAlertHub {
    /// State directory; not serialized into the store file itself.
    #[serde(skip)]
    state_dir: PathBuf,
    /// Alerts keyed by deterministic alert id.
    #[serde(default)]
    alerts: BTreeMap<String, AlertRecord>,
}

impl PersistedAlertHub {
    /// Load persisted alerts from `<state_dir>/alerts_store.json`, or an empty
    /// hub when missing or unreadable.
    #[must_use]
    pub fn load_or_default(state_dir: &Path) -> Self {
        let path = state_dir.join(ALERTS_STORE_FILE_NAME);
        let mut hub: Self = read_json_or_default(&path);
        hub.state_dir = state_dir.to_path_buf();
        hub
    }

    /// Persist the alert store atomically.
    ///
    /// # Errors
    ///
    /// Returns an error when `state_dir` is not configured or writing fails.
    pub fn save_atomic(&self) -> Result<(), String> {
        if self.state_dir.as_os_str().is_empty() {
            return Err("alert hub state_dir is not configured".to_string());
        }
        atomic_write_json(&self.state_dir.join(ALERTS_STORE_FILE_NAME), self)
    }

    /// Remove every alert belonging to `project_id`, saving atomically when any
    /// alert was removed.
    ///
    /// # Errors
    ///
    /// Returns an error when alerts were removed and the atomic save fails.
    pub fn remove_project(&mut self, project_id: &str) -> Result<usize, String> {
        let before = self.alerts.len();
        self.alerts
            .retain(|_, alert| alert.project_id != project_id);
        let removed = before - self.alerts.len();
        if removed > 0 {
            self.save_atomic()?;
        }
        Ok(removed)
    }

    /// Insert or refresh alerts derived from [`MissedUpdateAlert`]s.
    ///
    /// Alerts are deduplicated by their stable key (project, file, line,
    /// source change file, expected new value). Re-upserting an existing alert
    /// refreshes its text/timestamp while preserving its lifecycle state (for
    /// example, a `Silenced` alert stays silenced). New alerts start
    /// [`AlertState::Active`]. The store is persisted after the batch.
    pub fn upsert_missed_update_alerts(
        &mut self,
        alerts: &[MissedUpdateAlert],
    ) -> Vec<AlertRecord> {
        let now = now_unix_ms();
        let mut upserted = Vec::with_capacity(alerts.len());
        for alert in alerts {
            let key = format!(
                "missed_update\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}",
                alert.project_id,
                alert.rel_path,
                alert.line_number_1based,
                alert.source_change_file,
                alert.expected_new_value
            );
            let alert_id = alert_id_for_key(&key);
            let title = format!("Missed update in `{}`", alert.rel_path);
            let detail = format!(
                "`{}` line {} still has `{}`; expected `{}` after change in `{}`",
                alert.rel_path,
                alert.line_number_1based,
                alert.excerpt,
                alert.expected_new_value,
                alert.source_change_file
            );
            let record = match self.alerts.get(&alert_id) {
                Some(existing) => AlertRecord {
                    alert_id: alert_id.clone(),
                    key,
                    project_id: alert.project_id.clone(),
                    title,
                    detail,
                    file_path: alert.rel_path.clone(),
                    line_1based: alert.line_number_1based,
                    state: existing.state,
                    updated_unix_ms: now,
                },
                None => AlertRecord {
                    alert_id: alert_id.clone(),
                    key,
                    project_id: alert.project_id.clone(),
                    title,
                    detail,
                    file_path: alert.rel_path.clone(),
                    line_1based: alert.line_number_1based,
                    state: AlertState::Active,
                    updated_unix_ms: now,
                },
            };
            self.alerts.insert(alert_id, record.clone());
            upserted.push(record);
        }
        let _ = self.save_atomic();
        upserted
    }

    /// Set the lifecycle state of a known alert, returning the updated record.
    ///
    /// Returns `None` when `alert_id` is unknown; nothing is persisted then.
    pub fn set_state(&mut self, alert_id: &str, state: AlertState) -> Option<AlertRecord> {
        let updated = {
            let alert = self.alerts.get_mut(alert_id)?;
            alert.state = state;
            alert.updated_unix_ms = now_unix_ms();
            alert.clone()
        };
        let _ = self.save_atomic();
        Some(updated)
    }

    /// Restore a previously silenced alert back to [`AlertState::Active`].
    ///
    /// Only alerts currently in [`AlertState::Silenced`] are restored; an
    /// unknown or non-silenced alert returns `None` and leaves the store
    /// unchanged.
    pub fn restore_silenced(&mut self, alert_id: &str) -> Option<AlertRecord> {
        let updated = {
            let alert = self.alerts.get_mut(alert_id)?;
            if alert.state != AlertState::Silenced {
                return None;
            }
            alert.state = AlertState::Active;
            alert.updated_unix_ms = now_unix_ms();
            alert.clone()
        };
        let _ = self.save_atomic();
        Some(updated)
    }

    /// Look up one alert by id.
    #[must_use]
    pub fn alert(&self, alert_id: &str) -> Option<&AlertRecord> {
        self.alerts.get(alert_id)
    }

    /// Every alert in deterministic alert-id order.
    #[must_use]
    pub fn alerts(&self) -> Vec<AlertRecord> {
        self.alerts.values().cloned().collect()
    }
}

// ---------------------------------------------------------------------------
// Item 18: long-term savings ledger
// ---------------------------------------------------------------------------

/// File name of the persisted [`LongTermSavingsLedger`].
pub const SAVINGS_LEDGER_FILE_NAME: &str = "savings_ledger.json";

/// Kind of one long-term savings ledger action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SavingsActionKind {
    /// Cross-volume quarantine reclaimed bytes from the original volume.
    CrossVolumeReclaimed,
    /// Same-volume quarantine moved bytes into staging without reclaiming
    /// space.
    SameVolumeMoveQuarantined,
    /// A quarantined item was restored from staging.
    RestoredFromQuarantine,
    /// A candidate was superseded by a newer candidate before action.
    SupersededCandidate,
    /// A protected or retained item was deliberately kept.
    ProtectedOrRetained,
    /// Confirmed purge permanently removed quarantined bytes from staging.
    PurgedFromQuarantine,
}

/// One entry in the long-term savings ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavingsLedgerEntry {
    /// Stable idempotency key of this ledger event.
    pub event_id: String,
    /// Project the event belongs to.
    pub project_id: String,
    /// Slash-normalized relative path of the affected item.
    pub rel_path: String,
    /// Kind of savings action recorded.
    pub kind: SavingsActionKind,
    /// Byte count associated with the recorded action.
    pub bytes: u64,
    /// Event observation time in Unix milliseconds.
    pub timestamp_unix_ms: u64,
    /// Human-readable note describing the event.
    pub note: String,
    /// Optional three-metric physical space release accounting recorded for
    /// confirmed quarantine purges.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space_release_metrics: Option<diff_local::space_dups::SpaceReleaseMetrics>,
}

/// Strictly non-overlapping byte totals computed from ledger entries.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SavingsSummary {
    /// Bytes actually freed, increased only by cross-volume reclamation.
    pub actually_freed_bytes: u64,
    /// Bytes moved within one volume into quarantine staging.
    pub quarantined_same_volume_bytes: u64,
    /// Bytes restored out of quarantine.
    pub restored_bytes: u64,
    /// Bytes associated with superseded candidates.
    pub superseded_bytes: u64,
    /// Bytes protected or deliberately retained.
    pub protected_retained_bytes: u64,
    /// Number of ledger entries contributing to this summary.
    pub total_entries: usize,
    /// Number of confirmed quarantine purge events recorded in the ledger.
    #[serde(default)]
    pub purged_events: usize,
    /// Most recent entry timestamp in Unix milliseconds, when any exists.
    pub last_updated_unix_ms: Option<u64>,
}

impl SavingsSummary {
    /// Bytes currently quarantined on the same volume that were not yet
    /// restored, computed as `quarantined_same_volume_bytes - restored_bytes`
    /// saturating at zero.
    #[must_use]
    pub fn pending_quarantine_bytes(&self) -> u64 {
        self.quarantined_same_volume_bytes
            .saturating_sub(self.restored_bytes)
    }
}

/// Atomically persisted long-term savings ledger keyed by idempotent event id.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LongTermSavingsLedger {
    #[serde(skip)]
    state_dir: PathBuf,
    #[serde(skip)]
    ledger_file_path: Option<PathBuf>,
    #[serde(default)]
    entries: Vec<SavingsLedgerEntry>,
}

impl LongTermSavingsLedger {
    /// Open the ledger at `<state_dir>/savings_ledger.json`, creating an empty
    /// file when it does not exist.
    ///
    /// # Errors
    ///
    /// Returns an error when the directory cannot be created, an existing file
    /// cannot be read or decoded, or the initial write fails.
    pub fn open_or_create(state_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(state_dir).map_err(|error| {
            format!(
                "create savings ledger directory {}: {error}",
                state_dir.display()
            )
        })?;
        let path = state_dir.join(SAVINGS_LEDGER_FILE_NAME);
        if path.exists() {
            let mut ledger: Self = read_json_required(&path)?;
            ledger.state_dir = state_dir.to_path_buf();
            ledger.ledger_file_path = Some(path);
            Ok(ledger)
        } else {
            let ledger = Self {
                state_dir: state_dir.to_path_buf(),
                ledger_file_path: Some(path),
                entries: Vec::new(),
            };
            ledger.save_atomic()?;
            Ok(ledger)
        }
    }

    /// Open the ledger at an explicit file path, creating the parent directory
    /// and an empty ledger file when it does not exist.
    ///
    /// # Errors
    ///
    /// Returns an error when the parent directory cannot be created, an
    /// existing file cannot be read or decoded, or the initial write fails.
    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|error| {
                    format!(
                        "create savings ledger directory {}: {error}",
                        parent.display()
                    )
                })?;
            }
        }
        let state_dir = path.parent().map(Path::to_path_buf).unwrap_or_default();
        if path.exists() {
            let mut ledger: Self = read_json_required(path)?;
            ledger.state_dir = state_dir;
            ledger.ledger_file_path = Some(path.to_path_buf());
            Ok(ledger)
        } else {
            let ledger = Self {
                state_dir,
                ledger_file_path: Some(path.to_path_buf()),
                entries: Vec::new(),
            };
            ledger.save_atomic()?;
            Ok(ledger)
        }
    }

    /// Persist the ledger to an explicit file path atomically, creating the
    /// parent directory when needed.
    ///
    /// # Errors
    ///
    /// Returns an error when the parent directory cannot be created or writing
    /// fails.
    pub fn save_to_path(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|error| {
                    format!(
                        "create savings ledger directory {}: {error}",
                        parent.display()
                    )
                })?;
            }
        }
        atomic_write_json(path, self)
    }

    /// Resolve the path this ledger persists to.
    ///
    /// # Errors
    ///
    /// Returns an error when neither an explicit file path nor a non-empty
    /// `state_dir` is configured.
    fn target_path(&self) -> Result<PathBuf, String> {
        if let Some(path) = &self.ledger_file_path {
            Ok(path.clone())
        } else if !self.state_dir.as_os_str().is_empty() {
            Ok(self.state_dir.join(SAVINGS_LEDGER_FILE_NAME))
        } else {
            Err("savings ledger path is not configured".to_string())
        }
    }

    /// Path this ledger persists to, when configured.
    #[must_use]
    pub fn ledger_path(&self) -> Option<PathBuf> {
        self.target_path().ok()
    }

    /// Persist the ledger atomically to its configured path.
    ///
    /// # Errors
    ///
    /// Returns an error when no path is configured, the parent directory
    /// cannot be created, or writing fails.
    pub fn save_atomic(&self) -> Result<(), String> {
        let path = self.target_path()?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|error| {
                    format!(
                        "create savings ledger directory {}: {error}",
                        parent.display()
                    )
                })?;
            }
        }
        atomic_write_json(&path, self)
    }

    /// Record one ledger entry idempotently by `event_id`.
    ///
    /// Returns `Ok(false)` without rewriting the store when an entry with the
    /// same `event_id` already exists, so retries never double-count bytes.
    ///
    /// # Errors
    ///
    /// Returns an error when atomic persistence fails; the entry is removed
    /// from memory on failure.
    pub fn record_entry(&mut self, entry: SavingsLedgerEntry) -> Result<bool, String> {
        if self
            .entries
            .iter()
            .any(|existing| existing.event_id == entry.event_id)
        {
            return Ok(false);
        }
        self.entries.push(entry);
        if let Err(error) = self.save_atomic() {
            self.entries.pop();
            return Err(error);
        }
        Ok(true)
    }

    /// Record the savings outcome of one quarantine step.
    ///
    /// When `outcome.reclaimed_bytes > 0` the event is recorded as
    /// [`SavingsActionKind::CrossVolumeReclaimed`]; otherwise when
    /// `outcome.quarantined_bytes > 0` it is recorded as
    /// [`SavingsActionKind::SameVolumeMoveQuarantined`] so same-volume moves
    /// never inflate `actually_freed_bytes`. Returns `Ok(false)` when both
    /// byte counts are zero or `event_id` was already recorded.
    ///
    /// # Errors
    ///
    /// Propagates persistence errors from [`Self::record_entry`].
    pub fn record_quarantine_outcome(
        &mut self,
        event_id: &str,
        project_id: &str,
        outcome: &crate::cleanup_quarantine::QuarantineOutcome,
        timestamp_unix_ms: u64,
    ) -> Result<bool, String> {
        let (kind, bytes, note) = if outcome.reclaimed_bytes > 0 {
            (
                SavingsActionKind::CrossVolumeReclaimed,
                outcome.reclaimed_bytes,
                format!(
                    "cross-volume quarantine reclaimed {} bytes from `{}` (staged at `{}`)",
                    outcome.reclaimed_bytes, outcome.rel_path, outcome.staging_rel
                ),
            )
        } else if outcome.quarantined_bytes > 0 {
            (
                SavingsActionKind::SameVolumeMoveQuarantined,
                outcome.quarantined_bytes,
                format!(
                    "same-volume quarantine moved {} bytes of `{}` to `{}` without reclaiming space",
                    outcome.quarantined_bytes, outcome.rel_path, outcome.staging_rel
                ),
            )
        } else {
            return Ok(false);
        };
        self.record_entry(SavingsLedgerEntry {
            event_id: event_id.to_string(),
            project_id: project_id.to_string(),
            rel_path: outcome.rel_path.clone(),
            kind,
            bytes,
            timestamp_unix_ms,
            note,
            space_release_metrics: None,
        })
    }

    /// Record the savings outcome of one restore step as
    /// [`SavingsActionKind::RestoredFromQuarantine`].
    ///
    /// # Errors
    ///
    /// Propagates persistence errors from [`Self::record_entry`].
    pub fn record_restore_outcome(
        &mut self,
        event_id: &str,
        project_id: &str,
        outcome: &crate::cleanup_quarantine::RestoreOutcome,
        timestamp_unix_ms: u64,
    ) -> Result<bool, String> {
        let note = format!(
            "restored {} bytes of `{}` from quarantine to `{}`",
            outcome.restored_bytes,
            outcome.rel_path,
            outcome.restored_to.display()
        );
        self.record_entry(SavingsLedgerEntry {
            event_id: event_id.to_string(),
            project_id: project_id.to_string(),
            rel_path: outcome.rel_path.clone(),
            kind: SavingsActionKind::RestoredFromQuarantine,
            bytes: outcome.restored_bytes,
            timestamp_unix_ms,
            note,
            space_release_metrics: None,
        })
    }

    /// Record the savings outcome of one confirmed quarantine purge as
    /// [`SavingsActionKind::PurgedFromQuarantine`].
    ///
    /// The recorded `bytes` value is the allocated space reported as freed by
    /// the receipt's three-metric accounting, and the full metrics are stored
    /// in [`SavingsLedgerEntry::space_release_metrics`] so later summary
    /// calculations can distinguish logical deletion from physical release.
    /// Returns `Ok(false)` when `event_id` was already recorded.
    ///
    /// # Errors
    ///
    /// Propagates persistence errors from [`Self::record_entry`].
    pub fn record_purge_receipt(
        &mut self,
        event_id: &str,
        project_id: &str,
        rel_path: &str,
        receipt: &crate::cleanup_quarantine::PurgeReceipt,
        timestamp_unix_ms: u64,
    ) -> Result<bool, String> {
        let metrics = &receipt.space_release_metrics;
        let mut note = format!(
            "confirmed purge removed `{}`: logically deleted {} bytes, freed {} allocated bytes",
            rel_path, metrics.deleted_logical_bytes, metrics.freed_allocated_bytes
        );
        if let Some(delta) = metrics.volume_free_delta_bytes {
            note.push_str(&format!(", volume free delta {} bytes", delta));
        }
        self.record_entry(SavingsLedgerEntry {
            event_id: event_id.to_string(),
            project_id: project_id.to_string(),
            rel_path: rel_path.to_string(),
            kind: SavingsActionKind::PurgedFromQuarantine,
            bytes: metrics.freed_allocated_bytes,
            timestamp_unix_ms,
            note,
            space_release_metrics: Some(metrics.clone()),
        })
    }

    /// Compute strictly non-overlapping totals across all action kinds.
    #[must_use]
    pub fn summary(&self) -> SavingsSummary {
        let mut summary = SavingsSummary::default();
        for entry in &self.entries {
            match entry.kind {
                SavingsActionKind::CrossVolumeReclaimed => {
                    summary.actually_freed_bytes =
                        summary.actually_freed_bytes.saturating_add(entry.bytes);
                }
                SavingsActionKind::PurgedFromQuarantine => {
                    summary.purged_events += 1;
                    let freed = entry
                        .space_release_metrics
                        .as_ref()
                        .map(|m| m.freed_allocated_bytes)
                        .unwrap_or(entry.bytes);
                    summary.actually_freed_bytes =
                        summary.actually_freed_bytes.saturating_add(freed);
                }
                SavingsActionKind::SameVolumeMoveQuarantined => {
                    summary.quarantined_same_volume_bytes = summary
                        .quarantined_same_volume_bytes
                        .saturating_add(entry.bytes);
                }
                SavingsActionKind::RestoredFromQuarantine => {
                    summary.restored_bytes = summary.restored_bytes.saturating_add(entry.bytes);
                }
                SavingsActionKind::SupersededCandidate => {
                    summary.superseded_bytes = summary.superseded_bytes.saturating_add(entry.bytes);
                }
                SavingsActionKind::ProtectedOrRetained => {
                    summary.protected_retained_bytes =
                        summary.protected_retained_bytes.saturating_add(entry.bytes);
                }
            }
            summary.last_updated_unix_ms = Some(match summary.last_updated_unix_ms {
                Some(previous) => previous.max(entry.timestamp_unix_ms),
                None => entry.timestamp_unix_ms,
            });
        }
        summary.total_entries = self.entries.len();
        summary
    }

    /// All recorded ledger entries in insertion order.
    #[must_use]
    pub fn entries(&self) -> &[SavingsLedgerEntry] {
        &self.entries
    }
}

// ---------------------------------------------------------------------------
// Item 20: continuous check scheduler, tray and quiet hours
// ---------------------------------------------------------------------------

/// File name of the persisted [`ContinuousCheckController`].
pub const CONTINUOUS_CHECK_FILE_NAME: &str = "continuous_check.json";

/// Cadence at which continuous checks may run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckCadence {
    /// Checks only run when the user triggers them manually.
    ManualOnly,
    /// Checks run every `n` minutes (minimum one minute).
    EveryMinutes(u32),
    /// Checks run once per hour.
    Hourly,
    /// Checks run once per day.
    Daily,
}

impl CheckCadence {
    /// Interval in milliseconds between automatic checks, or `None` when the
    /// cadence is [`CheckCadence::ManualOnly`].
    #[must_use]
    pub fn interval_ms(self) -> Option<u64> {
        match self {
            CheckCadence::ManualOnly => None,
            CheckCadence::EveryMinutes(minutes) => {
                Some(u64::from(minutes.max(1)).saturating_mul(60_000))
            }
            CheckCadence::Hourly => Some(3_600_000),
            CheckCadence::Daily => Some(86_400_000),
        }
    }
}

/// Do-not-disturb quiet hours window expressed in minutes of the day.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuietHoursWindow {
    /// Whether quiet hours are enforced.
    pub enabled: bool,
    /// Start minute of day (`0..1440`), inclusive.
    pub start_minute_of_day: u16,
    /// End minute of day (`0..1440`), exclusive.
    pub end_minute_of_day: u16,
}

impl QuietHoursWindow {
    /// Whether `minute_of_day` falls inside the quiet window.
    ///
    /// Supports both non-wrapping windows (`start < end`, treated as
    /// `[start, end)`) and overnight wrapping windows (`start > end`, treated
    /// as `[start, 1440) ∪ [0, end)`). Disabled windows and empty windows
    /// (`start == end`) are never quiet.
    #[must_use]
    pub fn is_quiet_at_minute(&self, minute_of_day: u16) -> bool {
        if !self.enabled || self.start_minute_of_day == self.end_minute_of_day {
            return false;
        }
        let minute = minute_of_day % 1_440;
        if self.start_minute_of_day < self.end_minute_of_day {
            minute >= self.start_minute_of_day && minute < self.end_minute_of_day
        } else {
            minute >= self.start_minute_of_day || minute < self.end_minute_of_day
        }
    }
}

/// Decision of whether a continuous check is due now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckScheduleDecision {
    /// The check is due and may run immediately.
    DueNow,
    /// The check is due but deferred because quiet hours are active.
    DeferredQuietHours,
    /// The cadence interval has not yet elapsed since the last run.
    NotDueYet,
    /// The cadence is manual-only, so the scheduler is inactive.
    ManualModeOnly,
}

/// Persisted configuration and scheduler cursors for continuous checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContinuousCheckConfig {
    /// Whether the tray icon is enabled.
    pub tray_enabled: bool,
    /// Whether closing the window minimizes to the tray.
    pub close_to_tray: bool,
    /// Configured check cadence.
    pub cadence: CheckCadence,
    /// Do-not-disturb quiet hours window.
    pub quiet_hours: QuietHoursWindow,
    /// Timestamp of the last completed check run in Unix milliseconds.
    pub last_run_unix_ms: Option<u64>,
    /// Timestamp of the last check deferred by quiet hours in Unix milliseconds.
    pub last_deferred_unix_ms: Option<u64>,
}

impl Default for ContinuousCheckConfig {
    fn default() -> Self {
        Self {
            tray_enabled: true,
            close_to_tray: false,
            cadence: CheckCadence::ManualOnly,
            quiet_hours: QuietHoursWindow {
                enabled: false,
                start_minute_of_day: 22 * 60,
                end_minute_of_day: 8 * 60,
            },
            last_run_unix_ms: None,
            last_deferred_unix_ms: None,
        }
    }
}

/// Atomically persisted continuous check scheduler controller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContinuousCheckController {
    #[serde(skip)]
    state_dir: PathBuf,
    #[serde(default)]
    config: ContinuousCheckConfig,
}

impl ContinuousCheckController {
    /// Open the controller at `<state_dir>/continuous_check.json`, creating a
    /// default state file when it does not exist.
    ///
    /// # Errors
    ///
    /// Returns an error when the directory cannot be created, an existing file
    /// cannot be read or decoded, or the initial write fails.
    pub fn open_or_create(state_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(state_dir).map_err(|error| {
            format!(
                "create continuous check directory {}: {error}",
                state_dir.display()
            )
        })?;
        let path = state_dir.join(CONTINUOUS_CHECK_FILE_NAME);
        if path.exists() {
            let mut controller: Self = read_json_required(&path)?;
            controller.state_dir = state_dir.to_path_buf();
            Ok(controller)
        } else {
            let controller = Self {
                state_dir: state_dir.to_path_buf(),
                config: ContinuousCheckConfig::default(),
            };
            controller.save_atomic()?;
            Ok(controller)
        }
    }

    fn save_atomic(&self) -> Result<(), String> {
        if self.state_dir.as_os_str().is_empty() {
            return Err("continuous check state_dir is not configured".to_string());
        }
        atomic_write_json(&self.state_dir.join(CONTINUOUS_CHECK_FILE_NAME), self)
    }

    /// Current controller configuration.
    #[must_use]
    pub fn config(&self) -> &ContinuousCheckConfig {
        &self.config
    }

    /// Replace tray, close-to-tray, cadence and quiet-hours settings and
    /// persist them atomically.
    ///
    /// # Errors
    ///
    /// Returns an error when atomic persistence fails; the previous settings
    /// are restored in that case.
    pub fn update_settings(
        &mut self,
        tray_enabled: bool,
        close_to_tray: bool,
        cadence: CheckCadence,
        quiet_hours: QuietHoursWindow,
    ) -> Result<(), String> {
        let previous = self.config.clone();
        self.config.tray_enabled = tray_enabled;
        self.config.close_to_tray = close_to_tray;
        self.config.cadence = cadence;
        self.config.quiet_hours = quiet_hours;
        if let Err(error) = self.save_atomic() {
            self.config = previous;
            return Err(error);
        }
        Ok(())
    }

    /// Evaluate whether a check is due at `now_unix_ms` and
    /// `minute_of_day`.
    ///
    /// Manual mode always returns [`CheckScheduleDecision::ManualModeOnly`].
    /// Otherwise the cadence interval is checked against `last_run_unix_ms`;
    /// not-yet-due evaluations return [`CheckScheduleDecision::NotDueYet`].
    /// Due checks inside quiet hours update and persist `last_deferred_unix_ms`
    /// before returning [`CheckScheduleDecision::DeferredQuietHours`]; due
    /// checks outside quiet hours return [`CheckScheduleDecision::DueNow`].
    pub fn evaluate_due(&mut self, now_unix_ms: u64, minute_of_day: u16) -> CheckScheduleDecision {
        let Some(interval_ms) = self.config.cadence.interval_ms() else {
            return CheckScheduleDecision::ManualModeOnly;
        };
        let due = match self.config.last_run_unix_ms {
            None => true,
            Some(last_run) => now_unix_ms.saturating_sub(last_run) >= interval_ms,
        };
        if !due {
            return CheckScheduleDecision::NotDueYet;
        }
        if self.config.quiet_hours.is_quiet_at_minute(minute_of_day) {
            self.config.last_deferred_unix_ms = Some(now_unix_ms);
            let _ = self.save_atomic();
            return CheckScheduleDecision::DeferredQuietHours;
        }
        CheckScheduleDecision::DueNow
    }

    /// Record a completed check run at `now_unix_ms`, update
    /// `last_run_unix_ms` and persist atomically.
    ///
    /// # Errors
    ///
    /// Returns an error when atomic persistence fails; the previous cursor is
    /// restored in that case.
    pub fn record_run_completed(&mut self, now_unix_ms: u64) -> Result<(), String> {
        let previous = self.config.last_run_unix_ms;
        self.config.last_run_unix_ms = Some(now_unix_ms);
        if let Err(error) = self.save_atomic() {
            self.config.last_run_unix_ms = previous;
            return Err(error);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree_restore_engine::SnapshotEntry;

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "workbench_hub_unit_{tag}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        path
    }

    fn write_test_file(path: &Path, bytes: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent directory");
        }
        fs::write(path, bytes).expect("write test file");
    }

    #[test]
    fn create_manual_anchor_streams_multi_mb_compact_manifest_and_restores() {
        let base = unique_temp_dir("p02_compact_anchor");
        let state_dir = base.join("state");
        let source = base.join("source");

        // Conflict destination is created before source files so its mtime is
        // not newer than the captured snapshot entry.
        let conflict_dest = base.join("conflict_dest");
        write_test_file(
            &conflict_dest.join("nested/readme.txt"),
            b"pre-existing conflict",
        );

        const MARKER: &[u8] = b"DIFFSPAN_RAW_PAYLOAD_MARKER_DO_NOT_STORE_IN_JSON";
        let big_len = 2_200_000usize;
        let mut big: Vec<u8> = (0..big_len)
            .map(|index| ((index * 37 + 11) % 251 + 1) as u8)
            .collect();
        big[..MARKER.len()].copy_from_slice(MARKER);
        let mid = big_len / 2;
        big[mid..mid + MARKER.len()].copy_from_slice(MARKER);
        let readme = b"nested readme contents".to_vec();
        write_test_file(&source.join("big.bin"), &big);
        write_test_file(&source.join("nested/readme.txt"), &readme);
        write_test_file(&source.join(".git/config"), b"[core]\n\tbare = false\n");
        write_test_file(
            &source.join("node_modules/pkg/index.js"),
            b"module.exports = 1;\n",
        );
        write_test_file(&source.join("target/debug/out.bin"), b"build output");

        let mut timeline = UnifiedTimeMachine::load_or_default(&state_dir);
        let entry = timeline
            .create_manual_anchor("proj", "Project", "big anchor", &source, 5_000)
            .expect("create manual anchor");
        assert_eq!(entry.kind, TimelineKind::ManualAnchor);
        assert_eq!(entry.verified_object_count, 2);
        let expected_total = (big_len as u64) + (readme.len() as u64);
        assert_eq!(entry.total_bytes, expected_total);
        assert_eq!(
            entry.covered_object_keys,
            vec![
                "proj::big.bin".to_string(),
                "proj::nested/readme.txt".to_string()
            ]
        );
        assert!(entry
            .covered_object_keys
            .iter()
            .all(|key| !key.contains(".git")
                && !key.contains("node_modules")
                && !key.contains("target")));

        // Anchor JSON is compact metadata only: no embedded file bytes.
        let manifest_path = state_dir.join("anchors").join(format!("{}.json", entry.id));
        let manifest_raw = fs::read(&manifest_path).expect("read anchor manifest");
        assert!(
            manifest_raw.len() < 64 * 1024,
            "compact manifest must stay small, got {} bytes",
            manifest_raw.len()
        );
        assert!(
            !manifest_raw
                .windows(MARKER.len())
                .any(|window| window == MARKER),
            "raw file content leaked into anchors/<id>.json"
        );
        let manifest_text = String::from_utf8(manifest_raw).expect("manifest utf8");
        assert!(manifest_text.contains("\"schema\": \"diff-sdk/anchor-manifest/1\""));
        assert!(manifest_text.contains("\"vault_snapshot_id\""));
        assert!(manifest_text.contains("big.bin"));
        assert!(manifest_text.contains("nested/readme.txt"));
        assert!(!manifest_text.contains(".git/config"));
        assert!(!manifest_text.contains("node_modules"));
        assert!(!manifest_text.contains("target/debug"));

        // Fresh destination preview reports exact bytes, no conflicts.
        let fresh = base.join("fresh_preview");
        let preview = timeline
            .preview_checkpoint_restore(&entry.id, &fresh, Some(expected_total))
            .expect("preview fresh");
        assert_eq!(preview.file_count, 2);
        assert_eq!(preview.required_bytes, expected_total);
        assert_eq!(preview.disk_space_sufficient, Some(true));
        assert!(preview.conflict_paths.is_empty());
        assert!(preview.can_restore_to_new_dir);

        // Existing destination file is reported as a conflict.
        let conflict_preview = timeline
            .preview_checkpoint_restore(&entry.id, &conflict_dest, None)
            .expect("preview conflict");
        assert_eq!(
            conflict_preview.conflict_paths,
            vec!["nested/readme.txt".to_string()]
        );
        assert_eq!(conflict_preview.required_bytes, big_len as u64);
        assert!(conflict_preview.blocked);
        assert!(conflict_preview.can_restore_to_new_dir);

        // Restore streams every file back byte-for-byte.
        let restore_dir = base.join("restore");
        let outcome = timeline
            .restore_checkpoint_to_dir(&entry.id, &restore_dir)
            .expect("restore anchor");
        assert!(outcome.verified_complete);
        assert_eq!(outcome.verified_entries.len(), 2);
        assert_eq!(
            fs::read(restore_dir.join("big.bin")).expect("read restored big.bin"),
            big
        );
        assert_eq!(
            fs::read(restore_dir.join("nested/readme.txt")).expect("read restored readme"),
            readme
        );
        assert!(!restore_dir.join(".git").exists());
        assert!(!restore_dir.join("node_modules").exists());
        assert!(!restore_dir.join("target").exists());

        // Failure scenario: a missing chunk makes the restore fail closed
        // before writing anything into a fresh destination.
        let chunks_dir = state_dir.join("history_vault").join("chunks");
        let mut chunk_files: Vec<PathBuf> = fs::read_dir(&chunks_dir)
            .expect("read chunks dir")
            .filter_map(Result::ok)
            .map(|scanned| scanned.path())
            .filter(|path| path.is_file())
            .collect();
        assert!(!chunk_files.is_empty());
        chunk_files.sort();
        fs::remove_file(&chunk_files[0]).expect("remove one vault chunk");
        let failed_dest = base.join("restore_after_missing_chunk");
        let error = timeline
            .restore_checkpoint_to_dir(&entry.id, &failed_dest)
            .expect_err("missing chunk must fail restore");
        assert!(
            error.contains("not restorable")
                || error.contains("missing")
                || error.contains("verification"),
            "unexpected restore error: {error}"
        );
        assert!(
            !failed_dest.exists(),
            "failed restore must not create the destination"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn legacy_tree_snapshot_blob_still_loads_previews_and_restores() {
        let base = unique_temp_dir("p02_legacy_anchor");
        let state_dir = base.join("state");
        let payload = b"legacy snapshot payload".to_vec();
        let snapshot = TreeSnapshot::new(
            7,
            "legacy",
            123,
            true,
            vec![SnapshotEntry::new(
                "legacy.txt",
                SnapshotEntryKind::File,
                Some(payload.clone()),
                Some(ContentRevision::of_bytes(&payload)),
            )],
        );
        let blob_path = state_dir.join(ANCHORS_DIR_NAME).join("legacy-anchor.json");
        atomic_write_json(&blob_path, &snapshot).expect("write legacy blob");

        let mut timeline = UnifiedTimeMachine::load_or_default(&state_dir);
        timeline.entries.push(UnifiedTimelineEntry {
            id: "legacy-anchor".to_string(),
            project_id: "proj".to_string(),
            project_name: "Project".to_string(),
            kind: TimelineKind::ManualAnchor,
            label: "legacy".to_string(),
            created_unix_ms: 123_000,
            covered_object_keys: vec!["proj::legacy.txt".to_string()],
            verified_object_count: 1,
            total_bytes: payload.len() as u64,
            quarantine_journal_path: None,
        });
        let summary = timeline.protection_summary(&["proj::legacy.txt".to_string()]);
        assert_eq!(summary.protected_unique_objects, 1);
        assert!(summary.gap_object_keys.is_empty());

        let fresh = base.join("fresh");
        let preview = timeline
            .preview_checkpoint_restore("legacy-anchor", &fresh, Some(payload.len() as u64))
            .expect("preview legacy anchor");
        assert_eq!(preview.file_count, 1);
        assert_eq!(preview.required_bytes, payload.len() as u64);
        assert!(preview.can_restore_to_new_dir);

        let restore_dir = base.join("restore");
        let outcome = timeline
            .restore_checkpoint_to_dir("legacy-anchor", &restore_dir)
            .expect("restore legacy anchor");
        assert!(outcome.verified_complete);
        assert_eq!(
            fs::read(restore_dir.join("legacy.txt")).expect("read restored legacy file"),
            payload
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn savings_ledger_records_purged_from_quarantine_and_decodes_legacy_entries() {
        let base = std::env::temp_dir().join(format!(
            "diff-sdk-savings-purge-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("create test dir");

        let metrics = diff_local::space_dups::SpaceReleaseMetrics {
            deleted_logical_bytes: 4096,
            freed_allocated_bytes: 4096,
            allocated_bytes_verified: true,
            volume_free_delta_bytes: Some(4096),
        };
        let receipt = crate::cleanup_quarantine::PurgeReceipt {
            purged: vec!["dir/file.bin".to_string()],
            total_bytes: 4096,
            space_release_metrics: metrics.clone(),
            ledger_path: None,
            ledger_event_id: None,
            ledger_summary: None,
            ledger_warning: None,
        };

        let mut ledger = LongTermSavingsLedger::open_or_create(&base).expect("open ledger");
        assert!(ledger
            .record_purge_receipt("purge-1", "proj", "dir/file.bin", &receipt, 1234)
            .expect("record purge"));

        // Duplicate event ids are idempotent and never double-count.
        assert!(!ledger
            .record_purge_receipt("purge-1", "proj", "dir/file.bin", &receipt, 1234)
            .expect("record duplicate purge"));

        let entry = ledger.entries().last().expect("entry recorded");
        assert_eq!(entry.kind, SavingsActionKind::PurgedFromQuarantine);
        assert_eq!(entry.bytes, 4096);
        assert_eq!(entry.space_release_metrics.as_ref(), Some(&metrics));
        assert!(entry.note.contains("4096"));

        let reopened = LongTermSavingsLedger::open_or_create(&base).expect("reopen ledger");
        assert_eq!(reopened.entries(), ledger.entries());
        assert_eq!(reopened.summary().actually_freed_bytes, 4096);
        assert_eq!(reopened.summary().purged_events, 1);

        // A surviving external hardlink frees no allocated blocks even though
        // the logical file bytes were removed.
        let hardlink_metrics = diff_local::space_dups::SpaceReleaseMetrics {
            deleted_logical_bytes: 8192,
            freed_allocated_bytes: 0,
            allocated_bytes_verified: true,
            volume_free_delta_bytes: Some(0),
        };
        let hardlink_receipt = crate::cleanup_quarantine::PurgeReceipt {
            purged: vec!["dir/hardlink.bin".to_string()],
            total_bytes: 8192,
            space_release_metrics: hardlink_metrics,
            ledger_path: None,
            ledger_event_id: None,
            ledger_summary: None,
            ledger_warning: None,
        };
        assert!(ledger
            .record_purge_receipt(
                "purge-2",
                "proj",
                "dir/hardlink.bin",
                &hardlink_receipt,
                1235
            )
            .expect("record hardlink purge"));
        assert_eq!(ledger.summary().actually_freed_bytes, 4096);
        assert_eq!(ledger.summary().purged_events, 2);

        let legacy_json = r#"{
            "event_id": "legacy-1",
            "project_id": "proj",
            "rel_path": "dir/legacy.bin",
            "kind": "cross_volume_reclaimed",
            "bytes": 128,
            "timestamp_unix_ms": 100,
            "note": "legacy entry"
        }"#;
        let legacy: SavingsLedgerEntry =
            serde_json::from_str(legacy_json).expect("decode legacy entry");
        assert_eq!(legacy.space_release_metrics, None);
        assert_eq!(legacy.bytes, 128);

        // Explicit-path ledgers create nested parents, round-trip entries and
        // keep duplicate records idempotent across reloads.
        let custom_file = base.join("custom").join("custom_savings.json");
        let mut custom =
            LongTermSavingsLedger::load_from_path(&custom_file).expect("load custom ledger");
        assert!(custom_file.exists());
        assert_eq!(custom.ledger_path(), Some(custom_file.clone()));
        assert!(custom
            .record_purge_receipt("custom-purge-1", "proj", "dir/file.bin", &receipt, 2000)
            .expect("record custom purge"));
        custom
            .save_to_path(&custom_file)
            .expect("save custom ledger");
        custom
            .save_to_path(&custom_file)
            .expect("save custom ledger again");
        custom.save_atomic().expect("save custom ledger atomically");

        let mut reopened_custom =
            LongTermSavingsLedger::load_from_path(&custom_file).expect("reopen custom ledger");
        assert_eq!(reopened_custom.entries(), custom.entries());
        assert_eq!(reopened_custom.entries().len(), 1);
        assert_eq!(reopened_custom.summary().purged_events, 1);
        assert_eq!(reopened_custom.summary().actually_freed_bytes, 4096);
        assert!(!reopened_custom
            .record_purge_receipt("custom-purge-1", "proj", "dir/file.bin", &receipt, 2000)
            .expect("record duplicate custom purge"));

        let reloaded_custom =
            LongTermSavingsLedger::load_from_path(&custom_file).expect("reload custom ledger");
        assert_eq!(reloaded_custom.entries().len(), 1);

        let _ = fs::remove_dir_all(&base);
    }
}
