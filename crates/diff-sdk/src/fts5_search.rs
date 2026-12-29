//! Persistent SQLite FTS5 workspace search index with incremental sync.
//!
//! Re-exports [`crate::fts5_extract`] and adds [`Fts5WorkspaceIndex`] for
//! incremental indexing; vault metadata files are never opened or read.
#![forbid(unsafe_code)]
#![warn(missing_docs)]
pub use crate::fts5_extract::*;
use diff_core::ContentRevision;
#[cfg(feature = "directory")]
use diff_local::index_store::{commit_entries_txn_with_deletes, open_or_recover_store, IndexEntry};
#[cfg(feature = "directory")]
use diff_local::index_watch::DirtyLedger;
#[cfg(feature = "directory")]
use diff_local::watch_monitor::{ObservedChangeKind, ReconciledWatchChange};
use rusqlite::{params, Connection, TransactionBehavior};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
const METADATA_ONLY_DIGEST: &str = "metadata-only";
const MAX_EXTRACT_BYTES: usize = 16 * 1024 * 1024;
const MAX_SNIPPET_CHARS: usize = 240;
#[cfg(feature = "directory")]
const MAX_WALK_DEPTH: usize = diff_local::watch_monitor::MAX_WATCH_DEPTH;
#[cfg(not(feature = "directory"))]
const MAX_WALK_DEPTH: usize = 128;

#[cfg(feature = "directory")]
fn is_hard_excluded_seg(segment: &str) -> bool {
    diff_local::watch_monitor::is_hard_excluded_segment(segment)
}

#[cfg(not(feature = "directory"))]
fn is_hard_excluded_seg(segment: &str) -> bool {
    const HARD_EXCLUDED: [&str; 5] = [
        ".git",
        ".diffspan-fts",
        "_clean_export",
        "sanitized_exports",
        "offline-cache",
    ];
    HARD_EXCLUDED
        .iter()
        .any(|excluded| segment.eq_ignore_ascii_case(excluded))
}

#[cfg(feature = "directory")]
fn has_hard_excluded_rel(rel: &str) -> bool {
    diff_local::watch_monitor::has_hard_excluded_segment(rel)
}

#[cfg(not(feature = "directory"))]
fn has_hard_excluded_rel(rel: &str) -> bool {
    rel.split('/').any(is_hard_excluded_seg)
}

fn normalize_exclusion_path(raw: &str) -> String {
    let mut normalized = raw.replace('\\', "/");
    while let Some(rest) = normalized.strip_prefix("./") {
        normalized = rest.to_string();
    }
    normalized.trim_matches('/').to_string()
}

fn exclusion_case_fold(value: &str) -> String {
    if cfg!(any(windows, target_os = "macos")) {
        value.to_lowercase()
    } else {
        value.to_string()
    }
}

fn full_root_exclusion_pattern(pattern: &str) -> bool {
    matches!(pattern, "." | "./" | "*" | "**" | "**/*")
}

/// Returns `true` when `patterns` contains a rule that excludes the whole root.
pub(crate) fn is_full_root_excluded(patterns: &[String]) -> bool {
    patterns
        .iter()
        .any(|pattern| full_root_exclusion_pattern(pattern.trim()))
}

/// Returns `true` when `rel` is excluded by any of `patterns`.
pub(crate) fn is_excluded_rel(rel: &str, patterns: &[String]) -> bool {
    let rel_normalized = normalize_exclusion_path(rel);
    if rel_normalized.is_empty() {
        return false;
    }
    let rel_cmp = exclusion_case_fold(&rel_normalized);
    let basename = rel_cmp.rsplit('/').next().unwrap_or(rel_cmp.as_str());
    patterns.iter().any(|raw| {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return false;
        }
        if full_root_exclusion_pattern(trimmed) {
            return true;
        }
        let raw_norm = trimmed.replace('\\', "/");
        let has_trailing_slash = raw_norm.ends_with('/');
        let pattern = exclusion_case_fold(&normalize_exclusion_path(trimmed));
        if pattern.is_empty() {
            return false;
        }
        if pattern.contains('*') || pattern.contains('?') {
            if pattern.contains('/') {
                return wildcard_exclusion_match(&pattern, &rel_cmp);
            }
            return wildcard_exclusion_match(&pattern, &rel_cmp)
                || wildcard_exclusion_match(&pattern, basename);
        }
        if has_trailing_slash {
            return rel_cmp == pattern
                || rel_cmp.starts_with(&format!("{pattern}/"))
                || (!pattern.contains('/') && rel_cmp.contains(&format!("/{pattern}/")));
        }
        if pattern.starts_with('.') {
            if pattern.contains('/') {
                return rel_cmp == pattern || rel_cmp.starts_with(&format!("{pattern}/"));
            }
            return rel_cmp == pattern
                || rel_cmp.starts_with(&format!("{pattern}/"))
                || rel_cmp.contains(&format!("/{pattern}/"))
                || (basename.len() > pattern.len() && basename.ends_with(&pattern));
        }
        rel_cmp == pattern || rel_cmp.starts_with(&format!("{pattern}/"))
    })
}

#[derive(Clone, Copy)]
enum ExclusionGlobToken {
    Literal(char),
    Question,
    Star,
    DoubleStar,
    DoubleStarSlash,
}

fn exclusion_glob_tokens(pattern: &str) -> Vec<ExclusionGlobToken> {
    let mut tokens = Vec::new();
    let mut chars = pattern.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '*' => {
                if chars.peek() == Some(&'*') {
                    chars.next();
                    if chars.peek() == Some(&'/') {
                        chars.next();
                        tokens.push(ExclusionGlobToken::DoubleStarSlash);
                    } else {
                        tokens.push(ExclusionGlobToken::DoubleStar);
                    }
                } else {
                    tokens.push(ExclusionGlobToken::Star);
                }
            }
            '?' => tokens.push(ExclusionGlobToken::Question),
            literal => tokens.push(ExclusionGlobToken::Literal(literal)),
        }
    }
    tokens
}

fn wildcard_exclusion_match(pattern: &str, text: &str) -> bool {
    let tokens = exclusion_glob_tokens(pattern);
    let text: Vec<char> = text.chars().collect();
    let token_count = tokens.len();
    let text_len = text.len();
    let mut dp = vec![vec![false; text_len + 1]; token_count + 1];
    dp[0][0] = true;
    for i in 1..=token_count {
        dp[i][0] = matches!(
            tokens[i - 1],
            ExclusionGlobToken::Star
                | ExclusionGlobToken::DoubleStar
                | ExclusionGlobToken::DoubleStarSlash
        ) && dp[i - 1][0];
        let mut seen_prev = false;
        for j in 1..=text_len {
            seen_prev = seen_prev || dp[i - 1][j - 1];
            dp[i][j] = match tokens[i - 1] {
                ExclusionGlobToken::Star => dp[i - 1][j] || (dp[i][j - 1] && text[j - 1] != '/'),
                ExclusionGlobToken::DoubleStar => dp[i - 1][j] || dp[i][j - 1],
                ExclusionGlobToken::DoubleStarSlash => {
                    dp[i - 1][j] || (text[j - 1] == '/' && seen_prev)
                }
                ExclusionGlobToken::Question => dp[i - 1][j - 1] && text[j - 1] != '/',
                ExclusionGlobToken::Literal(expected) => {
                    dp[i - 1][j - 1] && text[j - 1] == expected
                }
            };
        }
    }
    dp[token_count][text_len]
}

fn is_under_any_prefix(path: &str, prefixes: &[String]) -> bool {
    prefixes
        .iter()
        .any(|prefix| path == prefix.as_str() || path.starts_with(&format!("{prefix}/")))
}
const SCHEMA_SQL: &str = "\
PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;
CREATE TABLE IF NOT EXISTS indexed_files (rel_path TEXT PRIMARY KEY, size_bytes INTEGER NOT NULL,
 modified_nanos INTEGER, content_digest TEXT NOT NULL, doc_kind TEXT NOT NULL,
 metadata_only INTEGER NOT NULL, is_deleted INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS chunks_store (chunk_id INTEGER PRIMARY KEY AUTOINCREMENT,
 rel_path TEXT NOT NULL, container_or_sheet TEXT NOT NULL, page_or_row TEXT NOT NULL,
 doc_kind TEXT NOT NULL, snippet TEXT NOT NULL);
CREATE VIRTUAL TABLE IF NOT EXISTS fts_chunks USING fts5(
 chunk_id UNINDEXED, body, tokenize='unicode61', prefix='2 3');";
const SEARCH_SELECT_SQL: &str = "\
SELECT cs.rel_path, cs.container_or_sheet, cs.page_or_row, cs.doc_kind, \
ifnull(f.metadata_only, 0), bm25(fts_chunks), cs.snippet, ifnull(f.is_deleted, 0), \
ifnull(f.content_digest, '') \
FROM fts_chunks JOIN chunks_store cs ON cs.chunk_id = fts_chunks.chunk_id \
LEFT JOIN indexed_files f ON f.rel_path = cs.rel_path \
WHERE fts_chunks MATCH ?1";
const SEARCH_ORDER_LIMIT_SQL: &str = " ORDER BY bm25(fts_chunks) ASC, cs.chunk_id ASC LIMIT ?2";
/// Synchronization verification mode for FTS5 root updates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FtsSyncMode {
    /// Trust unchanged `(size_bytes, modified_nanos)` stamps for routine catch-up scans.
    IncrementalStamp,
    /// Always recompute file BLAKE3 digest for regular files to detect same-size/same-mtime edits (G19).
    ForceHashVerify,
}

/// Options controlling FTS5 synchronization and watch-change application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FtsSyncOptions {
    /// Verification mode controlling whether matching `(size, mtime)` stamps skip re-hashing.
    pub mode: FtsSyncMode,
    /// Root-relative directory prefixes excluded from indexing and purged if previously indexed.
    pub exclude_prefixes: Vec<String>,
}

impl Default for FtsSyncOptions {
    fn default() -> Self {
        Self {
            mode: FtsSyncMode::ForceHashVerify,
            exclude_prefixes: Vec::new(),
        }
    }
}

#[derive(Clone, Copy)]
enum SearchMode {
    ActiveOnly,
    IncludeDeleted,
    DeletedOnly,
}
/// Persistent SQLite FTS5 index for one workspace root.
pub struct Fts5WorkspaceIndex {
    conn: Connection,
    db_path: PathBuf,
}
struct ExistingRow {
    size_bytes: i64,
    modified_nanos: Option<i64>,
    content_digest: String,
    metadata_only: bool,
    is_deleted: bool,
}
struct PreparedFile {
    rel_path: String,
    size_bytes: i64,
    modified_nanos: Option<i64>,
    content_digest: String,
    doc_kind: String,
    metadata_only: bool,
    chunks: Vec<ExtractedChunk>,
    stamp_only: bool,
}
impl Fts5WorkspaceIndex {
    /// Open (creating if needed) the SQLite FTS5 database at `db_path` and initialize its schema.
    pub fn open(db_path: &Path) -> Result<Self, String> {
        let path = if db_path.is_absolute() {
            db_path.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|e| format!("cwd: {e}"))?
                .join(db_path)
        };
        if let Some(p) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(p).map_err(|e| format!("mkdir: {e}"))?;
        }
        let conn = sql(Connection::open(&path))?;
        sql(conn.execute_batch(SCHEMA_SQL))?;
        ensure_is_deleted_column(&conn)?;
        let db_path = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        Ok(Self { conn, db_path })
    }
    /// Count active (non-deleted) indexed files currently stored in `indexed_files`.
    pub fn indexed_file_count(&self) -> Result<usize, String> {
        let count: i64 = sql(self.conn.query_row(
            "SELECT COUNT(*) FROM indexed_files WHERE is_deleted = 0",
            [],
            |r| r.get(0),
        ))?;
        usize::try_from(count).map_err(|e| format!("count {count}: {e}"))
    }
    /// Count soft-deleted files preserved in `indexed_files`.
    pub fn soft_deleted_file_count(&self) -> Result<usize, String> {
        let count: i64 = sql(self.conn.query_row(
            "SELECT COUNT(*) FROM indexed_files WHERE is_deleted = 1",
            [],
            |r| r.get(0),
        ))?;
        usize::try_from(count).map_err(|e| format!("count {count}: {e}"))
    }
    /// Count active indexed vault metadata files (`metadata_only = 1`).
    pub fn vault_metadata_file_count(&self) -> Result<usize, String> {
        let count: i64 = sql(self.conn.query_row(
            "SELECT COUNT(*) FROM indexed_files WHERE is_deleted = 0 AND metadata_only = 1",
            [],
            |r| r.get(0),
        ))?;
        usize::try_from(count).map_err(|e| format!("count {count}: {e}"))
    }
    /// Incrementally synchronize the index with the files currently under `root`.
    ///
    /// Delegates to [`Self::sync_root_with_mode`] using [`FtsSyncMode::ForceHashVerify`]
    /// so G19 same-size/same-mtime detection remains enabled by default.
    pub fn sync_root_incremental(&mut self, root: &Path) -> Result<IncrementalIndexStats, String> {
        self.sync_root_with_mode(root, FtsSyncMode::ForceHashVerify, None)
    }

    /// Synchronize the index with the files currently under `root` using `mode`.
    ///
    /// When `cancel` is set, returns an error without committing a partial transaction.
    pub fn sync_root_with_mode(
        &mut self,
        root: &Path,
        mode: FtsSyncMode,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<IncrementalIndexStats, String> {
        self.sync_root_with_options(root, mode, &[], cancel)
    }

    /// Synchronize the index with `root` using `mode`, enforcing `exclude_prefixes`
    /// (early-pruned without reading) and purging any previously indexed entries
    /// that now fall under excluded prefixes or hard-excluded directories.
    pub fn sync_root_with_options(
        &mut self,
        root: &Path,
        mode: FtsSyncMode,
        exclude_prefixes: &[String],
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<IncrementalIndexStats, String> {
        self.sync_directory_with_guard(
            root,
            &FtsSyncOptions {
                mode,
                exclude_prefixes: exclude_prefixes.to_vec(),
            },
            cancel,
            None::<fn() -> Result<(), String>>,
        )
    }

    /// Synchronize the index with `root` using `options`, enforcing excluded
    /// prefixes and invoking `before_commit` inside the write transaction before
    /// the commit is finalized.
    ///
    /// When all paths under `root` are excluded, directory traversal is skipped
    /// and every previously indexed entry is physically purged.
    pub fn sync_directory_with_guard<F>(
        &mut self,
        root: &Path,
        options: &FtsSyncOptions,
        cancel: Option<&std::sync::atomic::AtomicBool>,
        before_commit: Option<F>,
    ) -> Result<IncrementalIndexStats, String>
    where
        F: FnOnce() -> Result<(), String>,
    {
        if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
            return Err("已取消索引同步".into());
        }
        let mode = options.mode;
        let exclude_prefixes = &options.exclude_prefixes;
        let existing = self.read_existing()?;
        let (mut files, mut stats) = (Vec::new(), zero_stats());
        let mut unverified_prefixes: Vec<String> = Vec::new();
        let mut unverified_paths: BTreeSet<String> = BTreeSet::new();
        if !is_full_root_excluded(exclude_prefixes) {
            self.collect_dir_bounded(
                root,
                "",
                0,
                &mut files,
                exclude_prefixes,
                &mut unverified_prefixes,
                &mut unverified_paths,
                &mut stats,
            )?;
        }
        files.sort_by(|a, b| a.0.cmp(&b.0));
        let excluded_purges: Vec<String> = existing
            .keys()
            .filter(|k| is_excluded_rel(k, exclude_prefixes) || has_hard_excluded_rel(k))
            .cloned()
            .collect();
        let (mut seen, mut prepared) = (BTreeSet::new(), Vec::new());
        for (rel, abs) in files {
            if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
                return Err("已取消索引同步".into());
            }
            stats.scanned_files += 1;
            seen.insert(rel.clone());
            let meta = match fs::metadata(&abs) {
                Ok(meta) => meta,
                Err(_) => {
                    if fs::symlink_metadata(&abs)
                        .err()
                        .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
                    {
                        seen.remove(&rel);
                    } else {
                        unverified_paths.insert(rel.clone());
                        stats.skipped_unreadable_or_truncated += 1;
                    }
                    continue;
                }
            };
            let (size_bytes, modified_nanos) = file_stamp(&meta);
            let vault = is_vault_metadata_only(&abs);
            let prev = existing.get(&rel);
            let same_stamp = prev.is_some_and(|r| {
                !r.is_deleted
                    && r.size_bytes == size_bytes
                    && r.modified_nanos == modified_nanos
                    && r.metadata_only == vault
                    && (r.content_digest == METADATA_ONLY_DIGEST) == vault
            });
            match mode {
                FtsSyncMode::IncrementalStamp => {
                    if same_stamp {
                        stats.skipped_unchanged += 1;
                        continue;
                    }
                }
                FtsSyncMode::ForceHashVerify => {
                    if same_stamp && vault {
                        stats.skipped_unchanged += 1;
                        continue;
                    }
                }
            }
            let content_digest = if vault {
                METADATA_ONLY_DIGEST.to_string()
            } else {
                let digest = match hash_file(&abs) {
                    Ok(digest) => digest,
                    Err(err) => {
                        if is_file_locked_io_error(&err) {
                            unverified_paths.insert(rel.clone());
                            stats.skipped_unreadable_or_truncated += 1;
                            continue;
                        }
                        if fs::symlink_metadata(&abs)
                            .err()
                            .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
                        {
                            seen.remove(&rel);
                        } else {
                            unverified_paths.insert(rel.clone());
                            stats.skipped_unreadable_or_truncated += 1;
                        }
                        continue;
                    }
                };
                let same = prev.is_some_and(|r| {
                    !r.is_deleted && !r.metadata_only && r.content_digest == digest
                });
                if same {
                    stats.skipped_unchanged += 1;
                    continue;
                }
                digest
            };
            let (doc_kind, chunks, metadata_only) =
                match extract_chunks_from_path(&abs, &rel, MAX_EXTRACT_BYTES) {
                    Ok(value) => value,
                    Err(_) => {
                        if fs::symlink_metadata(&abs)
                            .err()
                            .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
                        {
                            seen.remove(&rel);
                        } else {
                            unverified_paths.insert(rel.clone());
                            stats.skipped_unreadable_or_truncated += 1;
                        }
                        continue;
                    }
                };
            prepared.push(PreparedFile {
                rel_path: rel,
                size_bytes,
                modified_nanos,
                content_digest,
                doc_kind,
                metadata_only,
                chunks,
                stamp_only: false,
            });
        }
        if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
            return Err("已取消索引同步".into());
        }
        let removed: Vec<String> = existing
            .keys()
            .filter(|k| {
                let rel = k.as_str();
                !seen.contains(rel)
                    && !unverified_paths.contains(rel)
                    && !excluded_purges.iter().any(|p| p.as_str() == rel)
                    && !is_excluded_rel(rel, exclude_prefixes)
                    && !has_hard_excluded_rel(rel)
                    && !is_under_any_prefix(rel, &unverified_prefixes)
            })
            .cloned()
            .collect();
        self.commit_prepared_with_guard(
            &prepared,
            &removed,
            &excluded_purges,
            &mut stats,
            cancel,
            before_commit,
        )?;
        Ok(stats)
    }
    /// Search active indexed chunks for `query`, returning at most `limit` ranked hits.
    ///
    /// Soft-deleted files are excluded from this active-only query.
    pub fn search(&self, query: &str, limit: usize) -> Result<Vec<Fts5SearchHit>, String> {
        self.search_mode(query, limit, SearchMode::ActiveOnly)
    }
    /// Search indexed chunks, optionally including soft-deleted files.
    ///
    /// When `include_deleted` is `false`, this matches [`Self::search`]. When it is
    /// `true`, hits from both active and soft-deleted files are returned, with
    /// [`Fts5SearchHit::deleted_history`] distinguishing soft-deleted matches.
    pub fn search_with_history(
        &self,
        query: &str,
        limit: usize,
        include_deleted: bool,
    ) -> Result<Vec<Fts5SearchHit>, String> {
        let mode = if include_deleted {
            SearchMode::IncludeDeleted
        } else {
            SearchMode::ActiveOnly
        };
        self.search_mode(query, limit, mode)
    }
    /// Search only soft-deleted files preserved for history.
    pub fn search_deleted_history(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<Fts5SearchHit>, String> {
        self.search_mode(query, limit, SearchMode::DeletedOnly)
    }
    /// Permanently remove all soft-deleted files and their historical chunks.
    ///
    /// Returns the number of purged files.
    pub fn purge_deleted(&mut self) -> Result<usize, String> {
        let tx = sql(self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate))?;
        let deleted_paths: Vec<String> = {
            let mut stmt =
                sql(tx.prepare("SELECT rel_path FROM indexed_files WHERE is_deleted = 1"))?;
            let rows = sql(stmt.query_map([], |row| row.get::<_, String>(0)))?;
            let mut paths = Vec::new();
            for path in rows {
                paths.push(sql(path)?);
            }
            paths
        };
        for rel_path in &deleted_paths {
            delete_chunks(&tx, rel_path)?;
        }
        let purged = sql(tx.execute("DELETE FROM indexed_files WHERE is_deleted = 1", []))?;
        sql(tx.commit())?;
        Ok(purged)
    }
    fn search_mode(
        &self,
        query: &str,
        limit: usize,
        mode: SearchMode,
    ) -> Result<Vec<Fts5SearchHit>, String> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let Some(match_query) = build_fts_match_query(query) else {
            return Ok(Vec::new());
        };
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let filter = match mode {
            SearchMode::ActiveOnly => " AND ifnull(f.is_deleted, 0) = 0",
            SearchMode::IncludeDeleted => "",
            SearchMode::DeletedOnly => " AND ifnull(f.is_deleted, 0) = 1",
        };
        let search_sql = format!("{SEARCH_SELECT_SQL}{filter}{SEARCH_ORDER_LIMIT_SQL}");
        let mut stmt = sql(self.conn.prepare(&search_sql))?;
        let rows = sql(stmt.query_map(params![match_query, limit], |row| {
            let score: f64 = row.get(5)?;
            Ok(Fts5SearchHit {
                content_revision: row.get(8)?,
                rel_path: row.get(0)?,
                container_or_sheet: row.get(1)?,
                page_or_row: row.get(2)?,
                doc_kind: row.get(3)?,
                metadata_only: row.get::<_, i64>(4)? != 0,
                deleted_history: row.get::<_, i64>(7)? != 0,
                score_millis: (-score * 1000.0).round() as i64,
                snippet: truncate_snippet(&row.get::<_, String>(6)?),
            })
        }))?;
        sql(rows.collect::<rusqlite::Result<Vec<_>>>())
    }
    /// Apply dirty paths from `ledger`; rescans the whole root when `need_rescan` is set.
    #[cfg(feature = "directory")]
    pub fn apply_dirty_ledger(
        &mut self,
        root: &Path,
        ledger: &mut DirtyLedger,
    ) -> Result<IncrementalIndexStats, String> {
        self.apply_dirty_ledger_with_options(root, ledger, FtsSyncMode::ForceHashVerify, &[], None)
    }

    /// Apply dirty paths from `ledger` honoring `mode`, `exclude_prefixes`, and `cancel`.
    #[cfg(feature = "directory")]
    pub fn apply_dirty_ledger_with_options(
        &mut self,
        root: &Path,
        ledger: &mut DirtyLedger,
        mode: FtsSyncMode,
        exclude_prefixes: &[String],
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<IncrementalIndexStats, String> {
        if ledger.need_rescan {
            let stats = self.sync_root_with_options(root, mode, exclude_prefixes, cancel)?;
            ledger.need_rescan = false;
            ledger.checkpoint(ledger.checkpoint_epoch + 1);
            return Ok(stats);
        }
        let mut staged = ledger.clone();
        staged.rewrite_paths_after_renames();
        let mut paths: BTreeSet<String> = BTreeSet::new();
        let mut excluded_purges: Vec<String> = Vec::new();
        for p in &staged.dirty_paths {
            if let Some(rel) = normalize_rel_path(p) {
                if is_excluded_rel(&rel, exclude_prefixes) || has_hard_excluded_rel(&rel) {
                    excluded_purges.push(rel);
                } else {
                    paths.insert(rel);
                }
            }
        }
        for (from, to) in &staged.rename_pairs {
            for candidate in [from, to] {
                if let Some(rel) = normalize_rel_path(candidate) {
                    if is_excluded_rel(&rel, exclude_prefixes) || has_hard_excluded_rel(&rel) {
                        excluded_purges.push(rel);
                    } else {
                        paths.insert(rel);
                    }
                }
            }
        }
        let stats = self.apply_path_sets_with_guard(
            root,
            &paths,
            &BTreeSet::new(),
            &excluded_purges,
            mode,
            exclude_prefixes,
            cancel,
            None::<fn() -> Result<(), String>>,
        )?;
        ledger.checkpoint(ledger.checkpoint_epoch + 1);
        Ok(stats)
    }
    /// Apply reconciled watch changes; an `UnknownGap` entry triggers a full root rescan.
    #[cfg(feature = "directory")]
    pub fn apply_watch_changes(
        &mut self,
        root: &Path,
        changes: &[ReconciledWatchChange],
    ) -> Result<IncrementalIndexStats, String> {
        self.apply_watch_changes_with_options(root, changes, &FtsSyncOptions::default(), None)
    }

    /// Apply reconciled watch changes honoring FTS5 synchronization `options` and `cancel`.
    #[cfg(feature = "directory")]
    pub fn apply_watch_changes_with_options(
        &mut self,
        root: &Path,
        changes: &[ReconciledWatchChange],
        options: &FtsSyncOptions,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<IncrementalIndexStats, String> {
        self.apply_watch_changes_with_guard(
            root,
            changes,
            options,
            cancel,
            None::<fn() -> Result<(), String>>,
        )
    }

    /// Apply reconciled watch changes honoring FTS5 synchronization `options`,
    /// `cancel`, and an optional `before_commit` guard executed before the
    /// transaction is committed.
    ///
    /// A full-root exclusion or an `UnknownGap` entry falls back to
    /// [`Self::sync_directory_with_guard`].
    #[cfg(feature = "directory")]
    pub fn apply_watch_changes_with_guard<F>(
        &mut self,
        root: &Path,
        changes: &[ReconciledWatchChange],
        options: &FtsSyncOptions,
        cancel: Option<&std::sync::atomic::AtomicBool>,
        before_commit: Option<F>,
    ) -> Result<IncrementalIndexStats, String>
    where
        F: FnOnce() -> Result<(), String>,
    {
        if is_full_root_excluded(&options.exclude_prefixes) {
            return self.sync_directory_with_guard(root, options, cancel, before_commit);
        }
        let mut upserts: BTreeSet<String> = BTreeSet::new();
        let mut removals: BTreeSet<String> = BTreeSet::new();
        let mut excluded_purges: Vec<String> = Vec::new();
        let mut has_unknown_gap = false;
        for change in changes {
            let rel = normalize_rel_path(&change.rel_path);
            match &change.kind {
                ObservedChangeKind::Removed => {
                    if let Some(rel) = rel {
                        if is_excluded_rel(&rel, &options.exclude_prefixes)
                            || has_hard_excluded_rel(&rel)
                        {
                            excluded_purges.push(rel);
                        } else {
                            removals.insert(rel);
                        }
                    }
                }
                ObservedChangeKind::Updated => {
                    if let Some(rel) = rel {
                        if is_excluded_rel(&rel, &options.exclude_prefixes)
                            || has_hard_excluded_rel(&rel)
                        {
                            excluded_purges.push(rel);
                        } else {
                            upserts.insert(rel);
                        }
                    }
                }
                ObservedChangeKind::MovedFrom { from } => {
                    if let Some(rel) = rel {
                        if is_excluded_rel(&rel, &options.exclude_prefixes)
                            || has_hard_excluded_rel(&rel)
                        {
                            excluded_purges.push(rel);
                        } else {
                            upserts.insert(rel);
                        }
                    }
                    if let Some(from) = normalize_rel_path(from) {
                        if is_excluded_rel(&from, &options.exclude_prefixes)
                            || has_hard_excluded_rel(&from)
                        {
                            excluded_purges.push(from);
                        } else {
                            removals.insert(from);
                        }
                    }
                }
                ObservedChangeKind::UnknownGap { .. } => has_unknown_gap = true,
            }
        }
        if has_unknown_gap {
            return self.sync_directory_with_guard(root, options, cancel, before_commit);
        }
        for p in &upserts {
            removals.remove(p);
        }
        self.apply_path_sets_with_guard(
            root,
            &upserts,
            &removals,
            &excluded_purges,
            options.mode,
            &options.exclude_prefixes,
            cancel,
            before_commit,
        )
    }
    /// Sync the FTS5 index and mirror its entries into the index store at `store_dir`.
    #[cfg(feature = "directory")]
    pub fn sync_with_index_store(
        &mut self,
        root: &Path,
        store_dir: &Path,
    ) -> Result<(IncrementalIndexStats, usize), String> {
        std::fs::create_dir_all(store_dir)
            .map_err(|error| format!("create index store dir {}: {error}", store_dir.display()))?;
        let stats = self.sync_root_incremental(root)?;
        let mut stmt = sql(self.conn.prepare(
            "SELECT rel_path, size_bytes, modified_nanos, content_digest \
             FROM indexed_files WHERE is_deleted = 0 ORDER BY rel_path",
        ))?;
        let rows = sql(stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Option<i64>>(2)?,
                row.get::<_, String>(3)?,
            ))
        }))?;
        let (mut entries, mut current) = (Vec::new(), BTreeSet::new());
        for row in rows {
            let (rel, size, mt, digest) = sql(row)?;
            current.insert(rel.clone());
            let rev = ContentRevision(digest);
            entries.push(IndexEntry {
                rel_path: rel,
                content_revision: rev.clone(),
                parser_version: "fts5-search-v1".to_string(),
                parsed_digest: rev,
                stamp_len: u64::try_from(size).unwrap_or(0),
                modified_nanos: mt.and_then(|n| u64::try_from(n).ok()),
            });
        }
        drop(stmt);
        let (mut state, _) = open_or_recover_store(store_dir, "fts5");
        let deletes: Vec<String> = state
            .entries
            .keys()
            .filter(|k| !current.contains(k.as_str()))
            .cloned()
            .collect();
        let committed = entries.len();
        commit_entries_txn_with_deletes(store_dir, &mut state, entries, &deletes, false)?;
        Ok((stats, committed))
    }
    #[cfg(feature = "directory")]
    #[allow(clippy::too_many_arguments)]
    fn apply_path_sets_with_guard<F>(
        &mut self,
        root: &Path,
        upserts: &BTreeSet<String>,
        removals: &BTreeSet<String>,
        excluded_purges: &[String],
        mode: FtsSyncMode,
        exclude_prefixes: &[String],
        cancel: Option<&std::sync::atomic::AtomicBool>,
        before_commit: Option<F>,
    ) -> Result<IncrementalIndexStats, String>
    where
        F: FnOnce() -> Result<(), String>,
    {
        enum SafePath {
            Valid(PathBuf),
            InvalidOrReparse,
            Unreadable,
        }
        fn is_safe_contained_non_reparse_path(root: &Path, rel: &str) -> SafePath {
            if rel.is_empty()
                || rel.contains('\\')
                || rel
                    .split('/')
                    .any(|part| part.is_empty() || part == "." || part == "..")
            {
                return SafePath::InvalidOrReparse;
            }
            let rel_path = Path::new(rel);
            if rel_path.is_absolute() {
                return SafePath::InvalidOrReparse;
            }
            let mut cur = root.to_path_buf();
            for component in rel_path.components() {
                let std::path::Component::Normal(segment) = component else {
                    return SafePath::InvalidOrReparse;
                };
                cur.push(segment);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if is_symlink_or_reparse(&meta) {
                            return SafePath::InvalidOrReparse;
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => return SafePath::Unreadable,
                }
            }
            SafePath::Valid(cur)
        }
        let (mut stats, mut prepared, mut missing) = (zero_stats(), Vec::new(), Vec::new());
        let mut excluded_purges: Vec<String> = excluded_purges.to_vec();
        let mut unverified_prefixes: Vec<String> = Vec::new();
        let mut unverified_paths: BTreeSet<String> = BTreeSet::new();
        let mut extra_removals: BTreeSet<String> = BTreeSet::new();
        let mut upsert_files: BTreeMap<String, PathBuf> = BTreeMap::new();
        for rel in upserts {
            if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
                return Err("已取消索引同步".into());
            }
            if is_excluded_rel(rel, exclude_prefixes) || has_hard_excluded_rel(rel) {
                excluded_purges.push(rel.clone());
                continue;
            }
            let abs = match is_safe_contained_non_reparse_path(root, rel) {
                SafePath::Valid(abs) => abs,
                SafePath::InvalidOrReparse => {
                    missing.push(rel.clone());
                    continue;
                }
                SafePath::Unreadable => {
                    unverified_paths.insert(rel.clone());
                    unverified_prefixes.push(rel.clone());
                    stats.skipped_unreadable_or_truncated += 1;
                    continue;
                }
            };
            let meta = match fs::symlink_metadata(&abs) {
                Ok(meta) => meta,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    missing.push(rel.clone());
                    continue;
                }
                Err(_) => {
                    unverified_paths.insert(rel.clone());
                    unverified_prefixes.push(rel.clone());
                    stats.skipped_unreadable_or_truncated += 1;
                    continue;
                }
            };
            if is_symlink_or_reparse(&meta) || is_cloud_placeholder_meta(&meta) {
                missing.push(rel.clone());
                continue;
            }
            if meta.is_dir() {
                let pattern = format!("{}/%", escape_like_pattern(rel));
                let mut active: BTreeSet<String> = BTreeSet::new();
                {
                    let mut stmt = sql(self.conn.prepare(
                        "SELECT rel_path FROM indexed_files \
                         WHERE is_deleted = 0 AND rel_path LIKE ?1 ESCAPE '\\'",
                    ))?;
                    let rows =
                        sql(stmt.query_map(params![pattern], |row| row.get::<_, String>(0)))?;
                    for row in rows {
                        active.insert(sql(row)?);
                    }
                }
                let mut collected: BTreeSet<String> = BTreeSet::new();
                let base_depth = rel.split('/').count();
                let mut stack: Vec<(PathBuf, String, usize)> = vec![(abs, rel.clone(), base_depth)];
                while let Some((dir_path, dir_rel, depth)) = stack.pop() {
                    if depth >= MAX_WALK_DEPTH {
                        unverified_prefixes.push(dir_rel);
                        stats.skipped_unreadable_or_truncated += 1;
                        continue;
                    }
                    let read = match fs::read_dir(&dir_path) {
                        Ok(read) => read,
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(_) => {
                            unverified_prefixes.push(dir_rel);
                            stats.skipped_unreadable_or_truncated += 1;
                            continue;
                        }
                    };
                    let mut entries = match read.collect::<Result<Vec<_>, _>>() {
                        Ok(entries) => entries,
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(_) => {
                            unverified_prefixes.push(dir_rel);
                            stats.skipped_unreadable_or_truncated += 1;
                            continue;
                        }
                    };
                    entries.sort_by_key(|entry| entry.file_name());
                    for entry in entries {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        let path = entry.path();
                        let child_rel = format!("{dir_rel}/{name}");
                        if is_hard_excluded_seg(&name)
                            || is_excluded_rel(&child_rel, exclude_prefixes)
                        {
                            continue;
                        }
                        let entry_meta = match fs::symlink_metadata(&path) {
                            Ok(entry_meta) => entry_meta,
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                            Err(_) => {
                                unverified_paths.insert(child_rel.clone());
                                unverified_prefixes.push(child_rel);
                                stats.skipped_unreadable_or_truncated += 1;
                                continue;
                            }
                        };
                        if is_symlink_or_reparse(&entry_meta)
                            || is_cloud_placeholder_meta(&entry_meta)
                        {
                            continue;
                        }
                        if entry_meta.is_dir() {
                            if depth + 1 >= MAX_WALK_DEPTH {
                                unverified_prefixes.push(child_rel);
                                stats.skipped_unreadable_or_truncated += 1;
                            } else {
                                stack.push((path, child_rel, depth + 1));
                            }
                            continue;
                        }
                        if !entry_meta.file_type().is_file() || self.is_own_db_file(&path) {
                            continue;
                        }
                        collected.insert(child_rel.clone());
                        upsert_files.insert(child_rel, path);
                    }
                }
                for stale in active {
                    if collected.contains(&stale) {
                        continue;
                    }
                    if is_excluded_rel(&stale, exclude_prefixes) || has_hard_excluded_rel(&stale) {
                        excluded_purges.push(stale);
                        continue;
                    }
                    if unverified_paths.contains(&stale)
                        || is_under_any_prefix(&stale, &unverified_prefixes)
                    {
                        continue;
                    }
                    extra_removals.insert(stale);
                }
                continue;
            }
            if !meta.file_type().is_file() || self.is_own_db_file(&abs) {
                missing.push(rel.clone());
                continue;
            }
            upsert_files.insert(rel.clone(), abs);
        }
        for (rel, abs) in &upsert_files {
            if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
                return Err("已取消索引同步".into());
            }
            stats.scanned_files += 1;
            let meta = match fs::metadata(abs) {
                Ok(meta) => meta,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    missing.push(rel.clone());
                    continue;
                }
                Err(_) => {
                    unverified_paths.insert(rel.clone());
                    unverified_prefixes.push(rel.clone());
                    stats.skipped_unreadable_or_truncated += 1;
                    continue;
                }
            };
            let (size_bytes, modified_nanos) = file_stamp(&meta);
            let prev = read_path_sync_row(&self.conn, rel)?;
            if is_vault_metadata_only(abs) {
                let unchanged = prev.as_ref().is_some_and(
                    |(prev_size, prev_modified, digest, _doc_kind, metadata_only, is_deleted)| {
                        !*is_deleted
                            && *metadata_only
                            && digest.as_str() == METADATA_ONLY_DIGEST
                            && *prev_size == size_bytes
                            && *prev_modified == modified_nanos
                    },
                );
                if unchanged {
                    stats.skipped_unchanged += 1;
                    continue;
                }
                let (doc_kind, chunks, metadata_only) =
                    match extract_chunks_from_path(abs, rel, MAX_EXTRACT_BYTES) {
                        Ok(value) => value,
                        Err(_) => {
                            if fs::symlink_metadata(abs)
                                .err()
                                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
                            {
                                missing.push(rel.clone());
                            } else {
                                unverified_paths.insert(rel.clone());
                                unverified_prefixes.push(rel.clone());
                                stats.skipped_unreadable_or_truncated += 1;
                            }
                            continue;
                        }
                    };
                prepared.push(PreparedFile {
                    rel_path: rel.clone(),
                    size_bytes,
                    modified_nanos,
                    content_digest: METADATA_ONLY_DIGEST.to_string(),
                    doc_kind,
                    metadata_only,
                    chunks,
                    stamp_only: false,
                });
            } else {
                let stamp_same = prev.as_ref().is_some_and(
                    |(prev_size, prev_modified, _digest, _doc_kind, metadata_only, is_deleted)| {
                        !*is_deleted
                            && !*metadata_only
                            && *prev_size == size_bytes
                            && *prev_modified == modified_nanos
                    },
                );
                if mode == FtsSyncMode::IncrementalStamp && stamp_same {
                    stats.skipped_unchanged += 1;
                    continue;
                }
                let content_digest = match hash_file(abs) {
                    Ok(digest) => digest,
                    Err(err) => {
                        if is_file_locked_io_error(&err) {
                            unverified_paths.insert(rel.clone());
                            unverified_prefixes.push(rel.clone());
                            stats.skipped_unreadable_or_truncated += 1;
                            continue;
                        }
                        if fs::symlink_metadata(abs)
                            .err()
                            .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
                        {
                            missing.push(rel.clone());
                        } else {
                            unverified_paths.insert(rel.clone());
                            unverified_prefixes.push(rel.clone());
                            stats.skipped_unreadable_or_truncated += 1;
                        }
                        continue;
                    }
                };
                let mut stamp_only_row = None;
                if let Some((_, _, prev_digest, prev_doc_kind, metadata_only, is_deleted)) = prev {
                    if !is_deleted && !metadata_only && prev_digest == content_digest {
                        stamp_only_row = Some(PreparedFile {
                            rel_path: rel.clone(),
                            size_bytes,
                            modified_nanos,
                            content_digest: content_digest.clone(),
                            doc_kind: prev_doc_kind,
                            metadata_only,
                            chunks: Vec::new(),
                            stamp_only: true,
                        });
                    }
                }
                if let Some(row) = stamp_only_row {
                    prepared.push(row);
                    stats.skipped_unchanged += 1;
                    continue;
                }
                let (doc_kind, chunks, metadata_only) =
                    match extract_chunks_from_path(abs, rel, MAX_EXTRACT_BYTES) {
                        Ok(value) => value,
                        Err(_) => {
                            if fs::symlink_metadata(abs)
                                .err()
                                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
                            {
                                missing.push(rel.clone());
                            } else {
                                unverified_paths.insert(rel.clone());
                                unverified_prefixes.push(rel.clone());
                                stats.skipped_unreadable_or_truncated += 1;
                            }
                            continue;
                        }
                    };
                prepared.push(PreparedFile {
                    rel_path: rel.clone(),
                    size_bytes,
                    modified_nanos,
                    content_digest,
                    doc_kind,
                    metadata_only,
                    chunks,
                    stamp_only: false,
                });
            }
        }
        let to_remove: Vec<String> = removals
            .iter()
            .chain(missing.iter())
            .chain(extra_removals.iter())
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter(|rel| {
                !unverified_paths.contains(rel) && !is_under_any_prefix(rel, &unverified_prefixes)
            })
            .collect();
        self.commit_prepared_with_guard(
            &prepared,
            &to_remove,
            &excluded_purges,
            &mut stats,
            cancel,
            before_commit,
        )?;
        Ok(stats)
    }
    fn commit_prepared_with_guard<F>(
        &mut self,
        prepared: &[PreparedFile],
        removals: &[String],
        excluded_purges: &[String],
        stats: &mut IncrementalIndexStats,
        cancel: Option<&std::sync::atomic::AtomicBool>,
        before_commit: Option<F>,
    ) -> Result<(), String>
    where
        F: FnOnce() -> Result<(), String>,
    {
        let tx = sql(self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate))?;
        for file in prepared {
            if file.stamp_only {
                upsert_file(&tx, file)?;
                continue;
            }
            delete_chunks(&tx, &file.rel_path)?;
            stats.indexed_chunks += insert_chunks(&tx, &file.rel_path, &file.chunks)?;
            upsert_file(&tx, file)?;
            stats.indexed_or_updated += 1;
        }
        for rel_path in excluded_purges {
            let descendant_pattern = format!("{}/%", escape_like_pattern(rel_path));
            let matched: Vec<String> = {
                let mut stmt = sql(tx.prepare(
                    "SELECT rel_path FROM indexed_files \
                     WHERE rel_path = ?1 OR rel_path LIKE ?2 ESCAPE '\\'",
                ))?;
                let rows = sql(
                    stmt.query_map(params![rel_path, descendant_pattern], |row| {
                        row.get::<_, String>(0)
                    }),
                )?;
                let mut paths = Vec::new();
                for row in rows {
                    paths.push(sql(row)?);
                }
                paths
            };
            for path in &matched {
                delete_chunks(&tx, path)?;
            }
            sql(tx.execute(
                "DELETE FROM indexed_files \
                 WHERE rel_path = ?1 OR rel_path LIKE ?2 ESCAPE '\\'",
                params![rel_path, descendant_pattern],
            ))?;
        }
        for rel_path in removals {
            let descendant_pattern = format!("{}/%", escape_like_pattern(rel_path));
            let updated = sql(tx.execute(
                "UPDATE indexed_files SET is_deleted = 1 \
                 WHERE is_deleted = 0 AND (rel_path = ?1 OR rel_path LIKE ?2 ESCAPE '\\')",
                params![rel_path, descendant_pattern],
            ))?;
            stats.removed_files += updated;
        }
        if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
            let _ = tx.rollback();
            return Err("已取消索引同步".into());
        }
        if let Some(check) = before_commit {
            if let Err(reason) = check() {
                let _ = tx.rollback();
                return Err(reason);
            }
        }
        sql(tx.commit())
    }
    fn is_own_db_file(&self, path: &Path) -> bool {
        if path == self.db_path {
            return true;
        }
        let (Some(name), Some(db)) = (
            path.file_name().and_then(|n| n.to_str()),
            self.db_path.file_name().and_then(|n| n.to_str()),
        ) else {
            return false;
        };
        let sidecar = name
            .strip_prefix(db)
            .is_some_and(|rest| matches!(rest, "" | "-wal" | "-shm" | "-journal"));
        sidecar
            && match (path.parent(), self.db_path.parent()) {
                (Some(a), Some(b)) => {
                    fs::canonicalize(a).unwrap_or_else(|_| a.to_path_buf())
                        == fs::canonicalize(b).unwrap_or_else(|_| b.to_path_buf())
                }
                _ => false,
            }
    }
    #[allow(clippy::too_many_arguments)]
    fn collect_dir_bounded(
        &self,
        dir: &Path,
        prefix: &str,
        depth: usize,
        out: &mut Vec<(String, PathBuf)>,
        exclude_prefixes: &[String],
        unverified_prefixes: &mut Vec<String>,
        unverified_paths: &mut BTreeSet<String>,
        stats: &mut IncrementalIndexStats,
    ) -> Result<(), String> {
        if depth > MAX_WALK_DEPTH {
            return Ok(());
        }
        let read = match fs::read_dir(dir) {
            Ok(read) => read,
            Err(err) => {
                if depth == 0 {
                    return Err(format!("{}: {err}", dir.display()));
                }
                if err.kind() != std::io::ErrorKind::NotFound {
                    unverified_prefixes.push(prefix.to_string());
                    stats.skipped_unreadable_or_truncated += 1;
                }
                return Ok(());
            }
        };
        let mut entries = match read.collect::<Result<Vec<_>, _>>() {
            Ok(entries) => entries,
            Err(err) => {
                if depth == 0 {
                    return Err(format!("read_dir entry {}: {err}", dir.display()));
                }
                if err.kind() != std::io::ErrorKind::NotFound {
                    unverified_prefixes.push(prefix.to_string());
                    stats.skipped_unreadable_or_truncated += 1;
                }
                return Ok(());
            }
        };
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if is_hard_excluded_seg(&name) || is_excluded_rel(&rel, exclude_prefixes) {
                continue;
            }
            let meta = match fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(err) => {
                    if err.kind() != std::io::ErrorKind::NotFound {
                        unverified_paths.insert(rel.clone());
                        unverified_prefixes.push(rel);
                        stats.skipped_unreadable_or_truncated += 1;
                    }
                    continue;
                }
            };
            let ft = meta.file_type();
            if is_symlink_or_reparse(&meta) || is_cloud_placeholder_meta(&meta) {
                continue;
            }
            if ft.is_dir() {
                if depth >= MAX_WALK_DEPTH {
                    unverified_prefixes.push(rel);
                    stats.skipped_unreadable_or_truncated += 1;
                } else {
                    self.collect_dir_bounded(
                        &path,
                        &rel,
                        depth + 1,
                        out,
                        exclude_prefixes,
                        unverified_prefixes,
                        unverified_paths,
                        stats,
                    )?;
                }
            } else if ft.is_file() && !self.is_own_db_file(&path) {
                out.push((rel, path));
            }
        }
        Ok(())
    }
    fn read_existing(&self) -> Result<BTreeMap<String, ExistingRow>, String> {
        let mut stmt = sql(self.conn.prepare(
            "SELECT rel_path, size_bytes, modified_nanos, content_digest, metadata_only, \
             is_deleted FROM indexed_files",
        ))?;
        let rows = sql(stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Option<i64>>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)? != 0,
                row.get::<_, i64>(5)? != 0,
            ))
        }))?;
        let mut map = BTreeMap::new();
        for row in rows {
            let (p, size, mt, digest, meta_only, is_deleted) = sql(row)?;
            map.insert(
                p,
                ExistingRow {
                    size_bytes: size,
                    modified_nanos: mt,
                    content_digest: digest,
                    metadata_only: meta_only,
                    is_deleted,
                },
            );
        }
        Ok(map)
    }
}
fn sql<T>(r: rusqlite::Result<T>) -> Result<T, String> {
    r.map_err(|e| format!("db: {e}"))
}
fn ensure_is_deleted_column(conn: &Connection) -> Result<(), String> {
    let has_is_deleted = {
        let mut stmt = sql(conn.prepare("PRAGMA table_info(indexed_files)"))?;
        let rows = sql(stmt.query_map([], |row| row.get::<_, String>(1)))?;
        let mut found = false;
        for name in rows {
            if sql(name)? == "is_deleted" {
                found = true;
                break;
            }
        }
        found
    };
    if !has_is_deleted {
        sql(conn.execute(
            "ALTER TABLE indexed_files ADD COLUMN is_deleted INTEGER NOT NULL DEFAULT 0",
            [],
        ))?;
    }
    Ok(())
}
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink() || windows_reparse_point(meta)
}

#[cfg(windows)]
fn windows_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt as _;
    (meta.file_attributes() & 0x0400) != 0
}

#[cfg(not(windows))]
fn windows_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}

fn escape_like_pattern(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

#[cfg(feature = "directory")]
fn is_cloud_placeholder_meta(meta: &fs::Metadata) -> bool {
    diff_local::is_cloud_placeholder(meta)
}

#[cfg(not(feature = "directory"))]
fn is_cloud_placeholder_meta(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
        const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
        const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
        if meta.is_dir() {
            return false;
        }
        meta.file_attributes()
            & (FILE_ATTRIBUTE_OFFLINE
                | FILE_ATTRIBUTE_RECALL_ON_OPEN
                | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)
            != 0
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt as _;
        const SF_DATALESS: u32 = 0x4000_0000;
        meta.is_file() && (meta.st_flags() & SF_DATALESS) != 0
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = meta;
        false
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = meta;
        false
    }
}
#[cfg(feature = "directory")]
type PathSyncRow = (i64, Option<i64>, String, String, bool, bool);

#[cfg(feature = "directory")]
fn read_path_sync_row(conn: &Connection, rel_path: &str) -> Result<Option<PathSyncRow>, String> {
    let mut stmt = sql(conn.prepare(
        "SELECT size_bytes, modified_nanos, content_digest, doc_kind, metadata_only, \
         is_deleted FROM indexed_files WHERE rel_path = ?1",
    ))?;
    let mut rows = sql(stmt.query(params![rel_path]))?;
    match sql(rows.next())? {
        Some(row) => {
            let size_bytes: i64 = sql(row.get(0))?;
            let modified_nanos: Option<i64> = sql(row.get(1))?;
            let content_digest: String = sql(row.get(2))?;
            let doc_kind: String = sql(row.get(3))?;
            let metadata_only: i64 = sql(row.get(4))?;
            let is_deleted: i64 = sql(row.get(5))?;
            Ok(Some((
                size_bytes,
                modified_nanos,
                content_digest,
                doc_kind,
                metadata_only != 0,
                is_deleted != 0,
            )))
        }
        None => Ok(None),
    }
}

#[cfg(feature = "directory")]
fn is_file_locked_io_error(err: &std::io::Error) -> bool {
    diff_local::is_file_locked_or_sharing_error(err)
}

#[cfg(not(feature = "directory"))]
fn is_file_locked_io_error(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::WouldBlock {
        return true;
    }
    is_file_locked_raw_os_error(err.raw_os_error())
}

#[cfg(all(not(feature = "directory"), windows))]
fn is_file_locked_raw_os_error(raw: Option<i32>) -> bool {
    matches!(raw, Some(32 | 33))
}

#[cfg(all(not(feature = "directory"), target_os = "linux"))]
fn is_file_locked_raw_os_error(raw: Option<i32>) -> bool {
    matches!(raw, Some(11 | 16 | 26))
}

#[cfg(all(
    not(feature = "directory"),
    any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )
))]
fn is_file_locked_raw_os_error(raw: Option<i32>) -> bool {
    matches!(raw, Some(35 | 16 | 26))
}

#[cfg(all(
    not(feature = "directory"),
    unix,
    not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))
))]
fn is_file_locked_raw_os_error(raw: Option<i32>) -> bool {
    matches!(raw, Some(16 | 26))
}

#[cfg(all(not(feature = "directory"), not(any(windows, unix))))]
fn is_file_locked_raw_os_error(_raw: Option<i32>) -> bool {
    false
}

fn zero_stats() -> IncrementalIndexStats {
    IncrementalIndexStats {
        scanned_files: 0,
        indexed_or_updated: 0,
        skipped_unchanged: 0,
        removed_files: 0,
        indexed_chunks: 0,
        skipped_unreadable_or_truncated: 0,
    }
}
fn file_stamp(meta: &fs::Metadata) -> (i64, Option<i64>) {
    let size = i64::try_from(meta.len()).unwrap_or(i64::MAX);
    let modified = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok());
    (
        size,
        modified.map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX)),
    )
}
fn hash_file(path: &Path) -> Result<String, std::io::Error> {
    let file = File::open(path)?;
    ContentRevision::of_reader(file).map(|r| r.as_str().to_string())
}
fn delete_chunks(conn: &Connection, rel_path: &str) -> Result<(), String> {
    let fts_sql = "DELETE FROM fts_chunks WHERE chunk_id IN \
        (SELECT chunk_id FROM chunks_store WHERE rel_path = ?1)";
    sql(conn.execute(fts_sql, params![rel_path]))?;
    sql(conn.execute(
        "DELETE FROM chunks_store WHERE rel_path = ?1",
        params![rel_path],
    ))?;
    Ok(())
}
fn insert_chunks(
    conn: &Connection,
    rel_path: &str,
    chunks: &[ExtractedChunk],
) -> Result<usize, String> {
    let mut store = sql(conn.prepare(
        "INSERT INTO chunks_store (rel_path, container_or_sheet, page_or_row, doc_kind, snippet) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
    ))?;
    let mut fts = sql(conn.prepare("INSERT INTO fts_chunks (chunk_id, body) VALUES (?1, ?2)"))?;
    for chunk in chunks {
        sql(store.execute(params![
            rel_path,
            chunk.container_or_sheet.as_str(),
            chunk.page_or_row.as_str(),
            chunk.doc_kind.as_str(),
            chunk.text.as_str()
        ]))?;
        let body = build_fts_tokens(&chunk.text);
        sql(fts.execute(params![conn.last_insert_rowid(), body.as_str()]))?;
    }
    Ok(chunks.len())
}
fn upsert_file(conn: &Connection, file: &PreparedFile) -> Result<(), String> {
    let metadata_only = if file.metadata_only { 1_i64 } else { 0_i64 };
    sql(conn.execute(
        "INSERT INTO indexed_files \
         (rel_path, size_bytes, modified_nanos, content_digest, doc_kind, metadata_only, \
          is_deleted) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0) \
         ON CONFLICT(rel_path) DO UPDATE SET size_bytes = excluded.size_bytes, \
         modified_nanos = excluded.modified_nanos, content_digest = excluded.content_digest, \
         doc_kind = excluded.doc_kind, metadata_only = excluded.metadata_only, \
         is_deleted = 0",
        params![
            file.rel_path.as_str(),
            file.size_bytes,
            file.modified_nanos,
            file.content_digest.as_str(),
            file.doc_kind.as_str(),
            metadata_only
        ],
    ))?;
    Ok(())
}
fn truncate_snippet(text: &str) -> String {
    text.chars().take(MAX_SNIPPET_CHARS).collect()
}
#[cfg(feature = "directory")]
fn normalize_rel_path(raw: &str) -> Option<String> {
    let rel = raw.replace('\\', "/").trim_start_matches("./").to_string();
    let bad = rel.is_empty()
        || Path::new(&rel).is_absolute()
        || rel
            .split('/')
            .any(|p| p.is_empty() || p == "." || p == "..");
    (!bad).then_some(rel)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn temp_root(tag: &str) -> PathBuf {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!("fts5_{tag}_{}_{stamp}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        root
    }
    #[test]
    fn open_sync_vault_privacy_and_bilingual_search_roundtrip() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!("fts5_{}_{stamp}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let db_path = root.join(".diffspan-fts").join("fts5.db");
        fs::write(
            root.join("guide.txt"),
            "DiffSpan search engine\n差异计算引擎",
        )
        .unwrap();
        fs::write(root.join("secret.dsvault"), "TOPSECRETVAULT").unwrap();
        let mut index = Fts5WorkspaceIndex::open(&db_path).unwrap();
        let stats = index.sync_root_incremental(&root).unwrap();
        assert_eq!((stats.scanned_files, stats.indexed_or_updated), (2, 2));
        assert_eq!((stats.skipped_unchanged, stats.indexed_chunks), (0, 2));
        let en = index.search("engine", 10).unwrap();
        let zh = index.search("计算引擎", 10).unwrap();
        let vault = index.search("secret", 10).unwrap();
        assert_eq!((en.len(), en[0].rel_path.as_str()), (1, "guide.txt"));
        assert_eq!((zh.len(), zh[0].rel_path.as_str()), (1, "guide.txt"));
        assert_eq!((vault.len(), vault[0].metadata_only), (1, true));
        assert_eq!(vault[0].doc_kind, "vault_metadata");
        assert!(index.search("TOPSECRETVAULT", 10).unwrap().is_empty());
        assert!(index.search("   ", 10).unwrap().is_empty());
        assert_eq!(index.indexed_file_count().unwrap(), 2);
        let second = index.sync_root_incremental(&root).unwrap();
        assert_eq!(
            (second.skipped_unchanged, second.indexed_or_updated),
            (2, 0)
        );
        drop(index);
        let reopened = Fts5WorkspaceIndex::open(&db_path).unwrap();
        assert_eq!(reopened.indexed_file_count().unwrap(), 2);
        drop(reopened);
        let _ = fs::remove_dir_all(&root);
    }
    #[test]
    fn open_migrates_legacy_schema_without_is_deleted_column() {
        let root = temp_root("legacy_migration");
        let db_path = root.join(".diffspan-fts").join("fts5.db");
        fs::create_dir_all(db_path.parent().unwrap()).unwrap();
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE indexed_files (rel_path TEXT PRIMARY KEY, size_bytes INTEGER NOT NULL, \
             modified_nanos INTEGER, content_digest TEXT NOT NULL, doc_kind TEXT NOT NULL, \
             metadata_only INTEGER NOT NULL); \
             INSERT INTO indexed_files (rel_path, size_bytes, modified_nanos, content_digest, \
             doc_kind, metadata_only) VALUES ('legacy.txt', 5, 1, 'legacy-digest', 'text', 0);",
        )
        .unwrap();
        drop(conn);
        let mut index = Fts5WorkspaceIndex::open(&db_path).unwrap();
        assert_eq!(index.indexed_file_count().unwrap(), 1);
        fs::write(root.join("legacy.txt"), "LegacyMigratedToken").unwrap();
        let stats = index.sync_root_incremental(&root).unwrap();
        assert_eq!(
            (stats.indexed_or_updated, stats.skipped_unchanged),
            (1, 0),
            "{stats:?}"
        );
        let hits = index.search("LegacyMigratedToken", 10).unwrap();
        assert_eq!((hits.len(), hits[0].deleted_history), (1, false));
        fs::remove_file(root.join("legacy.txt")).unwrap();
        let removed = index.sync_root_incremental(&root).unwrap();
        assert_eq!(removed.removed_files, 1, "{removed:?}");
        assert_eq!(index.indexed_file_count().unwrap(), 0);
        assert_eq!(index.soft_deleted_file_count().unwrap(), 1);
        assert!(index.search("LegacyMigratedToken", 10).unwrap().is_empty());
        let history = index
            .search_deleted_history("LegacyMigratedToken", 10)
            .unwrap();
        assert_eq!(history.len(), 1);
        assert!(history[0].deleted_history);
        drop(index);
        let _ = fs::remove_dir_all(&root);
    }
    #[test]
    fn soft_delete_preserves_history_restores_and_purges() {
        let root = temp_root("soft_delete");
        let db_path = root.join(".diffspan-fts").join("fts5.db");
        fs::write(root.join("history.txt"), "HistoricalPreserveToken").unwrap();
        let mut index = Fts5WorkspaceIndex::open(&db_path).unwrap();
        let first = index.sync_root_incremental(&root).unwrap();
        assert_eq!((first.indexed_or_updated, first.removed_files), (1, 0));
        let active = index.search("HistoricalPreserveToken", 10).unwrap();
        assert_eq!((active.len(), active[0].deleted_history), (1, false));

        fs::remove_file(root.join("history.txt")).unwrap();
        let deleted = index.sync_root_incremental(&root).unwrap();
        assert_eq!(
            (deleted.removed_files, deleted.indexed_or_updated),
            (1, 0),
            "{deleted:?}"
        );
        assert_eq!(index.indexed_file_count().unwrap(), 0);
        assert_eq!(index.soft_deleted_file_count().unwrap(), 1);
        assert!(index
            .search("HistoricalPreserveToken", 10)
            .unwrap()
            .is_empty());
        assert!(index
            .search_with_history("HistoricalPreserveToken", 10, false)
            .unwrap()
            .is_empty());
        let history_only = index
            .search_deleted_history("HistoricalPreserveToken", 10)
            .unwrap();
        assert_eq!(history_only.len(), 1);
        assert_eq!(history_only[0].rel_path, "history.txt");
        assert!(history_only[0].deleted_history);
        let combined = index
            .search_with_history("HistoricalPreserveToken", 10, true)
            .unwrap();
        assert_eq!(combined.len(), 1);
        assert!(combined[0].deleted_history);

        fs::write(root.join("history.txt"), "HistoricalPreserveToken").unwrap();
        let restored = index.sync_root_incremental(&root).unwrap();
        assert_eq!(
            (restored.indexed_or_updated, restored.skipped_unchanged),
            (1, 0),
            "{restored:?}"
        );
        assert_eq!(index.indexed_file_count().unwrap(), 1);
        assert_eq!(index.soft_deleted_file_count().unwrap(), 0);
        let active_again = index.search("HistoricalPreserveToken", 10).unwrap();
        assert_eq!(
            (active_again.len(), active_again[0].deleted_history),
            (1, false)
        );
        assert!(index
            .search_deleted_history("HistoricalPreserveToken", 10)
            .unwrap()
            .is_empty());

        fs::remove_file(root.join("history.txt")).unwrap();
        let deleted_again = index.sync_root_incremental(&root).unwrap();
        assert_eq!(deleted_again.removed_files, 1, "{deleted_again:?}");
        assert_eq!(index.soft_deleted_file_count().unwrap(), 1);
        assert_eq!(index.purge_deleted().unwrap(), 1);
        assert_eq!(index.soft_deleted_file_count().unwrap(), 0);
        assert_eq!(index.indexed_file_count().unwrap(), 0);
        assert!(index
            .search_deleted_history("HistoricalPreserveToken", 10)
            .unwrap()
            .is_empty());
        assert!(index
            .search_with_history("HistoricalPreserveToken", 10, true)
            .unwrap()
            .is_empty());
        assert_eq!(index.purge_deleted().unwrap(), 0);
        let _ = fs::remove_dir_all(&root);
    }
    #[cfg(feature = "directory")]
    fn write_cloud_placeholder(path: &Path, windows_payload: &[u8]) -> bool {
        #[cfg(unix)]
        {
            let _ = windows_payload;
            let file = File::create(path).expect("create sparse placeholder fixture");
            file.set_len(64 * 1024)
                .expect("extend sparse placeholder fixture");
            drop(file);
            let meta = fs::symlink_metadata(path).expect("stat placeholder fixture");
            assert!(
                !diff_local::is_cloud_placeholder(&meta),
                "a normal sparse zero-block file must not classify as a cloud placeholder"
            );
            assert!(diff_local::is_cloud_placeholder_attributes(0x0000_1000));
            assert!(diff_local::is_macos_dataless_flags(diff_local::SF_DATALESS));
            fs::remove_file(path).expect("remove sparse placeholder fixture");
            false
        }
        #[cfg(windows)]
        {
            fs::write(path, windows_payload).expect("write placeholder fixture");
            let escaped = path.to_string_lossy().replace('\'', "''");
            let script = format!(
                "$ErrorActionPreference='Stop'; [System.IO.File]::SetAttributes('{escaped}', [System.IO.FileAttributes]::Offline)"
            );
            let status = std::process::Command::new("powershell")
                .args(["-NoProfile", "-NonInteractive", "-Command", &script])
                .status();
            let meta = fs::symlink_metadata(path).expect("stat placeholder fixture");
            if !matches!(status, Ok(status) if status.success())
                || !diff_local::is_cloud_placeholder(&meta)
            {
                eprintln!(
                    "skipping cloud-placeholder assertion: unable to set FILE_ATTRIBUTE_OFFLINE in this environment"
                );
                return false;
            }
            true
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (path, windows_payload);
            false
        }
    }
    #[cfg(feature = "directory")]
    #[test]
    fn incremental_apply_never_reads_cloud_placeholders() {
        use diff_local::index_watch::{DirtyLedger, WatchEvent};
        use diff_local::watch_monitor::{ObservedChangeKind, ReconciledWatchChange};

        let root = temp_root("cloud_placeholder_incremental");
        let db_path = root.join(".diffspan-fts").join("fts5.db");
        fs::write(root.join("live.txt"), b"LiveIncrementalToken").unwrap();
        if !write_cloud_placeholder(&root.join("cloud-stub.txt"), b"CloudStubSecretToken") {
            let _ = fs::remove_dir_all(&root);
            return;
        }
        let mut index = Fts5WorkspaceIndex::open(&db_path).unwrap();

        let mut ledger = DirtyLedger::new(1);
        assert!(!ledger.need_rescan);
        ledger.record_event(WatchEvent::Create {
            rel_path: "live.txt".to_string(),
        });
        ledger.record_event(WatchEvent::Create {
            rel_path: "cloud-stub.txt".to_string(),
        });
        assert!(!ledger.need_rescan);
        let stats = index
            .apply_dirty_ledger(&root, &mut ledger)
            .expect("apply dirty ledger");
        assert_eq!(
            (
                stats.scanned_files,
                stats.indexed_or_updated,
                stats.removed_files
            ),
            (1, 1, 0),
            "{stats:?}"
        );
        assert_eq!(index.indexed_file_count().unwrap(), 1);
        let live = index.search("LiveIncrementalToken", 10).unwrap();
        assert_eq!((live.len(), live[0].rel_path.as_str()), (1, "live.txt"));
        assert!(index.search("CloudStubSecretToken", 10).unwrap().is_empty());
        assert_eq!(index.soft_deleted_file_count().unwrap(), 0);

        // An already-indexed file that dehydrates into a cloud placeholder must
        // transition cleanly through the watch path without reading stub bytes.
        fs::remove_file(root.join("live.txt")).unwrap();
        assert!(write_cloud_placeholder(
            &root.join("live.txt"),
            b"LiveIncrementalToken"
        ));
        let changes = [ReconciledWatchChange {
            rel_path: "live.txt".to_string(),
            kind: ObservedChangeKind::Updated,
            revision: None,
            readable: false,
        }];
        let transition = index
            .apply_watch_changes(&root, &changes)
            .expect("apply watch changes");
        assert_eq!(
            (
                transition.scanned_files,
                transition.indexed_or_updated,
                transition.removed_files
            ),
            (0, 0, 1),
            "{transition:?}"
        );
        assert_eq!(index.indexed_file_count().unwrap(), 0);
        assert_eq!(index.soft_deleted_file_count().unwrap(), 1);
        assert!(index.search("LiveIncrementalToken", 10).unwrap().is_empty());

        let repeat = index
            .apply_watch_changes(&root, &changes)
            .expect("repeat watch changes");
        assert_eq!(
            (
                repeat.scanned_files,
                repeat.indexed_or_updated,
                repeat.removed_files
            ),
            (0, 0, 0),
            "{repeat:?}"
        );
        drop(index);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn prefix_query_and_legacy_schema_compat() {
        let base = temp_root("fts5_prefix_query");
        let root = base.join("root");
        std::fs::create_dir_all(&root).unwrap();
        let db_path = base.join(".diffspan-fts").join("fts5.db");
        std::fs::write(
            root.join("auth.txt"),
            b"authentication authorize auth_token",
        )
        .unwrap();
        std::fs::write(root.join("cn.txt"), "差异计算引擎".as_bytes()).unwrap();
        let mut index = Fts5WorkspaceIndex::open(&db_path).unwrap();
        index
            .sync_root_with_mode(&root, FtsSyncMode::ForceHashVerify, None)
            .unwrap();

        let auth_hits = index.search("auth*", 10).unwrap();
        assert!(
            auth_hits.iter().any(|hit| hit.rel_path == "auth.txt"),
            "prefix query auth* must match authentication/authorize/auth_token"
        );
        let token_hits = index.search("auth_tok*", 10).unwrap();
        assert!(
            token_hits.iter().any(|hit| hit.rel_path == "auth.txt"),
            "prefix query auth_tok* must match auth_token"
        );
        let cjk_hits = index.search("计算引擎", 10).unwrap();
        assert!(
            cjk_hits.iter().any(|hit| hit.rel_path == "cn.txt"),
            "CJK query must match 差异计算引擎"
        );
        drop(index);
        let _ = std::fs::remove_dir_all(&base);

        let legacy_base = temp_root("fts5_legacy_schema");
        let legacy_root = legacy_base.join("root");
        std::fs::create_dir_all(&legacy_root).unwrap();
        let legacy_db = legacy_base.join(".diffspan-fts").join("fts5.db");
        std::fs::create_dir_all(legacy_db.parent().unwrap()).unwrap();
        std::fs::write(
            legacy_root.join("auth.txt"),
            b"authentication authorize auth_token",
        )
        .unwrap();
        let conn = rusqlite::Connection::open(&legacy_db).unwrap();
        conn.execute_batch(
            "CREATE VIRTUAL TABLE fts_chunks USING fts5(chunk_id UNINDEXED, body, tokenize='unicode61');",
        )
        .unwrap();
        drop(conn);
        let mut legacy = Fts5WorkspaceIndex::open(&legacy_db).unwrap();
        legacy
            .sync_root_with_mode(&legacy_root, FtsSyncMode::ForceHashVerify, None)
            .unwrap();
        let legacy_hits = legacy.search("auth*", 10).unwrap();
        assert!(
            legacy_hits.iter().any(|hit| hit.rel_path == "auth.txt"),
            "legacy schema without prefix index must still serve auth* queries"
        );
        drop(legacy);
        let _ = std::fs::remove_dir_all(&legacy_base);
    }

    #[test]
    fn fts5_injection_and_empty_queries_are_safe() {
        let base = temp_root("fts5_query_injection");
        let root = base.join("root");
        std::fs::create_dir_all(&root).unwrap();
        let db_path = base.join(".diffspan-fts").join("fts5.db");
        std::fs::write(root.join("safe.txt"), b"alpha beta gamma body content").unwrap();
        let mut index = Fts5WorkspaceIndex::open(&db_path).unwrap();
        index
            .sync_root_with_mode(&root, FtsSyncMode::ForceHashVerify, None)
            .unwrap();

        let adversarial_queries = [
            "\"a\" OR b* NEAR/2 (body:^c) ***",
            "AND",
            "NOT",
            "NEAR",
            "***",
            "",
            "   ",
            "()",
        ];
        for query in adversarial_queries {
            if let Err(err) = index.search(query, 10) {
                panic!("query {query:?} caused an error: {err}");
            }
        }
        for query in ["", "   ", "***", "()"] {
            let hits = index.search(query, 10).unwrap();
            assert!(hits.is_empty(), "query {query:?} must return no hits");
        }
        drop(index);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn g19_incremental_stamp_vs_force_hash_verify() {
        use std::time::{Duration, SystemTime};

        let base = temp_root("fts5_g19_sdk");
        let root = base.join("root");
        std::fs::create_dir_all(&root).unwrap();
        let db_path = base.join(".diffspan-fts").join("fts5.db");
        let file_path = root.join("g19.txt");
        std::fs::write(&file_path, b"AlphaToken1234").unwrap();
        let one_hour_ago = SystemTime::now()
            .checked_sub(Duration::from_secs(3600))
            .unwrap();
        std::fs::File::options()
            .write(true)
            .open(&file_path)
            .unwrap()
            .set_modified(one_hour_ago)
            .unwrap();

        let mut index = Fts5WorkspaceIndex::open(&db_path).unwrap();
        index
            .sync_root_with_mode(&root, FtsSyncMode::IncrementalStamp, None)
            .unwrap();
        assert_eq!(index.search("Alpha*", 10).unwrap().len(), 1);
        assert_eq!(index.search("Omega*", 10).unwrap().len(), 0);

        std::fs::write(&file_path, b"OmegaToken1234").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&file_path)
            .unwrap()
            .set_modified(one_hour_ago)
            .unwrap();
        index
            .sync_root_with_mode(&root, FtsSyncMode::IncrementalStamp, None)
            .unwrap();
        assert_eq!(
            index.search("Alpha*", 10).unwrap().len(),
            1,
            "IncrementalStamp must skip same-size same-mtime edits"
        );
        assert_eq!(index.search("Omega*", 10).unwrap().len(), 0);

        index
            .sync_root_with_mode(&root, FtsSyncMode::ForceHashVerify, None)
            .unwrap();
        assert_eq!(index.search("Alpha*", 10).unwrap().len(), 0);
        assert_eq!(
            index.search("Omega*", 10).unwrap().len(),
            1,
            "ForceHashVerify must detect same-size same-mtime edits"
        );
        drop(index);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn unreadable_and_too_deep_files_preserved() {
        let base = temp_root("fts5_preserve_unreadable_deep");
        let root = base.join("root");
        std::fs::create_dir_all(&root).unwrap();
        let db_path = base.join(".diffspan-fts").join("fts5.db");
        let keep_path = root.join("keep.txt");
        std::fs::write(&keep_path, b"LockedPreserveToken").unwrap();

        let deep_components = MAX_WALK_DEPTH + 1;
        let mut deep_dir = std::fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
        for _ in 0..deep_components {
            deep_dir.push("a");
        }
        std::fs::create_dir_all(&deep_dir).unwrap();
        let deep_file = deep_dir.join("deep.txt");
        std::fs::write(&deep_file, b"DeepOldToken").unwrap();
        let deep_rel = format!("{}/deep.txt", vec!["a"; deep_components].join("/"));

        let mut index = Fts5WorkspaceIndex::open(&db_path).unwrap();
        index
            .sync_root_with_mode(&root, FtsSyncMode::ForceHashVerify, None)
            .unwrap();

        index
            .conn
            .execute(
                "INSERT INTO indexed_files (rel_path, size_bytes, modified_nanos, content_digest, doc_kind, metadata_only, is_deleted) VALUES (?1, ?2, ?3, ?4, ?5, 0, 0)",
                rusqlite::params![deep_rel, 12_i64, 0_i64, "deep-old-digest", "text"],
            )
            .unwrap();
        index
            .conn
            .execute(
                "INSERT INTO chunks_store (chunk_id, rel_path, container_or_sheet, page_or_row, doc_kind, snippet) VALUES (900001, ?1, '', '', 'text', 'DeepOldToken')",
                rusqlite::params![deep_rel],
            )
            .unwrap();
        index
            .conn
            .execute(
                "INSERT INTO fts_chunks (chunk_id, body) VALUES (900001, 'DeepOldToken')",
                rusqlite::params![],
            )
            .unwrap();

        let stats;
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            let lock_handle = std::fs::File::options()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&keep_path)
                .unwrap();
            stats = index
                .sync_root_with_mode(&root, FtsSyncMode::ForceHashVerify, None)
                .unwrap();
            drop(lock_handle);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&keep_path, std::fs::Permissions::from_mode(0o000)).unwrap();
            let result = index.sync_root_with_mode(&root, FtsSyncMode::ForceHashVerify, None);
            std::fs::set_permissions(&keep_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            stats = result.unwrap();
        }
        #[cfg(not(any(unix, windows)))]
        {
            stats = index
                .sync_root_with_mode(&root, FtsSyncMode::ForceHashVerify, None)
                .unwrap();
        }

        assert!(
            stats.skipped_unreadable_or_truncated >= 1,
            "expected skipped entries, got {stats:?}"
        );
        let keep_hits = index.search("LockedPreserveToken", 10).unwrap();
        assert!(
            keep_hits.iter().any(|hit| hit.rel_path == "keep.txt"),
            "unreadable locked file must retain its previous index entry"
        );
        let deep_hits = index.search("DeepOldToken", 10).unwrap();
        assert!(
            deep_hits
                .iter()
                .any(|hit| hit.rel_path == deep_rel.as_str()),
            "too-deep entry must be preserved"
        );
        let deep_count: i64 = index
            .conn
            .query_row(
                "SELECT COUNT(*) FROM indexed_files WHERE rel_path = ?1",
                rusqlite::params![deep_rel],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(deep_count, 1, "deep indexed_files row must remain");
        drop(index);
        let cleanup_root = std::fs::canonicalize(&root).unwrap_or(root);
        let _ = std::fs::remove_dir_all(cleanup_root);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn excluded_rel_handles_dot_prefixed_dirs_globs_and_extensions() {
        let cache_dir = vec![".cache/".to_string()];
        assert!(is_excluded_rel(".cache/a.txt", &cache_dir));
        assert!(is_excluded_rel(".cache/sub/a.txt", &cache_dir));
        assert!(is_excluded_rel("nested/.cache/b.txt", &cache_dir));
        assert!(!is_excluded_rel("foo.cache", &cache_dir));
        assert!(!is_excluded_rel(".cache2/a.txt", &cache_dir));
        assert!(!is_excluded_rel("keep.txt", &cache_dir));

        let ssh_dir = vec![".ssh/".to_string()];
        assert!(is_excluded_rel(".ssh/id_rsa", &ssh_dir));
        assert!(is_excluded_rel(".ssh/keys/prod", &ssh_dir));
        assert!(!is_excluded_rel("readme.ssh", &ssh_dir));
        assert!(!is_excluded_rel("keep.txt", &ssh_dir));

        let secret_glob = vec!["*.secret".to_string()];
        assert!(is_excluded_rel("top.secret", &secret_glob));
        assert!(is_excluded_rel("sub/nested/api.secret", &secret_glob));
        assert!(!is_excluded_rel("secret.txt", &secret_glob));

        let log_ext = vec![".log".to_string()];
        assert!(is_excluded_rel("app.log", &log_ext));
        assert!(is_excluded_rel("dir/server.log", &log_ext));
        assert!(is_excluded_rel(".log/entry.txt", &log_ext));
        assert!(!is_excluded_rel("dir/app.txt", &log_ext));

        let cache_no_slash = vec![".cache".to_string()];
        assert!(is_excluded_rel(".cache/sub/a.txt", &cache_no_slash));
        assert!(is_excluded_rel("nested/.cache/b.txt", &cache_no_slash));
        assert!(is_excluded_rel("dump.cache", &cache_no_slash));
        assert!(!is_excluded_rel("keep.txt", &cache_no_slash));
    }
}
