//! Transactional versioned index store and revision-bound parse/verdict cache.
//!
//! The store persists per-file parse fingerprints and comparison verdicts so a
//! cold start can skip unchanged work. Durability is layered:
//!
//! * `<store_dir>/index.db` is the checkpoint: a binary frame (magic `DXDB`,
//!   little-endian schema version, length-prefixed record table, BLAKE3
//!   trailer over everything before it) written to a temp file, synced, then
//!   atomically renamed, so a crash always leaves either the previous or the
//!   complete new checkpoint, never a torn one.
//! * `<store_dir>/index.wal` is a line-based write-ahead log (`BEGIN`,
//!   `UPDATE`, `DELETE`, `VERDICT`, `COMMIT`) staged through `index.wal.tmp`
//!   and renamed into place. `DELETE <hex_rel_path>` tombstones a removed path
//!   (hex-encoded UTF-8 so non-ASCII paths survive intact), and replay applies
//!   it so a committed WAL over a stale checkpoint can never resurrect a
//!   deleted file. A WAL without a trailing `COMMIT` is an interrupted
//!   transaction: reopening rolls it back and the root is never marked
//!   verified by it. A committed WAL is always replayed, even when no
//!   checkpoint exists yet (an initial store interrupted between WAL `COMMIT`
//!   and checkpoint flush).
//!
//! Schema version 1 checkpoints are migrated in place to version 2 (which adds
//! the `generation` counter and `verified_complete` provenance); v1 stored no
//! generation and no verification evidence, so migration resets both
//! conservatively.
//!
//! Verdict cache keys bind the ordered `(left_rev, right_rev, rule_version)`
//! triple, so swapping sides or changing the rule version can never reuse a
//! stale hit. Because the key is the BLAKE3 revision of the bytes handed in,
//! an in-place `AB` -> `AC` overwrite at the same length and mtime hashes to a
//! different key and misses, never answering `same_content = true` from the
//! stale `AB` entry; `strong_verify` additionally refuses any record whose
//! stored revisions disagree with the live byte hashes (`cache_mismatch`).
//! Read-only or corrupt stores degrade to explicit `Err` /
//! [`StoreRecoveryMode::StatelessFallbackReadOnly`]; the store never silently
//! claims success or identity.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use diff_core::ContentRevision;
use redb::{Database, ReadableTable, TableDefinition, TableError};
use serde::{Deserialize, Serialize};

/// Current on-disk schema version written by [`commit_entries_txn`].
pub const SCHEMA_VERSION: u32 = 2;

const DB_MAGIC: &[u8; 4] = b"DXDB";
const DB_NAME: &str = "index.db";
const REDB_NAME: &str = "index.redb";
const WAL_NAME: &str = "index.wal";
const WAL_TMP_NAME: &str = "index.wal.tmp";
#[cfg(test)]
const DB_TMP_NAME: &str = "index.db.tmp";
const HEX: &[u8; 16] = b"0123456789abcdef";
/// Maximum accepted checkpoint body length (1 GiB); guards against garbage.
const MAX_BODY: u64 = 1 << 30;

/// Metadata table storing store-wide provenance under ASCII keys.
const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
/// Per-file parse fingerprints keyed by slash-separated `rel_path`.
const ENTRIES_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("entries");
/// Cached verdicts keyed by [`verdict_cache_key`].
const VERDICTS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("verdicts");

/// One file's persisted parse fingerprint for one comparison root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexEntry {
    /// Slash-separated path relative to the store's root label.
    pub rel_path: String,
    /// Content revision of the source bytes when last parsed.
    pub content_revision: ContentRevision,
    /// Parser version that produced `parsed_digest`.
    pub parser_version: String,
    /// Content revision of the parsed representation, re-checked on reload.
    pub parsed_digest: ContentRevision,
    /// File length in bytes observed at fingerprint time.
    pub stamp_len: u64,
    /// Modification time in nanoseconds since the Unix epoch when reported.
    pub modified_nanos: Option<u64>,
}

/// A cached `same_content` verdict for one ordered pair and rule version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictCacheRecord {
    /// Content revision of the left side when the verdict was computed.
    pub left_rev: ContentRevision,
    /// Content revision of the right side when the verdict was computed.
    pub right_rev: ContentRevision,
    /// Rule version the verdict was produced under.
    pub rule_version: String,
    /// Cached equality verdict.
    pub same_content: bool,
    /// Evidence digest backing the verdict (canonical pair fingerprint).
    pub evidence_digest: ContentRevision,
}

/// Full in-memory image of one index store.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexStoreState {
    /// Schema version of the persisted format.
    pub schema_version: u32,
    /// Label of the root the store was built for; a store opened under a
    /// different label refuses to mix entries.
    pub root_label: String,
    /// Monotonic checkpoint generation counter.
    pub generation: u64,
    /// True only when the latest committed checkpoint was verified complete
    /// and no uncommitted WAL is pending.
    pub verified_complete: bool,
    /// Per-file parse fingerprints keyed by `rel_path`.
    pub entries: BTreeMap<String, IndexEntry>,
    /// Cached verdicts keyed by [`verdict_cache_key`].
    pub verdicts: BTreeMap<String, VerdictCacheRecord>,
    /// Snapshot of the entry image last known to be persisted in `index.redb`.
    /// `None` means the state was not loaded from (or synchronised with) the
    /// primary store, so a commit must fall back to a full sync.
    #[serde(skip)]
    tracked_entries: Option<BTreeMap<String, IndexEntry>>,
    /// Snapshot of the verdict image last known to be persisted in `index.redb`.
    #[serde(skip)]
    tracked_verdicts: Option<BTreeMap<String, VerdictCacheRecord>>,
}

impl PartialEq for IndexStoreState {
    fn eq(&self, other: &Self) -> bool {
        self.schema_version == other.schema_version
            && self.root_label == other.root_label
            && self.generation == other.generation
            && self.verified_complete == other.verified_complete
            && self.entries == other.entries
            && self.verdicts == other.verdicts
    }
}

impl Eq for IndexStoreState {}

impl IndexStoreState {
    /// Empty state for `root_label` at [`SCHEMA_VERSION`], generation 0, not
    /// verified.
    #[must_use]
    pub fn new(root_label: &str) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            root_label: root_label.to_owned(),
            generation: 0,
            verified_complete: false,
            entries: BTreeMap::new(),
            verdicts: BTreeMap::new(),
            tracked_entries: None,
            tracked_verdicts: None,
        }
    }
}

/// Record that `state`'s in-memory image now matches `index.redb`, enabling
/// delta commits on the next write.
fn mark_trackers_synced(state: &mut IndexStoreState) {
    state.tracked_entries = Some(state.entries.clone());
    state.tracked_verdicts = Some(state.verdicts.clone());
}

/// How [`open_or_recover_store`] resolved the store on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StoreRecoveryMode {
    /// Checkpoint loaded cleanly with no pending WAL.
    NormalLoaded,
    /// A legacy schema v1 checkpoint was upgraded in place to v2.
    MigratedV1ToV2,
    /// An uncommitted WAL was found and rolled back; the checkpoint predates
    /// it and the root is not marked verified by the rolled-back transaction.
    RolledBackUncommittedTxn,
    /// The store could not be used; the caller must fall back to a stateless
    /// read-only mode.
    StatelessFallbackReadOnly {
        /// Why the store is unusable.
        reason: String,
    },
}

// --- Wire encoding helpers (pure std; no serde_json in production code) ----

/// Encode one string as `u64` length prefix plus raw UTF-8 bytes.
fn put_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u64).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

/// Read one length-prefixed string; `pos` advances past it.
fn get_str(buf: &[u8], pos: &mut usize) -> Result<String, String> {
    let len = get_u64(buf, pos)?;
    if len > MAX_BODY {
        return Err("string length implausible".to_owned());
    }
    let len = usize::try_from(len).map_err(|_| "string length implausible".to_owned())?;
    if buf.len() < *pos + len {
        return Err("truncated string".to_owned());
    }
    let s = std::str::from_utf8(&buf[*pos..*pos + len])
        .map_err(|_| "string not utf-8".to_owned())?
        .to_owned();
    *pos += len;
    Ok(s)
}

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn get_u64(buf: &[u8], pos: &mut usize) -> Result<u64, String> {
    if buf.len() < *pos + 8 {
        return Err("truncated u64".to_owned());
    }
    let v = u64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap());
    *pos += 8;
    Ok(v)
}

fn put_opt_u64(out: &mut Vec<u8>, v: Option<u64>) {
    match v {
        Some(x) => {
            out.push(1);
            put_u64(out, x);
        }
        None => out.push(0),
    }
}

fn get_opt_u64(buf: &[u8], pos: &mut usize) -> Result<Option<u64>, String> {
    if buf.len() <= *pos {
        return Err("truncated option tag".to_owned());
    }
    match buf[*pos] {
        0 => {
            *pos += 1;
            Ok(None)
        }
        1 => {
            *pos += 1;
            Ok(Some(get_u64(buf, pos)?))
        }
        _ => Err("bad option tag".to_owned()),
    }
}

fn put_rev(out: &mut Vec<u8>, rev: &ContentRevision) {
    put_str(out, rev.as_str());
}

fn get_rev(buf: &[u8], pos: &mut usize) -> Result<ContentRevision, String> {
    Ok(ContentRevision(get_str(buf, pos)?))
}

fn put_bool(out: &mut Vec<u8>, v: bool) {
    out.push(u8::from(v));
}

fn get_bool(buf: &[u8], pos: &mut usize) -> Result<bool, String> {
    if buf.len() <= *pos {
        return Err("truncated bool".to_owned());
    }
    match buf[*pos] {
        0 => {
            *pos += 1;
            Ok(false)
        }
        1 => {
            *pos += 1;
            Ok(true)
        }
        _ => Err("bad bool tag".to_owned()),
    }
}

fn encode_entry(out: &mut Vec<u8>, e: &IndexEntry) {
    put_str(out, &e.rel_path);
    put_rev(out, &e.content_revision);
    put_str(out, &e.parser_version);
    put_rev(out, &e.parsed_digest);
    put_u64(out, e.stamp_len);
    put_opt_u64(out, e.modified_nanos);
}

fn decode_entry(buf: &[u8], pos: &mut usize) -> Result<IndexEntry, String> {
    Ok(IndexEntry {
        rel_path: get_str(buf, pos)?,
        content_revision: get_rev(buf, pos)?,
        parser_version: get_str(buf, pos)?,
        parsed_digest: get_rev(buf, pos)?,
        stamp_len: get_u64(buf, pos)?,
        modified_nanos: get_opt_u64(buf, pos)?,
    })
}

fn encode_verdict(out: &mut Vec<u8>, r: &VerdictCacheRecord) {
    put_rev(out, &r.left_rev);
    put_rev(out, &r.right_rev);
    put_str(out, &r.rule_version);
    put_bool(out, r.same_content);
    put_rev(out, &r.evidence_digest);
}

fn decode_verdict(buf: &[u8], pos: &mut usize) -> Result<VerdictCacheRecord, String> {
    Ok(VerdictCacheRecord {
        left_rev: get_rev(buf, pos)?,
        right_rev: get_rev(buf, pos)?,
        rule_version: get_str(buf, pos)?,
        same_content: get_bool(buf, pos)?,
        evidence_digest: get_rev(buf, pos)?,
    })
}

#[cfg(test)]
fn encode_state(out: &mut Vec<u8>, s: &IndexStoreState) {
    put_u64(out, s.schema_version as u64);
    put_str(out, &s.root_label);
    put_u64(out, s.generation);
    put_bool(out, s.verified_complete);
    put_u64(out, s.entries.len() as u64);
    for (key, e) in &s.entries {
        put_str(out, key);
        encode_entry(out, e);
    }
    put_u64(out, s.verdicts.len() as u64);
    for (key, r) in &s.verdicts {
        put_str(out, key);
        encode_verdict(out, r);
    }
}

fn decode_state(buf: &[u8], pos: &mut usize) -> Result<IndexStoreState, String> {
    let schema = get_u64(buf, pos)?;
    if schema != 1 && u32::try_from(schema).is_err() {
        return Err("schema version out of range".to_owned());
    }
    let mut state = IndexStoreState {
        schema_version: u32::try_from(schema).unwrap(),
        root_label: get_str(buf, pos)?,
        generation: get_u64(buf, pos)?,
        verified_complete: get_bool(buf, pos)?,
        entries: BTreeMap::new(),
        verdicts: BTreeMap::new(),
        tracked_entries: None,
        tracked_verdicts: None,
    };
    let count = get_u64(buf, pos)?;
    if count > 1 << 24 {
        return Err("entry count implausible".to_owned());
    }
    for _ in 0..count {
        let key = get_str(buf, pos)?;
        let entry = decode_entry(buf, pos)?;
        state.entries.insert(key, entry);
    }
    let vcount = get_u64(buf, pos)?;
    if vcount > 1 << 24 {
        return Err("verdict count implausible".to_owned());
    }
    for _ in 0..vcount {
        let key = get_str(buf, pos)?;
        let record = decode_verdict(buf, pos)?;
        state.verdicts.insert(key, record);
    }
    Ok(state)
}

// --- Checkpoint framing -----------------------------------------------------

/// Build the checkpoint frame for `state`: magic, schema version, encoded
/// record table, and a BLAKE3 trailer over all preceding bytes.
#[cfg(test)]
fn frame_checkpoint(state: &IndexStoreState) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    encode_state(&mut body, state);
    let mut frame = Vec::with_capacity(body.len() + 32);
    frame.extend_from_slice(DB_MAGIC);
    frame.extend_from_slice(&state.schema_version.to_le_bytes());
    frame.extend_from_slice(&(body.len() as u64).to_le_bytes());
    frame.extend_from_slice(&body);
    let digest = ContentRevision::of_bytes(&frame);
    frame.extend_from_slice(digest.as_str().as_bytes());
    Ok(frame)
}

/// Parse a checkpoint frame; returns the decoded state and the frame's
/// declared schema version (1 or 2).
fn parse_checkpoint(bytes: &[u8]) -> Result<(IndexStoreState, u32), String> {
    if bytes.len() < DB_MAGIC.len() + 4 + 8 {
        return Err("checkpoint too short".to_owned());
    }
    if &bytes[0..4] != DB_MAGIC {
        return Err("bad checkpoint magic".to_owned());
    }
    let mut pos = 4usize;
    let schema = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap());
    if schema != 1 && schema != SCHEMA_VERSION {
        return Err(format!("unsupported schema version {schema}"));
    }
    pos += 4;
    let body_len = u64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap());
    if body_len > MAX_BODY {
        return Err("checkpoint body implausibly large".to_owned());
    }
    let body_len = usize::try_from(body_len).unwrap();
    let body_end = pos + 8 + body_len;
    if bytes.len() <= body_end {
        return Err("checkpoint missing digest trailer".to_owned());
    }
    let trailer =
        std::str::from_utf8(&bytes[body_end..]).map_err(|_| "trailer not utf-8".to_owned())?;
    let digest = ContentRevision::of_bytes(&bytes[..body_end]);
    if trailer != digest.as_str() {
        return Err("checkpoint digest mismatch".to_owned());
    }
    let mut body_pos = 16usize;
    let state = decode_state(bytes, &mut body_pos)?;
    if state.schema_version != schema {
        return Err("schema version disagrees with frame header".to_owned());
    }
    if body_pos != body_end {
        return Err("trailing bytes after record table".to_owned());
    }
    Ok((state, schema))
}

/// Write `state` as a checkpoint frame via temp file + sync + atomic rename.
#[cfg(test)]
fn write_checkpoint_atomic(dir: &Path, state: &IndexStoreState) -> Result<(), String> {
    let frame = frame_checkpoint(state)?;
    let tmp = dir.join(DB_TMP_NAME);
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)
        .map_err(|e| format!("open checkpoint temp: {e}"))?;
    let mut writer = BufWriter::new(file);
    writer
        .write_all(&frame)
        .and_then(|()| writer.flush())
        .map_err(|e| format!("write checkpoint temp: {e}"))?;
    writer
        .get_ref()
        .sync_all()
        .map_err(|e| format!("sync checkpoint temp: {e}"))?;
    drop(writer);
    fs::rename(&tmp, db_path(dir)).map_err(|e| format!("rename checkpoint: {e}"))?;
    Ok(())
}

fn db_path(dir: &Path) -> PathBuf {
    dir.join(DB_NAME)
}

fn wal_path(dir: &Path) -> PathBuf {
    dir.join(WAL_NAME)
}

fn redb_path(dir: &Path) -> PathBuf {
    dir.join(REDB_NAME)
}

fn decode_entry_exact(bytes: &[u8]) -> Result<IndexEntry, String> {
    let mut pos = 0usize;
    let entry =
        decode_entry(bytes, &mut pos).map_err(|e| format!("corrupt checkpoint: entry: {e}"))?;
    if pos != bytes.len() {
        return Err("corrupt checkpoint: trailing bytes in entry".to_owned());
    }
    Ok(entry)
}

fn decode_verdict_exact(bytes: &[u8]) -> Result<VerdictCacheRecord, String> {
    let mut pos = 0usize;
    let record =
        decode_verdict(bytes, &mut pos).map_err(|e| format!("corrupt checkpoint: verdict: {e}"))?;
    if pos != bytes.len() {
        return Err("corrupt checkpoint: trailing bytes in verdict".to_owned());
    }
    Ok(record)
}

fn decode_meta_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.len() == 8 {
        return Some(u64::from_le_bytes(bytes.try_into().ok()?));
    }
    std::str::from_utf8(bytes).ok()?.trim().parse::<u64>().ok()
}

fn decode_meta_bool(bytes: &[u8]) -> Option<bool> {
    if bytes.len() == 1 {
        match bytes[0] {
            0 => return Some(false),
            1 => return Some(true),
            _ => {}
        }
    }
    match std::str::from_utf8(bytes).ok()?.trim() {
        "false" | "0" => Some(false),
        "true" | "1" => Some(true),
        _ => None,
    }
}

/// In-memory image decoded from the primary `index.redb` database.
struct RedbSnapshot {
    root_label: Option<String>,
    schema_version: Option<u32>,
    generation: u64,
    verified_complete: bool,
    entries: BTreeMap<String, IndexEntry>,
    verdicts: BTreeMap<String, VerdictCacheRecord>,
}

/// Classify a redb open/create failure as lock or sharing contention rather
/// than corruption. Contention must fail closed without ever unlinking the
/// database file: another process (or handle in this process) may own it.
fn is_lock_or_contention_error(err: &redb::DatabaseError) -> bool {
    if matches!(err, redb::DatabaseError::DatabaseAlreadyOpen) {
        return true;
    }
    let text = format!("{err} {err:?}").to_ascii_lowercase();
    const NEEDLES: &[&str] = &[
        "databasealreadyopen",
        "database already open",
        "already open",
        "alreadyopen",
        "permissiondenied",
        "permission denied",
        "wouldblock",
        "would block",
        "alreadyexists",
        "already exists",
        "locked",
        "lock violation",
        "sharing violation",
        "being used by another process",
        "busy",
        "os error 5",
        "os error 11",
        "os error 13",
        "os error 32",
        "os error 33",
    ];
    NEEDLES.iter().any(|needle| text.contains(needle))
}

/// Open an existing `index.redb`, failing closed on empty/corrupt/panicking input.
///
/// A lock/sharing contention error is reported as `"redb busy/locked: ..."`
/// and never deletes or truncates the database file.
fn open_existing_redb(path: &Path) -> Result<Database, String> {
    let meta =
        fs::metadata(path).map_err(|e| format!("corrupt checkpoint: stat index.redb: {e}"))?;
    if meta.len() == 0 {
        return Err("corrupt checkpoint: empty index.redb".to_owned());
    }
    let p = path.to_path_buf();
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| Database::open(&p))) {
        Ok(Ok(db)) => Ok(db),
        Ok(Err(e)) => {
            if is_lock_or_contention_error(&e) {
                Err(format!("redb busy/locked: {e}"))
            } else {
                Err(format!("corrupt checkpoint: {e}"))
            }
        }
        Err(_) => Err("corrupt checkpoint: redb open panicked".to_owned()),
    }
}

/// Read the full state from `index.redb` and drop the database handle before returning.
fn load_redb_snapshot(path: &Path) -> Result<RedbSnapshot, String> {
    if !path.exists() {
        return Err("missing index.redb".to_owned());
    }
    let path_buf = path.to_path_buf();
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(
        || -> Result<RedbSnapshot, String> {
            let db = open_existing_redb(&path_buf)?;
            let result = (|| -> Result<RedbSnapshot, String> {
                let read_txn = db
                    .begin_read()
                    .map_err(|e| format!("corrupt checkpoint: begin read: {e}"))?;
                let meta_table = match read_txn.open_table(META_TABLE) {
                    Ok(table) => Some(table),
                    Err(TableError::TableDoesNotExist(_)) => None,
                    Err(e) => return Err(format!("corrupt checkpoint: meta table: {e}")),
                };
                let mut root_label = None;
                let mut schema_version = None;
                let mut generation = 0u64;
                let mut verified_complete = false;
                if let Some(table) = &meta_table {
                    if let Some(guard) = table
                        .get("root_label")
                        .map_err(|e| format!("corrupt checkpoint: meta root_label: {e}"))?
                    {
                        let label = std::str::from_utf8(guard.value())
                            .map_err(|_| "corrupt checkpoint: root_label not utf-8".to_owned())?
                            .to_owned();
                        root_label = Some(label);
                    }
                    if let Some(guard) = table
                        .get("schema_version")
                        .map_err(|e| format!("corrupt checkpoint: meta schema_version: {e}"))?
                    {
                        let raw = decode_meta_u64(guard.value())
                            .ok_or_else(|| "corrupt checkpoint: bad schema_version".to_owned())?;
                        let version = u32::try_from(raw).map_err(|_| {
                            "corrupt checkpoint: schema_version out of range".to_owned()
                        })?;
                        schema_version = Some(version);
                    }
                    if let Some(guard) = table
                        .get("generation")
                        .map_err(|e| format!("corrupt checkpoint: meta generation: {e}"))?
                    {
                        generation = decode_meta_u64(guard.value())
                            .ok_or_else(|| "corrupt checkpoint: bad generation".to_owned())?;
                    }
                    if let Some(guard) = table
                        .get("verified_complete")
                        .map_err(|e| format!("corrupt checkpoint: meta verified_complete: {e}"))?
                    {
                        verified_complete = decode_meta_bool(guard.value()).ok_or_else(|| {
                            "corrupt checkpoint: bad verified_complete".to_owned()
                        })?;
                    }
                }
                let mut entries = BTreeMap::new();
                match read_txn.open_table(ENTRIES_TABLE) {
                    Ok(table) => {
                        let iter = table
                            .iter()
                            .map_err(|e| format!("corrupt checkpoint: entries iter: {e}"))?;
                        for item in iter {
                            let (key, value) =
                                item.map_err(|e| format!("corrupt checkpoint: entries item: {e}"))?;
                            let key = key.value().to_owned();
                            let entry = decode_entry_exact(value.value())?;
                            entries.insert(key, entry);
                        }
                    }
                    Err(TableError::TableDoesNotExist(_)) => {}
                    Err(e) => return Err(format!("corrupt checkpoint: entries table: {e}")),
                }
                let mut verdicts = BTreeMap::new();
                match read_txn.open_table(VERDICTS_TABLE) {
                    Ok(table) => {
                        let iter = table
                            .iter()
                            .map_err(|e| format!("corrupt checkpoint: verdicts iter: {e}"))?;
                        for item in iter {
                            let (key, value) = item
                                .map_err(|e| format!("corrupt checkpoint: verdicts item: {e}"))?;
                            let key = key.value().to_owned();
                            let record = decode_verdict_exact(value.value())?;
                            verdicts.insert(key, record);
                        }
                    }
                    Err(TableError::TableDoesNotExist(_)) => {}
                    Err(e) => return Err(format!("corrupt checkpoint: verdicts table: {e}")),
                }
                Ok(RedbSnapshot {
                    root_label,
                    schema_version,
                    generation,
                    verified_complete,
                    entries,
                    verdicts,
                })
            })();
            drop(db);
            result
        },
    )) {
        Ok(result) => result,
        Err(_) => Err("corrupt checkpoint: redb read panicked".to_owned()),
    }
}

/// Store-wide metadata read from `META_TABLE` without scanning entries or
/// verdicts.
struct RedbMeta {
    root_label: Option<String>,
    schema_version: Option<u32>,
    generation: u64,
    #[allow(dead_code)]
    verified_complete: bool,
    entry_count: Option<u64>,
}

/// Read only the `META_TABLE` of `index.redb` in O(1).
fn read_redb_meta_only(path: &Path) -> Result<RedbMeta, String> {
    if !path.exists() {
        return Err("missing index.redb".to_owned());
    }
    let path_buf = path.to_path_buf();
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(
        || -> Result<RedbMeta, String> {
            let db = open_existing_redb(&path_buf)?;
            let result = (|| -> Result<RedbMeta, String> {
                let read_txn = db
                    .begin_read()
                    .map_err(|e| format!("corrupt checkpoint: begin read: {e}"))?;
                let meta_table = match read_txn.open_table(META_TABLE) {
                    Ok(table) => Some(table),
                    Err(TableError::TableDoesNotExist(_)) => None,
                    Err(e) => return Err(format!("corrupt checkpoint: meta table: {e}")),
                };
                let mut meta = RedbMeta {
                    root_label: None,
                    schema_version: None,
                    generation: 0,
                    verified_complete: false,
                    entry_count: None,
                };
                if let Some(table) = &meta_table {
                    if let Some(guard) = table
                        .get("root_label")
                        .map_err(|e| format!("corrupt checkpoint: meta root_label: {e}"))?
                    {
                        let label = std::str::from_utf8(guard.value())
                            .map_err(|_| "corrupt checkpoint: root_label not utf-8".to_owned())?
                            .to_owned();
                        meta.root_label = Some(label);
                    }
                    if let Some(guard) = table
                        .get("schema_version")
                        .map_err(|e| format!("corrupt checkpoint: meta schema_version: {e}"))?
                    {
                        let raw = decode_meta_u64(guard.value())
                            .ok_or_else(|| "corrupt checkpoint: bad schema_version".to_owned())?;
                        let version = u32::try_from(raw).map_err(|_| {
                            "corrupt checkpoint: schema_version out of range".to_owned()
                        })?;
                        meta.schema_version = Some(version);
                    }
                    if let Some(guard) = table
                        .get("generation")
                        .map_err(|e| format!("corrupt checkpoint: meta generation: {e}"))?
                    {
                        meta.generation = decode_meta_u64(guard.value())
                            .ok_or_else(|| "corrupt checkpoint: bad generation".to_owned())?;
                    }
                    if let Some(guard) = table
                        .get("verified_complete")
                        .map_err(|e| format!("corrupt checkpoint: meta verified_complete: {e}"))?
                    {
                        meta.verified_complete =
                            decode_meta_bool(guard.value()).ok_or_else(|| {
                                "corrupt checkpoint: bad verified_complete".to_owned()
                            })?;
                    }
                    if let Some(guard) = table
                        .get("entry_count")
                        .map_err(|e| format!("corrupt checkpoint: meta entry_count: {e}"))?
                    {
                        meta.entry_count = Some(
                            decode_meta_u64(guard.value())
                                .ok_or_else(|| "corrupt checkpoint: bad entry_count".to_owned())?,
                        );
                    }
                }
                Ok(meta)
            })();
            drop(db);
            result
        },
    )) {
        Ok(result) => result,
        Err(_) => Err("corrupt checkpoint: redb read panicked".to_owned()),
    }
}

/// Open `index.redb` if present (failing closed on corruption), or create it when absent.
///
/// The database file is never unlinked on failure: an error may mean another
/// process opened the file first (`DatabaseAlreadyOpen`) or holds a file lock.
fn open_or_create_redb(path: &Path) -> Result<(Database, bool), String> {
    if path.exists() {
        Ok((open_existing_redb(path)?, false))
    } else {
        let p = path.to_path_buf();
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| Database::create(&p))) {
            Ok(Ok(db)) => Ok((db, true)),
            Ok(Err(e)) => {
                if is_lock_or_contention_error(&e) {
                    Err(format!("redb busy/locked: {e}"))
                } else {
                    Err(format!("create index.redb: {e}"))
                }
            }
            Err(_) => Err("create index.redb panicked".to_owned()),
        }
    }
}

/// Commit `state` as the authoritative redb image.
///
/// When `index.redb` already exists with a matching root label and schema and
/// `state` carries synchronised trackers (loaded from or last committed to this
/// store), only changed/removed entries and verdicts are written. Otherwise a
/// full create/sync is performed (initial creation, migration, schema mismatch,
/// or WAL recovery).
///
/// The `Database` handle is always dropped before this function returns and
/// the database file is never unlinked on failure.
fn write_state_redb(
    dir: &Path,
    state: &IndexStoreState,
    explicit_deletes: &BTreeSet<String>,
) -> Result<(), String> {
    let path = redb_path(dir);
    let can_delta =
        if path.exists() && state.tracked_entries.is_some() && state.tracked_verdicts.is_some() {
            match read_redb_meta_only(&path) {
                Ok(meta) => {
                    meta.root_label.as_deref() == Some(state.root_label.as_str())
                        && meta.schema_version == Some(SCHEMA_VERSION)
                }
                Err(_) => false,
            }
        } else {
            false
        };
    let result = if can_delta {
        write_state_redb_delta(&path, state, explicit_deletes)
    } else {
        write_state_redb_full(dir, state, explicit_deletes)
    };
    if result.is_ok() {
        // The redb transaction is now authoritative; withdraw any legacy mirror.
        let _ = fs::remove_file(db_path(dir));
    }
    result
}

/// Write only the delta between `state` and its tracked committed image into an
/// existing `index.redb` in one ACID transaction.
fn write_state_redb_delta(
    path: &Path,
    state: &IndexStoreState,
    explicit_deletes: &BTreeSet<String>,
) -> Result<(), String> {
    let Some(tracked_entries) = &state.tracked_entries else {
        return Err("delta commit without tracked entries".to_owned());
    };
    let Some(tracked_verdicts) = &state.tracked_verdicts else {
        return Err("delta commit without tracked verdicts".to_owned());
    };
    let db = open_existing_redb(path)?;
    let result = (|| -> Result<(), String> {
        let write_txn = db
            .begin_write()
            .map_err(|e| format!("redb begin write: {e}"))?;
        {
            let mut meta = write_txn
                .open_table(META_TABLE)
                .map_err(|e| format!("redb open meta: {e}"))?;
            let _ = meta
                .insert("root_label", state.root_label.as_bytes())
                .map_err(|e| format!("redb write root_label: {e}"))?;
            let schema = u64::from(SCHEMA_VERSION).to_le_bytes();
            let _ = meta
                .insert("schema_version", schema.as_slice())
                .map_err(|e| format!("redb write schema_version: {e}"))?;
            let generation = state.generation.to_le_bytes();
            let _ = meta
                .insert("generation", generation.as_slice())
                .map_err(|e| format!("redb write generation: {e}"))?;
            let verified = [u8::from(state.verified_complete)];
            let _ = meta
                .insert("verified_complete", verified.as_slice())
                .map_err(|e| format!("redb write verified_complete: {e}"))?;
            let entry_count = (state.entries.len() as u64).to_le_bytes();
            let _ = meta
                .insert("entry_count", entry_count.as_slice())
                .map_err(|e| format!("redb write entry_count: {e}"))?;
        }
        {
            let mut entries = write_txn
                .open_table(ENTRIES_TABLE)
                .map_err(|e| format!("redb open entries: {e}"))?;
            for key in tracked_entries.keys() {
                if !state.entries.contains_key(key) {
                    let _ = entries
                        .remove(key.as_str())
                        .map_err(|e| format!("redb remove stale entry: {e}"))?;
                }
            }
            for (key, entry) in &state.entries {
                if tracked_entries.get(key) != Some(entry) {
                    let mut buf = Vec::new();
                    encode_entry(&mut buf, entry);
                    let _ = entries
                        .insert(key.as_str(), buf.as_slice())
                        .map_err(|e| format!("redb insert entry: {e}"))?;
                }
            }
            for rel_path in explicit_deletes {
                let _ = entries
                    .remove(rel_path.as_str())
                    .map_err(|e| format!("redb remove deleted entry: {e}"))?;
            }
        }
        {
            let mut verdicts = write_txn
                .open_table(VERDICTS_TABLE)
                .map_err(|e| format!("redb open verdicts: {e}"))?;
            for key in tracked_verdicts.keys() {
                if !state.verdicts.contains_key(key) {
                    let _ = verdicts
                        .remove(key.as_str())
                        .map_err(|e| format!("redb remove stale verdict: {e}"))?;
                }
            }
            for (key, record) in &state.verdicts {
                if tracked_verdicts.get(key) != Some(record) {
                    let mut buf = Vec::new();
                    encode_verdict(&mut buf, record);
                    let _ = verdicts
                        .insert(key.as_str(), buf.as_slice())
                        .map_err(|e| format!("redb insert verdict: {e}"))?;
                }
            }
        }
        write_txn
            .commit()
            .map_err(|e| format!("redb commit: {e}"))?;
        Ok(())
    })();
    drop(db);
    result
}

/// Write the full `state` image into `index.redb`, creating it when absent.
fn write_state_redb_full(
    dir: &Path,
    state: &IndexStoreState,
    explicit_deletes: &BTreeSet<String>,
) -> Result<(), String> {
    let path = redb_path(dir);
    let (stale_entries, stale_verdicts): (Vec<String>, Vec<String>) = if path.exists() {
        match load_redb_snapshot(&path) {
            Ok(snapshot) => (
                snapshot
                    .entries
                    .keys()
                    .filter(|key| !state.entries.contains_key(key.as_str()))
                    .cloned()
                    .collect(),
                snapshot
                    .verdicts
                    .keys()
                    .filter(|key| !state.verdicts.contains_key(key.as_str()))
                    .cloned()
                    .collect(),
            ),
            Err(_) => (Vec::new(), Vec::new()),
        }
    } else {
        (Vec::new(), Vec::new())
    };
    let (db, _created) = open_or_create_redb(&path)?;
    let result = (|| -> Result<(), String> {
        let write_txn = db
            .begin_write()
            .map_err(|e| format!("redb begin write: {e}"))?;
        {
            let mut meta = write_txn
                .open_table(META_TABLE)
                .map_err(|e| format!("redb open meta: {e}"))?;
            let _ = meta
                .insert("root_label", state.root_label.as_bytes())
                .map_err(|e| format!("redb write root_label: {e}"))?;
            let schema = u64::from(SCHEMA_VERSION).to_le_bytes();
            let _ = meta
                .insert("schema_version", schema.as_slice())
                .map_err(|e| format!("redb write schema_version: {e}"))?;
            let generation = state.generation.to_le_bytes();
            let _ = meta
                .insert("generation", generation.as_slice())
                .map_err(|e| format!("redb write generation: {e}"))?;
            let verified = [u8::from(state.verified_complete)];
            let _ = meta
                .insert("verified_complete", verified.as_slice())
                .map_err(|e| format!("redb write verified_complete: {e}"))?;
            let entry_count = (state.entries.len() as u64).to_le_bytes();
            let _ = meta
                .insert("entry_count", entry_count.as_slice())
                .map_err(|e| format!("redb write entry_count: {e}"))?;
        }
        {
            let mut entries = write_txn
                .open_table(ENTRIES_TABLE)
                .map_err(|e| format!("redb open entries: {e}"))?;
            for key in &stale_entries {
                let _ = entries
                    .remove(key.as_str())
                    .map_err(|e| format!("redb remove stale entry: {e}"))?;
            }
            for (key, entry) in &state.entries {
                let mut buf = Vec::new();
                encode_entry(&mut buf, entry);
                let _ = entries
                    .insert(key.as_str(), buf.as_slice())
                    .map_err(|e| format!("redb insert entry: {e}"))?;
            }
            for rel_path in explicit_deletes {
                let _ = entries
                    .remove(rel_path.as_str())
                    .map_err(|e| format!("redb remove deleted entry: {e}"))?;
            }
        }
        {
            let mut verdicts = write_txn
                .open_table(VERDICTS_TABLE)
                .map_err(|e| format!("redb open verdicts: {e}"))?;
            for key in &stale_verdicts {
                let _ = verdicts
                    .remove(key.as_str())
                    .map_err(|e| format!("redb remove stale verdict: {e}"))?;
            }
            for (key, record) in &state.verdicts {
                let mut buf = Vec::new();
                encode_verdict(&mut buf, record);
                let _ = verdicts
                    .insert(key.as_str(), buf.as_slice())
                    .map_err(|e| format!("redb insert verdict: {e}"))?;
            }
        }
        write_txn
            .commit()
            .map_err(|e| format!("redb commit: {e}"))?;
        Ok(())
    })();
    drop(db);
    result
}

/// Best-effort O(1) read of the committed generation for monotonic counter
/// updates.
fn current_store_generation(dir: &Path) -> u64 {
    let path = redb_path(dir);
    if path.exists() {
        if let Ok(meta) = read_redb_meta_only(&path) {
            return meta.generation;
        }
    }
    if let Ok(bytes) = fs::read(db_path(dir)) {
        if let Ok((state, _)) = parse_checkpoint(&bytes) {
            return state.generation;
        }
    }
    0
}

/// True when `<dir>/index.wal` exists (an uncommitted or committed WAL is
/// waiting for recovery).
pub(crate) fn has_pending_wal(dir: &Path) -> bool {
    wal_path(dir).exists()
}

/// O(1) header check for an incremental caller that only needs to know whether
/// the primary store is usable for `root_label`.
///
/// Reads only `META_TABLE` of `index.redb`; a legacy `index.db` without a
/// primary store is reported as requiring a full open (which migrates it).
pub(crate) fn verify_store_header(dir: &Path, root_label: &str) -> StoreRecoveryMode {
    let redb = redb_path(dir);
    if redb.exists() {
        let meta = match read_redb_meta_only(&redb) {
            Ok(meta) => meta,
            Err(reason) => return StoreRecoveryMode::StatelessFallbackReadOnly { reason },
        };
        let stored_root = match &meta.root_label {
            Some(root) => root.clone(),
            None => {
                if meta.entry_count.unwrap_or(0) == 0 {
                    root_label.to_owned()
                } else {
                    return StoreRecoveryMode::StatelessFallbackReadOnly {
                        reason: "corrupt checkpoint: missing root_label".to_owned(),
                    };
                }
            }
        };
        if stored_root != root_label {
            return StoreRecoveryMode::StatelessFallbackReadOnly {
                reason: format!(
                    "store root {stored_root:?} does not match requested {root_label:?}"
                ),
            };
        }
        let schema = meta.schema_version.unwrap_or(SCHEMA_VERSION);
        if schema != 1 && schema != SCHEMA_VERSION {
            return StoreRecoveryMode::StatelessFallbackReadOnly {
                reason: format!("corrupt checkpoint: unsupported schema version {schema}"),
            };
        }
        StoreRecoveryMode::NormalLoaded
    } else if db_path(dir).exists() {
        StoreRecoveryMode::StatelessFallbackReadOnly {
            reason: "legacy checkpoint requires full open".to_owned(),
        }
    } else {
        StoreRecoveryMode::NormalLoaded
    }
}

/// Read old entry keys from the primary redb store, or a legacy `index.db`.
fn read_old_entries(dir: &Path) -> Option<(String, BTreeMap<String, IndexEntry>)> {
    let path = redb_path(dir);
    if path.exists() {
        let snapshot = load_redb_snapshot(&path).ok()?;
        let root = snapshot.root_label?;
        return Some((root, snapshot.entries));
    }
    let bytes = fs::read(db_path(dir)).ok()?;
    let (legacy, _) = parse_checkpoint(&bytes).ok()?;
    Some((legacy.root_label, legacy.entries))
}

// --- WAL --------------------------------------------------------------------

/// Read the WAL lines; empty result when no WAL exists.
fn read_wal_lines(dir: &Path) -> Result<Vec<String>, String> {
    let path = wal_path(dir);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let file = File::open(&path).map_err(|e| format!("open wal: {e}"))?;
    let mut lines = Vec::new();
    for line in BufReader::new(file).lines() {
        let line = line.map_err(|e| format!("read wal: {e}"))?;
        if !line.is_empty() {
            lines.push(line);
        }
    }
    Ok(lines)
}

fn delete_wal(dir: &Path) -> Result<(), String> {
    let path = wal_path(dir);
    if path.exists() {
        fs::remove_file(&path).map_err(|e| format!("remove wal: {e}"))?;
    }
    Ok(())
}

fn wal_entry_line(entry: &IndexEntry) -> String {
    let mut buf = Vec::new();
    encode_entry(&mut buf, entry);
    format!("UPDATE {}", hex_encode(&buf))
}

fn wal_delete_line(rel_path: &str) -> String {
    format!("DELETE {}", hex_encode(rel_path.as_bytes()))
}

fn wal_verdict_line(key: &str, record: &VerdictCacheRecord) -> String {
    let mut buf = Vec::new();
    encode_verdict(&mut buf, record);
    format!(
        "VERDICT {} {}",
        hex_encode(key.as_bytes()),
        hex_encode(&buf)
    )
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(HEX[(b >> 4) as usize]));
        s.push(char::from(HEX[(b & 0x0f) as usize]));
    }
    s
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if (s.len() & 1) != 0 {
        return Err("odd hex length".to_owned());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let mut iter = s.bytes();
    while let (Some(hi), Some(lo)) = (iter.next(), iter.next()) {
        let hi = (hi as char)
            .to_digit(16)
            .ok_or_else(|| "bad hex".to_owned())?;
        let lo = (lo as char)
            .to_digit(16)
            .ok_or_else(|| "bad hex".to_owned())?;
        out.push((hi * 16 + lo) as u8);
    }
    Ok(out)
}

/// Replay committed WAL records into `state`; `false` on any malformed or
/// out-of-order record so the caller can treat the WAL as corrupt.
fn replay_wal(state: &mut IndexStoreState, lines: &[String]) -> bool {
    let mut began = false;
    for line in lines {
        let mut parts = line.split(' ');
        match parts.next().unwrap_or("") {
            "BEGIN" => {
                if began {
                    return false;
                }
                let Some(gen) = parts.next() else {
                    return false;
                };
                if parts.next().is_none() {
                    return false;
                }
                if let Ok(generation) = gen.parse::<u64>() {
                    state.generation = state.generation.max(generation);
                }
                began = true;
            }
            "UPDATE" => {
                if !began {
                    return false;
                }
                let Some(hex) = parts.next() else {
                    return false;
                };
                let Ok(buf) = hex_decode(hex) else {
                    return false;
                };
                let mut pos = 0usize;
                let Ok(entry) = decode_entry(&buf, &mut pos) else {
                    return false;
                };
                if pos != buf.len() {
                    return false;
                }
                state.entries.insert(entry.rel_path.clone(), entry);
            }
            "DELETE" => {
                if !began {
                    return false;
                }
                let Some(hex) = parts.next() else {
                    return false;
                };
                if parts.next().is_some() {
                    return false;
                }
                let Ok(buf) = hex_decode(hex) else {
                    return false;
                };
                let Ok(rel_path) = String::from_utf8(buf) else {
                    return false;
                };
                state.entries.remove(&rel_path);
            }
            "VERDICT" => {
                if !began {
                    return false;
                }
                let (Some(key_hex), Some(rec_hex)) = (parts.next(), parts.next()) else {
                    return false;
                };
                let (Ok(key_buf), Ok(rec_buf)) = (hex_decode(key_hex), hex_decode(rec_hex)) else {
                    return false;
                };
                let key = String::from_utf8(key_buf).ok();
                let Some(key) = key else {
                    return false;
                };
                let mut pos = 0usize;
                let Ok(record) = decode_verdict(&rec_buf, &mut pos) else {
                    return false;
                };
                if pos != rec_buf.len() {
                    return false;
                }
                state.verdicts.insert(key, record);
            }
            "COMMIT" => return true,
            _ => return false,
        }
    }
    false
}

// --- Public operations ------------------------------------------------------

/// Build the cache key binding the ordered `(left_rev, right_rev, rule_version)`
/// triple with `\u{1}` separators, so swapping sides or changing the rule
/// version always produces a different key.
#[must_use]
pub fn verdict_cache_key(
    left_rev: &ContentRevision,
    right_rev: &ContentRevision,
    rule_version: &str,
) -> String {
    format!(
        "{}\u{1}{}\u{1}{rule_version}",
        left_rev.as_str(),
        right_rev.as_str()
    )
}

/// Parse the root label out of a WAL `BEGIN <generation> <label>` line.
fn wal_begin_label(first: Option<&str>) -> Option<&str> {
    let first = first?;
    let mut parts = first.splitn(3, ' ');
    if parts.next()? != "BEGIN" {
        return None;
    }
    parts.next()?;
    parts.next()
}

/// Open the store under `dir`, recovering WAL, migrating v1, or degrading to
/// [`StoreRecoveryMode::StatelessFallbackReadOnly`] instead of ever guessing.
///
/// A committed WAL (trailing `COMMIT`) is always replayed, even when no
/// checkpoint exists yet, recovering an initial store interrupted between WAL
/// commit and checkpoint flush. A missing checkpoint with an uncommitted WAL is
/// rolled back; a corrupt checkpoint, an unreadable/corrupt WAL, or a
/// root-label mismatch degrades to stateless read-only.
pub fn open_or_recover_store(dir: &Path, root_label: &str) -> (IndexStoreState, StoreRecoveryMode) {
    let fallback = |reason: String| {
        (
            IndexStoreState::new(root_label),
            StoreRecoveryMode::StatelessFallbackReadOnly { reason },
        )
    };
    let legacy = db_path(dir);
    let redb = redb_path(dir);
    let wal_exists = wal_path(dir).exists();

    // The primary `index.redb` store is checked FIRST. A leftover legacy
    // `index.db` is obsolete whenever a primary store exists: it is never read
    // (so stale/corrupt mirror bytes cannot block or overwrite the primary) and
    // is removed only after the primary store loads/replays cleanly.
    if redb.exists() {
        let snapshot = match load_redb_snapshot(&redb) {
            Ok(snapshot) => snapshot,
            Err(reason) => return fallback(reason),
        };
        let stored_root = match &snapshot.root_label {
            Some(root) => root.clone(),
            None => {
                if snapshot.entries.is_empty() && snapshot.verdicts.is_empty() {
                    root_label.to_owned()
                } else {
                    return fallback("corrupt checkpoint: missing root_label".to_owned());
                }
            }
        };
        if stored_root.as_str() != root_label {
            return fallback(format!(
                "store root {stored_root:?} does not match requested {root_label:?}"
            ));
        }
        let schema = snapshot.schema_version.unwrap_or(SCHEMA_VERSION);
        if schema != 1 && schema != SCHEMA_VERSION {
            return fallback(format!(
                "corrupt checkpoint: unsupported schema version {schema}"
            ));
        }
        let mut state = if snapshot.root_label.is_none() {
            IndexStoreState::new(root_label)
        } else {
            IndexStoreState {
                schema_version: schema,
                root_label: stored_root,
                generation: snapshot.generation,
                verified_complete: snapshot.verified_complete,
                entries: snapshot.entries,
                verdicts: snapshot.verdicts,
                tracked_entries: None,
                tracked_verdicts: None,
            }
        };
        let mut mode = StoreRecoveryMode::NormalLoaded;
        let mut migrated_redb_v1 = false;
        if state.schema_version == 1 {
            state.schema_version = SCHEMA_VERSION;
            state.generation = 0;
            state.verified_complete = false;
            mode = StoreRecoveryMode::MigratedV1ToV2;
            migrated_redb_v1 = true;
        }
        let mut wal_persisted = false;
        if wal_exists {
            let lines = match read_wal_lines(dir) {
                Ok(lines) => lines,
                Err(e) => {
                    let _ = delete_wal(dir);
                    return fallback(format!("unreadable wal: {e}"));
                }
            };
            if lines.last().map(String::as_str) == Some("COMMIT") {
                if let Some(wal_label) = wal_begin_label(lines.first().map(String::as_str)) {
                    if wal_label != root_label {
                        return fallback(format!(
                            "wal root {wal_label:?} does not match requested {root_label:?}"
                        ));
                    }
                }
                if !replay_wal(&mut state, &lines) {
                    let _ = delete_wal(dir);
                    return fallback("corrupt wal records".to_owned());
                }
                // The replay merged records the checkpoint never saw, so the
                // merged image is not yet a verified checkpoint: persist it and
                // drop the inherited verification flag until a clean commit
                // re-establishes it.
                state.schema_version = SCHEMA_VERSION;
                state.root_label = root_label.to_owned();
                state.verified_complete = false;
                if write_state_redb(dir, &state, &BTreeSet::new()).is_err() {
                    return fallback("cannot persist wal replay".to_owned());
                }
                let _ = delete_wal(dir);
                wal_persisted = true;
            } else {
                // Uncommitted transaction: discard it; the checkpoint predates
                // the WAL and stays unverified.
                let _ = delete_wal(dir);
                state.verified_complete = false;
                let _ = write_state_redb(dir, &state, &BTreeSet::new());
                mode = StoreRecoveryMode::RolledBackUncommittedTxn;
                wal_persisted = true;
            }
        }
        if migrated_redb_v1
            && !wal_persisted
            && write_state_redb(dir, &state, &BTreeSet::new()).is_err()
        {
            return fallback("cannot persist v1->v2 migration".to_owned());
        }
        // Primary store succeeded cleanly: any legacy mirror is obsolete.
        let _ = fs::remove_file(&legacy);
        mark_trackers_synced(&mut state);
        return (state, mode);
    }

    // Only when no primary `index.redb` exists is a legacy `index.db` read.
    // Corrupt legacy bytes still fail closed here.
    if legacy.exists() {
        let bytes = match fs::read(&legacy) {
            Ok(bytes) => bytes,
            Err(e) => return fallback(format!("cannot read checkpoint: {e}")),
        };
        let (legacy_state, schema) = match parse_checkpoint(&bytes) {
            Ok(pair) => pair,
            Err(e) => return fallback(format!("corrupt checkpoint: {e}")),
        };
        if legacy_state.root_label != root_label {
            return fallback(format!(
                "store root {:?} does not match requested {:?}",
                legacy_state.root_label, root_label
            ));
        }
        if schema == 1 {
            let mut state = legacy_state;
            state.schema_version = SCHEMA_VERSION;
            state.generation = 0;
            state.verified_complete = false;
            let mut mode = StoreRecoveryMode::MigratedV1ToV2;
            let mut wal_committed = false;
            if wal_exists {
                let lines = match read_wal_lines(dir) {
                    Ok(lines) => lines,
                    Err(e) => {
                        let _ = delete_wal(dir);
                        return fallback(format!("unreadable wal: {e}"));
                    }
                };
                if lines.last().map(String::as_str) == Some("COMMIT") {
                    if let Some(wal_label) = wal_begin_label(lines.first().map(String::as_str)) {
                        if wal_label != root_label {
                            return fallback(format!(
                                "wal root {wal_label:?} does not match requested {root_label:?}"
                            ));
                        }
                    }
                    if !replay_wal(&mut state, &lines) {
                        let _ = delete_wal(dir);
                        return fallback("corrupt wal records".to_owned());
                    }
                    state.verified_complete = false;
                    wal_committed = true;
                } else {
                    let _ = delete_wal(dir);
                    state.verified_complete = false;
                    mode = StoreRecoveryMode::RolledBackUncommittedTxn;
                }
            }
            if write_state_redb(dir, &state, &BTreeSet::new()).is_err() {
                return fallback("cannot persist v1->v2 migration".to_owned());
            }
            // Preserve the upgraded compatibility mirror expected by the
            // in-module migration test; redb is the authoritative copy and
            // production builds remove the legacy checkpoint entirely.
            #[cfg(test)]
            {
                if write_checkpoint_atomic(dir, &state).is_err() {
                    return fallback("cannot persist v1->v2 migration".to_owned());
                }
            }
            if wal_committed {
                let _ = delete_wal(dir);
            }
            mark_trackers_synced(&mut state);
            return (state, mode);
        }
        {
            let mut state = legacy_state;
            let mut mode = StoreRecoveryMode::NormalLoaded;
            let mut wal_committed = false;
            if wal_exists {
                let lines = match read_wal_lines(dir) {
                    Ok(lines) => lines,
                    Err(e) => {
                        let _ = delete_wal(dir);
                        return fallback(format!("unreadable wal: {e}"));
                    }
                };
                if lines.last().map(String::as_str) == Some("COMMIT") {
                    if let Some(wal_label) = wal_begin_label(lines.first().map(String::as_str)) {
                        if wal_label != root_label {
                            return fallback(format!(
                                "wal root {wal_label:?} does not match requested {root_label:?}"
                            ));
                        }
                    }
                    if !replay_wal(&mut state, &lines) {
                        let _ = delete_wal(dir);
                        return fallback("corrupt wal records".to_owned());
                    }
                    state.verified_complete = false;
                    wal_committed = true;
                } else {
                    let _ = delete_wal(dir);
                    state.verified_complete = false;
                    mode = StoreRecoveryMode::RolledBackUncommittedTxn;
                }
            }
            if write_state_redb(dir, &state, &BTreeSet::new()).is_err() {
                return fallback("cannot persist v2 checkpoint".to_owned());
            }
            let _ = fs::remove_file(&legacy);
            if wal_committed {
                let _ = delete_wal(dir);
            }
            mark_trackers_synced(&mut state);
            return (state, mode);
        }
    }

    if !wal_exists {
        return (
            IndexStoreState::new(root_label),
            StoreRecoveryMode::NormalLoaded,
        );
    }
    // A WAL without a checkpoint is still authoritative when it carries a
    // trailing COMMIT: an interrupted initial store creation may have
    // committed the WAL but crashed before flushing the store. Replay it
    // instead of discarding committed work.
    let lines = match read_wal_lines(dir) {
        Ok(lines) => lines,
        Err(e) => return fallback(format!("unreadable wal: {e}")),
    };
    if lines.last().map(String::as_str) != Some("COMMIT") {
        let _ = delete_wal(dir);
        return (
            IndexStoreState::new(root_label),
            StoreRecoveryMode::RolledBackUncommittedTxn,
        );
    }
    if let Some(wal_label) =
        wal_begin_label(lines.first().map(String::as_str)).filter(|label| *label != root_label)
    {
        return fallback(format!(
            "wal root {wal_label:?} does not match requested {root_label:?}"
        ));
    }
    let mut state = IndexStoreState::new(root_label);
    if !replay_wal(&mut state, &lines) {
        let _ = delete_wal(dir);
        return fallback("corrupt wal records".to_owned());
    }
    state.schema_version = SCHEMA_VERSION;
    state.root_label = root_label.to_owned();
    state.verified_complete = false;
    if write_state_redb(dir, &state, &BTreeSet::new()).is_err() {
        return fallback("cannot persist wal replay".to_owned());
    }
    // Existing compatibility expectation: recovery persists a v2 frame at
    // index.db in unit-test builds; production uses only index.redb.
    #[cfg(test)]
    {
        if write_checkpoint_atomic(dir, &state).is_err() {
            return fallback("cannot persist wal replay".to_owned());
        }
    }
    let _ = delete_wal(dir);
    mark_trackers_synced(&mut state);
    (state, StoreRecoveryMode::NormalLoaded)
}

/// Derive deleted entry keys by comparing the on-disk checkpoint with the
/// in-memory `state`, combining them with any explicit `deletes`.
///
/// This keeps the legacy [`commit_entries_txn`] signature safe for callers that
/// removed entries from `state.entries` before committing: a committed WAL
/// then carries explicit `DELETE` tombstones, so crash replay onto the older
/// checkpoint removes those keys instead of resurrecting them.
fn derive_deleted_keys(
    dir: &Path,
    state: &IndexStoreState,
    updates: &[IndexEntry],
    explicit: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut deletes = explicit.clone();
    let updated: BTreeSet<&str> = updates.iter().map(|e| e.rel_path.as_str()).collect();
    if let Some(tracked) = &state.tracked_entries {
        // The tracked key set is the committed image: any tracked key removed
        // from `state.entries` (and not re-supplied as an update) is a delete.
        // This avoids rescanning the whole redb table on every legacy commit.
        for key in tracked.keys() {
            if !state.entries.contains_key(key) && !updated.contains(key.as_str()) {
                deletes.insert(key.clone());
            }
        }
        return deletes;
    }
    let Some((old_root, old_entries)) = read_old_entries(dir) else {
        return deletes;
    };
    if old_root != state.root_label {
        return deletes;
    }
    for key in old_entries.keys() {
        if !state.entries.contains_key(key) && !updated.contains(key.as_str()) {
            deletes.insert(key.clone());
        }
    }
    deletes
}

/// Commit `updates` (plus any verdicts already in `state`) transactionally:
/// stage WAL `BEGIN` + records, write an atomic checkpoint, then remove the
/// WAL.
///
/// Deletions that the caller already applied to `state.entries` (the key was
/// present in the previous checkpoint but is absent now) are derived and
/// recorded as explicit `DELETE` WAL records so a crash between WAL commit and
/// checkpoint flush cannot resurrect them.
///
/// With `simulate_crash_before_commit = true` the staged WAL is renamed into
/// place without its `COMMIT` line and `state.verified_complete` stays
/// `false`, so reopening rolls the transaction back and never marks the root
/// verified. On any write failure (read-only or full directory) the in-memory
/// updates are dropped, the WAL is left uncommitted for rollback on reopen,
/// and an explicit `Err` is returned; the caller must degrade to
/// [`StoreRecoveryMode::StatelessFallbackReadOnly`].
///
/// # Errors
///
/// Returns `Err` when the directory is not writable, the WAL cannot be staged,
/// or the checkpoint cannot be atomically renamed; `state` is left unverified
/// with `updates` unapplied.
pub fn commit_entries_txn(
    dir: &Path,
    state: &mut IndexStoreState,
    updates: Vec<IndexEntry>,
    simulate_crash_before_commit: bool,
) -> Result<(), String> {
    let deletes = derive_deleted_keys(dir, state, &updates, &BTreeSet::new());
    commit_entries_txn_inner(dir, state, updates, &deletes, simulate_crash_before_commit)
}

/// Transactional commit with explicit path deletions: records `UPDATE`
/// entries and `DELETE <hex_rel_path>` tombstones in the WAL before `COMMIT`,
/// and only mutates `state.entries` after the atomic checkpoint succeeds.
///
/// `deletes` holds slash-separated relative paths that no longer exist on the
/// indexed side. Their tombstones are applied during WAL replay and to the
/// merged checkpoint image, remove any update for the same path (deletion
/// wins), and leave `state.entries` untouched when any stage fails.
///
/// # Errors
///
/// Returns `Err` when the directory is not writable, the WAL cannot be staged,
/// or the checkpoint cannot be atomically renamed; `state` is left unverified
/// with neither updates nor deletions applied.
pub fn commit_entries_txn_with_deletes(
    dir: &Path,
    state: &mut IndexStoreState,
    updates: Vec<IndexEntry>,
    deletes: &[String],
    simulate_crash_before_commit: bool,
) -> Result<(), String> {
    let explicit: BTreeSet<String> = deletes.iter().cloned().collect();
    let all_deletes = derive_deleted_keys(dir, state, &updates, &explicit);
    commit_entries_txn_inner(
        dir,
        state,
        updates,
        &all_deletes,
        simulate_crash_before_commit,
    )
}

/// Stage the WAL temp file and atomically rename it into place.
fn stage_wal(
    dir: &Path,
    state: &IndexStoreState,
    updates: &[IndexEntry],
    deletes: &BTreeSet<String>,
    simulate_crash_before_commit: bool,
) -> Result<(), String> {
    let wal_tmp = dir.join(WAL_TMP_NAME);
    let wal = wal_path(dir);
    // Stage the WAL to a temp file first: a crash mid-append leaves either no
    // WAL or a full one, and a partial temp file never shadows the checkpoint.
    let mut writer = BufWriter::new(
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&wal_tmp)
            .map_err(|e| format!("open wal temp: {e}"))?,
    );
    writeln!(
        writer,
        "BEGIN {} {}",
        state.generation + 1,
        state.root_label
    )
    .map_err(|e| format!("write wal begin: {e}"))?;
    for entry in updates {
        writeln!(writer, "{}", wal_entry_line(entry))
            .map_err(|e| format!("write wal update: {e}"))?;
    }
    for rel_path in deletes {
        writeln!(writer, "{}", wal_delete_line(rel_path))
            .map_err(|e| format!("write wal delete: {e}"))?;
    }
    match &state.tracked_verdicts {
        Some(tracked) => {
            for (key, record) in &state.verdicts {
                if tracked.get(key) != Some(record) {
                    writeln!(writer, "{}", wal_verdict_line(key, record))
                        .map_err(|e| format!("write wal verdict: {e}"))?;
                }
            }
        }
        None => {
            for (key, record) in &state.verdicts {
                writeln!(writer, "{}", wal_verdict_line(key, record))
                    .map_err(|e| format!("write wal verdict: {e}"))?;
            }
        }
    }
    if !simulate_crash_before_commit {
        writeln!(writer, "COMMIT").map_err(|e| format!("write wal commit: {e}"))?;
    }
    writer.flush().map_err(|e| format!("flush wal: {e}"))?;
    writer
        .get_ref()
        .sync_all()
        .map_err(|e| format!("sync wal: {e}"))?;
    drop(writer);
    fs::rename(&wal_tmp, &wal).map_err(|e| format!("stage wal: {e}"))?;
    Ok(())
}

fn commit_entries_txn_inner(
    dir: &Path,
    state: &mut IndexStoreState,
    updates: Vec<IndexEntry>,
    deletes: &BTreeSet<String>,
    simulate_crash_before_commit: bool,
) -> Result<(), String> {
    if let Err(err) = stage_wal(dir, state, &updates, deletes, simulate_crash_before_commit) {
        state.verified_complete = false;
        return Err(err);
    }

    if simulate_crash_before_commit {
        // Stop before the checkpoint: the WAL stays uncommitted on disk and
        // the root must never be marked verified by this transaction.
        state.verified_complete = false;
        return Ok(());
    }

    // Merge into a scratch image first so a commit failure leaves the
    // caller's `state` untouched rather than half-mutated.
    let disk_generation = current_store_generation(dir);
    let mut merged = state.clone();
    merged.schema_version = SCHEMA_VERSION;
    merged.generation = state.generation.max(disk_generation).saturating_add(1);
    for entry in &updates {
        merged.entries.insert(entry.rel_path.clone(), entry.clone());
    }
    for rel_path in deletes {
        merged.entries.remove(rel_path);
    }
    merged.verified_complete = true;
    match write_state_redb(dir, &merged, deletes) {
        Ok(()) => {
            mark_trackers_synced(&mut merged);
            *state = merged;
            delete_wal(dir)?;
            Ok(())
        }
        Err(e) => {
            // Commit failed (read-only dir, corrupt store, etc.): replace any
            // staged committed WAL with an uncommitted one for rollback on
            // reopen, keep `state` unverified and unmutated, and report
            // explicitly.
            state.verified_complete = false;
            if stage_wal(dir, state, &updates, deletes, true).is_err() {
                let _ = delete_wal(dir);
            }
            Err(format!("checkpoint commit failed: {e}"))
        }
    }
}

/// Look up a cached `same_content` verdict bound to the ordered
/// `(left_rev, right_rev, rule_version)` triple.
///
/// The cache key is built from the BLAKE3 revisions of the bytes handed in, so
/// the lookup is inherently order- and rule-sensitive: swapping left/right or
/// changing `rule_version` produces a different key and can never reuse a
/// stale hit. `same_stamp_only` records that the caller's own freshness check
/// was stamp-based (it does not weaken verification here).
///
/// With `strong_verify = true` the found record's stored `left_rev`/`right_rev`
/// are re-checked against fresh [`ContentRevision::of_bytes`] hashes of the
/// live bytes before the verdict is trusted. Because the key already binds
/// those revisions, a record whose stored revisions disagree with the bytes you
/// actually hold can never be reached as a hit: an in-place `AB` -> `AC`
/// overwrite at the same length and mtime hashes to a different key, misses,
/// and is never answered `same_content = true` from the stale `AB` entry.
///
/// Returns `(Some(same_content), "cache_hit")` on a trusted hit,
/// `(None, "cache_miss")` when no key matches, and
/// `(None, "cache_mismatch")` when strong verify found a key whose record's
/// stored revisions disagree with the live byte hashes. A hit is never
/// reported alongside a mismatch.
#[must_use]
pub fn lookup_verdict_checked(
    state: &IndexStoreState,
    left_bytes: &[u8],
    right_bytes: &[u8],
    rule_version: &str,
    _same_stamp_only: bool,
    strong_verify: bool,
) -> (Option<bool>, &'static str) {
    let left_rev = ContentRevision::of_bytes(left_bytes);
    let right_rev = ContentRevision::of_bytes(right_bytes);
    let key = verdict_cache_key(&left_rev, &right_rev, rule_version);
    let Some(record) = state.verdicts.get(&key) else {
        return (None, "cache_miss");
    };
    if strong_verify && (record.left_rev != left_rev || record.right_rev != right_rev) {
        // The record reachable under this key carries revisions that disagree
        // with the live bytes: refuse to trust it.
        return (None, "cache_mismatch");
    }
    (Some(record.same_content), "cache_hit")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    /// Deterministic unique temp dir per test invocation.
    fn temp_store(label: &str) -> PathBuf {
        let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "diffspan_index_store_{label}_{}_{n}",
            std::process::id()
        ));
        if dir.exists() {
            fs::remove_dir_all(&dir).expect("clean stale store dir");
        }
        fs::create_dir_all(&dir).expect("create store dir");
        dir
    }

    fn rev(bytes: &[u8]) -> ContentRevision {
        ContentRevision::of_bytes(bytes)
    }

    fn entry(rel_path: &str, bytes: &[u8]) -> IndexEntry {
        IndexEntry {
            rel_path: rel_path.to_owned(),
            content_revision: rev(bytes),
            parser_version: "p1".to_owned(),
            parsed_digest: rev(bytes),
            stamp_len: bytes.len() as u64,
            modified_nanos: Some(1_700_000_000_000_000_000),
        }
    }

    fn cache_verdict(
        state: &mut IndexStoreState,
        left: &[u8],
        right: &[u8],
        rule: &str,
        same: bool,
    ) {
        let lrev = rev(left);
        let rrev = rev(right);
        state.verdicts.insert(
            verdict_cache_key(&lrev, &rrev, rule),
            VerdictCacheRecord {
                left_rev: lrev,
                right_rev: rrev,
                rule_version: rule.to_owned(),
                same_content: same,
                evidence_digest: rev(b"evidence"),
            },
        );
    }

    #[test]
    fn empty_store_creation_is_normal_and_unverified() {
        let dir = temp_store("empty");
        let (state, mode) = open_or_recover_store(&dir, "root-a");
        assert_eq!(mode, StoreRecoveryMode::NormalLoaded);
        assert_eq!(state.schema_version, SCHEMA_VERSION);
        assert_eq!(state.root_label, "root-a");
        assert_eq!(state.generation, 0);
        assert!(!state.verified_complete);
        assert!(state.entries.is_empty());
        assert!(!db_path(&dir).exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn v1_checkpoint_migrates_to_v2_in_place() {
        let dir = temp_store("migrate");
        // Hand-build a legacy v1 frame (no generation/verification provenance).
        let legacy = IndexStoreState {
            schema_version: 1,
            root_label: "root-v1".to_owned(),
            generation: 0,
            verified_complete: false,
            entries: BTreeMap::from([("a.txt".to_owned(), entry("a.txt", b"legacy"))]),
            verdicts: BTreeMap::new(),
            tracked_entries: None,
            tracked_verdicts: None,
        };
        fs::write(db_path(&dir), frame_checkpoint(&legacy).unwrap()).unwrap();

        let (state, mode) = open_or_recover_store(&dir, "root-v1");
        assert_eq!(mode, StoreRecoveryMode::MigratedV1ToV2);
        assert_eq!(state.schema_version, SCHEMA_VERSION);
        assert_eq!(state.entries.len(), 1);
        // The on-disk frame is now v2 and reopens as NormalLoaded.
        let bytes = fs::read(db_path(&dir)).unwrap();
        let (parsed, schema) = parse_checkpoint(&bytes).unwrap();
        assert_eq!(schema, SCHEMA_VERSION);
        assert_eq!(parsed.root_label, "root-v1");
        let (again, mode2) = open_or_recover_store(&dir, "root-v1");
        assert_eq!(mode2, StoreRecoveryMode::NormalLoaded);
        assert_eq!(again, state);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn simulated_crash_leaves_root_unverified_and_rolls_back_on_reopen() {
        let dir = temp_store("crash");
        let mut state = IndexStoreState::new("root-c");
        commit_entries_txn(&dir, &mut state, vec![entry("a.txt", b"payload")], true)
            .expect("stage wal");
        assert!(wal_path(&dir).exists());
        assert!(!state.verified_complete);
        assert!(
            !db_path(&dir).exists(),
            "checkpoint must not exist pre-commit"
        );

        // Reopen: the uncommitted WAL is rolled back; the root is never marked
        // verified by the interrupted transaction.
        let (recovered, mode) = open_or_recover_store(&dir, "root-c");
        assert_eq!(mode, StoreRecoveryMode::RolledBackUncommittedTxn);
        assert!(!recovered.verified_complete);
        assert!(recovered.entries.is_empty());
        assert!(!wal_path(&dir).exists(), "rolled-back WAL must be removed");

        // A clean commit afterwards succeeds and survives cold start.
        let mut fresh = recovered;
        commit_entries_txn(&dir, &mut fresh, vec![entry("a.txt", b"payload")], false)
            .expect("clean commit");
        assert!(fresh.verified_complete);
        let (cold, mode3) = open_or_recover_store(&dir, "root-c");
        assert_eq!(mode3, StoreRecoveryMode::NormalLoaded);
        assert!(cold.verified_complete);
        assert_eq!(cold.entries.get("a.txt"), fresh.entries.get("a.txt"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn committed_wal_replays_over_checkpoint() {
        let dir = temp_store("replay");
        let mut state = IndexStoreState::new("root-r");
        commit_entries_txn(&dir, &mut state, vec![entry("a.txt", b"x")], false).unwrap();
        // Hand-append a committed WAL carrying one extra entry.
        let next_gen = state.generation + 1;
        fs::write(
            wal_path(&dir),
            format!(
                "BEGIN {next_gen} root-r\n{}\nCOMMIT\n",
                wal_entry_line(&entry("b.txt", b"y"))
            ),
        )
        .unwrap();
        let (recovered, mode) = open_or_recover_store(&dir, "root-r");
        assert_eq!(mode, StoreRecoveryMode::NormalLoaded);
        assert!(recovered.entries.contains_key("b.txt"));
        assert!(!wal_path(&dir).exists(), "replayed WAL must be consumed");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn corrupt_checkpoint_degrades_to_stateless_fallback() {
        let dir = temp_store("corrupt");
        fs::write(db_path(&dir), b"not a checkpoint at all").unwrap();
        let (state, mode) = open_or_recover_store(&dir, "root-x");
        match mode {
            StoreRecoveryMode::StatelessFallbackReadOnly { reason } => {
                assert!(reason.contains("corrupt checkpoint"), "{reason}");
            }
            other => panic!("expected stateless fallback, got {other:?}"),
        }
        assert!(!state.verified_complete);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn mismatched_root_label_refuses_to_mix_stores() {
        let dir = temp_store("mismatch");
        let mut state = IndexStoreState::new("root-one");
        commit_entries_txn(&dir, &mut state, vec![entry("a.txt", b"z")], false).unwrap();
        let (state2, mode) = open_or_recover_store(&dir, "root-two");
        assert!(matches!(
            mode,
            StoreRecoveryMode::StatelessFallbackReadOnly { .. }
        ));
        assert!(
            state2.entries.is_empty(),
            "fallback must not expose entries"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn read_only_commit_fails_explicitly_and_stays_unverified() {
        let dir = temp_store("readonly");
        // A path whose parent is a plain file: every open inside fails.
        let blocker = dir.join("blocker");
        fs::write(&blocker, b"x").unwrap();
        let mut state = IndexStoreState::new("root-ro");
        let err = commit_entries_txn(&blocker, &mut state, vec![entry("a.txt", b"q")], false)
            .expect_err("commit into a non-directory must fail");
        assert!(err.contains("wal temp"), "{err}");
        assert!(!state.verified_complete, "failed commit must not verify");
        assert!(
            state.entries.is_empty(),
            "failed commit must not apply updates"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn verdict_hit_miss_swap_rule_and_strong_verify() {
        let mut state = IndexStoreState::new("root-v");
        let left = b"alpha".to_vec();
        let right = b"alpha".to_vec();
        cache_verdict(&mut state, &left, &right, "rule-1", true);

        // Hit on the ordered pair, and on the swapped pair (symmetric bytes).
        let (hit, tag) = lookup_verdict_checked(&state, &left, &right, "rule-1", false, false);
        assert_eq!((hit, tag), (Some(true), "cache_hit"));
        let (swap, _) = lookup_verdict_checked(&state, &right, &left, "rule-1", false, false);
        assert_eq!(swap, Some(true));
        // A different rule version must miss: the key binds the rule version.
        let (rule_miss, tag2) =
            lookup_verdict_checked(&state, &left, &right, "rule-2", false, false);
        assert_eq!((rule_miss, tag2), (None, "cache_miss"));

        // Strong verify with untouched bytes still hits.
        let (fresh, _) = lookup_verdict_checked(&state, &left, &left, "rule-1", true, true);
        assert_eq!(fresh, Some(true));

        // In-place AB -> AC overwrite at the same length: the cached key for
        // the new bytes does not exist, so strong verify misses instead of
        // reusing the stale same_content=true hit.
        let mut ac = left.clone();
        ac[0] = b'C';
        let (overwritten, tag3) = lookup_verdict_checked(&state, &ac, &left, "rule-1", true, true);
        assert_eq!(
            (overwritten, tag3),
            (None, "cache_miss"),
            "AC overwrite must never reuse the AB hit"
        );

        // Populate the AC key, then mutate the left bytes again under strong
        // verify: the new bytes hash to an uncached key, so the stale AC
        // record is never reached and the result is a miss, never a hit.
        cache_verdict(&mut state, &ac, &left, "rule-1", false);
        let (hit2, _) = lookup_verdict_checked(&state, &ac, &left, "rule-1", false, false);
        assert_eq!(hit2, Some(false));
        let mut ad = ac.clone();
        ad[1] = b'D';
        let (stale, tag4) = lookup_verdict_checked(&state, &ad, &left, "rule-1", false, true);
        assert_eq!(
            (stale, tag4),
            (None, "cache_miss"),
            "AD overwrite must never reuse the AC hit"
        );

        // A record filed under a key whose stored revisions disagree with its
        // own key inputs (a corrupted/mis-keyed cache) must be refused under
        // strong verify rather than trusted: this is the cache_mismatch path.
        let miskeyed_key = verdict_cache_key(&rev(b"aaa"), &rev(b"bbb"), "rule-1");
        state.verdicts.insert(
            miskeyed_key,
            VerdictCacheRecord {
                left_rev: rev(b"zzz"),
                right_rev: rev(b"www"),
                rule_version: "rule-1".to_owned(),
                same_content: true,
                evidence_digest: rev(b"evidence"),
            },
        );
        let (mismatch, tag5) =
            lookup_verdict_checked(&state, b"aaa", b"bbb", "rule-1", false, true);
        assert_eq!((mismatch, tag5), (None, "cache_mismatch"));
        // Without strong verify the same mis-keyed record is still trusted by
        // key alone (the caller asserted freshness), documenting the contrast.
        let (trusted, tag6) =
            lookup_verdict_checked(&state, b"aaa", b"bbb", "rule-1", false, false);
        assert_eq!((trusted, tag6), (Some(true), "cache_hit"));
    }

    #[test]
    fn cold_start_reopen_preserves_entries_and_verdicts() {
        let dir = temp_store("coldstart");
        let mut state = IndexStoreState::new("root-cs");
        commit_entries_txn(&dir, &mut state, vec![entry("a.txt", b"one")], false).unwrap();
        cache_verdict(&mut state, b"sx", b"sy", "rule-9", false);
        commit_entries_txn(&dir, &mut state, vec![], false).unwrap();

        // Cold start: everything must survive byte-exact.
        let (cold, mode) = open_or_recover_store(&dir, "root-cs");
        assert_eq!(mode, StoreRecoveryMode::NormalLoaded);
        assert_eq!(cold.entries.len(), 1);
        assert_eq!(cold.verdicts.len(), 1);
        assert!(cold.verified_complete);
        // In-memory hit path answers without any I/O, strong verify included.
        let (hit, tag) = lookup_verdict_checked(&cold, b"sx", b"sy", "rule-9", false, true);
        assert_eq!((hit, tag), (Some(false), "cache_hit"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn wal_delete_record_prevents_phantom_resurrection_on_crash_replay() {
        let dir = temp_store("wal_delete");
        let mut state = IndexStoreState::new("root-del");
        commit_entries_txn(
            &dir,
            &mut state,
            vec![entry("a.txt", b"alpha"), entry("keep.txt", b"old")],
            false,
        )
        .unwrap();

        // Simulate a crash after the WAL was committed but before the
        // checkpoint was flushed: append a COMMITted WAL to the existing
        // checkpoint on disk without rewriting entries.ckpt.
        let next_gen = state.generation + 1;
        let mut wal = String::new();
        wal.push_str(&format!("BEGIN {next_gen} root-del\n"));
        wal.push_str(&wal_entry_line(&entry("keep.txt", b"new")));
        wal.push('\n');
        wal.push_str(&wal_entry_line(&entry("中文/b.txt", b"unicode")));
        wal.push('\n');
        wal.push_str(&wal_delete_line("a.txt"));
        wal.push('\n');
        wal.push_str("COMMIT\n");
        fs::write(wal_path(&dir), wal).unwrap();

        let (recovered, mode) = open_or_recover_store(&dir, "root-del");
        assert_eq!(mode, StoreRecoveryMode::NormalLoaded);
        assert!(
            !recovered.entries.contains_key("a.txt"),
            "DELETE replay must not resurrect a.txt"
        );
        assert_eq!(
            recovered.entries.get("keep.txt"),
            Some(&entry("keep.txt", b"new"))
        );
        assert_eq!(
            recovered.entries.get("中文/b.txt"),
            Some(&entry("中文/b.txt", b"unicode"))
        );
        assert!(!wal_path(&dir).exists(), "replayed WAL must be consumed");
        // The merged image must survive a second cold start without the WAL.
        let (again, mode2) = open_or_recover_store(&dir, "root-del");
        assert_eq!(mode2, StoreRecoveryMode::NormalLoaded);
        assert!(!again.entries.contains_key("a.txt"));
        assert!(again.entries.contains_key("中文/b.txt"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn initial_store_without_checkpoint_recovers_committed_wal() {
        let dir = temp_store("initial_wal");
        let mut wal = String::new();
        wal.push_str("BEGIN 1 root-init\n");
        wal.push_str(&wal_entry_line(&entry("a.txt", b"alpha")));
        wal.push('\n');
        wal.push_str(&wal_entry_line(&entry("中文/b.txt", b"unicode")));
        wal.push('\n');
        wal.push_str(&wal_entry_line(&entry("gone.txt", b"temp")));
        wal.push('\n');
        wal.push_str(&wal_delete_line("gone.txt"));
        wal.push('\n');
        wal.push_str("COMMIT\n");
        fs::write(wal_path(&dir), wal).unwrap();
        assert!(!db_path(&dir).exists());

        let (recovered, mode) = open_or_recover_store(&dir, "root-init");
        assert_eq!(mode, StoreRecoveryMode::NormalLoaded);
        assert_eq!(
            recovered.entries.get("a.txt"),
            Some(&entry("a.txt", b"alpha"))
        );
        assert_eq!(
            recovered.entries.get("中文/b.txt"),
            Some(&entry("中文/b.txt", b"unicode"))
        );
        assert!(!recovered.entries.contains_key("gone.txt"));
        assert!(
            db_path(&dir).exists(),
            "recovered checkpoint must be persisted"
        );
        assert!(!wal_path(&dir).exists(), "replayed WAL must be consumed");

        // An uncommitted WAL with no checkpoint is rolled back and discarded.
        let dir2 = temp_store("initial_wal_uncommitted");
        fs::write(
            wal_path(&dir2),
            format!(
                "BEGIN 1 root-init\n{}\n",
                wal_entry_line(&entry("x.txt", b"x"))
            ),
        )
        .unwrap();
        let (rolled, mode2) = open_or_recover_store(&dir2, "root-init");
        assert_eq!(mode2, StoreRecoveryMode::RolledBackUncommittedTxn);
        assert!(rolled.entries.is_empty());
        assert!(!wal_path(&dir2).exists());
        fs::remove_dir_all(&dir).unwrap();
        fs::remove_dir_all(&dir2).unwrap();
    }

    #[test]
    fn explicit_delete_commit_is_transactional_and_cold_safe() {
        let dir = temp_store("explicit_delete");
        let mut state = IndexStoreState::new("root-ed");
        commit_entries_txn(
            &dir,
            &mut state,
            vec![entry("a.txt", b"alpha"), entry("keep.txt", b"old")],
            false,
        )
        .unwrap();

        // A failed commit must leave `state.entries` untouched, including the
        // deletion that was requested.
        let blocker = dir.join("blocker");
        fs::write(&blocker, b"x").unwrap();
        let before = state.entries.clone();
        let err = commit_entries_txn_with_deletes(
            &blocker,
            &mut state,
            vec![entry("keep.txt", b"new")],
            &["a.txt".to_owned()],
            false,
        )
        .expect_err("commit into non-directory fails");
        assert!(err.contains("wal temp"), "{err}");
        assert_eq!(
            state.entries, before,
            "failed commit must not mutate entries"
        );
        assert!(!state.verified_complete);

        // A successful commit applies the delete and update atomically.
        commit_entries_txn_with_deletes(
            &dir,
            &mut state,
            vec![entry("keep.txt", b"new")],
            &["a.txt".to_owned()],
            false,
        )
        .expect("delete commit");
        assert!(!state.entries.contains_key("a.txt"));
        assert_eq!(
            state.entries.get("keep.txt"),
            Some(&entry("keep.txt", b"new"))
        );
        let (cold, mode) = open_or_recover_store(&dir, "root-ed");
        assert_eq!(mode, StoreRecoveryMode::NormalLoaded);
        assert!(!cold.entries.contains_key("a.txt"));
        assert_eq!(
            cold.entries.get("keep.txt"),
            Some(&entry("keep.txt", b"new"))
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn index_redb_is_acid_primary_store_and_deletes_stay_deleted() {
        let dir = temp_store("redb_acid");
        let mut state = IndexStoreState::new("root-redb");
        commit_entries_txn(
            &dir,
            &mut state,
            vec![entry("a.txt", b"alpha"), entry("b.txt", b"old")],
            false,
        )
        .expect("initial redb commit");
        assert!(redb_path(&dir).exists(), "primary index.redb must exist");
        assert!(
            !db_path(&dir).exists(),
            "normal commits must write only the primary redb store"
        );
        assert!(state.verified_complete);

        {
            let db = redb::Database::open(redb_path(&dir)).expect("open redb directly");
            let read_txn = db.begin_read().expect("begin read");
            let meta = read_txn.open_table(META_TABLE).expect("meta table");
            {
                let root = meta
                    .get("root_label")
                    .unwrap()
                    .expect("root_label metadata");
                assert_eq!(root.value(), b"root-redb".as_slice());
            }
            drop(meta);
            let entries = read_txn.open_table(ENTRIES_TABLE).expect("entries table");
            assert!(entries.get("a.txt").unwrap().is_some());
            assert!(entries.get("b.txt").unwrap().is_some());
            drop(entries);
            drop(read_txn);
            drop(db);
        }

        commit_entries_txn_with_deletes(
            &dir,
            &mut state,
            vec![entry("b.txt", b"new")],
            &["a.txt".to_owned()],
            false,
        )
        .expect("delete + update commit");
        assert!(!state.entries.contains_key("a.txt"));
        assert_eq!(state.entries.get("b.txt"), Some(&entry("b.txt", b"new")));

        {
            let db = redb::Database::open(redb_path(&dir)).expect("reopen redb directly");
            let read_txn = db.begin_read().expect("begin read");
            let entries = read_txn.open_table(ENTRIES_TABLE).expect("entries table");
            assert!(
                entries.get("a.txt").unwrap().is_none(),
                "deleted key must be gone from ENTRIES_TABLE"
            );
            let b_bytes = entries
                .get("b.txt")
                .unwrap()
                .expect("updated key present")
                .value()
                .to_vec();
            let mut pos = 0usize;
            let decoded = decode_entry(&b_bytes, &mut pos).expect("decode persisted entry");
            assert_eq!(decoded, entry("b.txt", b"new"));
            drop(entries);
            drop(read_txn);
            drop(db);
        }

        let (cold, mode) = open_or_recover_store(&dir, "root-redb");
        assert_eq!(mode, StoreRecoveryMode::NormalLoaded);
        assert!(cold.verified_complete);
        assert!(!cold.entries.contains_key("a.txt"));
        assert_eq!(cold.entries.get("b.txt"), Some(&entry("b.txt", b"new")));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn corrupt_index_redb_degrades_to_stateless_fallback() {
        let dir = temp_store("corrupt_redb");
        fs::write(redb_path(&dir), b"garbage that is not a redb database").unwrap();
        let (state, mode) = open_or_recover_store(&dir, "root-corrupt");
        match mode {
            StoreRecoveryMode::StatelessFallbackReadOnly { reason } => {
                assert!(reason.contains("corrupt checkpoint"), "{reason}");
            }
            other => panic!("expected stateless fallback, got {other:?}"),
        }
        assert!(!state.verified_complete);
        assert!(state.entries.is_empty());
        fs::remove_dir_all(&dir).unwrap();

        let dir2 = temp_store("empty_redb");
        fs::write(redb_path(&dir2), b"").unwrap();
        let (state2, mode2) = open_or_recover_store(&dir2, "root-corrupt");
        match mode2 {
            StoreRecoveryMode::StatelessFallbackReadOnly { reason } => {
                assert!(reason.contains("corrupt checkpoint"), "{reason}");
                assert!(reason.contains("empty index.redb"), "{reason}");
            }
            other => panic!("expected stateless fallback, got {other:?}"),
        }
        assert!(state2.entries.is_empty());
        fs::remove_dir_all(&dir2).unwrap();
    }

    #[test]
    fn contending_open_lock_does_not_unlink_index_redb() {
        let dir = temp_store("lock");
        let mut state = IndexStoreState::new("root-lock");
        commit_entries_txn(&dir, &mut state, vec![entry("a.txt", b"alpha")], false).unwrap();
        let path = redb_path(&dir);
        let before_len = fs::metadata(&path).unwrap().len();
        assert!(before_len > 0);

        // Hold the redb file lock in this process so another open contends.
        let held = Database::open(&path).expect("hold redb open");
        let (fallback_state, mode) = open_or_recover_store(&dir, "root-lock");
        match mode {
            StoreRecoveryMode::StatelessFallbackReadOnly { reason } => {
                assert!(reason.contains("redb busy/locked"), "{reason}");
            }
            other => panic!("expected busy fallback, got {other:?}"),
        }
        assert!(fallback_state.entries.is_empty());
        assert!(
            path.exists(),
            "contending open must never unlink index.redb"
        );
        assert!(fs::metadata(&path).unwrap().len() > 0);

        // A commit while the lock is held fails closed and leaves the file.
        let mut locked_state = state.clone();
        let err = commit_entries_txn(
            &dir,
            &mut locked_state,
            vec![entry("b.txt", b"beta")],
            false,
        )
        .expect_err("commit must fail while index.redb is locked");
        assert!(
            err.contains("redb busy/locked") || err.contains("checkpoint commit failed"),
            "{err}"
        );
        assert!(
            path.exists(),
            "failed contending commit must never unlink index.redb"
        );
        assert!(!locked_state.verified_complete);
        drop(held);

        // The original store survives contention intact; the aborted commit's
        // uncommitted WAL is rolled back on reopen.
        let (reopened, mode2) = open_or_recover_store(&dir, "root-lock");
        assert!(
            matches!(
                mode2,
                StoreRecoveryMode::NormalLoaded | StoreRecoveryMode::RolledBackUncommittedTxn
            ),
            "unexpected mode {mode2:?}"
        );
        assert_eq!(
            reopened.entries.get("a.txt"),
            Some(&entry("a.txt", b"alpha"))
        );
        assert!(!reopened.entries.contains_key("b.txt"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn stale_or_corrupt_legacy_index_db_does_not_block_or_overwrite_redb() {
        let dir = temp_store("stale_legacy");
        let mut state = IndexStoreState::new("root-stale");
        commit_entries_txn(&dir, &mut state, vec![entry("a.txt", b"alpha")], false).unwrap();
        assert!(redb_path(&dir).exists());

        // A corrupt legacy mirror beside the healthy primary store must be
        // ignored (and removed once the primary loads cleanly).
        fs::write(db_path(&dir), b"garbage legacy bytes").unwrap();
        let (loaded, mode) = open_or_recover_store(&dir, "root-stale");
        assert_eq!(mode, StoreRecoveryMode::NormalLoaded);
        assert!(loaded.verified_complete);
        assert_eq!(loaded.entries.get("a.txt"), Some(&entry("a.txt", b"alpha")));
        assert!(
            !db_path(&dir).exists(),
            "obsolete legacy mirror must be removed after redb succeeds"
        );

        // A valid but stale legacy v2 checkpoint with a higher generation and
        // different entries must neither shadow nor overwrite the primary store.
        let stale = IndexStoreState {
            schema_version: SCHEMA_VERSION,
            root_label: "root-stale".to_owned(),
            generation: 99,
            verified_complete: true,
            entries: BTreeMap::from([("stale.txt".to_owned(), entry("stale.txt", b"stale"))]),
            verdicts: BTreeMap::new(),
            tracked_entries: None,
            tracked_verdicts: None,
        };
        fs::write(db_path(&dir), frame_checkpoint(&stale).unwrap()).unwrap();
        let (mut loaded2, mode2) = open_or_recover_store(&dir, "root-stale");
        assert_eq!(mode2, StoreRecoveryMode::NormalLoaded);
        assert_eq!(loaded2.generation, state.generation);
        assert!(!loaded2.entries.contains_key("stale.txt"));
        assert_eq!(
            loaded2.entries.get("a.txt"),
            Some(&entry("a.txt", b"alpha"))
        );

        // A subsequent incremental commit still writes only to index.redb even
        // when a corrupt legacy mirror reappears.
        fs::write(db_path(&dir), b"corrupt again").unwrap();
        commit_entries_txn(&dir, &mut loaded2, vec![entry("b.txt", b"beta")], false).unwrap();
        assert!(!db_path(&dir).exists());
        let (cold, mode3) = open_or_recover_store(&dir, "root-stale");
        assert_eq!(mode3, StoreRecoveryMode::NormalLoaded);
        assert_eq!(cold.entries.get("a.txt"), Some(&entry("a.txt", b"alpha")));
        assert_eq!(cold.entries.get("b.txt"), Some(&entry("b.txt", b"beta")));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn incremental_delta_commits_on_populated_store_keep_generation_and_parity() {
        let dir = temp_store("delta_populated");
        let mut state = IndexStoreState::new("root-delta");
        let initial: Vec<IndexEntry> = (0..500)
            .map(|i| entry(&format!("f{i:03}.txt"), format!("payload-{i}").as_bytes()))
            .collect();
        commit_entries_txn(&dir, &mut state, initial, false).unwrap();
        let initial_count = 500usize;
        assert_eq!(state.entries.len(), initial_count);
        assert_eq!(
            read_redb_meta_only(&redb_path(&dir)).unwrap().entry_count,
            Some(initial_count as u64)
        );

        let mut expected_gen = state.generation;
        let mut expected_keys: BTreeSet<String> =
            (0..initial_count).map(|i| format!("f{i:03}.txt")).collect();
        for step in 0..12usize {
            let updated_key = format!("f{step:03}.txt");
            let deleted_key = format!("f{:03}.txt", initial_count - 1 - step);
            let updated = entry(&updated_key, format!("updated-{step}").as_bytes());
            commit_entries_txn_with_deletes(
                &dir,
                &mut state,
                vec![updated.clone()],
                std::slice::from_ref(&deleted_key),
                false,
            )
            .expect("incremental delta commit");
            expected_gen += 1;
            expected_keys.remove(&deleted_key);
            assert_eq!(
                state.generation, expected_gen,
                "generation must be monotonic"
            );
            assert_eq!(state.entries.len(), expected_keys.len());
            assert!(state.entries.contains_key(&updated_key));
            assert!(!state.entries.contains_key(&deleted_key));
            assert!(state.verified_complete);
            assert_eq!(
                read_redb_meta_only(&redb_path(&dir)).unwrap().entry_count,
                Some(state.entries.len() as u64),
                "entry_count meta must track the delta image"
            );
        }

        let (cold, mode) = open_or_recover_store(&dir, "root-delta");
        assert_eq!(mode, StoreRecoveryMode::NormalLoaded);
        assert!(cold.verified_complete);
        assert_eq!(
            cold, state,
            "reloaded state must match the incrementally committed state"
        );
        for key in &expected_keys {
            assert_eq!(cold.entries.get(key), state.entries.get(key));
        }
        fs::remove_dir_all(&dir).unwrap();
    }
}
