//! Chunked UTF-8/quoted record parser and temp-budgeted external merge-sort.
#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Record layout expected on the input stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecordFormat {
    /// Comma-separated values with an RFC 4180 header row and quoted fields.
    Csv,
    /// One self-contained JSON object per physical line.
    Jsonl,
}

/// Resource limits applied while parsing and spilling records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SortBudget {
    /// Maximum bytes fetched per `read` call; never loads whole input at once.
    pub read_chunk_bytes: usize,
    /// Maximum byte length of a single record; longer records fail with
    /// [`SortError::LineTooLong`].
    pub max_line_bytes: usize,
    /// Maximum decoded record bytes held in memory before a sorted run spills.
    pub max_in_memory_bytes: usize,
    /// Total cap on bytes written to temporary spill files.
    pub max_temp_bytes: u64,
}

/// Failure modes of parsing and external sorting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SortError {
    /// A record exceeded [`SortBudget::max_line_bytes`].
    LineTooLong {
        /// Configured maximum line/record byte limit.
        limit: usize,
    },
    /// A record could not be parsed; `offset` is its byte offset in the stream.
    MalformedRecord {
        /// Byte offset where the malformed record started.
        offset: u64,
        /// Human-readable reason describing the syntax failure.
        detail: String,
    },
    /// Spilling would exceed [`SortBudget::max_temp_bytes`].
    TempBudgetExceeded {
        /// Total temporary bytes required or written so far.
        used: u64,
        /// Configured temporary directory byte limit.
        limit: u64,
    },
    /// Underlying file or stream I/O failed.
    Io(String),
}

/// A parsed record: compound sort key, exact payload, and stream offset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SortedRecord {
    /// Compound key built from `{byte_len}:{value}|` segments per key field.
    pub key: String,
    /// Exact raw text of the source record.
    pub payload: String,
    /// Byte offset where the record started in the input stream.
    pub offset: u64,
}

/// Observability counters for one external sort.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalSortStats {
    /// Number of data records parsed (CSV header row excluded).
    pub input_records: usize,
    /// Number of spill files created inside `authorized_temp_dir`.
    pub spill_files_created: usize,
    /// High-water mark of bytes stored on disk in spill files.
    pub temp_bytes_peak: u64,
    /// High-water mark of decoded record bytes held in memory.
    pub in_memory_bytes_peak: usize,
}

fn io_err(e: io::Error) -> SortError {
    SortError::Io(e.to_string())
}

fn is_interrupted(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::Interrupted
}

/// Sorts records by compound key, breaking ties by original stream offset.
fn sort_records(v: &mut [SortedRecord]) {
    v.sort_by(|a, b| (a.key.as_str(), a.offset).cmp(&(b.key.as_str(), b.offset)));
}

/// Splits one completed CSV record into unquoted, unescaped fields (RFC 4180).
/// `None` signals an unterminated quoted field.
fn csv_fields(rec: &[u8]) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    let mut in_q = false;
    let mut i = 0;
    while i < rec.len() {
        let c = rec[i];
        i += 1;
        if in_q {
            if c == b'"' {
                if rec.get(i) == Some(&b'"') {
                    cur.push(b'"');
                    i += 1;
                } else {
                    in_q = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == b'"' {
            in_q = true;
        } else if c == b',' {
            out.push(String::from_utf8_lossy(&cur).into_owned());
            cur.clear();
        } else {
            cur.push(c);
        }
    }
    if in_q {
        return None;
    }
    out.push(String::from_utf8_lossy(&cur).into_owned());
    Some(out)
}

/// Decodes one JSON string literal starting at `b[i]` (must be `"`).
/// Returns the decoded string and the index just past the closing quote.
fn json_str(b: &[u8], mut i: usize) -> Option<(String, usize)> {
    if b.get(i) != Some(&b'"') {
        return None;
    }
    i += 1;
    let mut raw: Vec<u8> = Vec::new();
    let mut plain = i;
    loop {
        let c = *b.get(i)?;
        i += 1;
        match c {
            b'"' => {
                raw.extend_from_slice(&b[plain..i - 1]);
                return Some((String::from_utf8(raw).ok()?, i));
            }
            b'\\' => {
                raw.extend_from_slice(&b[plain..i - 1]);
                let e = *b.get(i)?;
                i += 1;
                match e {
                    b'"' => raw.push(b'"'),
                    b'\\' => raw.push(b'\\'),
                    b'/' => raw.push(b'/'),
                    b'b' => raw.push(0x08),
                    b'f' => raw.push(0x0c),
                    b'n' => raw.push(b'\n'),
                    b'r' => raw.push(b'\r'),
                    b't' => raw.push(b'\t'),
                    b'u' => {
                        let cp =
                            u32::from_str_radix(std::str::from_utf8(b.get(i..i + 4)?).ok()?, 16)
                                .ok()?;
                        i += 4;
                        let cp = if (0xd800..0xdc00).contains(&cp)
                            && b.get(i) == Some(&b'\\')
                            && b.get(i + 1) == Some(&b'u')
                        {
                            let lo = u32::from_str_radix(
                                std::str::from_utf8(b.get(i + 2..i + 6)?).ok()?,
                                16,
                            )
                            .ok()?;
                            if (0xdc00..0xe000).contains(&lo) {
                                i += 6;
                                0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00)
                            } else {
                                cp
                            }
                        } else {
                            cp
                        };
                        let mut buf = [0u8; 4];
                        raw.extend_from_slice(char::from_u32(cp)?.encode_utf8(&mut buf).as_bytes());
                    }
                    _ => return None,
                }
                plain = i;
            }
            _ => {}
        }
    }
}

/// Extracts top-level `"key": value` pairs from a JSON object line. String
/// values are decoded; other scalars/containers are captured as raw text.
/// `None` signals malformed JSON.
fn json_fields(s: &str) -> Option<Vec<(String, String)>> {
    let b = s.as_bytes();
    fn skip_ws(b: &[u8], mut i: usize) -> usize {
        while matches!(
            b.get(i),
            Some(b' ') | Some(b'\t') | Some(b'\n') | Some(b'\r')
        ) {
            i += 1;
        }
        i
    }
    fn scan_token(b: &[u8], mut i: usize) -> Option<usize> {
        let mut depth = 0i32;
        while i < b.len() {
            match b[i] {
                b'"' => {
                    // `json_str` already returns the index just past the
                    // closing quote; do not fall through to `i += 1`.
                    i = json_str(b, i)?.1;
                    continue;
                }
                b'{' | b'[' => depth += 1,
                b'}' | b']' => {
                    if depth == 0 {
                        return Some(i);
                    }
                    depth -= 1;
                }
                b',' if depth == 0 => {
                    return Some(i);
                }
                _ => {}
            }
            i += 1;
        }
        if depth == 0 {
            Some(i)
        } else {
            None
        }
    }
    let mut i = skip_ws(b, 0);
    if b.get(i) != Some(&b'{') {
        return None;
    }
    i += 1;
    let mut out = Vec::new();
    loop {
        i = skip_ws(b, i);
        if b.get(i) == Some(&b'}') {
            return Some(out);
        }
        let (k, ni) = json_str(b, i)?;
        i = skip_ws(b, ni);
        if b.get(i) != Some(&b':') {
            return None;
        }
        i += 1;
        i = skip_ws(b, i);
        let (val, vend) = if b.get(i) == Some(&b'"') {
            json_str(b, i)?
        } else {
            let end = scan_token(b, i)?;
            (String::from_utf8_lossy(&b[i..end]).into_owned(), end)
        };
        out.push((k, val));
        i = skip_ws(b, vend);
        match b.get(i) {
            Some(b',') => i += 1,
            Some(b'}') => return Some(out),
            _ => return None,
        }
    }
}

/// Streaming record splitter. Reads at most `read_chunk_bytes` at a time and
/// only decodes at record boundaries, so chunk edges may split UTF-8 sequences
/// and quoted/escaped constructs without corrupting any record.
struct Stream<R> {
    reader: R,
    chunk: usize,
    limit: usize,
    buf: Vec<u8>,
    sp: usize,
    base: u64,
    keys: Vec<String>,
    header: Option<Vec<String>>,
    format: RecordFormat,
}

impl<R: Read> Stream<R> {
    fn new(reader: R, format: RecordFormat, keys: &[String], budget: &SortBudget) -> Self {
        Stream {
            reader,
            chunk: budget.read_chunk_bytes.max(1),
            limit: budget.max_line_bytes,
            buf: Vec::new(),
            sp: 0,
            base: 0,
            keys: keys.to_vec(),
            header: None,
            format,
        }
    }

    /// Compacts the window and fetches at most `chunk` fresh bytes. `false`
    /// means EOF. Memory stays bounded: one chunk plus the current record.
    ///
    /// Invariant: before and after a refill, `base + sp` is the absolute byte
    /// offset of the next unconsumed input byte. A refill is only requested
    /// once every byte of the current window has been consumed, so advancing
    /// `base` by `sp` re-bases the new window without double-counting.
    fn fill(&mut self) -> Result<bool, SortError> {
        self.base += self.sp as u64;
        self.sp = 0;
        self.buf.clear();
        self.buf.resize(self.chunk, 0);
        let mut n = 0;
        while n < self.chunk {
            match self.reader.read(&mut self.buf[n..]) {
                Ok(0) => break,
                Ok(k) => n += k,
                Err(e) if is_interrupted(&e) => continue,
                Err(e) => return Err(io_err(e)),
            }
        }
        self.buf.truncate(n);
        Ok(!self.buf.is_empty())
    }

    /// Absolute byte offset of the next unconsumed byte in the input stream.
    fn position(&self) -> u64 {
        self.base + self.sp as u64
    }

    /// Next unconsumed byte, refilling at chunk boundaries. `None` at EOF.
    fn next_byte(&mut self) -> Result<Option<u8>, SortError> {
        if self.sp >= self.buf.len() && !self.fill()? {
            return Ok(None);
        }
        let b = self.buf[self.sp];
        self.sp += 1;
        Ok(Some(b))
    }

    /// Looks at the next byte without consuming it, refilling if needed.
    fn peek_byte(&mut self) -> Result<Option<u8>, SortError> {
        if self.sp >= self.buf.len() && !self.fill()? {
            return Ok(None);
        }
        Ok(Some(self.buf[self.sp]))
    }

    /// Advances to the next complete record, enforcing `max_line_bytes` and
    /// tracking each record's absolute stream offset.
    fn next_record(&mut self) -> Result<Option<(Vec<u8>, u64)>, SortError> {
        let mut rec: Vec<u8> = Vec::new();
        let mut start = 0u64;
        let mut in_quotes = false;
        let mut json_in_string = false;
        let mut json_escape = false;
        let mut json_depth: i32 = 0;
        loop {
            // Capture the absolute offset before consuming the byte. If
            // `next_byte` triggers a refill, this still names the byte it
            // returns because `base + sp` already equals that position.
            let abs = self.position();
            let b = match self.next_byte()? {
                None => {
                    if rec.is_empty() {
                        return Ok(None);
                    }
                    return Ok(Some((rec, start)));
                }
                Some(b) => b,
            };
            if self.format == RecordFormat::Jsonl {
                if rec.is_empty() && matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                    continue;
                }
                if !json_in_string && json_depth <= 0 && b == b'\n' {
                    if rec.ends_with(b"\r") {
                        rec.pop();
                    }
                    return Ok(Some((rec, start)));
                }
                if rec.len() >= self.limit {
                    return Err(SortError::LineTooLong { limit: self.limit });
                }
                if rec.is_empty() {
                    start = abs;
                }
                rec.push(b);
                // Track JSON string state plus brace/bracket depth byte-by-byte
                // so `}`/`{`/escaped quotes inside string values never delimit
                // a record. State persists across buffer refills, and
                // multi-byte UTF-8 continuation bytes (high bit set) cannot
                // alias any ASCII delimiter.
                if json_in_string {
                    if json_escape {
                        json_escape = false;
                    } else if b == b'\\' {
                        json_escape = true;
                    } else if b == b'"' {
                        json_in_string = false;
                    }
                } else {
                    match b {
                        b'"' => json_in_string = true,
                        b'{' => json_depth += 1,
                        b'}' => {
                            json_depth -= 1;
                            if json_depth <= 0 {
                                return Ok(Some((rec, start)));
                            }
                        }
                        _ => {}
                    }
                }
                continue;
            }
            if self.format == RecordFormat::Csv && b == b'\n' && !in_quotes {
                if rec.is_empty() {
                    continue;
                }
                if rec.ends_with(b"\r") {
                    rec.pop();
                }
                return Ok(Some((rec, start)));
            }
            if rec.len() >= self.limit {
                return Err(SortError::LineTooLong { limit: self.limit });
            }
            if rec.is_empty() {
                start = abs;
            }
            if self.format == RecordFormat::Csv && b == b'"' {
                if in_quotes {
                    if self.peek_byte()? == Some(b'"') {
                        self.sp += 1;
                        rec.push(b'"');
                        rec.push(b'"');
                    } else {
                        in_quotes = false;
                        rec.push(b'"');
                    }
                } else {
                    in_quotes = true;
                    rec.push(b'"');
                }
            } else {
                rec.push(b);
            }
        }
    }

    /// Turns a raw record into a [`SortedRecord`], extracting key fields for
    /// the active format. Returns `Ok(None)` once, for the CSV header row.
    fn convert(&mut self, rec: &[u8], offset: u64) -> Result<Option<SortedRecord>, SortError> {
        let detail = |d: &str| SortError::MalformedRecord {
            offset,
            detail: d.to_string(),
        };
        let payload =
            String::from_utf8(rec.to_vec()).map_err(|_| detail("record is not valid UTF-8"))?;
        let key = match self.format {
            RecordFormat::Csv => {
                let fields = csv_fields(rec).ok_or_else(|| detail("unterminated quoted field"))?;
                if self.header.is_none() {
                    self.header = Some(fields);
                    return Ok(None);
                }
                let header = self.header.as_ref().unwrap();
                let mut key = String::new();
                for kf in &self.keys {
                    let v = header
                        .iter()
                        .position(|h| h == kf)
                        .and_then(|i| fields.get(i).cloned())
                        .unwrap_or_default();
                    key.push_str(&format!("{}:{}|", v.len(), v));
                }
                key
            }
            RecordFormat::Jsonl => {
                let fields = json_fields(&payload).ok_or_else(|| detail("invalid JSON object"))?;
                let mut key = String::new();
                let map: std::collections::HashMap<&str, &str> = fields
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                for kf in &self.keys {
                    let v = map.get(kf.as_str()).copied().unwrap_or_default();
                    key.push_str(&format!("{}:{}|", v.len(), v));
                }
                key
            }
        };
        Ok(Some(SortedRecord {
            key,
            payload,
            offset,
        }))
    }
}

/// Parses `reader` in bounded chunks and returns records sorted by compound
/// key. Input is never materialized in memory all at once; multi-byte UTF-8
/// sequences and RFC 4180 quoted multiline fields spanning chunk boundaries
/// are preserved.
pub fn parse_records_chunked<R: Read>(
    reader: &mut R,
    format: RecordFormat,
    key_fields: &[String],
    budget: &SortBudget,
) -> Result<Vec<SortedRecord>, SortError> {
    let mut stream = Stream::new(reader, format, key_fields, budget);
    let mut out = Vec::new();
    while let Some((rec, off)) = stream.next_record()? {
        if let Some(r) = stream.convert(&rec, off)? {
            out.push(r);
        }
    }
    sort_records(&mut out);
    Ok(out)
}

/// Byte length of one record after length-prefixed spill encoding.
fn record_encoded_len(r: &SortedRecord) -> u64 {
    (r.key.len() + r.payload.len() + 24) as u64
}

/// Writes one record to a spill file using the length-prefixed layout.
fn write_record<W: Write>(w: &mut W, r: &SortedRecord) -> io::Result<()> {
    w.write_all(&(r.key.len() as u64).to_le_bytes())?;
    w.write_all(r.key.as_bytes())?;
    w.write_all(&(r.payload.len() as u64).to_le_bytes())?;
    w.write_all(r.payload.as_bytes())?;
    w.write_all(&r.offset.to_le_bytes())?;
    Ok(())
}

/// Reads back one length-prefixed record; `None` at a clean end of file.
fn decode_rec(r: &mut BufReader<File>) -> io::Result<Option<SortedRecord>> {
    fn u64_at(r: &mut BufReader<File>) -> io::Result<Option<u64>> {
        let mut b = [0u8; 8];
        let mut n = 0;
        while n < 8 {
            match r.read(&mut b[n..]) {
                Ok(0) => return Ok(None),
                Ok(k) => n += k,
                Err(e) if is_interrupted(&e) => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(Some(u64::from_le_bytes(b)))
    }
    let key_len = match u64_at(r)? {
        Some(n) => n as usize,
        None => return Ok(None),
    };
    let mut key = vec![0u8; key_len];
    r.read_exact(&mut key)?;
    let pay_len = match u64_at(r)? {
        Some(n) => n as usize,
        None => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated spill file",
            ))
        }
    };
    let mut payload = vec![0u8; pay_len];
    r.read_exact(&mut payload)?;
    let offset = match u64_at(r)? {
        Some(o) => o,
        None => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated spill file",
            ))
        }
    };
    Ok(Some(SortedRecord {
        key: String::from_utf8(key).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
        payload: String::from_utf8(payload)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
        offset,
    }))
}

/// Maximum number of spill runs merged in a single k-way pass. Bounding the
/// fan-in keeps simultaneously open run files (and buffered head records)
/// strictly bounded; larger spill sets are reduced over multiple passes.
const MAX_MERGE_FAN_IN: usize = 16;

/// RAII guard removing every spill file created during one external sort.
struct SpillGuard {
    files: Vec<PathBuf>,
}

impl Drop for SpillGuard {
    fn drop(&mut self) {
        for f in &self.files {
            let _ = fs::remove_file(f);
        }
    }
}

/// On-disk spill run together with its exact encoded byte length.
struct RunFile {
    path: PathBuf,
    bytes: u64,
}

/// Streaming source for one k-way merge pass: a spill file read through at
/// most one buffered head record, or the in-memory sorted tail run.
enum RunSource {
    /// Spill file; the reader is dropped as soon as the run is exhausted.
    File(Option<BufReader<File>>),
    /// In-memory sorted tail run consumed record by record.
    Memory(std::vec::IntoIter<SortedRecord>),
}

impl RunSource {
    /// Reads the next record from this run, closing file handles at EOF.
    fn next_record(&mut self) -> Result<Option<SortedRecord>, SortError> {
        match self {
            RunSource::File(slot) => {
                let decoded = match slot.as_mut() {
                    Some(reader) => decode_rec(reader).map_err(io_err)?,
                    None => return Ok(None),
                };
                if decoded.is_none() {
                    // Close the file handle as soon as the run is exhausted.
                    *slot = None;
                }
                Ok(decoded)
            }
            RunSource::Memory(iter) => Ok(iter.next()),
        }
    }
}

/// Min-heap item over merge sources, ordered by `(key, offset)` then source.
struct HeapItem {
    rec: SortedRecord,
    source: usize,
}

impl PartialEq for HeapItem {
    fn eq(&self, other: &Self) -> bool {
        self.rec.key == other.rec.key
            && self.rec.offset == other.rec.offset
            && self.source == other.source
    }
}
impl Eq for HeapItem {}
impl PartialOrd for HeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for HeapItem {
    fn cmp(&self, other: &Self) -> Ordering {
        (other.rec.key.as_str(), other.rec.offset, other.source).cmp(&(
            self.rec.key.as_str(),
            self.rec.offset,
            self.source,
        ))
    }
}

/// Streams records from all `sources` in global `(key, offset)` order through
/// `emit`, holding at most one buffered record per source in the heap.
fn merge_sources_into(
    sources: &mut [RunSource],
    mut emit: impl FnMut(SortedRecord) -> Result<(), SortError>,
) -> Result<(), SortError> {
    let mut heap = BinaryHeap::new();
    for (idx, src) in sources.iter_mut().enumerate() {
        if let Some(rec) = src.next_record()? {
            heap.push(HeapItem { rec, source: idx });
        }
    }
    while let Some(item) = heap.pop() {
        let src = item.source;
        emit(item.rec)?;
        if let Some(rec) = sources[src].next_record()? {
            heap.push(HeapItem { rec, source: src });
        }
    }
    Ok(())
}

/// Mutable spilling state: temp-file guard, byte accounting and run naming.
struct SpillState<'a> {
    dir: &'a Path,
    guard: SpillGuard,
    budget: &'a SortBudget,
    seq: u32,
    live_bytes: u64,
    temp_peak: u64,
    spill_files_created: usize,
}

impl<'a> SpillState<'a> {
    fn new(dir: &'a Path, budget: &'a SortBudget) -> Self {
        Self {
            dir,
            guard: SpillGuard { files: Vec::new() },
            budget,
            seq: 0,
            live_bytes: 0,
            temp_peak: 0,
            spill_files_created: 0,
        }
    }

    fn next_path(&mut self) -> PathBuf {
        let path = self.dir.join(format!(
            "diffspan_spill_{}_{}.tmp",
            std::process::id(),
            self.seq
        ));
        self.seq += 1;
        path
    }

    /// Enforces `max_temp_bytes` before creating a spill file of `extra` bytes.
    fn reserve(&self, extra: u64) -> Result<(), SortError> {
        let used = self.live_bytes;
        if used.saturating_add(extra) > self.budget.max_temp_bytes {
            return Err(SortError::TempBudgetExceeded {
                used,
                limit: self.budget.max_temp_bytes,
            });
        }
        Ok(())
    }

    /// Creates a fresh spill file, tracking it in the cleanup guard.
    fn create_output(&mut self) -> Result<(PathBuf, File), SortError> {
        let path = self.next_path();
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(io_err)?;
        self.guard.files.push(path.clone());
        self.spill_files_created += 1;
        Ok((path, file))
    }

    /// Finalizes a completed spill output and unlinks any consumed `inputs`.
    fn finish_output(&mut self, path: PathBuf, bytes: u64, inputs: &[RunFile]) -> RunFile {
        let with_output = self.live_bytes.saturating_add(bytes);
        self.temp_peak = self.temp_peak.max(with_output);
        let input_bytes: u64 = inputs.iter().map(|r| r.bytes).sum();
        for rf in inputs {
            let _ = fs::remove_file(&rf.path);
        }
        self.live_bytes = with_output.saturating_sub(input_bytes);
        RunFile { path, bytes }
    }

    /// Spills one sorted in-memory run to disk.
    fn spill_run(&mut self, run: &[SortedRecord]) -> Result<RunFile, SortError> {
        let bytes: u64 = run.iter().map(record_encoded_len).sum();
        self.reserve(bytes)?;
        let (path, file) = self.create_output()?;
        let mut writer = BufWriter::new(file);
        for r in run {
            write_record(&mut writer, r).map_err(io_err)?;
        }
        writer.flush().map_err(io_err)?;
        drop(writer);
        Ok(self.finish_output(path, bytes, &[]))
    }

    /// Streams a k-way merge of `group` into one new spill run, then closes and
    /// deletes the consumed input runs so descriptors and disk usage stay
    /// bounded across multi-pass merges.
    fn merge_group(&mut self, group: Vec<RunFile>) -> Result<RunFile, SortError> {
        let group_bytes: u64 = group.iter().map(|r| r.bytes).sum();
        self.reserve(group_bytes)?;
        let mut sources: Vec<RunSource> = Vec::with_capacity(group.len());
        for rf in &group {
            let file = File::open(&rf.path).map_err(io_err)?;
            sources.push(RunSource::File(Some(BufReader::new(file))));
        }
        let (path, file) = self.create_output()?;
        let mut writer = BufWriter::new(file);
        merge_sources_into(&mut sources, |rec| {
            write_record(&mut writer, &rec).map_err(io_err)
        })?;
        writer.flush().map_err(io_err)?;
        drop(writer);
        // Close every input handle before unlinking the input runs (required
        // on Windows and keeps the open descriptor count bounded).
        drop(sources);
        Ok(self.finish_output(path, group_bytes, &group))
    }
}

/// External merge-sort: parses in bounded chunks, spills sorted runs only
/// inside `authorized_temp_dir` when the in-memory run exceeds
/// `max_in_memory_bytes`, enforces `max_temp_bytes` before writing, streams a
/// bounded-fan-in k-way min-heap merge (using multi-pass reduction when runs
/// exceed the fan-in cap), and removes every spill file via an RAII guard so
/// none leak outside `authorized_temp_dir`.
pub fn external_merge_sort<R: Read>(
    reader: &mut R,
    format: RecordFormat,
    key_fields: &[String],
    budget: &SortBudget,
    authorized_temp_dir: &Path,
) -> Result<(Vec<SortedRecord>, ExternalSortStats), SortError> {
    let mut state = SpillState::new(authorized_temp_dir, budget);
    let mut run: Vec<SortedRecord> = Vec::new();
    let mut in_mem = 0usize;
    let mut peak_mem = 0usize;
    let mut spills: Vec<RunFile> = Vec::new();
    let mut records = 0usize;
    let mut stream = Stream::new(reader, format, key_fields, budget);

    while let Some((rec, off)) = stream.next_record()? {
        if let Some(r) = stream.convert(&rec, off)? {
            records += 1;
            in_mem += r.key.len() + r.payload.len() + 16;
            peak_mem = peak_mem.max(in_mem);
            run.push(r);
            if in_mem > budget.max_in_memory_bytes {
                sort_records(&mut run);
                spills.push(state.spill_run(&run)?);
                run.clear();
                in_mem = 0;
            }
        }
    }
    sort_records(&mut run);
    if spills.is_empty() {
        return Ok((
            run,
            ExternalSortStats {
                input_records: records,
                spill_files_created: state.spill_files_created,
                temp_bytes_peak: state.temp_peak,
                in_memory_bytes_peak: peak_mem,
            },
        ));
    }

    // Reduce the fan-in in passes until all spill runs plus the optional
    // in-memory tail fit into one bounded k-way merge.
    let tail_sources = if run.is_empty() { 0 } else { 1 };
    while spills.len() + tail_sources > MAX_MERGE_FAN_IN {
        let mut next: Vec<RunFile> = Vec::new();
        let mut iter = spills.into_iter();
        while let Some(first) = iter.next() {
            let mut group = vec![first];
            while group.len() < MAX_MERGE_FAN_IN {
                let Some(rf) = iter.next() else { break };
                group.push(rf);
            }
            if group.len() == 1 {
                // Carry a trailing lone run forward without rewriting it.
                next.extend(group);
            } else {
                next.push(state.merge_group(group)?);
            }
        }
        spills = next;
    }

    let mut sources: Vec<RunSource> = Vec::with_capacity(spills.len() + tail_sources);
    for rf in &spills {
        let file = File::open(&rf.path).map_err(io_err)?;
        sources.push(RunSource::File(Some(BufReader::new(file))));
    }
    if tail_sources == 1 {
        sources.push(RunSource::Memory(run.into_iter()));
    }
    let mut out: Vec<SortedRecord> = Vec::with_capacity(records);
    merge_sources_into(&mut sources, |rec| {
        out.push(rec);
        Ok(())
    })?;
    drop(sources);
    for rf in &spills {
        let _ = fs::remove_file(&rf.path);
    }
    let stats = ExternalSortStats {
        input_records: records,
        spill_files_created: state.spill_files_created,
        temp_bytes_peak: state.temp_peak,
        in_memory_bytes_peak: peak_mem,
    };
    Ok((out, stats))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Chunked<R> {
        inner: R,
        max: usize,
    }
    impl<R: Read> Read for Chunked<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = buf.len().min(self.max);
            self.inner.read(&mut buf[..n])
        }
    }

    fn budget(chunk: usize, line: usize, mem: usize, temp: u64) -> SortBudget {
        SortBudget {
            read_chunk_bytes: chunk,
            max_line_bytes: line,
            max_in_memory_bytes: mem,
            max_temp_bytes: temp,
        }
    }

    fn temp_test_dir(tag: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("diffspan_stream_sort_{}_{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn dir_is_empty(d: &Path) -> bool {
        fs::read_dir(d).unwrap().next().is_none()
    }

    #[test]
    fn chunk_split_utf8_multiline_csv_and_jsonl_escapes() {
        let csv = "id,note\n7,\"line1\n\"\"quoted\"\" 日本語\"\n3,plain\n";
        let mut r = Chunked {
            inner: std::io::Cursor::new(csv.as_bytes()),
            max: 7,
        };
        let keys = vec!["id".to_string()];
        let recs = parse_records_chunked(
            &mut r,
            RecordFormat::Csv,
            &keys,
            &budget(7, 10_000, 1 << 20, 1 << 20),
        )
        .unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].key, "1:3|");
        assert_eq!(recs[0].payload, "3,plain");
        assert_eq!(recs[1].payload, "7,\"line1\n\"\"quoted\"\" 日本語\"");
        assert_eq!(recs[1].key, "1:7|");

        let jsonl =
            "{\"id\":\"3\",\"s\":\"a\\nb\\\"q\"\n}{\"id\":\"7\",\"s\":\"\\u65e5\\ud83d\\ude00\"}\n";
        let mut r = Chunked {
            inner: std::io::Cursor::new(jsonl.as_bytes()),
            max: 7,
        };
        let recs = parse_records_chunked(
            &mut r,
            RecordFormat::Jsonl,
            &keys,
            &budget(7, 10_000, 1 << 20, 1 << 20),
        )
        .unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].key, "1:3|");
        assert_eq!(recs[1].key, "1:7|");
    }

    #[test]
    fn external_sort_matches_in_memory_sort_and_cleans_temp_dir() {
        let dir = temp_test_dir("merge");
        let mut input = String::new();
        input.push_str("id,pad\n");
        let mut order: Vec<usize> = (0..24).collect();
        order.reverse();
        for n in &order {
            input.push_str(&format!("{},pad-{}-{}-pad\n", n, n, n));
        }
        let keys = vec!["id".to_string()];
        let mem = parse_records_chunked(
            &mut std::io::Cursor::new(input.as_bytes()),
            RecordFormat::Csv,
            &keys,
            &budget(4096, 1 << 16, 1 << 20, 1 << 20),
        )
        .unwrap();
        let ext = external_merge_sort(
            &mut std::io::Cursor::new(input.as_bytes()),
            RecordFormat::Csv,
            &keys,
            &budget(64, 1 << 16, 1, 1 << 30),
            &dir,
        )
        .unwrap();
        assert_eq!(ext.0, mem);
        assert!(ext.1.spill_files_created >= 2);
        assert!(ext.1.temp_bytes_peak > 0);
        assert!(dir_is_empty(&dir));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn line_too_long_is_reported() {
        let data = "{\"id\":\"waytoolongvalue\"}\n";
        let err = parse_records_chunked(
            &mut std::io::Cursor::new(data.as_bytes()),
            RecordFormat::Jsonl,
            &["id".to_string()],
            &budget(8, 10, 1 << 20, 1 << 20),
        )
        .unwrap_err();
        assert_eq!(err, SortError::LineTooLong { limit: 10 });
    }

    #[test]
    fn temp_budget_exceeded_leaves_dir_clean() {
        let dir = temp_test_dir("budget");
        let data = "a,b\n1,xxxxxxxxxx\n2,yyyyyyyyyy\n";
        let err = external_merge_sort(
            &mut std::io::Cursor::new(data.as_bytes()),
            RecordFormat::Csv,
            &["a".to_string()],
            &budget(8, 1 << 16, 1, 4),
            &dir,
        )
        .unwrap_err();
        assert_eq!(err, SortError::TempBudgetExceeded { used: 0, limit: 4 });
        assert!(dir_is_empty(&dir));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn external_sort_multipass_bounded_fan_in_merges_tail_and_cleans_all_runs() {
        let dir = temp_test_dir("multipass");
        let keys = vec!["id".to_string()];
        // Each record decodes to ~43 bytes. A 50-byte run budget spills every
        // two records, producing 20 runs plus one in-memory tail: more runs
        // than MAX_MERGE_FAN_IN, so at least one intermediate pass is required.
        let total = MAX_MERGE_FAN_IN * 2 + 9;
        let mut input = String::from("id,payload\n");
        for n in (0..total).rev() {
            input.push_str(&format!("k{n:02},payload-{n:02}-中文\n"));
        }
        let baseline = parse_records_chunked(
            &mut std::io::Cursor::new(input.as_bytes()),
            RecordFormat::Csv,
            &keys,
            &budget(4096, 1 << 16, 1 << 20, 1 << 20),
        )
        .unwrap();
        let sort_budget = budget(5, 1 << 16, 50, 1 << 20);
        let (out, stats) = external_merge_sort(
            &mut std::io::Cursor::new(input.as_bytes()),
            RecordFormat::Csv,
            &keys,
            &sort_budget,
            &dir,
        )
        .unwrap();
        assert_eq!(out, baseline);
        assert_eq!(stats.input_records, total);
        assert!(
            stats.spill_files_created > total / 2,
            "multi-pass merge must create intermediate runs, created {}",
            stats.spill_files_created
        );
        assert!(stats.temp_bytes_peak > 0);
        assert!(stats.temp_bytes_peak <= sort_budget.max_temp_bytes);
        let one_rec = baseline[0].key.len() + baseline[0].payload.len() + 16;
        assert!(
            stats.in_memory_bytes_peak <= 2 * one_rec,
            "in-memory peak must stay bounded by one run, got {}",
            stats.in_memory_bytes_peak
        );
        assert!(
            dir_is_empty(&dir),
            "all spill and intermediate pass files must be removed"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn streaming_jsonl_tiny_chunks_preserve_braces_in_strings_and_exact_offsets() {
        let lines = [
            r#"{"id":"3","msg":"foo } bar","标签":"中文 } 内容"}"#,
            r#"{"id":"1","msg":"escaped \"}\" and {} braces","标签":"转义 \\\"} 结束"}"#,
            r#"{"id":"2","nested":{"a":"}","b":{"c":"{"}},"标签":"{}"}"#,
        ];
        let input = format!("{}\n{}\n{}\n", lines[0], lines[1], lines[2]);
        let off0 = 0u64;
        let off1 = lines[0].len() as u64 + 1;
        let off2 = lines[0].len() as u64 + lines[1].len() as u64 + 2;
        for chunk in [1usize, 2, 3] {
            let mut reader = Chunked {
                inner: std::io::Cursor::new(input.as_bytes()),
                max: 1,
            };
            let recs = parse_records_chunked(
                &mut reader,
                RecordFormat::Jsonl,
                &["id".to_string()],
                &budget(chunk, 1 << 16, 1 << 20, 1 << 20),
            )
            .unwrap();
            assert_eq!(recs.len(), 3, "chunk={chunk}");
            assert_eq!(recs[0].key, "1:1|", "chunk={chunk}");
            assert_eq!(recs[0].payload, lines[1], "chunk={chunk}");
            assert_eq!(recs[0].offset, off1, "chunk={chunk}");
            assert_eq!(recs[1].key, "1:2|", "chunk={chunk}");
            assert_eq!(recs[1].payload, lines[2], "chunk={chunk}");
            assert_eq!(recs[1].offset, off2, "chunk={chunk}");
            assert_eq!(recs[2].key, "1:3|", "chunk={chunk}");
            assert_eq!(recs[2].payload, lines[0], "chunk={chunk}");
            assert_eq!(recs[2].offset, off0, "chunk={chunk}");
        }
    }
}
