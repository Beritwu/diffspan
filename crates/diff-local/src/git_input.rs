//! Read-only Git commit-tree and worktree enumerator (never mutates index or refs).
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

use diff_core::ContentRevision;
use serde::{Deserialize, Serialize};

/// Classification of a Git tree entry as reported by `ls-tree`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GitObjectKind {
    /// Regular file blob.
    Blob,
    /// Tree object (not enumerated by `ls-tree -r`).
    Tree,
    /// Symbolic link (mode `120000`).
    SymLink,
    /// Gitlink entry pointing at a submodule commit (`160000 commit`).
    GitLinkSubmodule,
}

/// Why a tree entry or worktree item could not be fully represented.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GitGapReason {
    /// Submodule (gitlink) contents were deliberately not expanded.
    SubmoduleNotExpanded,
    /// An object referenced by the tree is missing from the object database.
    MissingObject,
    /// Content exceeds the caller-supplied byte budget.
    ExceedsByteBudget,
    /// A worktree file exists in status but could not be read.
    UnreadableWorktreeFile,
    /// Current file length disagrees with the caller-supplied baseline stamps.
    BaselineDrift,
    /// The scan was aborted because the cancellation flag was set.
    Cancelled,
}

/// One entry of a commit tree, as read from `git ls-tree -r -z -l`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GitTreeEntry {
    /// Repository-relative path with `/` separators.
    pub path: String,
    /// Git file mode as a string, e.g. `100644`, `120000`, `160000`.
    pub mode: String,
    /// Object classification of the entry.
    pub kind: GitObjectKind,
    /// Hex object id of the entry.
    pub oid: String,
    /// Blob size in bytes when known, `None` for entries without a size.
    pub size_bytes: Option<u64>,
    /// True when any byte of the blob content is `0x00`.
    pub is_binary: bool,
    /// Content revision of the blob bytes when they were read.
    pub content_revision: Option<ContentRevision>,
    /// Gap marker when the entry could not be fully represented.
    pub gap: Option<GitGapReason>,
}

/// Full read of one commit tree.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GitTreeSnapshot {
    /// Revision string the tree was read at.
    pub rev: String,
    /// All entries, sorted by path.
    pub entries: Vec<GitTreeEntry>,
    /// `(path, reason)` pairs for every non-representable entry.
    pub gaps: Vec<(String, GitGapReason)>,
    /// False when any gap was recorded.
    pub complete: bool,
}

/// Which side of the index/worktree split a status entry belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorktreeScope {
    /// Change present in the index but not the worktree (`X != '.', Y == '.'`).
    Staged,
    /// Change present in the worktree but not the index (`X == '.', Y != '.'`).
    Unstaged,
    /// Untracked file (`?` record).
    Untracked,
    /// Change present in both index and worktree, e.g. `MM` or `AM`.
    BothStagedAndUnstaged,
}

/// How much of a worktree file to ingest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReadMode {
    /// Read at most `max_bytes`; flag truncation when the file is longer.
    Preview {
        /// Maximum number of bytes to ingest.
        max_bytes: usize,
    },
    /// Read the whole file; files larger than `max_bytes` become a gap.
    FullContent {
        /// Maximum number of bytes allowed for a full read.
        max_bytes: usize,
    },
}

/// Where a worktree item came from and how it was read.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorktreeLocator {
    /// Repository-relative path with `/` separators.
    pub path: String,
    /// Status classification of the change.
    pub scope: WorktreeScope,
    /// Read mode that produced this item.
    pub mode: ReadMode,
    /// Observed file length at scan time, when the file exists.
    pub stamp_len: Option<u64>,
}

/// One inspected worktree change.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorktreeItem {
    /// Locator describing the change and the read that produced it.
    pub locator: WorktreeLocator,
    /// Content revision of the ingested bytes, when readable.
    pub content_revision: Option<ContentRevision>,
    /// True under `ReadMode::Preview` when the file exceeded `max_bytes`.
    pub truncated_preview: bool,
    /// Gap marker when the item could not be fully represented.
    pub gap: Option<GitGapReason>,
}

/// Aggregate result of one read-only worktree scan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorktreeScanReport {
    /// Inspected items, in `git status` order.
    pub items: Vec<WorktreeItem>,
    /// False when any gap, drift, or cancellation was recorded.
    pub complete: bool,
    /// True when the cancellation flag was observed.
    pub cancelled: bool,
    /// True when any file length disagreed with the baseline stamps.
    pub baseline_drifted: bool,
}

/// Build a `git` command rooted at `repo_root`.
///
/// On Windows this sets `CREATE_NO_WINDOW` so GUI hosts never flash a console
/// window when spawning `git`.
fn git_command(repo_root: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(repo_root);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd
}

/// Run a read-only Git query with `--no-optional-locks` so the index is
/// never refreshed, written, or locked.
fn run_git(repo_root: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let out = git_command(repo_root)
        .arg("--no-optional-locks")
        .args(args)
        .output()
        .map_err(|e| format!("failed to spawn git: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(out.stdout)
}

/// Stream `git cat-file blob <oid>` reading at most `cap + 1` bytes so an
/// oversized blob is detected without ever entering memory in full.
fn cat_file_capped(
    repo_root: &Path,
    oid: &str,
    cap: usize,
) -> Result<Vec<u8>, (GitGapReason, String)> {
    let mut child = git_command(repo_root)
        .arg("--no-optional-locks")
        .args(["cat-file", "blob", oid])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            (
                GitGapReason::MissingObject,
                format!("spawn git cat-file: {e}"),
            )
        })?;
    let mut buf = Vec::new();
    if let Some(mut out) = child.stdout.take() {
        let _ = out.by_ref().take((cap as u64) + 1).read_to_end(&mut buf);
    }
    let ok = child.wait().map(|s| s.success()).unwrap_or(false);
    if !ok {
        return Err((
            GitGapReason::MissingObject,
            format!("git cat-file blob {oid} failed"),
        ));
    }
    if buf.len() > cap {
        return Err((
            GitGapReason::ExceedsByteBudget,
            format!("blob {oid} exceeds {cap} bytes"),
        ));
    }
    Ok(buf)
}

/// Map a porcelain v2 `XY` status pair to a [`WorktreeScope`].
fn scope_from_xy(xy: &str) -> WorktreeScope {
    let mut chars = xy.chars();
    match (chars.next(), chars.next()) {
        (Some(x), Some(y)) if x != '.' && y != '.' => WorktreeScope::BothStagedAndUnstaged,
        (Some(x), Some(_)) if x != '.' => WorktreeScope::Staged,
        (Some(_), Some(y)) if y != '.' => WorktreeScope::Unstaged,
        _ => WorktreeScope::Untracked,
    }
}

/// Read a full commit tree without touching the working directory.
///
/// Runs `git -C <repo_root> --no-optional-locks ls-tree -r -z -l <rev>`, then
/// streams each blob through `git cat-file blob <oid>` capped at
/// `max_blob_bytes`. Submodule gitlinks are reported as
/// `GitGapReason::SubmoduleNotExpanded` gaps instead of being silently
/// dropped. Never reads the working directory and never mutates the index.
pub fn read_commit_tree(
    repo_root: &Path,
    rev: &str,
    max_blob_bytes: usize,
) -> Result<GitTreeSnapshot, String> {
    let stdout = run_git(repo_root, &["ls-tree", "-r", "-z", "-l", rev])?;
    let mut entries: Vec<GitTreeEntry> = Vec::new();
    let mut gaps: Vec<(String, GitGapReason)> = Vec::new();
    let mut complete = true;

    for raw in stdout.split(|b| *b == 0) {
        if raw.is_empty() {
            continue;
        }
        let rec = std::str::from_utf8(raw)
            .map_err(|e| format!("invalid UTF-8 in ls-tree output: {e}"))?;
        let (meta, path) = rec
            .split_once('\t')
            .ok_or_else(|| format!("malformed ls-tree record: {rec:?}"))?;
        let mut f = meta.split(' ');
        let mode = f.next().unwrap_or_default().to_string();
        let otype = f.next().unwrap_or_default();
        let oid = f.next().unwrap_or_default().to_string();
        let size = match f.next() {
            None | Some("-") => None,
            Some(s) => s.parse::<u64>().ok(),
        };
        let kind = match (otype, mode.as_str()) {
            ("commit", _) => GitObjectKind::GitLinkSubmodule,
            ("blob", "120000") => GitObjectKind::SymLink,
            ("tree", _) => GitObjectKind::Tree,
            _ => GitObjectKind::Blob,
        };

        let mut gap = None;
        let mut is_binary = false;
        let mut revision = None;
        let mut size_bytes = size;
        match kind {
            GitObjectKind::GitLinkSubmodule => {
                gap = Some(GitGapReason::SubmoduleNotExpanded);
                gaps.push((path.to_string(), GitGapReason::SubmoduleNotExpanded));
                complete = false;
            }
            GitObjectKind::Blob | GitObjectKind::SymLink => {
                if size.is_some_and(|s| s as usize > max_blob_bytes) {
                    gap = Some(GitGapReason::ExceedsByteBudget);
                    gaps.push((path.to_string(), GitGapReason::ExceedsByteBudget));
                    complete = false;
                } else {
                    match cat_file_capped(repo_root, &oid, max_blob_bytes) {
                        Ok(bytes) => {
                            is_binary = bytes.contains(&0);
                            revision = Some(ContentRevision::of_bytes(&bytes));
                            size_bytes = Some(bytes.len() as u64);
                        }
                        Err((reason, _msg)) => {
                            gap = Some(reason);
                            gaps.push((path.to_string(), reason));
                            complete = false;
                        }
                    }
                }
            }
            GitObjectKind::Tree => {}
        }
        entries.push(GitTreeEntry {
            path: path.to_string(),
            mode,
            kind,
            oid,
            size_bytes,
            is_binary,
            content_revision: revision,
            gap,
        });
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(GitTreeSnapshot {
        rev: rev.to_string(),
        entries,
        gaps,
        complete,
    })
}

/// Inspect one worktree file against the baseline stamps and read mode.
fn inspect_worktree_item(
    repo_root: &Path,
    path: &str,
    scope: WorktreeScope,
    mode: ReadMode,
    baseline: Option<&BTreeMap<String, u64>>,
    report: &mut WorktreeScanReport,
) -> WorktreeItem {
    let abs = repo_root.join(path);
    let stamp_len = std::fs::metadata(&abs).ok().map(|m| m.len());
    let locator = WorktreeLocator {
        path: path.to_string(),
        scope,
        mode,
        stamp_len,
    };
    if let Some(expected) = baseline.and_then(|b| b.get(path)) {
        if stamp_len != Some(*expected) {
            report.baseline_drifted = true;
            report.complete = false;
            return WorktreeItem {
                locator,
                content_revision: None,
                truncated_preview: false,
                gap: Some(GitGapReason::BaselineDrift),
            };
        }
    }
    let read_result: Result<Vec<u8>, GitGapReason> = match mode {
        ReadMode::Preview { max_bytes } => {
            let mut buf = Vec::new();
            match std::fs::File::open(&abs) {
                Ok(mut file) => {
                    let _ = file.by_ref().take(max_bytes as u64).read_to_end(&mut buf);
                    Ok(buf)
                }
                Err(_) => Err(GitGapReason::UnreadableWorktreeFile),
            }
        }
        ReadMode::FullContent { max_bytes } => {
            if stamp_len.is_some_and(|len| len > max_bytes as u64) {
                Err(GitGapReason::ExceedsByteBudget)
            } else {
                std::fs::read(&abs).map_err(|_| GitGapReason::UnreadableWorktreeFile)
            }
        }
    };
    match read_result {
        Ok(bytes) => {
            let truncated_preview = match mode {
                ReadMode::Preview { max_bytes } => {
                    stamp_len.is_some_and(|len| len > max_bytes as u64)
                }
                ReadMode::FullContent { .. } => false,
            };
            WorktreeItem {
                locator,
                content_revision: Some(ContentRevision::of_bytes(&bytes)),
                truncated_preview,
                gap: None,
            }
        }
        Err(reason) => {
            report.complete = false;
            WorktreeItem {
                locator,
                content_revision: None,
                truncated_preview: false,
                gap: Some(reason),
            }
        }
    }
}

/// Load the cancellation flag with acquire ordering.
fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Acquire))
}

/// Parse NUL-delimited `git status --porcelain=v2 -z` output into
/// `(xy, path)` records.
///
/// Records are separated strictly by NUL. Optional leading `# ...` branch
/// header lines (newline-terminated) that precede the first record are
/// stripped only at the front of a token; filenames themselves may contain
/// newlines or multi-byte UTF-8. A `2` (rename/copy) record sets a flag so the
/// immediately following NUL-terminated `<origPath>` record is consumed whole
/// and skipped, even if it starts with `#` or contains newlines.
fn parse_porcelain_v2_z_records(stdout: &[u8]) -> Vec<(Option<String>, String)> {
    let mut records = Vec::new();
    let mut skip_next = false;
    for token in stdout.split(|b| *b == 0) {
        if token.is_empty() {
            continue;
        }
        // Rename/copy `2` records are followed by a separate NUL-terminated
        // original-path record; skip it before any header/path processing.
        if skip_next {
            skip_next = false;
            continue;
        }
        // Strip only leading newline-terminated `#` header lines glued to the
        // first record. A record payload never starts with `#` because every
        // porcelain v2 record begins with its type byte.
        let mut record = token;
        loop {
            if record.first() != Some(&b'#') {
                break;
            }
            match record.iter().position(|b| *b == b'\n') {
                Some(pos) => record = &record[pos + 1..],
                None => {
                    record = &[];
                    break;
                }
            }
        }
        if record.is_empty() {
            continue;
        }
        let text = match std::str::from_utf8(record) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let kind = match text.as_bytes().first() {
            Some(&kind) => kind,
            None => continue,
        };
        if !matches!(kind, b'?' | b'1' | b'u' | b'2') {
            continue;
        }
        // Safe ASCII boundary: `kind` is a single ASCII byte, so byte index 1
        // is always a UTF-8 char boundary.
        let after_kind = &text[1..];
        let rest = after_kind.strip_prefix(' ').unwrap_or(after_kind);
        let (xy, path) = match kind {
            b'?' => (None, rest.to_string()),
            b'1' => {
                // Format: <XY> <sub> <mH> <mI> <mW> <hH> <hI> <path> (8 fields)
                let mut it = rest.splitn(8, ' ');
                let xy = it.next().unwrap_or_default().to_string();
                for _ in 0..6 {
                    let _ = it.next();
                }
                (Some(xy), it.next().unwrap_or_default().to_string())
            }
            b'u' => {
                // Format: <XY> <sub> <m1> <m2> <m3> <mW> <h1> <h2> <h3> <path> (10 fields)
                let mut it = rest.splitn(10, ' ');
                let xy = it.next().unwrap_or_default().to_string();
                for _ in 0..8 {
                    let _ = it.next();
                }
                (Some(xy), it.next().unwrap_or_default().to_string())
            }
            b'2' => {
                // Format: <XY> <sub> <mH> <mI> <mW> <hH> <hI> <X><score> <path> (9 fields)
                let mut it = rest.splitn(9, ' ');
                let xy = it.next().unwrap_or_default().to_string();
                for _ in 0..7 {
                    let _ = it.next();
                }
                let path = it.next().unwrap_or_default().to_string();
                // The original path of a rename follows as a separate NUL record.
                skip_next = true;
                (Some(xy), path)
            }
            _ => continue,
        };
        records.push((xy, path));
    }
    records
}

/// Read-only scan of `git status --porcelain=v2` output.
///
/// Runs `git -C <repo_root> --no-optional-locks status --porcelain=v2 -z
/// --untracked-files=all`, classifies every record into [`WorktreeScope`],
/// filters `ignore_prefixes`, inspects the worktree files under [`ReadMode`],
/// and records baseline drift or cancellation as gaps. Never writes to the
/// index or refs.
pub fn scan_worktree_readonly(
    repo_root: &Path,
    ignore_prefixes: &[String],
    mode: ReadMode,
    baseline_stamps: Option<&BTreeMap<String, u64>>,
    cancel: Option<&AtomicBool>,
) -> Result<WorktreeScanReport, String> {
    if is_cancelled(cancel) {
        return Ok(WorktreeScanReport {
            items: Vec::new(),
            complete: false,
            cancelled: true,
            baseline_drifted: false,
        });
    }
    let stdout = run_git(
        repo_root,
        &["status", "--porcelain=v2", "-z", "--untracked-files=all"],
    )?;
    let mut report = WorktreeScanReport {
        items: Vec::new(),
        complete: true,
        cancelled: false,
        baseline_drifted: false,
    };

    // With -z every record is NUL-terminated; the branch header lines
    // (starting with '#') are newline-terminated, so the first token may
    // contain headers glued to the first record. Advanced parsing (including
    // newlines in filenames and rename original-path records) lives in the
    // dedicated NUL-record parser.
    for (xy, path) in parse_porcelain_v2_z_records(&stdout) {
        if ignore_prefixes.iter().any(|p| path.starts_with(p.as_str())) {
            continue;
        }
        if is_cancelled(cancel) {
            report.cancelled = true;
            report.complete = false;
            report.items.push(WorktreeItem {
                locator: WorktreeLocator {
                    path,
                    scope: xy
                        .as_deref()
                        .map(scope_from_xy)
                        .unwrap_or(WorktreeScope::Untracked),
                    mode,
                    stamp_len: None,
                },
                content_revision: None,
                truncated_preview: false,
                gap: Some(GitGapReason::Cancelled),
            });
            continue;
        }
        let scope = match xy.as_deref() {
            Some(xy) => scope_from_xy(xy),
            None => WorktreeScope::Untracked,
        };
        let item =
            inspect_worktree_item(repo_root, &path, scope, mode, baseline_stamps, &mut report);
        report.items.push(item);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write as _;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicUsize;

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    /// RAII guard that removes the temp repo when the test ends.
    struct TempRepo(PathBuf);

    impl Drop for TempRepo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn unique_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "diffspan_git_input_{tag}_{}_{}_{}",
            std::process::id(),
            n,
            nanos
        ))
    }

    fn git(root: &Path, args: &[&str]) {
        let ok = git_command(root)
            .args(args)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        assert!(ok, "git {} failed in {}", args.join(" "), root.display());
    }

    fn write(root: &Path, rel: &str, content: &[u8]) {
        let full = root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&full, content).expect("write test file");
    }

    fn setup(tag: &str) -> TempRepo {
        let root = unique_dir(tag);
        fs::create_dir_all(&root).expect("create temp repo root");
        git(&root, &["init", "-q"]);
        git(&root, &["config", "user.name", "diffspan-test"]);
        git(&root, &["config", "user.email", "test@diffspan.local"]);
        git(&root, &["config", "core.autocrlf", "false"]);
        TempRepo(root)
    }

    /// Write a blob into the object database and return its object id.
    fn hash_blob(root: &Path, content: &[u8]) -> String {
        let mut child = git_command(root)
            .args(["hash-object", "-w", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn hash-object");
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(content)
            .expect("write blob to stdin");
        let out = child.wait_with_output().expect("wait hash-object");
        assert!(out.status.success(), "hash-object failed");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[test]
    fn commit_tree_reads_blobs_symlink_and_binary() {
        let repo = setup("ctree");
        let root = repo.0.clone();
        write(&root, "a.txt", b"hello\n");
        write(&root, "bin.dat", &[0x00, 0x01, 0x02, 0x00, 0xff]);
        git(&root, &["add", "a.txt", "bin.dat"]);
        let link_oid = hash_blob(&root, b"target/path");
        git(
            &root,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("120000,{link_oid},link"),
            ],
        );
        git(&root, &["commit", "-q", "-m", "initial"]);
        let snap = read_commit_tree(&root, "HEAD", 4096).expect("read commit tree");
        assert!(snap.complete);
        assert!(snap.gaps.is_empty());
        let a = snap
            .entries
            .iter()
            .find(|e| e.path == "a.txt")
            .expect("a.txt");
        assert_eq!(a.kind, GitObjectKind::Blob);
        assert!(!a.is_binary);
        assert_eq!(a.size_bytes, Some(6));
        assert_eq!(
            a.content_revision,
            Some(ContentRevision::of_bytes(b"hello\n"))
        );
        let bin = snap
            .entries
            .iter()
            .find(|e| e.path == "bin.dat")
            .expect("bin.dat");
        assert!(bin.is_binary);
        let link = snap
            .entries
            .iter()
            .find(|e| e.path == "link")
            .expect("link");
        assert_eq!(link.kind, GitObjectKind::SymLink);
        assert_eq!(link.gap, None);
    }

    #[test]
    fn commit_tree_excludes_uncommitted_worktree_edits() {
        let repo = setup("excl");
        let root = repo.0.clone();
        write(&root, "f.txt", b"v1\n");
        git(&root, &["add", "-A"]);
        git(&root, &["commit", "-q", "-m", "c1"]);
        write(&root, "f.txt", b"v2-uncommitted\n");
        let snap = read_commit_tree(&root, "HEAD", 4096).expect("read tree");
        let f = snap
            .entries
            .iter()
            .find(|e| e.path == "f.txt")
            .expect("f.txt");
        assert_eq!(f.content_revision, Some(ContentRevision::of_bytes(b"v1\n")));
    }

    #[test]
    fn commit_tree_rename_delete_and_submodule_gap() {
        let repo = setup("rename");
        let root = repo.0.clone();
        write(&root, "old.txt", b"old\n");
        write(&root, "del.txt", b"bye\n");
        git(&root, &["add", "-A"]);
        git(&root, &["commit", "-q", "-m", "c1"]);
        git(&root, &["mv", "old.txt", "new.txt"]);
        git(&root, &["rm", "-q", "del.txt"]);
        git(&root, &["commit", "-q", "-m", "c2"]);
        let snap = read_commit_tree(&root, "HEAD", 4096).expect("read tree");
        assert!(snap.entries.iter().any(|e| e.path == "new.txt"));
        assert!(!snap.entries.iter().any(|e| e.path == "old.txt"));
        assert!(!snap.entries.iter().any(|e| e.path == "del.txt"));

        // Add a gitlink (submodule) entry via the index without a real clone.
        let fake_oid = "1111111111111111111111111111111111111111";
        git(
            &root,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{fake_oid},sub"),
            ],
        );
        git(&root, &["commit", "-q", "-m", "add gitlink"]);
        let snap2 = read_commit_tree(&root, "HEAD", 4096).expect("read tree with submodule");
        let sub = snap2
            .entries
            .iter()
            .find(|e| e.path == "sub")
            .expect("sub entry");
        assert_eq!(sub.kind, GitObjectKind::GitLinkSubmodule);
        assert_eq!(sub.gap, Some(GitGapReason::SubmoduleNotExpanded));
        assert!(!snap2.complete);
        assert!(snap2
            .gaps
            .contains(&("sub".to_string(), GitGapReason::SubmoduleNotExpanded)));
    }

    #[test]
    fn commit_tree_oversized_blob_is_a_gap() {
        let repo = setup("oversize");
        let root = repo.0.clone();
        let big = vec![b'x'; 2048];
        write(&root, "big.bin", &big);
        git(&root, &["add", "-A"]);
        git(&root, &["commit", "-q", "-m", "big"]);
        let snap = read_commit_tree(&root, "HEAD", 1024).expect("read tree");
        let e = snap
            .entries
            .iter()
            .find(|x| x.path == "big.bin")
            .expect("big.bin");
        assert_eq!(e.gap, Some(GitGapReason::ExceedsByteBudget));
        assert!(e.content_revision.is_none());
        assert!(!snap.complete);
    }

    #[test]
    fn worktree_scan_classifies_staged_unstaged_and_both() {
        let repo = setup("scope");
        let root = repo.0.clone();
        write(&root, "s.txt", b"s1\n");
        write(&root, "u.txt", b"u1\n");
        write(&root, "b.txt", b"b1\n");
        git(&root, &["add", "-A"]);
        git(&root, &["commit", "-q", "-m", "c1"]);
        write(&root, "s.txt", b"s2\n");
        git(&root, &["add", "s.txt"]);
        write(&root, "u.txt", b"u2\n");
        write(&root, "b.txt", b"b2\n");
        git(&root, &["add", "b.txt"]);
        write(&root, "b.txt", b"b3\n");
        let report = scan_worktree_readonly(
            &root,
            &[],
            ReadMode::Preview { max_bytes: 4096 },
            None,
            None,
        )
        .expect("scan");
        assert!(report.complete && !report.cancelled && !report.baseline_drifted);
        let find = |p: &str| {
            report
                .items
                .iter()
                .find(|i| i.locator.path == p)
                .unwrap_or_else(|| panic!("missing item {p}"))
        };
        assert_eq!(find("s.txt").locator.scope, WorktreeScope::Staged);
        assert_eq!(find("u.txt").locator.scope, WorktreeScope::Unstaged);
        assert_eq!(
            find("b.txt").locator.scope,
            WorktreeScope::BothStagedAndUnstaged
        );
    }

    #[test]
    fn worktree_scan_untracked_preview_vs_full() {
        let repo = setup("untracked");
        let root = repo.0.clone();
        write(&root, "base.txt", b"base\n");
        git(&root, &["add", "-A"]);
        git(&root, &["commit", "-q", "-m", "c1"]);
        let mut content = Vec::new();
        for i in 1..=70 {
            if i == 65 {
                content.extend_from_slice(b"line 65X\n");
            } else {
                content.extend_from_slice(format!("line {i:02}\n").as_bytes());
            }
        }
        write(&root, "u.txt", &content);
        let preview =
            scan_worktree_readonly(&root, &[], ReadMode::Preview { max_bytes: 256 }, None, None)
                .expect("preview scan");
        let p = preview
            .items
            .iter()
            .find(|i| i.locator.path == "u.txt")
            .expect("u.txt");
        assert_eq!(p.locator.scope, WorktreeScope::Untracked);
        assert!(p.truncated_preview);
        assert_eq!(
            p.content_revision,
            Some(ContentRevision::of_bytes(&content[..256]))
        );
        let full = scan_worktree_readonly(
            &root,
            &[],
            ReadMode::FullContent { max_bytes: 4096 },
            None,
            None,
        )
        .expect("full scan");
        let f = full
            .items
            .iter()
            .find(|i| i.locator.path == "u.txt")
            .expect("u.txt");
        assert!(!f.truncated_preview);
        assert_eq!(
            f.content_revision,
            Some(ContentRevision::of_bytes(&content))
        );
    }

    #[test]
    fn worktree_scan_baseline_drift_and_cancel() {
        let repo = setup("drift");
        let root = repo.0.clone();
        write(&root, "f.txt", b"1234567890");
        git(&root, &["add", "-A"]);
        git(&root, &["commit", "-q", "-m", "c1"]);
        write(&root, "f.txt", b"short");
        let mut baseline = BTreeMap::new();
        baseline.insert("f.txt".to_string(), 10u64);
        let drifted = scan_worktree_readonly(
            &root,
            &[],
            ReadMode::FullContent { max_bytes: 4096 },
            Some(&baseline),
            None,
        )
        .expect("drift scan");
        assert!(drifted.baseline_drifted && !drifted.complete);
        assert_eq!(drifted.items[0].gap, Some(GitGapReason::BaselineDrift));

        let cancel = AtomicBool::new(true);
        let cancelled = scan_worktree_readonly(
            &root,
            &[],
            ReadMode::Preview { max_bytes: 4096 },
            None,
            Some(&cancel),
        )
        .expect("cancel scan");
        assert!(cancelled.cancelled && !cancelled.complete);
        assert!(cancelled.items.is_empty());
    }

    #[test]
    fn worktree_scan_respects_ignore_prefixes() {
        let repo = setup("ignore");
        let root = repo.0.clone();
        write(&root, "src/main.rs", b"fn main(){}\n");
        write(&root, "build/out.bin", b"artifact\n");
        git(&root, &["add", "-A"]);
        git(&root, &["commit", "-q", "-m", "c1"]);
        write(&root, "src/main.rs", b"fn main(){/*x*/}\n");
        write(&root, "build/out.bin", b"artifact2\n");
        let ignore = vec!["build/".to_string()];
        let report = scan_worktree_readonly(
            &root,
            &ignore,
            ReadMode::Preview { max_bytes: 4096 },
            None,
            None,
        )
        .expect("scan");
        assert!(!report
            .items
            .iter()
            .any(|i| i.locator.path.starts_with("build/")));
        assert!(report.items.iter().any(|i| i.locator.path == "src/main.rs"));
    }

    #[test]
    fn porcelain_v2_z_parser_handles_headers_newlines_renames_and_utf8() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"# branch.oid 0123456789abcdef\n# branch.head main\n");
        raw.extend_from_slice(b"1 .M N... 100644 100644 100644 aaa bbb dir/with\nnewline.txt\0");
        raw.extend_from_slice("? 文档/测试 文件.txt\0".as_bytes());
        raw.extend_from_slice(
            b"2 R. N... 100644 100644 100644 ccc ddd R100 new name.txt\0#old\n\0",
        );
        raw.extend_from_slice(b"? after-rename.txt\0");
        raw.extend_from_slice(
            "1 M. N... 100644 100644 100644 eee fff 文档/staged.txt\0".as_bytes(),
        );

        let records = parse_porcelain_v2_z_records(&raw);
        assert_eq!(records.len(), 5, "records: {records:?}");
        assert_eq!(
            records[0],
            (Some(".M".to_string()), "dir/with\nnewline.txt".to_string())
        );
        assert_eq!(records[1], (None, "文档/测试 文件.txt".to_string()));
        assert_eq!(
            records[2],
            (Some("R.".to_string()), "new name.txt".to_string())
        );
        // The `#old\n` rename original-path record was consumed whole by the
        // rename skip and not mistaken for a header or new record.
        assert_eq!(records[3], (None, "after-rename.txt".to_string()));
        assert_eq!(
            records[4],
            (Some("M.".to_string()), "文档/staged.txt".to_string())
        );

        // Malformed records starting with a multi-byte UTF-8 byte are skipped
        // without panicking on byte slicing.
        assert!(parse_porcelain_v2_z_records("文档 broken\0".as_bytes()).is_empty());
    }

    #[test]
    fn worktree_scan_handles_rename_spaces_and_utf8_paths() {
        let repo = setup("porcelain_utf8");
        let root = repo.0.clone();
        write(&root, "old name.txt", b"renamed-content\n");
        write(&root, "文档/测试 文件.txt", "版本一\n".as_bytes());
        git(&root, &["add", "-A"]);
        git(&root, &["commit", "-q", "-m", "c1"]);
        git(&root, &["mv", "old name.txt", "new name.txt"]);
        write(&root, "文档/测试 文件.txt", "版本二\n".as_bytes());

        let report = scan_worktree_readonly(
            &root,
            &[],
            ReadMode::FullContent { max_bytes: 4096 },
            None,
            None,
        )
        .expect("scan worktree");
        assert!(
            report.complete,
            "expected a complete scan, got items: {:?}",
            report.items
        );
        let find = |p: &str| {
            report
                .items
                .iter()
                .find(|i| i.locator.path == p)
                .unwrap_or_else(|| {
                    panic!(
                        "missing item {p:?}; got {:?}",
                        report
                            .items
                            .iter()
                            .map(|i| i.locator.path.clone())
                            .collect::<Vec<_>>()
                    )
                })
        };
        let renamed = find("new name.txt");
        assert_eq!(renamed.locator.scope, WorktreeScope::Staged);
        assert_eq!(
            renamed.content_revision,
            Some(ContentRevision::of_bytes(b"renamed-content\n"))
        );
        assert!(!report
            .items
            .iter()
            .any(|i| i.locator.path == "old name.txt"));
        let utf8 = find("文档/测试 文件.txt");
        assert_eq!(utf8.locator.scope, WorktreeScope::Unstaged);
        assert_eq!(
            utf8.content_revision,
            Some(ContentRevision::of_bytes("版本二\n".as_bytes()))
        );
    }

    #[test]
    fn scan_and_tree_reads_leave_index_and_head_untouched() {
        let repo = setup("readonly");
        let root = repo.0.clone();
        write(&root, "keep.txt", b"stable\n");
        git(&root, &["add", "-A"]);
        git(&root, &["commit", "-q", "-m", "c1"]);
        write(&root, "dirty.txt", b"dirt\n");
        let index_path = root.join(".git").join("index");
        let head_path = root.join(".git").join("HEAD");
        let index_before = fs::read(&index_path).expect("read index");
        let head_before = fs::read(&head_path).expect("read HEAD");
        let head_text = String::from_utf8_lossy(&head_before).into_owned();
        assert!(
            head_text.starts_with("ref: refs/heads/"),
            "HEAD looks wrong"
        );

        assert!(read_commit_tree(&root, "HEAD", 4096).is_ok());
        assert!(scan_worktree_readonly(
            &root,
            &[],
            ReadMode::Preview { max_bytes: 4096 },
            None,
            None
        )
        .is_ok());

        let index_after = fs::read(&index_path).expect("read index");
        let head_after = fs::read(&head_path).expect("read HEAD");
        assert_eq!(index_before, index_after, ".git/index bytes changed");
        assert_eq!(head_before, head_after, ".git/HEAD bytes changed");
    }
}
