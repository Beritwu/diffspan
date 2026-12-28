//! P6 Time Machine E2/E3 integration tests.

#![cfg(feature = "directory")]
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use diff_sdk::tree_restore_engine::{
    RestoreAuthorization, RestoreScope, SnapshotEntry, SnapshotEntryKind, TreeSnapshot,
};
use diff_sdk::workbench_hub::{UnifiedTimeMachine, ANCHORS_DIR_NAME};
use diff_sdk::ContentRevision;

struct TempRoot {
    path: PathBuf,
}

impl TempRoot {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let seq = NEXT.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir_name = format!("diff-sdk-p6-{tag}-{}-{nanos}-{seq}", std::process::id());
        let path = std::env::temp_dir().join(dir_name);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn join(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, bytes).unwrap();
}

fn payload_files() -> [(&'static str, &'static [u8]); 4] {
    [
        ("root.txt", &b"root-payload"[..]),
        ("sub/a.txt", &b"sub-a-payload"[..]),
        ("sub/nested/b.txt", &b"sub-nested-b-payload"[..]),
        ("sub2/sibling.txt", &b"sub2-sibling-payload"[..]),
    ]
}

fn write_payload_tree(root: &Path) {
    for (rel, bytes) in payload_files() {
        write_file(&root.join(rel), bytes);
    }
}

fn write_legacy_snapshot(state_dir: &Path, id: &str, files: &[(&str, &[u8])], complete: bool) {
    let entries: Vec<SnapshotEntry> = files
        .iter()
        .map(|(rel, bytes)| {
            SnapshotEntry::new(
                *rel,
                SnapshotEntryKind::File,
                Some(bytes.to_vec()),
                Some(ContentRevision::of_bytes(bytes)),
            )
        })
        .collect();

    let snapshot = TreeSnapshot::new(1, id, 1_700_000_000, complete, entries);
    let anchors_dir = state_dir.join(ANCHORS_DIR_NAME);
    fs::create_dir_all(&anchors_dir).unwrap();
    let json = serde_json::to_string_pretty(&snapshot).unwrap();
    write_file(&anchors_dir.join(format!("{id}.json")), json.as_bytes());
}

fn set_historical_mtime(path: &Path) -> SystemTime {
    let stamp = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let file = fs::OpenOptions::new().write(true).open(path).unwrap();
    file.set_modified(stamp).unwrap();
    drop(file);
    fs::metadata(path).unwrap().modified().unwrap()
}

fn assert_no_tmp_files(dir: &Path) {
    if !dir.exists() {
        return;
    }
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        assert!(
            !name.ends_with(".tmp"),
            "unexpected temporary file: {}",
            path.display()
        );
        if path.is_dir() {
            assert_no_tmp_files(&path);
        }
    }
}

fn collect_rel_files(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        if !dir.exists() {
            return;
        }
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if path.is_dir() {
                walk(root, &path, out);
            } else if path.is_file() {
                let rel = path.strip_prefix(root).unwrap();
                let key = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                out.insert(key, fs::read(&path).unwrap());
            }
        }
    }

    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn collect_all_rel_entries(root: &Path) -> BTreeMap<String, Option<Vec<u8>>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Option<Vec<u8>>>) {
        if !dir.exists() {
            return;
        }
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let rel = path.strip_prefix(root).unwrap();
            let key = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            if path.is_dir() {
                out.insert(format!("D:{key}"), None);
                walk(root, &path, out);
            } else if path.is_file() {
                out.insert(format!("F:{key}"), Some(fs::read(&path).unwrap()));
            }
        }
    }

    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

#[test]
fn p6_2_e2_compact_and_legacy_scoped_restore_single_subtree_full_and_alternate() {
    for format in ["compact", "legacy"] {
        let root = TempRoot::new(&format!("p6-2-e2-{format}"));
        assert!(root.path().is_dir(), "temp root should exist");
        let state = root.join("state");
        fs::create_dir_all(&state).unwrap();

        let id = if format == "compact" {
            let src = root.join("src");
            write_payload_tree(&src);
            UnifiedTimeMachine::load_or_default(&state)
                .create_manual_anchor("proj", "Project", "compact-cp", &src, 1_700_000_000_000)
                .unwrap()
                .id
        } else {
            write_legacy_snapshot(&state, "legacy-cp", &payload_files(), true);
            "legacy-cp".to_string()
        };

        let tm = UnifiedTimeMachine::load_or_default(&state);

        // 1. Checkpoint listing is identical for both storage formats.
        let listed = tm.checkpoint_files(&id).unwrap();
        assert_eq!(
            listed,
            vec![
                "root.txt".to_string(),
                "sub/a.txt".to_string(),
                "sub/nested/b.txt".to_string(),
                "sub2/sibling.txt".to_string(),
            ],
            "format={format}"
        );

        // 2a. Single-file restore.
        let d1 = root.join("single-file");
        tm.restore_checkpoint_file(&id, "sub/a.txt", &d1, None)
            .unwrap();
        let got = collect_rel_files(&d1);
        assert_eq!(got.len(), 1, "format={format}");
        assert_eq!(
            got.get("sub/a.txt").unwrap().as_slice(),
            &b"sub-a-payload"[..],
            "format={format}"
        );

        // 2b. SelectedPaths restore removes all other paths.
        let d2 = root.join("selected-path");
        tm.restore_checkpoint_with_scope(
            &id,
            &d2,
            &RestoreScope::SelectedPaths {
                paths: vec!["sub/a.txt".into()],
            },
            None,
        )
        .unwrap();
        let got = collect_rel_files(&d2);
        assert_eq!(got.len(), 1, "format={format}");
        assert_eq!(
            got.get("sub/a.txt").unwrap().as_slice(),
            &b"sub-a-payload"[..],
            "format={format}"
        );

        // 3. Subtree restore with and without a trailing slash restores only
        //    the subtree members and excludes the sibling directory and root.
        for prefix in ["sub", "sub/"] {
            let dest = root.join(&format!("subtree-{}", prefix.replace('/', "_")));
            tm.restore_checkpoint_with_scope(
                &id,
                &dest,
                &RestoreScope::Subtree {
                    prefix: prefix.into(),
                },
                None,
            )
            .unwrap();
            let got = collect_rel_files(&dest);
            let keys: Vec<&str> = got.keys().map(String::as_str).collect();
            assert_eq!(
                keys,
                vec!["sub/a.txt", "sub/nested/b.txt"],
                "format={format} prefix={prefix}"
            );
            assert!(
                !got.contains_key("root.txt"),
                "format={format} prefix={prefix}"
            );
            assert!(
                !got.contains_key("sub2/sibling.txt"),
                "format={format} prefix={prefix}"
            );
            assert_eq!(
                got.get("sub/a.txt").unwrap().as_slice(),
                &b"sub-a-payload"[..],
                "format={format} prefix={prefix}"
            );
            assert_eq!(
                got.get("sub/nested/b.txt").unwrap().as_slice(),
                &b"sub-nested-b-payload"[..],
                "format={format} prefix={prefix}"
            );
        }

        // 4. FullTree restores every file byte-for-byte into an alternate dir.
        let full_dir = root.join("full-tree");
        tm.restore_checkpoint_with_scope(&id, &full_dir, &RestoreScope::FullTree, None)
            .unwrap();
        let got = collect_rel_files(&full_dir);
        assert_eq!(got.len(), 4, "format={format}");
        for (rel, bytes) in payload_files() {
            assert_eq!(
                got.get(rel).unwrap().as_slice(),
                bytes,
                "format={format} file={rel}"
            );
        }
        assert_no_tmp_files(&full_dir);

        // 5. Identical-content preview/restore skips already-present files and
        //    preserves their existing mtime.
        let mtime = set_historical_mtime(&full_dir.join("sub/a.txt"));
        let scope = RestoreScope::SelectedPaths {
            paths: vec!["sub/a.txt".into()],
        };
        let preview = tm
            .preview_checkpoint_restore_with_scope(&id, &full_dir, &scope, None, None)
            .unwrap();
        assert_eq!(
            preview.already_present,
            vec!["sub/a.txt".to_string()],
            "format={format}"
        );
        assert_eq!(preview.required_bytes, 0, "format={format}");
        assert!(!preview.blocked, "format={format}");

        let report = tm
            .restore_checkpoint_with_scope(&id, &full_dir, &scope, None)
            .unwrap();
        assert!(
            report
                .skipped_already_present
                .iter()
                .any(|path| path == "sub/a.txt"),
            "format={format} expected sub/a.txt to be skipped: {:?}",
            report.skipped_already_present
        );

        let mtime_after = fs::metadata(full_dir.join("sub/a.txt"))
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(mtime_after, mtime, "format={format}");
        assert_no_tmp_files(&full_dir);
    }
}

#[test]
fn p6_2_e3_later_2_anti_overwrite_and_authorized_replace_compact_and_legacy() {
    for format in ["compact", "legacy"] {
        let tag = format!("p6_2_e3_later_2_{format}");
        let tmp = TempRoot::new(&tag);
        let state_dir = tmp.join("state");
        fs::create_dir_all(&state_dir).expect("create state dir");

        let legacy_files: [(&str, &[u8]); 2] = [
            ("sub/a.txt", b"record1-original"),
            ("other.txt", b"other-original"),
        ];
        if format == "legacy" {
            write_legacy_snapshot(&state_dir, "legacy-anchor-1", &legacy_files, true);
        }

        let mut tm = UnifiedTimeMachine::load_or_default(&state_dir);
        let id = if format == "compact" {
            let source = tmp.join("source");
            write_file(&source.join("sub/a.txt"), b"record1-original");
            write_file(&source.join("other.txt"), b"other-original");
            let entry = tm
                .create_manual_anchor(
                    "p6-project",
                    "P6 Project",
                    "anchor",
                    &source,
                    1_700_000_000_000,
                )
                .expect("create manual anchor");
            entry.id
        } else {
            "legacy-anchor-1".to_string()
        };

        let scope = RestoreScope::SelectedPaths {
            paths: vec!["sub/a.txt".to_string()],
        };

        // Case 1: newer user edit must not be overwritten without authorization.
        let dest1 = tmp.join("dest1");
        fs::create_dir_all(&dest1).expect("create dest1");
        let preview1 = tm
            .preview_checkpoint_restore_with_scope(&id, &dest1, &scope, None, None)
            .expect("preview into fresh dest1");
        assert!(!preview1.blocked);
        assert!(preview1.conflict_paths.is_empty());

        write_file(&dest1.join("sub/a.txt"), b"later_2-user-edit");
        let mtime = set_historical_mtime(&dest1.join("sub/a.txt"));
        let restore1 = tm.restore_checkpoint_with_scope(&id, &dest1, &scope, None);
        assert!(restore1.is_err());
        assert_eq!(
            fs::read(dest1.join("sub/a.txt"))
                .expect("read later_2 user edit")
                .as_slice(),
            b"later_2-user-edit"
        );
        let modified1 = fs::metadata(dest1.join("sub/a.txt"))
            .expect("metadata for dest1 file")
            .modified()
            .expect("modified time for dest1 file");
        assert_eq!(modified1, mtime);
        assert_no_tmp_files(&dest1);

        // Case 2: a directory occupying the target path blocks restore.
        let dest2 = tmp.join("dest2");
        fs::create_dir_all(&dest2).expect("create dest2");
        let preview2 = tm
            .preview_checkpoint_restore_with_scope(&id, &dest2, &scope, None, None)
            .expect("preview into fresh dest2");
        assert!(!preview2.blocked);

        let occupied_dir = dest2.join("sub/a.txt");
        fs::create_dir_all(&occupied_dir).expect("create occupied directory");
        write_file(&occupied_dir.join("keep.txt"), b"keep");
        let restore2 = tm.restore_checkpoint_with_scope(&id, &dest2, &scope, None);
        assert!(restore2.is_err());
        assert!(dest2.join("sub/a.txt").is_dir());
        assert_eq!(
            fs::read(dest2.join("sub/a.txt/keep.txt"))
                .expect("read keep.txt")
                .as_slice(),
            b"keep"
        );
        assert_no_tmp_files(&dest2);

        // Case 3: pre-existing conflicting file blocks unauthorized restore.
        let dest3 = tmp.join("dest3");
        write_file(&dest3.join("sub/a.txt"), b"existing-conflict");
        let preview3 = tm
            .preview_checkpoint_restore_with_scope(&id, &dest3, &scope, None, None)
            .expect("preview conflicting dest3");
        assert!(preview3.blocked);
        assert!(preview3
            .conflict_paths
            .iter()
            .any(|path| path == "sub/a.txt"));
        let restore3 = tm.restore_checkpoint_with_scope(&id, &dest3, &scope, None);
        assert!(restore3.is_err());
        assert_eq!(
            fs::read(dest3.join("sub/a.txt"))
                .expect("read existing conflict")
                .as_slice(),
            b"existing-conflict"
        );

        // Case 4: exact revision authorization allows the overwrite.
        let auth = RestoreAuthorization {
            overwrite_newer_edits: false,
            authorized_overwrites: BTreeMap::from([(
                "sub/a.txt".to_string(),
                ContentRevision::of_bytes(b"existing-conflict"),
            )]),
        };
        let preview4 = tm
            .preview_checkpoint_restore_with_scope(&id, &dest3, &scope, Some(&auth), None)
            .expect("preview authorized dest3");
        assert!(!preview4.blocked);
        let outcome = tm
            .restore_checkpoint_with_scope(&id, &dest3, &scope, Some(&auth))
            .expect("restore authorized dest3");
        assert!(outcome.verified_complete);
        assert_eq!(
            fs::read(dest3.join("sub/a.txt"))
                .expect("read authorized replacement")
                .as_slice(),
            b"record1-original"
        );

        // Case 5: stale/mismatched authorization does not permit overwrite.
        let dest4 = tmp.join("dest4");
        write_file(&dest4.join("sub/a.txt"), b"drifted-edit");
        let stale_auth = RestoreAuthorization {
            overwrite_newer_edits: false,
            authorized_overwrites: BTreeMap::from([(
                "sub/a.txt".to_string(),
                ContentRevision::of_bytes(b"stale-wrong-rev"),
            )]),
        };
        let preview5 = tm
            .preview_checkpoint_restore_with_scope(&id, &dest4, &scope, Some(&stale_auth), None)
            .expect("preview stale-authorized dest4");
        assert!(preview5.blocked);
        let restore5 = tm.restore_checkpoint_with_scope(&id, &dest4, &scope, Some(&stale_auth));
        assert!(restore5.is_err());
        assert_eq!(
            fs::read(dest4.join("sub/a.txt"))
                .expect("read drifted edit")
                .as_slice(),
            b"drifted-edit"
        );
    }
}

#[test]
fn p6_2_compact_and_legacy_integrity_tamper_revoked_incomplete_and_invalid_scope() {
    fn first_file_recursive(dir: &Path) -> Option<PathBuf> {
        let mut stack = vec![dir.to_path_buf()];
        while let Some(current) = stack.pop() {
            let mut entries: Vec<PathBuf> = fs::read_dir(&current)
                .ok()?
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .collect();
            entries.sort();
            for entry in entries {
                if entry.is_file() {
                    return Some(entry);
                }
                if entry.is_dir() {
                    stack.push(entry);
                }
            }
        }
        None
    }

    fn make_compact(tag: &str) -> (TempRoot, PathBuf, String, PathBuf) {
        let root = TempRoot::new(tag);
        let project_root = root.join("project");
        let state_dir = root.join("state");
        write_file(
            &project_root.join("sub/a.txt"),
            b"compact-payload-0123456789abcdef",
        );
        write_file(&project_root.join("other.txt"), b"other-payload-0123456789");
        let now = set_historical_mtime(&project_root.join("sub/a.txt"))
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|duration| duration.as_millis() as u64)
            .unwrap_or(1_700_000_000_000);

        let mut tm = UnifiedTimeMachine::load_or_default(&state_dir);
        let anchors_dir = state_dir.join(ANCHORS_DIR_NAME);
        let before: Vec<PathBuf> = fs::read_dir(&anchors_dir)
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .map(|entry| entry.path())
                    .collect()
            })
            .unwrap_or_default();

        tm.create_manual_anchor("p6-project", "P6 Project", tag, &project_root, now)
            .expect("manual compact anchor creation should succeed");

        let mut manifests: Vec<PathBuf> = fs::read_dir(&anchors_dir)
            .expect("anchors dir should exist after anchor creation")
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| !before.contains(path))
            .filter(|path| {
                path.extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext == "json")
            })
            .collect();
        manifests.sort();
        let manifest = manifests
            .first()
            .expect("compact anchor manifest should exist")
            .clone();
        let id = manifest
            .file_stem()
            .and_then(|stem| stem.to_str())
            .expect("manifest file stem should be valid UTF-8")
            .to_string();

        let chunks_dir = state_dir.join("history_vault").join("chunks");
        let chunk =
            first_file_recursive(&chunks_dir).expect("compact anchor should have chunk data");
        (root, state_dir, id, chunk)
    }

    fn tamper_compact_complete(manifest_path: &Path) {
        let raw = fs::read_to_string(manifest_path).expect("read compact manifest");
        let tampered = raw
            .replace("\"complete\": true", "\"complete\": false")
            .replace("\"complete\":true", "\"complete\":false");
        assert_ne!(
            raw, tampered,
            "compact manifest should contain a complete flag"
        );
        fs::write(manifest_path, tampered.as_bytes()).expect("write tampered compact manifest");
    }

    fn tamper_legacy_manifest_digest(manifest_path: &Path) {
        fn replace(value: &mut serde_json::Value, replacement: &serde_json::Value) -> bool {
            match value {
                serde_json::Value::Object(map) => {
                    if let Some(slot) = map.get_mut("manifest_digest") {
                        *slot = replacement.clone();
                        return true;
                    }
                    map.values_mut().any(|child| replace(child, replacement))
                }
                serde_json::Value::Array(items) => {
                    items.iter_mut().any(|child| replace(child, replacement))
                }
                _ => false,
            }
        }

        let raw = fs::read_to_string(manifest_path).expect("read legacy manifest");
        let mut value: serde_json::Value =
            serde_json::from_str(&raw).expect("legacy manifest should be valid JSON");
        let replacement = serde_json::to_value(ContentRevision::of_bytes(b"tampered"))
            .expect("ContentRevision should serialize");
        assert!(
            replace(&mut value, &replacement),
            "legacy manifest should contain manifest_digest"
        );
        let serialized = serde_json::to_string(&value).expect("serialize tampered legacy manifest");
        fs::write(manifest_path, serialized.as_bytes()).expect("write tampered legacy manifest");
    }

    fn assert_full_tree_restore_rejected(
        tm: &UnifiedTimeMachine,
        id: &str,
        dest: &Path,
        context: &str,
    ) {
        assert!(
            tm.preview_checkpoint_restore_with_scope(id, dest, &RestoreScope::FullTree, None, None)
                .is_err(),
            "{context}: preview should reject the checkpoint"
        );
        assert!(
            tm.restore_checkpoint_with_scope(id, dest, &RestoreScope::FullTree, None)
                .is_err(),
            "{context}: restore should reject the checkpoint"
        );
        assert!(!dest.exists(), "{context}: destination must not be created");
    }

    // 1. Compact integrity, incomplete, and revocation.
    {
        let (root, state_dir, id, chunk) = make_compact("compact-missing-chunk");
        fs::remove_file(&chunk).expect("remove chunk file");
        let tm = UnifiedTimeMachine::load_or_default(&state_dir);
        let dest = root.join("dest-missing-chunk");
        assert_full_tree_restore_rejected(&tm, &id, &dest, "missing chunk");
    }
    {
        let (root, state_dir, id, chunk) = make_compact("compact-flipped-chunk");
        let mut bytes = fs::read(&chunk).expect("read chunk file");
        assert!(!bytes.is_empty(), "chunk should not be empty");
        bytes[0] ^= 0x01;
        fs::write(&chunk, &bytes).expect("write flipped chunk");
        let tm = UnifiedTimeMachine::load_or_default(&state_dir);
        let dest = root.join("dest-flipped-chunk");
        assert_full_tree_restore_rejected(&tm, &id, &dest, "1-byte tampered chunk");
    }
    {
        let (root, state_dir, id, chunk) = make_compact("compact-equal-len-chunk");
        let bytes = fs::read(&chunk).expect("read chunk file");
        assert!(!bytes.is_empty(), "chunk should not be empty");
        let tampered: Vec<u8> = bytes.iter().map(|byte| byte ^ 0x55).collect();
        assert_eq!(tampered.len(), bytes.len());
        assert_ne!(tampered, bytes);
        fs::write(&chunk, &tampered).expect("write equal-length tampered chunk");
        let tm = UnifiedTimeMachine::load_or_default(&state_dir);
        let dest = root.join("dest-equal-len-chunk");
        assert_full_tree_restore_rejected(&tm, &id, &dest, "equal-length tampered chunk");
    }
    {
        let (root, state_dir, id, chunk) = make_compact("compact-truncated-chunk");
        let bytes = fs::read(&chunk).expect("read chunk file");
        assert!(bytes.len() > 1, "chunk should have at least two bytes");
        fs::write(&chunk, &bytes[..bytes.len() / 2]).expect("write truncated chunk");
        let tm = UnifiedTimeMachine::load_or_default(&state_dir);
        let dest = root.join("dest-truncated-chunk");
        assert_full_tree_restore_rejected(&tm, &id, &dest, "truncated chunk");
    }
    {
        let (root, state_dir, id, _chunk) = make_compact("compact-incomplete");
        let manifest_path = state_dir.join(ANCHORS_DIR_NAME).join(format!("{id}.json"));
        tamper_compact_complete(&manifest_path);
        let tm = UnifiedTimeMachine::load_or_default(&state_dir);
        let dest = root.join("dest-incomplete-compact");
        assert_full_tree_restore_rejected(&tm, &id, &dest, "incomplete compact manifest");
    }
    {
        let (root, state_dir, id, _chunk) = make_compact("compact-revoked");
        let mut tm = UnifiedTimeMachine::load_or_default(&state_dir);
        assert!(tm
            .revoke_checkpoint(&id)
            .expect("revoke compact checkpoint"));
        assert!(!tm
            .revoke_checkpoint(&id)
            .expect("second compact revoke should be a no-op"));
        let reloaded = UnifiedTimeMachine::load_or_default(&state_dir);
        let dest = root.join("dest-revoked-compact");
        assert_full_tree_restore_rejected(&reloaded, &id, &dest, "revoked compact checkpoint");
    }

    // 2. Legacy integrity, incomplete, and revocation.
    {
        let root = TempRoot::new("legacy-incomplete");
        let state = root.join("state");
        write_legacy_snapshot(
            &state,
            "legacy-incomplete",
            &[("sub/a.txt", b"data")],
            false,
        );
        let tm = UnifiedTimeMachine::load_or_default(&state);
        let dest = root.join("dest-legacy-incomplete");
        assert_full_tree_restore_rejected(
            &tm,
            "legacy-incomplete",
            &dest,
            "incomplete legacy snapshot",
        );
    }
    {
        let root = TempRoot::new("legacy-tampered-digest");
        let state = root.join("state");
        write_legacy_snapshot(
            &state,
            "legacy-tampered-digest",
            &[("sub/a.txt", b"legacy-data")],
            true,
        );
        let manifest_path = state
            .join(ANCHORS_DIR_NAME)
            .join("legacy-tampered-digest.json");
        tamper_legacy_manifest_digest(&manifest_path);
        let tm = UnifiedTimeMachine::load_or_default(&state);
        let dest = root.join("dest-legacy-tampered-digest");
        assert_full_tree_restore_rejected(
            &tm,
            "legacy-tampered-digest",
            &dest,
            "tampered legacy manifest_digest",
        );
    }
    {
        let root = TempRoot::new("legacy-revoked");
        let state = root.join("state");
        write_legacy_snapshot(&state, "legacy-rev", &[("sub/a.txt", b"data")], true);
        let mut tm = UnifiedTimeMachine::load_or_default(&state);
        assert!(tm
            .revoke_checkpoint("legacy-rev")
            .expect("revoke legacy checkpoint"));
        assert!(!tm
            .revoke_checkpoint("legacy-rev")
            .expect("second legacy revoke should be a no-op"));
        let reloaded = UnifiedTimeMachine::load_or_default(&state);
        let dest = root.join("dest-legacy-revoked");
        assert_full_tree_restore_rejected(
            &reloaded,
            "legacy-rev",
            &dest,
            "revoked legacy checkpoint",
        );
    }

    // 3. Invalid scopes on both valid Compact and valid Legacy checkpoints.
    let invalid_scopes = [
        RestoreScope::SelectedPaths { paths: vec![] },
        RestoreScope::SelectedPaths {
            paths: vec!["ghost.txt".to_string()],
        },
        RestoreScope::SelectedPaths {
            paths: vec!["sub/a.txt".to_string(), "ghost.txt".to_string()],
        },
        RestoreScope::SelectedPaths {
            paths: vec!["../escape.txt".to_string()],
        },
        RestoreScope::SelectedPaths {
            paths: vec!["/etc/passwd".to_string()],
        },
        RestoreScope::Subtree {
            prefix: String::new(),
        },
        RestoreScope::Subtree {
            prefix: "nonexistent".to_string(),
        },
    ];

    {
        let (root, state_dir, id, _chunk) = make_compact("compact-invalid-scopes");
        let tm = UnifiedTimeMachine::load_or_default(&state_dir);
        for (index, scope) in invalid_scopes.iter().enumerate() {
            let dest = root.join(format!("dest-compact-invalid-{index}").as_str());
            assert!(
                tm.preview_checkpoint_restore_with_scope(&id, &dest, scope, None, None)
                    .is_err(),
                "compact preview should reject invalid scope #{index}"
            );
            assert!(
                tm.restore_checkpoint_with_scope(&id, &dest, scope, None)
                    .is_err(),
                "compact restore should reject invalid scope #{index}"
            );
            assert!(
                !dest.exists(),
                "compact invalid scope #{index} must not create destination"
            );
        }
    }

    {
        let root = TempRoot::new("legacy-invalid-scopes");
        let state = root.join("state");
        write_legacy_snapshot(
            &state,
            "legacy-valid-scope",
            &[
                ("sub/a.txt", b"legacy-data".as_slice()),
                ("other.txt", b"legacy-other".as_slice()),
            ],
            true,
        );
        let tm = UnifiedTimeMachine::load_or_default(&state);
        for (index, scope) in invalid_scopes.iter().enumerate() {
            let dest = root.join(format!("dest-legacy-invalid-{index}").as_str());
            assert!(
                tm.preview_checkpoint_restore_with_scope(
                    "legacy-valid-scope",
                    &dest,
                    scope,
                    None,
                    None
                )
                .is_err(),
                "legacy preview should reject invalid scope #{index}"
            );
            assert!(
                tm.restore_checkpoint_with_scope("legacy-valid-scope", &dest, scope, None)
                    .is_err(),
                "legacy restore should reject invalid scope #{index}"
            );
            assert!(
                !dest.exists(),
                "legacy invalid scope #{index} must not create destination"
            );
            assert!(
                collect_all_rel_entries(&dest).is_empty(),
                "legacy invalid scope #{index} must not create files or directories"
            );
        }
    }
}

fn p6_create_checkpoint(
    state: &Path,
    root: &Path,
    format: &str,
    label: &str,
    files: &BTreeMap<String, Vec<u8>>,
) -> String {
    if format == "compact" {
        let src = root.join(format!("src-{label}"));
        for (rel, bytes) in files {
            let path = src.join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&path, bytes.as_slice()).unwrap();
        }
        UnifiedTimeMachine::load_or_default(state)
            .create_manual_anchor("proj", "Project", label, &src, 1_700_000_000_000)
            .unwrap()
            .id
    } else {
        let slice: Vec<(&str, &[u8])> = files
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_slice()))
            .collect();
        write_legacy_snapshot(state, label, &slice, true);
        label.to_string()
    }
}

fn tamper_entries(value: &mut serde_json::Value, needle: &str) -> bool {
    match value {
        serde_json::Value::Object(map) => {
            if map
                .get_mut("entries")
                .is_some_and(|entries| remove_from_entries(entries, needle))
            {
                return true;
            }
            map.values_mut().any(|child| tamper_entries(child, needle))
        }
        serde_json::Value::Array(items) => {
            items.iter_mut().any(|child| tamper_entries(child, needle))
        }
        _ => false,
    }
}

fn remove_from_entries(entries: &mut serde_json::Value, needle: &str) -> bool {
    match entries {
        serde_json::Value::Object(map) => {
            let keys: Vec<String> = map.keys().cloned().collect();
            for key in keys {
                if key.contains(needle)
                    || map
                        .get(&key)
                        .is_some_and(|child| child.to_string().contains(needle))
                {
                    map.remove(&key);
                    return true;
                }
            }
            map.values_mut()
                .any(|child| remove_from_entries(child, needle))
        }
        serde_json::Value::Array(items) => {
            if let Some(index) = items
                .iter()
                .position(|item| item.to_string().contains(needle))
            {
                items.remove(index);
                return true;
            }
            items
                .iter_mut()
                .any(|child| remove_from_entries(child, needle))
        }
        _ => false,
    }
}

fn assert_err_contains<T, E>(result: Result<T, E>, needle: &str)
where
    E: std::fmt::Display + std::fmt::Debug,
{
    let err = match result {
        Ok(_) => panic!("expected error containing `{needle}`"),
        Err(err) => err,
    };
    let display = err.to_string();
    let debug = format!("{err:?}");
    assert!(
        display.contains(needle) || debug.contains(needle),
        "expected error containing `{needle}`, got display `{display}` / debug `{debug}`"
    );
}

struct DirLink {
    path: std::path::PathBuf,
}

impl DirLink {
    fn create(link: std::path::PathBuf, target: &Path) -> Self {
        #[cfg(windows)]
        {
            let link_arg = link.to_string_lossy().into_owned();
            let target_arg = target.to_string_lossy().into_owned();
            let status = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J", link_arg.as_str(), target_arg.as_str()])
                .status()
                .unwrap();
            assert!(status.success(), "mklink /J failed for {link:?}");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, &link).unwrap();
        }
        Self { path: link }
    }
}

impl Drop for DirLink {
    fn drop(&mut self) {
        if self.path.symlink_metadata().is_ok() {
            #[cfg(windows)]
            {
                let _ = fs::remove_dir(&self.path);
            }
            #[cfg(unix)]
            {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

#[test]
fn p6_k2_post_authorization_drift_is_rejected_for_compact_and_legacy() {
    for format in ["compact", "legacy"] {
        let root = TempRoot::new(&format!("p6-k2-{format}"));
        let state = root.join("state");
        fs::create_dir_all(&state).unwrap();

        let mut files = BTreeMap::new();
        files.insert("sub/a.txt".to_string(), b"snapshot-v0-original".to_vec());
        let id = p6_create_checkpoint(&state, root.path(), format, "drift-cp", &files);

        let tm = UnifiedTimeMachine::load_or_default(&state);
        let dest = root.join("dest");
        fs::create_dir_all(dest.join("sub")).unwrap();
        fs::write(dest.join("sub").join("a.txt"), b"v1-before-auth").unwrap();

        let scope = RestoreScope::FullTree;
        let auth = RestoreAuthorization {
            overwrite_newer_edits: false,
            authorized_overwrites: BTreeMap::from([(
                "sub/a.txt".to_string(),
                ContentRevision::of_bytes(b"v1-before-auth"),
            )]),
        };

        let preview = tm
            .preview_checkpoint_restore_with_scope(&id, &dest, &scope, Some(&auth), None)
            .unwrap();
        assert!(
            !preview.blocked,
            "{format} preview should not be blocked before drift"
        );

        fs::write(dest.join("sub").join("a.txt"), b"v2-after-auth-drift").unwrap();

        let restore = tm.restore_checkpoint_with_scope(&id, &dest, &scope, Some(&auth));
        assert!(
            restore.is_err(),
            "{format} restore must reject post-authorization drift"
        );
        assert_eq!(
            fs::read(dest.join("sub").join("a.txt")).unwrap(),
            b"v2-after-auth-drift".to_vec(),
            "{format} drifted file must be preserved"
        );
        assert_no_tmp_files(&dest);
    }
}

#[test]
fn p6_k11_tampered_compact_anchor_manifest_is_rejected() {
    let root = TempRoot::new("p6-k11");
    let state = root.join("state");
    fs::create_dir_all(&state).unwrap();
    let src = root.join("src");
    write_payload_tree(&src);

    let id = UnifiedTimeMachine::load_or_default(&state)
        .create_manual_anchor("proj", "Project", "tamper-cp", &src, 1_700_000_000_000)
        .unwrap()
        .id;

    let manifest = state.join(ANCHORS_DIR_NAME).join(format!("{id}.json"));
    let mut value: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&manifest).unwrap()).unwrap();
    assert!(
        tamper_entries(&mut value, "sub2/sibling.txt"),
        "expected to remove sub2/sibling.txt from manifest entries"
    );
    fs::write(&manifest, serde_json::to_string_pretty(&value).unwrap()).unwrap();

    let tm = UnifiedTimeMachine::load_or_default(&state);
    let dest = root.join("dest");
    fs::create_dir_all(&dest).unwrap();

    assert_err_contains(
        tm.preview_checkpoint_restore_with_scope(&id, &dest, &RestoreScope::FullTree, None, None),
        "integrity_failed",
    );
    assert_err_contains(
        tm.restore_checkpoint_with_scope(&id, &dest, &RestoreScope::FullTree, None),
        "integrity_failed",
    );
    assert!(
        collect_all_rel_entries(&dest).is_empty(),
        "rejected tampered restore must create no files or directories"
    );
}

#[test]
fn p6_k14_restore_rejects_linked_target_for_compact_and_legacy() {
    for format in ["compact", "legacy"] {
        let root = TempRoot::new(&format!("p6-k14-{format}"));
        let state = root.join("state");
        fs::create_dir_all(&state).unwrap();

        let mut files = BTreeMap::new();
        files.insert("sub/a.txt".to_string(), b"restored".to_vec());
        let id = p6_create_checkpoint(&state, root.path(), format, "linked-cp", &files);

        let tm = UnifiedTimeMachine::load_or_default(&state);
        let dest = root.join("dest");
        let scope = RestoreScope::FullTree;

        let outside = root.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), b"OUTSIDE-ORIGINAL").unwrap();

        let preview = tm
            .preview_checkpoint_restore_with_scope(&id, &dest, &scope, None, None)
            .unwrap();
        assert!(
            !preview.blocked,
            "{format} preview should not be blocked before target becomes a link"
        );

        fs::create_dir_all(&dest).unwrap();
        let _link_guard = DirLink::create(dest.join("sub"), &outside);

        let restore = tm.restore_checkpoint_with_scope(&id, &dest, &scope, None);
        assert!(
            restore.is_err(),
            "{format} restore must reject a linked target directory"
        );
        assert_eq!(
            fs::read(outside.join("secret.txt")).unwrap(),
            b"OUTSIDE-ORIGINAL".to_vec(),
            "{format} outside file must remain unchanged"
        );
        assert!(
            !outside.join("a.txt").exists(),
            "{format} restore must not write through the link"
        );
    }
}

#[test]
fn p6_k16_restore_checkpoint_file_rejects_directory_prefix_for_compact_and_legacy() {
    for format in ["compact", "legacy"] {
        let root = TempRoot::new(&format!("p6-k16-{format}"));
        let state = root.join("state");
        fs::create_dir_all(&state).unwrap();

        let mut files = BTreeMap::new();
        files.insert("sub/a.txt".to_string(), b"payload".to_vec());
        let id = p6_create_checkpoint(&state, root.path(), format, "dir-prefix-cp", &files);

        let tm = UnifiedTimeMachine::load_or_default(&state);
        let dest = root.join("dest");
        fs::create_dir_all(&dest).unwrap();

        assert_err_contains(
            tm.restore_checkpoint_file(&id, "sub", &dest, None),
            "invalid_scope",
        );
        assert!(
            collect_all_rel_entries(&dest).is_empty(),
            "{format} invalid scope file restore must create no files or directories"
        );
    }
}
