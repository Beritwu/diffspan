//! Stage 2 items 06, 07 and 08 integration coverage.
#![cfg(feature = "directory")]
//!
//! Exercises the public `workspace_lifecycle` surface against real temporary
//! directories: registry persistence and lifecycle, four-color classification,
//! growth attribution and progressive scanning with exclusions, duplicate
//! detection, protection and cancellation.

#![cfg(feature = "directory")]
#![forbid(unsafe_code)]

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use diff_local::space_dups::{PhysicalObjectId, SpaceFileRecord};
use diff_sdk::workspace_lifecycle::{
    attribute_growth_spikes, classify_project_four_color, scan_workspace_progressive,
    ExclusionKind, FourColorBreakdown, MountState, ProjectDomain, ProjectSpaceSnapshot,
    WorkspaceRegistry, WORKSPACE_REGISTRY_SCHEMA_VERSION,
};

struct TempWorkspace {
    root: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let unique = format!(
            "diff-sdk-s2-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let root = std::env::temp_dir().join(unique);
        fs::create_dir_all(&root).unwrap();
        Self { root }
    }

    fn path(&self) -> &Path {
        &self.root
    }

    fn write(&self, rel: &str, bytes: &[u8]) {
        let path = self.root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, bytes).unwrap();
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn sample_snapshot(total_bytes: u64) -> ProjectSpaceSnapshot {
    let mut top_dir_bytes = BTreeMap::new();
    top_dir_bytes.insert("src".to_string(), total_bytes);
    ProjectSpaceSnapshot {
        captured_at_unix_ms: 42,
        total_bytes,
        unique_physical_bytes: total_bytes,
        cleanable_bytes: 0,
        breakdown: FourColorBreakdown::empty_for_domain(ProjectDomain::Code),
        top_dir_bytes,
    }
}

fn snapshot_with(total: u64, dirs: &[(&str, u64)]) -> ProjectSpaceSnapshot {
    let mut top_dir_bytes = BTreeMap::new();
    for (name, bytes) in dirs {
        top_dir_bytes.insert((*name).to_string(), *bytes);
    }
    ProjectSpaceSnapshot {
        captured_at_unix_ms: total,
        total_bytes: total,
        unique_physical_bytes: total,
        cleanable_bytes: 0,
        breakdown: FourColorBreakdown::empty_for_domain(ProjectDomain::Code),
        top_dir_bytes,
    }
}

fn record(rel_path: &str, object_id: u64, allocated_bytes: u64) -> SpaceFileRecord {
    SpaceFileRecord {
        rel_path: rel_path.to_string(),
        physical_id: Some(PhysicalObjectId {
            volume_id: 1,
            object_id,
        }),
        logical_bytes: allocated_bytes,
        allocated_bytes,
        is_sparse: false,
        unreadable: false,
        symlink_loop: false,
        bytes: None,
        hint_digest: None,
    }
}

#[test]
fn registry_persistence_and_lifecycle() {
    let temp = TempWorkspace::new("registry");
    let state_file = temp.path().join("state").join("registry.json");
    let mut registry = WorkspaceRegistry::load_or_default(&state_file).unwrap();
    assert!(registry.projects.is_empty());
    assert_eq!(registry.schema_version, WORKSPACE_REGISTRY_SCHEMA_VERSION);

    let root_a = temp.path().join("alpha");
    fs::create_dir_all(&root_a).unwrap();
    let id_a = registry.register_project("Alpha", &root_a).unwrap();
    assert!(registry
        .register_project("AlphaDuplicate", &root_a)
        .is_err());
    assert!(registry
        .register_project("Missing", &temp.path().join("does-not-exist"))
        .is_err());

    let project_a = registry.project(&id_a).unwrap();
    assert_eq!(project_a.root_path, fs::canonicalize(&root_a).unwrap());
    assert_eq!(project_a.mount_state, MountState::Online);
    assert!(!project_a.paused);

    let no_scan_id = registry
        .add_exclusion_rule(&id_a, ExclusionKind::NoScan, "node_modules/")
        .unwrap();
    let no_clean_id = registry
        .add_exclusion_rule(&id_a, ExclusionKind::NoClean, "raw/cache")
        .unwrap();
    assert_ne!(no_scan_id, no_clean_id);
    assert!(registry
        .add_exclusion_rule(&id_a, ExclusionKind::NoScan, "   ")
        .is_err());

    registry.set_paused(&id_a, true).unwrap();
    let snapshot_a = sample_snapshot(1024);
    registry.record_snapshot(&id_a, snapshot_a.clone()).unwrap();
    registry.save_atomic(&state_file).unwrap();

    let mut tmp_name = state_file.as_os_str().to_os_string();
    tmp_name.push(".tmp");
    assert!(!PathBuf::from(tmp_name).exists());

    let mut reloaded = WorkspaceRegistry::load_or_default(&state_file).unwrap();
    assert_eq!(reloaded, registry);
    let reloaded_a = reloaded.project(&id_a).unwrap();
    assert!(reloaded_a.paused);
    assert_eq!(reloaded_a.rules.len(), 2);
    assert_eq!(reloaded_a.rules[0].kind, ExclusionKind::NoScan);
    assert_eq!(reloaded_a.rules[0].pattern, "node_modules");
    assert_eq!(reloaded_a.rules[1].kind, ExclusionKind::NoClean);
    assert_eq!(reloaded_a.rules[1].pattern, "raw/cache");
    assert_eq!(reloaded_a.snapshots, vec![snapshot_a.clone()]);
    assert!(reloaded.remove_exclusion_rule(&id_a, &no_scan_id));
    assert!(!reloaded.remove_exclusion_rule(&id_a, &no_scan_id));

    // Offline detection preserves snapshots and toggles back to Online.
    let root_b = temp.path().join("beta");
    fs::create_dir_all(&root_b).unwrap();
    let id_b = reloaded.register_project("Beta", &root_b).unwrap();
    let snapshot_b = sample_snapshot(2048);
    reloaded.record_snapshot(&id_b, snapshot_b.clone()).unwrap();
    fs::remove_dir_all(&root_b).unwrap();
    reloaded.refresh_mount_states();
    assert_eq!(
        reloaded.project(&id_b).unwrap().mount_state,
        MountState::Offline
    );
    assert_eq!(
        reloaded.project(&id_b).unwrap().snapshots,
        vec![snapshot_b.clone()]
    );
    assert_eq!(
        reloaded.project(&id_a).unwrap().mount_state,
        MountState::Online
    );
    fs::create_dir_all(&root_b).unwrap();
    reloaded.refresh_mount_states();
    assert_eq!(
        reloaded.project(&id_b).unwrap().mount_state,
        MountState::Online
    );

    // Rebinding keeps identity, rules and snapshot history.
    let root_b2 = temp.path().join("beta-rebound");
    fs::create_dir_all(&root_b2).unwrap();
    reloaded.rebind_path(&id_b, &root_b2).unwrap();
    assert!(reloaded.rebind_path("missing-id", &root_b2).is_err());
    assert!(reloaded.rebind_path(&id_b, &root_a).is_err());
    let rebound = reloaded.project(&id_b).unwrap();
    assert_eq!(rebound.id, id_b);
    assert_eq!(rebound.root_path, fs::canonicalize(&root_b2).unwrap());
    assert_eq!(rebound.mount_state, MountState::Online);
    assert!(rebound.rules.is_empty());
    assert_eq!(rebound.snapshots, vec![snapshot_b.clone()]);

    // Archiving pauses permanently and preserves history across missing root.
    reloaded.set_paused(&id_b, false).unwrap();
    reloaded.archive_project(&id_b).unwrap();
    let archived = reloaded.project(&id_b).unwrap();
    assert_eq!(archived.mount_state, MountState::Archived);
    assert!(archived.paused);
    assert_eq!(archived.snapshots, vec![snapshot_b.clone()]);
    fs::remove_dir_all(&root_b2).unwrap();
    reloaded.refresh_mount_states();
    assert_eq!(
        reloaded.project(&id_b).unwrap().mount_state,
        MountState::Archived
    );

    reloaded.save_atomic(&state_file).unwrap();
    let mut again = WorkspaceRegistry::load_or_default(&state_file).unwrap();
    assert_eq!(again, reloaded);
    let root_c = temp.path().join("gamma");
    fs::create_dir_all(&root_c).unwrap();
    let id_c = again.register_project("Gamma", &root_c).unwrap();
    assert!(again.remove_project(&id_c));
    assert!(!again.remove_project(&id_c));
    assert!(again.project(&id_c).is_none());
}

#[test]
fn four_color_classification_domains_and_protection() {
    let code_records = vec![
        record("Cargo.toml", 1, 50),
        record("src/main.rs", 2, 100),
        record("src/main_link.rs", 2, 100),
        record("node_modules/pkg/index.js", 3, 200),
        record(".cache/x.o", 4, 300),
        record("target/debug/app.exe", 5, 400),
    ];
    let code = classify_project_four_color(&code_records);
    assert_eq!(code.domain, ProjectDomain::Code);
    assert_eq!(
        code.labels,
        ["源码", "依赖", "缓存", "构建"].map(str::to_string)
    );
    // src/main.rs and src/main_link.rs share physical identity: counted once.
    assert_eq!(code.bytes, [150, 200, 300, 400]);

    let creative_records = vec![
        record("project.psd", 11, 1000),
        record("exports/render.png", 12, 2000),
        record("proxy/clip.mov", 13, 300),
        record("tmp/scratch.tmp", 14, 40),
    ];
    let creative = classify_project_four_color(&creative_records);
    assert_eq!(creative.domain, ProjectDomain::Creative);
    assert_eq!(
        creative.labels,
        ["原件", "导出", "缓存", "临时"].map(str::to_string)
    );
    assert_eq!(creative.bytes, [1000, 2000, 300, 40]);

    let ai_records = vec![
        record("models/model.safetensors", 21, 5000),
        record("weights/base.gguf", 22, 4000),
        record("samples/shard.parquet", 23, 700),
        record("cache/inter.bin", 24, 100),
        record("outputs/final.txt", 25, 250),
    ];
    let ai = classify_project_four_color(&ai_records);
    assert_eq!(ai.domain, ProjectDomain::AiData);
    assert_eq!(
        ai.labels,
        ["模型", "样本", "中间产物", "成果"].map(str::to_string)
    );
    assert_eq!(ai.bytes, [9000, 700, 100, 250]);

    // A `.safetensors` under `cache/` remains a protected leaf work product;
    // rebuildable `.o` cache stays reclaimable.
    let temp = TempWorkspace::new("protection");
    temp.write("cache/model.safetensors", &[1u8; 64]);
    temp.write("cache/model.gguf", &[2u8; 64]);
    temp.write("design/source.psd", &[3u8; 32]);
    temp.write("design/scene.blend", &[4u8; 32]);
    temp.write("renders/final.mp4", &[5u8; 48]);
    temp.write(".cache/rebuild.o", &[6u8; 48]);

    let mut registry = WorkspaceRegistry::default();
    let id = registry.register_project("Assets", temp.path()).unwrap();
    let project = registry.project(&id).unwrap().clone();
    let scan = scan_workspace_progressive(&project, 10, 100_000, |_| {}, || false).unwrap();
    assert!(!scan.cancelled);
    assert!(!scan.partial);

    for protected_path in [
        "cache/model.safetensors",
        "cache/model.gguf",
        "design/source.psd",
        "design/scene.blend",
        "renders/final.mp4",
    ] {
        let item = scan
            .classified_items
            .iter()
            .find(|item| item.rel_path == protected_path)
            .unwrap_or_else(|| panic!("missing classified item {protected_path}"));
        assert!(item.is_protected, "{protected_path} must be protected");
        assert!(
            !item.is_cache_reclaimable,
            "{protected_path} must not be cache-reclaimable"
        );
        assert!(item.protect_reason.is_some());
    }
    let cache_item = scan
        .classified_items
        .iter()
        .find(|item| item.rel_path == ".cache/rebuild.o")
        .unwrap();
    assert!(!cache_item.is_protected);
    assert!(cache_item.is_cache_reclaimable);
    assert!(cache_item.protect_reason.is_none());
    assert!(scan.cache_reclaimable_bytes > 0);
    assert!(scan.protected_bytes > 0);
}

#[test]
fn growth_attribution_requires_two_snapshots_and_attributes_spikes() {
    let empty: Vec<ProjectSpaceSnapshot> = Vec::new();
    let attr = attribute_growth_spikes(&empty, 100);
    assert!(attr.history_insufficient);
    assert_eq!(attr.snapshot_count, 0);
    assert_eq!(attr.net_delta_bytes, None);
    assert!(!attr.spike_detected);
    assert_eq!(attr.top_contributor_dir, None);
    assert_eq!(attr.top_contributor_delta, None);
    assert_eq!(attr.reason, None);

    let one = vec![snapshot_with(1000, &[("src", 600), ("assets", 400)])];
    let attr = attribute_growth_spikes(&one, 100);
    assert!(attr.history_insufficient);
    assert_eq!(attr.snapshot_count, 1);
    assert_eq!(attr.net_delta_bytes, None);
    assert!(!attr.spike_detected);
    assert_eq!(attr.top_contributor_dir, None);
    assert_eq!(attr.top_contributor_delta, None);
    assert_eq!(attr.reason, None);

    let two = vec![
        snapshot_with(1000, &[("src", 600), ("assets", 400)]),
        snapshot_with(5000, &[("src", 700), ("assets", 4300)]),
    ];
    let attr = attribute_growth_spikes(&two, 2000);
    assert!(!attr.history_insufficient);
    assert_eq!(attr.snapshot_count, 2);
    assert_eq!(attr.net_delta_bytes, Some(4000));
    assert!(attr.spike_detected);
    assert_eq!(attr.top_contributor_dir.as_deref(), Some("assets"));
    assert_eq!(attr.top_contributor_delta, Some(3900));
    let reason = attr.reason.unwrap();
    assert!(reason.contains("assets"), "reason: {reason}");
    assert!(reason.contains("3900"), "reason: {reason}");
    assert!(reason.contains("4000"), "reason: {reason}");

    let no_spike = attribute_growth_spikes(&two, 10_000);
    assert!(!no_spike.spike_detected);
    assert_eq!(no_spike.net_delta_bytes, Some(4000));
    assert_eq!(no_spike.top_contributor_dir.as_deref(), Some("assets"));
    assert_eq!(no_spike.top_contributor_delta, Some(3900));
    assert!(no_spike.reason.unwrap().contains("assets"));

    let shrinking = vec![
        snapshot_with(1000, &[("src", 1000)]),
        snapshot_with(400, &[("src", 400)]),
    ];
    let attr = attribute_growth_spikes(&shrinking, 100);
    assert!(!attr.history_insufficient);
    assert_eq!(attr.net_delta_bytes, Some(-600));
    assert!(!attr.spike_detected);
    assert_eq!(attr.top_contributor_dir, None);
    assert_eq!(attr.top_contributor_delta, None);
    assert!(attr.reason.unwrap().contains("-600"));
}

#[test]
fn progressive_scan_batches_exclusions_duplicates_and_protection() {
    let temp = TempWorkspace::new("scan");
    let duplicate_payload = b"duplicate-payload-0123456789";
    let raw_payload = b"only-one-copy";
    let source_payload = b"fn main() { println!(\"hi\"); }\n";
    let scratch_payload = b"scratch";
    temp.write(".cache/a.bin", duplicate_payload);
    temp.write(".cache/b.bin", duplicate_payload);
    temp.write(
        "node_modules/pkg/skip.js",
        b"node_modules-skip-content-0123456789abcdef",
    );
    temp.write("raw/keep.bin", raw_payload);
    temp.write("src/main.rs", source_payload);
    temp.write("tmp/scratch.tmp", scratch_payload);

    let mut registry = WorkspaceRegistry::default();
    let id = registry.register_project("Workspace", temp.path()).unwrap();
    registry
        .add_exclusion_rule(&id, ExclusionKind::NoScan, "node_modules")
        .unwrap();
    registry
        .add_exclusion_rule(&id, ExclusionKind::NoClean, "raw")
        .unwrap();
    let project = registry.project(&id).unwrap().clone();

    let mut batches = Vec::new();
    let result = scan_workspace_progressive(
        &project,
        2,
        20,
        |batch| batches.push(batch.clone()),
        || false,
    )
    .unwrap();

    assert_eq!(batches.len(), 3);
    assert!(batches[0].partial);
    assert!(batches[1].partial);
    assert!(!batches[2].partial);
    assert_eq!(batches[0].scanned_files, 2);
    assert_eq!(batches[1].scanned_files, 4);
    assert_eq!(batches[2].scanned_files, 5);
    assert!(batches.iter().all(|batch| batch.project_id == id));
    assert_eq!(batches[2].total_logical_bytes, result.total_logical_bytes);

    assert!(!result.cancelled);
    assert!(!result.partial);
    assert_eq!(result.project_id, id);
    assert_eq!(result.classified_items.len(), 5);
    assert!(result
        .classified_items
        .iter()
        .all(|item| !item.rel_path.starts_with("node_modules/")));
    let expected_logical = duplicate_payload.len() as u64 * 2
        + raw_payload.len() as u64
        + source_payload.len() as u64
        + scratch_payload.len() as u64;
    assert_eq!(result.total_logical_bytes, expected_logical);
    assert_eq!(result.breakdown.domain, ProjectDomain::Code);
    assert_eq!(
        result.breakdown.labels,
        ["源码", "依赖", "缓存", "构建"].map(str::to_string)
    );

    // NoClean item is scanned and counted but protected.
    assert_eq!(result.no_clean_items.len(), 1);
    assert_eq!(result.no_clean_items[0].rel_path, "raw/keep.bin");
    assert!(result.no_clean_items[0].reason.contains("NoClean"));
    let raw_item = result
        .classified_items
        .iter()
        .find(|item| item.rel_path == "raw/keep.bin")
        .unwrap();
    assert!(raw_item.is_protected);
    assert!(!raw_item.is_cache_reclaimable);
    assert!(raw_item
        .protect_reason
        .as_deref()
        .unwrap_or("")
        .contains("NoClean"));

    let cache_item = result
        .classified_items
        .iter()
        .find(|item| item.rel_path == ".cache/a.bin")
        .unwrap();
    assert!(!cache_item.is_protected);
    assert!(cache_item.is_cache_reclaimable);
    assert_eq!(cache_item.bucket_label, "缓存");

    let source_item = result
        .classified_items
        .iter()
        .find(|item| item.rel_path == "src/main.rs")
        .unwrap();
    assert!(source_item.is_protected);
    assert!(!source_item.is_cache_reclaimable);
    assert_eq!(source_item.bucket_label, "源码");

    let expected_reclaimable: u64 = result
        .classified_items
        .iter()
        .filter(|item| item.is_cache_reclaimable)
        .map(|item| item.allocated_bytes)
        .sum();
    assert_eq!(result.cache_reclaimable_bytes, expected_reclaimable);
    assert!(result.cache_reclaimable_bytes > 0);
    let expected_protected: u64 = result
        .classified_items
        .iter()
        .filter(|item| item.is_protected)
        .map(|item| item.allocated_bytes)
        .sum();
    assert_eq!(result.protected_bytes, expected_protected);
    assert!(result.protected_bytes > 0);
    let expected_large: u64 = result
        .classified_items
        .iter()
        .filter(|item| item.is_cache_reclaimable && item.allocated_bytes >= 20)
        .map(|item| item.allocated_bytes)
        .sum();
    assert_eq!(result.large_stale_bytes, expected_large);
    assert!(result.large_stale_bytes > 0);

    // Real duplicate discovery over included files reads identical pairs.
    let duplicate_group = result
        .duplicate_report
        .groups
        .iter()
        .find(|group| {
            group
                .members
                .iter()
                .any(|(path, _)| path.as_str() == ".cache/a.bin")
                && group
                    .members
                    .iter()
                    .any(|(path, _)| path.as_str() == ".cache/b.bin")
        })
        .expect("duplicate pair must be reported");
    assert_eq!(duplicate_group.size_bytes, duplicate_payload.len() as u64);
    assert_eq!(
        duplicate_group.reclaimable_min_bytes,
        duplicate_payload.len() as u64
    );
    assert!(result.duplicate_report.complete);
    assert!(result.unverified_entries.is_empty());

    assert_eq!(result.snapshot.total_bytes, result.total_logical_bytes);
    assert_eq!(
        result.snapshot.unique_physical_bytes,
        result.unique_physical_bytes
    );
    assert_eq!(
        result.snapshot.cleanable_bytes,
        result.cache_reclaimable_bytes
    );
    assert_eq!(result.snapshot.breakdown, result.breakdown);
    assert!(result.snapshot.top_dir_bytes.contains_key(".cache"));
    assert!(result.snapshot.top_dir_bytes.contains_key("raw"));
    assert!(result.snapshot.top_dir_bytes.contains_key("src"));
    assert!(result.snapshot.top_dir_bytes.contains_key("tmp"));
    assert!(!result.snapshot.top_dir_bytes.contains_key("node_modules"));
    assert_eq!(
        result.snapshot.top_dir_bytes.get(".cache").copied(),
        Some(duplicate_payload.len() as u64 * 2)
    );
}

#[test]
fn progressive_scan_cancellation_stops_cleanly() {
    let temp = TempWorkspace::new("cancel");
    temp.write("a.bin", &[1u8; 10]);
    temp.write("b.bin", &[2u8; 20]);
    temp.write("c.bin", &[3u8; 30]);
    temp.write("d.bin", &[4u8; 40]);

    let mut registry = WorkspaceRegistry::default();
    let id = registry.register_project("Cancel", temp.path()).unwrap();
    let project = registry.project(&id).unwrap().clone();

    let cancel_flag = Cell::new(false);
    let batch_count = Cell::new(0usize);
    let mut batches = Vec::new();
    {
        let flag_for_batches = &cancel_flag;
        let count_for_batches = &batch_count;
        let result = scan_workspace_progressive(
            &project,
            1,
            0,
            |batch| {
                batches.push(batch.clone());
                let seen = count_for_batches.get() + 1;
                count_for_batches.set(seen);
                if seen == 2 {
                    flag_for_batches.set(true);
                }
            },
            || cancel_flag.get(),
        )
        .unwrap();

        assert!(result.cancelled);
        assert!(result.partial);
        assert_eq!(result.classified_items.len(), 2);
        assert_eq!(result.classified_items[0].rel_path, "a.bin");
        assert_eq!(result.classified_items[1].rel_path, "b.bin");
        assert_eq!(result.total_logical_bytes, 30);
        assert!(result.duplicate_report.groups.is_empty());
        assert!(!result.duplicate_report.complete);
    }
    assert_eq!(batches.len(), 2);
    assert!(batches.iter().all(|batch| batch.partial));
    assert_eq!(batches[0].scanned_files, 1);
    assert_eq!(batches[1].scanned_files, 2);

    // Already-cancelled scans emit no batches and return a partial result.
    let result =
        scan_workspace_progressive(&project, 1, 0, |_| panic!("no batch expected"), || true)
            .unwrap();
    assert!(result.cancelled);
    assert!(result.partial);
    assert!(result.classified_items.is_empty());
    assert_eq!(result.total_logical_bytes, 0);
}
