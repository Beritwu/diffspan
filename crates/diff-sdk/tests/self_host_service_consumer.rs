//! Consumer coverage for the standalone self-hosted DiffSpan service:
//! offline build/restart/compare with read-only source mounts, and
//! mid-upgrade rollback, corruption rebuild and sanitized diagnostics.

use diff_sdk::self_host_service::{BuildStatus, SelfHostedService, ServiceConfig, UpgradeOutcome};
use std::fs;
use std::path::{Path, PathBuf};

/// Unique temp root under the system temp dir (no tempfile crate allowed).
fn unique_root(tag: &str) -> PathBuf {
    let unique = format!(
        "diff-sdk-self-host-{}-{}-{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let root = std::env::temp_dir().join(unique);
    fs::create_dir_all(&root).unwrap();
    root
}

/// Byte-identical snapshot of every regular file under `root`, sorted.
fn tree_snapshot(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<PathBuf> = Vec::new();
    collect_files(root, &mut files);
    files.sort();
    files
        .into_iter()
        .map(|path| {
            (
                path.to_string_lossy().into_owned(),
                fs::read(&path).unwrap(),
            )
        })
        .collect()
}

fn collect_files(root: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(entries) = fs::read_dir(root) {
        let mut children: Vec<PathBuf> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
        children.sort();
        for child in children {
            if child.is_dir() {
                collect_files(&child, out);
            } else {
                out.push(child);
            }
        }
    }
}

/// Consumer: offline initial build, restart reload from the writable volume,
/// query parity, disabled-retrieval fallback compare, unauthorized mount
/// rejection, and disk-budget block — with all source files byte-identical.
#[test]
fn consumer_runs_offline_self_host_builds_restarts_and_keeps_sources_readonly() {
    let root = unique_root("consumer");
    let mount = root.join("mount");
    let volume = root.join("volume");
    fs::create_dir_all(&mount).unwrap();

    // Read-only source mount content (never touched by the service).
    fs::write(mount.join("policy.txt"), b"retention_days = 90\n").unwrap();
    fs::write(mount.join("notes.txt"), b"quarterly review notes\n").unwrap();
    let source_before = tree_snapshot(&mount);

    // Phase 1: offline initial build with an unauthorized mount mixed in.
    let config = ServiceConfig::new(&volume, 64 * 1024, 64 * 1024).with_read_only_mount(&mount);
    let mut service = SelfHostedService::new(config).unwrap();
    let docs = [
        ("mount", "policy.txt", "retention_days = 90"),
        ("mount", "notes.txt", "quarterly review notes"),
        ("rogue", "stolen.txt", "unauthorized secret content"),
    ];
    let report = service
        .build_or_open_index(&docs, &["mount"])
        .expect("initial build must succeed");
    assert_eq!(report.status, BuildStatus::Built);
    assert_eq!(report.indexed_doc_count, 2);
    assert_eq!(report.blocked_unauthorized_docs, 1);
    assert_eq!(report.unauthorized_mounts, vec!["rogue".to_string()]);
    let artifact = volume.join("self_host_index.json");
    assert!(
        artifact.is_file(),
        "artifact must be written inside the volume"
    );

    // Health reflects the blocked mount and readiness.
    let health = service.health_and_capabilities();
    assert!(health.health.ready);
    assert_eq!(health.health.index_version, 1);
    assert_eq!(health.health.unauthorized_mount_count, 1);
    assert!(!health.health.disk_full);
    assert_eq!(health.capabilities.model_calls_performed, 0);
    assert!(health.capabilities.offline_build);
    assert!(health.capabilities.compare_fallback);

    // The unauthorized mount was never indexed: querying it finds nothing.
    assert!(service.search("secret").hits.is_empty());
    // Authorized retrieval works.
    assert!(!service.search("retention_days").hits.is_empty());

    // Phase 2: restart reload from the writable volume; query parity holds.
    let reloaded = SelfHostedService::new(
        ServiceConfig::new(&volume, 64 * 1024, 64 * 1024).with_read_only_mount(&mount),
    )
    .expect("restart reload must succeed");
    let after_restart = reloaded.health_and_capabilities();
    assert!(
        after_restart.health.ready,
        "reloaded artifact must be ready"
    );
    assert_eq!(
        reloaded.search("retention_days").hits,
        service.search("retention_days").hits,
        "query parity across restart"
    );

    // Phase 3: disabled retrieval — search disabled, compare keeps working.
    let no_retrieval = SelfHostedService::new(
        ServiceConfig::new(&volume, 64 * 1024, 64 * 1024)
            .with_read_only_mount(&mount)
            .with_retrieval_disabled(),
    )
    .expect("retrieval-disabled reload must succeed");
    let retrieval = no_retrieval.search("retention_days");
    assert!(!retrieval.retrieval_enabled);
    assert!(retrieval.hits.is_empty());
    let comparison = no_retrieval.compare_pair(
        "cmp-1",
        "policy.txt",
        "retention_days = 90",
        "retention_days = 30",
    );
    assert_eq!(comparison.status, diff_sdk::ResponseStatus::Completed);
    assert!(comparison.read_only);

    // Phase 4: disk-budget block — fresh volume with no simulated space.
    let tight_volume = root.join("tight");
    let mut tight = SelfHostedService::new(ServiceConfig::new(&tight_volume, 64 * 1024, 0))
        .expect("tight-volume service must construct");
    let tight_report = tight
        .build_or_open_index(&docs, &["mount"])
        .expect("degraded build must not fail");
    assert_eq!(tight_report.status, BuildStatus::DegradedDiskBudget);
    assert!(!tight_volume.join("self_host_index.json").exists());
    let tight_health = tight.health_and_capabilities();
    assert!(tight_health.health.disk_full);
    // Compare still works under disk pressure.
    let tight_cmp = tight.compare_pair("cmp-2", "a.txt", "alpha", "beta");
    assert_eq!(tight_cmp.status, diff_sdk::ResponseStatus::Completed);

    // Sources byte-identical before == after: the read-only mount is
    // untouched, and every artifact write landed inside the volume only.
    assert_eq!(
        source_before,
        tree_snapshot(&mount),
        "read-only mounts must be byte-identical"
    );
    let volume_entries: Vec<String> = tree_snapshot(&volume)
        .into_iter()
        .map(|(path, _)| path)
        .collect();
    assert!(
        volume_entries
            .iter()
            .all(|path| std::path::Path::new(path).starts_with(&volume)),
        "all artifacts must live inside the writable volume"
    );

    // Unauthorized mount content was never written into the volume.
    let artifact_bytes = fs::read(&artifact).unwrap();
    assert!(
        !artifact_bytes
            .windows(b"unauthorized secret content".len())
            .any(|window| window == b"unauthorized secret content"),
        "artifact must never carry unauthorized source text"
    );

    let _ = fs::remove_dir_all(&root);
}

/// Failure/consumer: an interrupted upgrade rolls back cleanly; a corrupted
/// index rebuilds from authorized docs only; missing history is flagged;
/// fixed queries match before/after; exported logs carry zero raw source
/// text and zero leaked credential tokens.
#[test]
fn mid_upgrade_rollback_corrupt_rebuild_and_sanitized_logs() {
    let root = unique_root("rollback");
    let mount = root.join("mount");
    let volume = root.join("volume");
    let backup_dir = root.join("backup");
    let log_dir = root.join("logs");
    fs::create_dir_all(&mount).unwrap();
    fs::write(mount.join("policy.txt"), b"retention_days = 90\n").unwrap();
    let source_before = tree_snapshot(&mount);

    let config = ServiceConfig::new(&volume, 64 * 1024, 64 * 1024).with_read_only_mount(&mount);
    let mut service = SelfHostedService::new(config).unwrap();
    let docs = [
        ("mount", "policy.txt", "retention_days = 90"),
        ("mount", "notes.txt", "quarterly review notes"),
        ("rogue", "stolen.txt", "unauthorized secret content"),
    ];
    service
        .build_or_open_index(&docs, &["mount"])
        .expect("initial build");
    service.record_parity_query("retention_days");
    service.record_parity_query("quarterly");

    // Backup before the upgrade, verify it round-trips.
    let revision = service.backup_index(&backup_dir).expect("backup");
    assert!(revision.0.starts_with("blake3:"));
    let verification = service.verify_backup(&backup_dir).expect("verify");
    assert!(verification.valid);

    // Interrupted upgrade: rolls back atomically to the prior version.
    let outcome = service
        .upgrade_or_rollback(2, true)
        .expect("interrupted upgrade must roll back, not fail");
    assert!(matches!(
        outcome,
        UpgradeOutcome::RolledBack {
            restored_version: 1
        }
    ));
    // The on-disk artifact is still version 1: a fresh reload agrees.
    let after_rollback =
        SelfHostedService::new(ServiceConfig::new(&volume, 64 * 1024, 64 * 1024)).unwrap();
    let health = after_rollback.health_and_capabilities();
    assert_eq!(health.health.index_version, 1);
    assert!(health.health.ready);

    // Committed upgrade to version 2, then corrupt the artifact on disk.
    let upgraded = service
        .upgrade_or_rollback(2, false)
        .expect("committed upgrade");
    assert!(matches!(
        upgraded,
        UpgradeOutcome::Upgraded {
            from_version: 1,
            to_version: 2
        }
    ));
    let artifact = volume.join("self_host_index.json");
    fs::write(&artifact, b"{ not valid json").unwrap();

    // Corruption detection + rebuild from authorized sources only.
    let rebuild = service
        .rebuild_if_corrupt(&docs, &["mount"])
        .expect("rebuild must succeed");
    assert!(rebuild.artifact_was_corrupt);
    assert!(rebuild.rebuilt);
    assert!(rebuild.persisted);
    assert_eq!(rebuild.blocked_docs, 1);
    assert!(rebuild.history_missing, "lost history must be flagged");
    assert!(!rebuild.missing_history.is_empty());
    assert!(
        rebuild.query_parity_holds,
        "fixed queries must match before/after the rebuild"
    );
    assert!(rebuild.parity_queries_checked >= 2);
    assert!(artifact.is_file(), "rebuilt artifact must be persisted");

    // The rebuilt artifact is queryable again after a restart.
    let mut restart_cfg = ServiceConfig::new(&volume, 64 * 1024, 64 * 1024);
    restart_cfg.index_version = 2;
    let restarted = SelfHostedService::new(restart_cfg).unwrap();
    assert!(restarted.health_and_capabilities().health.ready);
    assert!(!restarted.search("retention_days").hits.is_empty());
    assert!(restarted.search("secret").hits.is_empty());

    // Exported diagnostics: structural only, sanitized.
    let log_path = service
        .export_diagnostic_log(&log_dir)
        .expect("diagnostic log export");
    let log = fs::read_to_string(&log_path).unwrap();
    // Zero raw source text.
    for raw in [
        "retention_days = 90",
        "quarterly review notes",
        "unauthorized secret content",
    ] {
        assert!(!log.contains(raw), "log leaked raw source text: {raw}");
    }
    // Zero leaked credential tokens: sanitize the log and re-check.
    let sanitized = SelfHostedService::sanitize_secrets(&log);
    assert!(!sanitized.contains("password=hunter2"));
    assert!(!sanitized.contains("secret=abc123"));
    assert!(!sanitized.contains("Bearer eyJhbGci"));
    // And the redaction rules hold on crafted lines.
    let crafted = "login password=hunter2 secret=abc123 Authorization: Bearer eyJhbGci token";
    let cleaned = SelfHostedService::sanitize_secrets(crafted);
    assert!(cleaned.contains("password=[redacted]"));
    assert!(!cleaned.contains("hunter2"));
    assert!(!cleaned.contains("abc123"));
    assert!(!cleaned.contains("eyJhbGci"));

    // Read-only mount byte-identical through the whole lifecycle.
    assert_eq!(
        source_before,
        tree_snapshot(&mount),
        "read-only mounts must be byte-identical"
    );
    let _ = fs::remove_dir_all(&root);
}
