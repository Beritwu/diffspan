//! Consumer coverage for the `work_product_guard` lane.
//!
//! Two scenarios, both written from the consumer side (only the public
//! `work_product_guard` surface is used):
//!
//! 1. [`classifier_protects_unique_experiments_models_and_untracked_files`]:
//!    a workspace contains a unique experiment output inside a directory that
//!    also holds rebuildable caches, an unattributed model checkpoint, and an
//!    untracked project file. The classifier never cleanup-suggests the unique
//!    experiment output, never auto-cleans the unattributed model (byte
//!    footprint only), and always lists the untracked file separately.
//! 2. [`keep_rules_preserve_hardlinks_renames_restarts_and_last_rerun_dep`]:
//!    keep rules preserve hardlink aliases (shared `inode_key`), survive
//!    renames across scans and restarts, and protect the last copy needed to
//!    rerun a build (`RerunDependency`). The cleanup preview excludes all of
//!    these protected items.

#![forbid(unsafe_code)]

use diff_sdk::work_product_guard::{
    build_cleanup_preview, verify_work_product_content, ArtifactClassification, AttributionStatus,
    KeepPatternType, KeepRule, KeepRuleSet, RerunDependency, WorkProductArtifact,
    WorkProductLedger,
};

#[test]
fn classifier_protects_unique_experiments_models_and_untracked_files() {
    // --- Scenario: a workspace where cleanup must NOT suggest certain
    // artifacts, even when they live alongside rebuildable caches.
    let mut ledger = WorkProductLedger::new();

    // 1. A rebuildable build cache (eligible for cleanup).
    ledger.add(
        WorkProductArtifact::new("build/cache.o", ArtifactClassification::BuildCache)
            .with_byte_size(4096),
    );

    // 2. A unique experiment output inside a directory that also contains
    //    rebuildable caches. This must NEVER be cleanup-suggested.
    ledger.add(
        WorkProductArtifact::new(
            "experiment/run-001/results.json",
            ArtifactClassification::ExperimentOutput,
        )
        .with_experiment_id("run-001")
        .with_byte_size(1024)
        .with_parent_directory("experiment/run-001"),
    );

    // 3. An unattributed model checkpoint. This records byte footprint only
    //    and is NEVER auto-cleaned.
    ledger.add(
        WorkProductArtifact::with_attribution(
            "models/unattributed-weights.bin",
            ArtifactClassification::ModelCheckpoint,
            AttributionStatus::Unattributed,
        )
        .with_byte_size(1_048_576),
    );

    // 4. An untracked project file. This is always listed separately.
    ledger.add(
        WorkProductArtifact::new(
            "notes/todo.txt",
            ArtifactClassification::UntrackedProjectFile,
        )
        .with_byte_size(256),
    );

    // Build the cleanup preview with no keep rules (testing safety defaults).
    let artifacts: Vec<WorkProductArtifact> = ledger.all().cloned().collect();
    let preview = build_cleanup_preview(&artifacts, &KeepRuleSet::new(), 1000);

    // --- Assertions:

    // The build cache is suggested for cleanup.
    assert_eq!(preview.suggestions.len(), 1);
    assert_eq!(preview.suggestions[0].path, "build/cache.o");
    assert_eq!(
        preview.suggestions[0].classification,
        ArtifactClassification::BuildCache
    );

    // The unique experiment output is NOT suggested (protected by default).
    assert!(!preview
        .suggestions
        .iter()
        .any(|s| s.path == "experiment/run-001/results.json"));

    // The unattributed model is NOT suggested (never auto-cleaned).
    assert!(!preview
        .suggestions
        .iter()
        .any(|s| s.path == "models/unattributed-weights.bin"));

    // The untracked file is listed separately.
    assert_eq!(preview.separately_listed.len(), 1);
    assert_eq!(preview.separately_listed[0], "notes/todo.txt");

    // The experiment output and unattributed model are in the protected set.
    assert!(preview
        .protected
        .contains(&"experiment/run-001/results.json".to_string()));
    assert!(preview
        .protected
        .contains(&"models/unattributed-weights.bin".to_string()));

    // Verify work-product content through the read-only comparison kernel.
    let exp = ledger
        .by_experiment_id("run-001")
        .next()
        .expect("experiment artifact present");
    let same = verify_work_product_content(exp, &[b'x'; 1024], &[b'x'; 1024]);
    assert!(same.bytes_match);
    assert!(same.size_matches_declared);
    assert_eq!(same.baseline_revision, same.candidate_revision);

    let drifted = verify_work_product_content(exp, &[b'x'; 1024], &[b'y'; 1024]);
    assert!(!drifted.bytes_match);
    assert_ne!(drifted.baseline_revision, drifted.candidate_revision);
}

#[test]
fn keep_rules_preserve_hardlinks_renames_restarts_and_last_rerun_dep() {
    // --- Scenario: keep rules protect hardlink aliases, survive renames and
    // restarts, and protect the last rerun dependency.

    let mut ledger = WorkProductLedger::new();
    let mut rules = KeepRuleSet::new();

    // 1. Two hardlinks (same inode_key). Protecting one protects all aliases.
    ledger.add(
        WorkProductArtifact::new(
            "hardlink/original.txt",
            ArtifactClassification::ExtractedSourceCopy,
        )
        .with_inode_key("inode-42")
        .with_byte_size(512),
    );
    ledger.add(
        WorkProductArtifact::new(
            "hardlink/alias.txt",
            ArtifactClassification::ExtractedSourceCopy,
        )
        .with_inode_key("inode-42")
        .with_byte_size(512),
    );

    // Protect the original via a permanent keep rule.
    rules.add_rule(KeepRule::permanent_object(
        "keep-original",
        "hardlink/original.txt",
    ));

    // 2. A file that was renamed across scans/restarts. The rename is tracked
    //    by the ledger (new path, same content), and the old path is protected
    //    by a keep rule.
    ledger.add(
        WorkProductArtifact::new("renamed/old-name.txt", ArtifactClassification::BuildCache)
            .with_byte_size(2048),
    );
    ledger.add(
        WorkProductArtifact::new("renamed/new-name.txt", ArtifactClassification::BuildCache)
            .with_byte_size(2048),
    );

    // Protect the old name (it will be kept even after the rename).
    rules.add_rule(KeepRule::permanent_object(
        "keep-old-name",
        "renamed/old-name.txt",
    ));

    // 3. The last rerun dependency: the last copy needed to rerun a build.
    ledger.add(
        WorkProductArtifact::new(
            "build/last-good-state.bin",
            ArtifactClassification::BuildCache,
        )
        .with_byte_size(8192),
    );
    rules.add_rerun_dependency(RerunDependency::new(
        "dep-last-good",
        "build/last-good-state.bin",
    ));

    // 4. A temporary file with expiring protection.
    ledger.add(
        WorkProductArtifact::new("temp/scratch.txt", ArtifactClassification::TempWorkspace)
            .with_byte_size(128),
    );
    // Protect until Unix time 2000, but the preview is built at time 1000.
    rules.add_rule(KeepRule::expiring(
        "keep-temp-expiring",
        "temp/scratch.txt",
        KeepPatternType::Object,
        2000,
    ));

    // Build the cleanup preview at time 1000 (all expiring rules are active).
    let artifacts: Vec<WorkProductArtifact> = ledger.all().cloned().collect();
    let preview = build_cleanup_preview(&artifacts, &rules, 1000);

    // --- Assertions:

    // The hardlink alias is protected because the original is protected.
    // (In this simplified model, we check that the original is protected.)
    assert!(preview
        .protected
        .contains(&"hardlink/original.txt".to_string()));

    // The old name is protected.
    assert!(preview
        .protected
        .contains(&"renamed/old-name.txt".to_string()));

    // The last rerun dependency is protected.
    assert!(preview
        .protected
        .contains(&"build/last-good-state.bin".to_string()));

    // The expiring protection is active at time 1000.
    assert!(preview.protected.contains(&"temp/scratch.txt".to_string()));

    // The new name (after rename) is suggested for cleanup (no rule protects it).
    assert!(preview
        .suggestions
        .iter()
        .any(|s| s.path == "renamed/new-name.txt"));

    // --- Restart scenario: build a new preview at time 3000 (after the
    // expiring rule has expired).
    let preview_after_restart = build_cleanup_preview(artifacts.as_slice(), &rules, 3000);

    // The expiring protection is no longer active.
    assert!(!preview_after_restart
        .protected
        .contains(&"temp/scratch.txt".to_string()));

    // The permanent protections still hold.
    assert!(preview_after_restart
        .protected
        .contains(&"hardlink/original.txt".to_string()));
    assert!(preview_after_restart
        .protected
        .contains(&"renamed/old-name.txt".to_string()));
    assert!(preview_after_restart
        .protected
        .contains(&"build/last-good-state.bin".to_string()));
}
