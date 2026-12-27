//! Stage 1 P0 Item 04 — automatic work-product classification and protection
//! guard coverage.
//!
//! These tests exercise the public `work_product_guard` surface only:
//!
//! * [`classify_path_automatically`] and [`is_auto_protected_work_product`]
//!   classify model weights, experiment outputs, design/source assets,
//!   generated media, rebuildable caches, temporary workspaces and unknown
//!   files.
//! * Leaf work-product assets win over ancestor cache/temp directory segments
//!   (e.g. `target/debug/model.safetensors` is still a model checkpoint).
//! * [`build_auto_artifact`] produces artifacts that
//!   [`build_cleanup_preview`] never cleanup-suggests for work-product assets,
//!   while rebuildable build caches remain suggestible unless locked by a
//!   [`KeepRuleSet`].

#![forbid(unsafe_code)]

use diff_sdk::work_product_guard::{
    build_auto_artifact, build_cleanup_preview, classify_path_automatically,
    is_auto_protected_work_product, ArtifactClassification, AttributionStatus, KeepRule,
    KeepRuleSet, WorkProductArtifact,
};

fn assert_protected_paths(
    paths: &[&str],
    expected_classification: ArtifactClassification,
    expected_attribution: AttributionStatus,
) {
    let artifacts: Vec<WorkProductArtifact> = paths
        .iter()
        .enumerate()
        .map(|(index, path)| build_auto_artifact(path, 1024 + index as u64, None))
        .collect();

    for (path, artifact) in paths.iter().zip(artifacts.iter()) {
        assert_eq!(
            artifact.classification, expected_classification,
            "unexpected classification for {path}"
        );
        assert_eq!(
            artifact.attribution_status, expected_attribution,
            "unexpected attribution for {path}"
        );
        assert!(
            is_auto_protected_work_product(path),
            "{path} must be auto-protected"
        );
    }

    let preview = build_cleanup_preview(&artifacts, &KeepRuleSet::new(), 1000);
    assert!(
        preview.suggestions.is_empty(),
        "protected work products were cleanup-suggested: {:?}",
        preview.suggestions
    );
    for path in paths {
        assert!(
            preview.protected.contains(&(*path).to_string()),
            "{path} missing from protected set: {:?}",
            preview.protected
        );
    }
}

#[test]
fn model_weights_are_classified_as_unattributed_checkpoints() {
    let paths = [
        "model.safetensors",
        "weights/model.gguf",
        "checkpoints/run/model.ckpt",
        "torch/weights.pt",
        "export/model.onnx",
        "tflite/model.tflite",
        "coreml/model.mlmodel",
        "service/model.mar",
        "models/legacy.bin",
        "weights/shard-00001.pth",
    ];
    assert_protected_paths(
        &paths,
        ArtifactClassification::ModelCheckpoint,
        AttributionStatus::Unattributed,
    );

    for path in paths {
        let artifact = build_auto_artifact(path, 4096, None);
        assert!(artifact.is_unattributed_model(), "{path}");
    }
}

#[test]
fn model_weights_win_over_nested_cache_directories() {
    let paths = [
        "target/debug/model.safetensors",
        "target/release/weights/model.gguf",
        ".cache/huggingface/model.pt",
        "target/checkpoints/run1/epoch.ckpt",
        ".cache/models/legacy.bin",
        "TARGET\\Debug\\MODEL.SafeTensors",
        ".CACHE\\Models\\legacy.BIN",
    ];
    assert_protected_paths(
        &paths,
        ArtifactClassification::ModelCheckpoint,
        AttributionStatus::Unattributed,
    );
}

#[test]
fn design_and_source_assets_are_protected() {
    let paths = [
        "design/hero.psd",
        "design/logo.ai",
        "design/app.fig",
        "design/wireframe.sketch",
        "scenes/level.blend",
        "art/portrait.xcf",
        "photo/shot.raw",
        "photo/shot.dng",
        "video/edit.prproj",
        "video/comp.aep",
        "docs/spec.docx",
        "docs/budget.xlsx",
        "docs/deck.pptx",
        "notebooks/analysis.ipynb",
        "src/main.rs",
        "scripts/tool.py",
        "web/app.ts",
        "docs/README.md",
        "target/debug/design/hero.psd",
        ".cache/scenes/level.blend",
        "target/release/src/main.rs",
    ];
    assert_protected_paths(
        &paths,
        ArtifactClassification::ExtractedSourceCopy,
        AttributionStatus::Unattributed,
    );
}

#[test]
fn experiment_outputs_never_get_cleanup_suggested() {
    let paths = [
        "experiments/run1/metrics.json",
        "target/debug/experiments/run1/metrics.json",
        ".cache/runs/run2/metrics.json",
        "eval_results/metrics.json",
        "benchmark.json",
        "events.out.tfevents.1700000000.host",
        "runs/exp-42/loss.txt",
        "wandb/run-1/log",
        "mlruns/0/meta.yaml",
        "tensorboard/events.out.tfevents.1",
        "samples/sample-01.json",
        "experiments/run1/eval_results.json",
    ];
    assert_protected_paths(
        &paths,
        ArtifactClassification::ExperimentOutput,
        AttributionStatus::Attributed,
    );

    for path in paths {
        let artifact = build_auto_artifact(path, 2048, None);
        assert!(artifact.is_unique_experiment_output(), "{path}");
        assert!(
            artifact
                .experiment_id
                .as_deref()
                .is_some_and(|id| !id.is_empty()),
            "{path} should carry a non-empty experiment_id"
        );
        assert!(ArtifactClassification::ExperimentOutput.is_never_cleanup_suggestible());
    }

    let explicit = build_auto_artifact("experiments/run1/metrics.json", 2048, None);
    assert_eq!(explicit.experiment_id.as_deref(), Some("run1"));

    let backslashed = build_auto_artifact("Experiments\\RUN1\\Metrics.JSON", 2048, None);
    assert_eq!(
        backslashed.classification,
        ArtifactClassification::ExperimentOutput
    );
    assert_eq!(
        backslashed.attribution_status,
        AttributionStatus::Attributed
    );
    assert!(backslashed.experiment_id.is_some());
    assert!(is_auto_protected_work_product(
        "Experiments\\RUN1\\Metrics.JSON"
    ));
}

#[test]
fn generated_media_is_never_cleanup_suggested() {
    let paths = [
        "renders/hero.png",
        "target/debug/renders/hero.png",
        ".cache/exports/clip.mp4",
        "renders/img.jpg",
        "renders/icon.webp",
        "renders/vector.svg",
        "exports/anim.mov",
        "generated/voice.wav",
        "generated/track.mp3",
        "outputs/audio.flac",
        "outputs/logo.svg",
        "clip.wav",
        "movie.mp4",
        "scene.mov",
        "render.exr",
        "target/release/scene.exr",
        "RENDERS\\HERO.PNG",
    ];
    assert_protected_paths(
        &paths,
        ArtifactClassification::GeneratedMedia,
        AttributionStatus::Unattributed,
    );
}

#[test]
fn rebuildable_caches_are_suggested_and_can_be_locked() {
    let cache_paths = [
        "target/debug/deps/foo.d",
        "__pycache__/x.pyc",
        "target/release/app.o",
        "build/thing.pdb",
        ".cache/build/item.obj",
        ".pytest_cache/v/cache/lastfailed",
        ".mypy_cache/3.12/metadata.json",
        ".ruff_cache/0/content",
        "node_modules/.cache/babel-loader/abc.json",
        ".next/cache/webpack/abc.pack",
        ".turbo/xyz.log",
        ".gradle/caches/transforms/abc.jar",
        "TARGET\\Debug\\Deps\\FOO.D",
        "__PYCACHE__\\X.PYC",
    ];

    let artifacts: Vec<WorkProductArtifact> = cache_paths
        .iter()
        .map(|path| build_auto_artifact(path, 512, None))
        .collect();

    for (path, artifact) in cache_paths.iter().zip(artifacts.iter()) {
        assert_eq!(
            artifact.classification,
            ArtifactClassification::BuildCache,
            "expected BuildCache for {path}"
        );
        assert_eq!(
            artifact.attribution_status,
            AttributionStatus::Attributed,
            "expected Attributed for {path}"
        );
        assert!(
            !is_auto_protected_work_product(path),
            "{path} should be cleanup-eligible by default"
        );
    }

    let preview = build_cleanup_preview(&artifacts, &KeepRuleSet::new(), 1000);
    assert_eq!(preview.suggestions.len(), cache_paths.len());
    for path in cache_paths {
        assert!(
            preview
                .suggestions
                .iter()
                .any(|suggestion| suggestion.path == path),
            "{path} should be suggested when unprotected"
        );
    }

    let mut rules = KeepRuleSet::new();
    rules.lock("target/debug/deps/foo.d");
    rules.add_rule(KeepRule::permanent_subtree("keep-py", "__pycache__/"));
    rules.add_rule(KeepRule::permanent_glob("keep-o", "*.o"));
    rules.add_rule(KeepRule::permanent_prefix("keep-gradle", ".gradle/"));

    let locked_preview = build_cleanup_preview(&artifacts, &rules, 1000);
    for protected_path in [
        "target/debug/deps/foo.d",
        "__pycache__/x.pyc",
        "target/release/app.o",
        ".gradle/caches/transforms/abc.jar",
    ] {
        assert!(
            locked_preview
                .protected
                .contains(&protected_path.to_string()),
            "{protected_path} should be protected by KeepRuleSet"
        );
        assert!(
            !locked_preview
                .suggestions
                .iter()
                .any(|suggestion| suggestion.path == protected_path),
            "{protected_path} must not be suggested when locked"
        );
    }
    assert!(!locked_preview
        .suggestions
        .iter()
        .any(|suggestion| suggestion.path == "__pycache__/x.pyc"));
    assert!(
        locked_preview
            .suggestions
            .iter()
            .any(|suggestion| suggestion.path == "build/thing.pdb"),
        "unlocked build cache should remain suggested"
    );
}

#[test]
fn temporary_workspaces_are_suggested_and_fallback_is_conservative() {
    let temp_paths = [
        "tmp/scratch.tmp",
        "temp/scratch.txt",
        ".tmp/working.txt",
        "build/notes.bak",
        "build/notes.temp",
        "build/draft~",
        "models/epoch.ckpt.tmp",
    ];

    let temp_artifacts: Vec<WorkProductArtifact> = temp_paths
        .iter()
        .map(|path| build_auto_artifact(path, 128, None))
        .collect();

    for (path, artifact) in temp_paths.iter().zip(temp_artifacts.iter()) {
        assert_eq!(
            artifact.classification,
            ArtifactClassification::TempWorkspace,
            "expected TempWorkspace for {path}"
        );
        assert_eq!(artifact.attribution_status, AttributionStatus::Attributed);
        assert!(!is_auto_protected_work_product(path), "{path}");
    }

    let preview = build_cleanup_preview(&temp_artifacts, &KeepRuleSet::new(), 1000);
    assert_eq!(preview.suggestions.len(), temp_paths.len());

    let mut rules = KeepRuleSet::new();
    rules.lock("tmp/scratch.tmp");
    let locked_preview = build_cleanup_preview(&temp_artifacts, &rules, 1000);
    assert!(locked_preview
        .protected
        .contains(&"tmp/scratch.tmp".to_string()));
    assert!(!locked_preview
        .suggestions
        .iter()
        .any(|suggestion| suggestion.path == "tmp/scratch.tmp"));

    // Unknown files fall back to conservative protection (listed separately).
    let fallback_paths = [
        "notes.txt",
        "data/random.dat",
        "weights/model.safetensors.part",
    ];
    for path in fallback_paths {
        let artifact = build_auto_artifact(path, 64, None);
        assert_eq!(
            artifact.classification,
            ArtifactClassification::UntrackedProjectFile,
            "expected fallback for {path}"
        );
        assert_eq!(artifact.attribution_status, AttributionStatus::Unattributed);
        assert!(is_auto_protected_work_product(path), "{path}");
        assert!(artifact.experiment_id.is_none());
    }

    let fallback_artifacts: Vec<WorkProductArtifact> = fallback_paths
        .iter()
        .map(|path| build_auto_artifact(path, 64, None))
        .collect();
    let fallback_preview = build_cleanup_preview(&fallback_artifacts, &KeepRuleSet::new(), 1000);
    assert!(fallback_preview.suggestions.is_empty());
    for path in fallback_paths {
        assert!(fallback_preview
            .separately_listed
            .contains(&path.to_string()));
    }
}

#[test]
fn path_normalization_and_empty_path_are_conservative() {
    assert_eq!(
        classify_path_automatically("./target/debug/model.safetensors"),
        (
            ArtifactClassification::ModelCheckpoint,
            AttributionStatus::Unattributed
        )
    );
    assert!(is_auto_protected_work_product(
        "./target/debug/model.safetensors"
    ));

    assert_eq!(
        classify_path_automatically("target\\debug\\deps\\foo.d"),
        (
            ArtifactClassification::BuildCache,
            AttributionStatus::Attributed
        )
    );
    assert!(!is_auto_protected_work_product(
        "target\\debug\\deps\\foo.d"
    ));

    assert_eq!(
        classify_path_automatically(""),
        (
            ArtifactClassification::UntrackedProjectFile,
            AttributionStatus::Unattributed
        )
    );
    assert!(is_auto_protected_work_product(""));
}

#[test]
fn build_auto_artifact_populates_metadata() {
    let artifact = build_auto_artifact("weights\\model.gguf", 8192, Some("inode-7".to_string()));
    assert_eq!(artifact.path, "weights\\model.gguf");
    assert_eq!(
        artifact.classification,
        ArtifactClassification::ModelCheckpoint
    );
    assert_eq!(artifact.attribution_status, AttributionStatus::Unattributed);
    assert_eq!(artifact.byte_size, 8192);
    assert_eq!(artifact.inode_key.as_deref(), Some("inode-7"));
    assert!(artifact.experiment_id.is_none());

    let no_inode = build_auto_artifact("renders/hero.png", 123, None);
    assert_eq!(no_inode.byte_size, 123);
    assert!(no_inode.inode_key.is_none());
    assert!(no_inode.experiment_id.is_none());

    let experiment = build_auto_artifact("experiments/run9/metrics.json", 321, None);
    assert_eq!(experiment.experiment_id.as_deref(), Some("run9"));
    assert!(experiment.is_unique_experiment_output());
}

#[test]
fn cleanup_preview_mixed_workspace_positive_and_failure_scenarios() {
    // Positive scenario: work products nested in cache directories survive,
    // rebuildable caches are suggested, and fallback files are listed
    // separately.
    let artifacts = vec![
        build_auto_artifact("target/debug/model.safetensors", 1_000_000, None),
        build_auto_artifact(".cache/design/hero.psd", 500_000, None),
        build_auto_artifact("target/debug/experiments/run1/metrics.json", 2048, None),
        build_auto_artifact("target/debug/renders/hero.png", 4096, None),
        build_auto_artifact("target/debug/deps/foo.d", 512, None),
        build_auto_artifact("__pycache__/x.pyc", 256, None),
        build_auto_artifact("notes.txt", 64, None),
    ];

    let preview = build_cleanup_preview(&artifacts, &KeepRuleSet::new(), 1000);
    let suggested: Vec<&str> = preview
        .suggestions
        .iter()
        .map(|suggestion| suggestion.path.as_str())
        .collect();
    assert_eq!(
        suggested,
        vec!["target/debug/deps/foo.d", "__pycache__/x.pyc"]
    );
    for protected_path in [
        "target/debug/model.safetensors",
        ".cache/design/hero.psd",
        "target/debug/experiments/run1/metrics.json",
        "target/debug/renders/hero.png",
    ] {
        assert!(
            preview.protected.contains(&protected_path.to_string()),
            "{protected_path} should be protected"
        );
    }
    assert_eq!(preview.separately_listed, vec!["notes.txt".to_string()]);

    // Failure scenario: an attributed model checkpoint constructed manually
    // (without the auto helper) must still never be cleanup-suggested.
    let attributed_model = WorkProductArtifact::new(
        "weights/attributed.safetensors",
        ArtifactClassification::ModelCheckpoint,
    );
    let attributed_preview = build_cleanup_preview(&[attributed_model], &KeepRuleSet::new(), 1000);
    assert!(attributed_preview.suggestions.is_empty());
    assert_eq!(
        attributed_preview.protected,
        vec!["weights/attributed.safetensors".to_string()]
    );

    // Failure scenario: locking a rebuildable cache prevents suggestion.
    let mut rules = KeepRuleSet::new();
    rules.lock("target/debug/deps/foo.d");
    let locked_preview = build_cleanup_preview(&artifacts, &rules, 1000);
    assert_eq!(
        locked_preview
            .suggestions
            .iter()
            .map(|suggestion| suggestion.path.as_str())
            .collect::<Vec<_>>(),
        vec!["__pycache__/x.pyc"]
    );
    assert!(locked_preview
        .protected
        .contains(&"target/debug/deps/foo.d".to_string()));
}
