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

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use diff_sdk::work_product_guard::{
    build_auto_artifact, build_cleanup_preview, classify_path_automatically,
    default_agent_junk_dir_names, discover_build_cache_projects, is_agent_junk_dir_pair,
    is_agent_junk_dir_segment, is_agent_junk_rel_path, is_auto_protected_work_product,
    ArtifactClassification, AttributionStatus, KeepRule, KeepRuleSet, WorkProductArtifact,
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
        "temp/scratch.log",
        ".tmp/working.tmp",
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
        "archive/unknown.xyz",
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
        build_auto_artifact("archive/unknown.xyz", 64, None),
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
    assert_eq!(
        preview.separately_listed,
        vec!["archive/unknown.xyz".to_string()]
    );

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

fn normalized_debug<T: std::fmt::Debug>(value: &T) -> String {
    format!("{value:#?}").replace("\\\\", "/")
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "diff-sdk-p4a1-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temporary test root");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn p4a_1_all_new_work_product_and_standalone_media_suffixes_protected() {
    let directories = ["target/debug", "build", "dist", "tmp", "cache"];
    let source_suffixes = [
        ".pdf", ".doc", ".xls", ".ppt", ".ods", ".odt", ".odp", ".rtf", ".csv", ".tsv",
        ".json", ".toml", ".yaml", ".yml", ".js", ".jsx", ".tsx", ".ts", ".go", ".java", ".c",
        ".cpp", ".h", ".hpp", ".dwg", ".dxf", ".txt", ".sql",
    ];

    let source_paths: Vec<String> = source_suffixes
        .iter()
        .enumerate()
        .map(|(index, suffix)| {
            format!(
                "{}/artifact_{index}{suffix}",
                directories[index % directories.len()]
            )
        })
        .collect();
    let source_path_refs: Vec<&str> = source_paths.iter().map(String::as_str).collect();
    assert_protected_paths(
        &source_path_refs,
        ArtifactClassification::ExtractedSourceCopy,
        AttributionStatus::Unattributed,
    );

    let mixed_paths = [
        "target/debug/report.pdf",
        "build/app.rs",
        "dist/spec.json",
        "tmp/draft.dwg",
        "cache/notes.txt",
        "build/schema.sql",
        "target/release/Cargo.toml",
        "dist/app.tsx",
    ];
    assert_protected_paths(
        &mixed_paths,
        ArtifactClassification::ExtractedSourceCopy,
        AttributionStatus::Unattributed,
    );

    let media_paths = [
        "target/debug/logo.png",
        "build/banner.jpg",
        "build/photo.jpeg",
        "cache/logo.png",
        "dist/hero.webp",
        "tmp/icon.svg",
    ];
    assert_protected_paths(
        &media_paths,
        ArtifactClassification::GeneratedMedia,
        AttributionStatus::Unattributed,
    );
}

#[test]
fn p4a_1_three_category_source_semantics_distinguishes_tool_cache_work_product_and_unknown() {
    // Category 1: tool-internal rebuildable metadata/package stores are
    // attributed build caches and remain cleanup-suggestible.
    let tool_cache_paths = [
        ".mypy_cache/3.12/metadata.json",
        "node_modules/.cache/babel-loader/abc.json",
        ".pytest_cache/v/cache/nodeids.json",
        ".ruff_cache/0.5/index.json",
        ".turbo/cache/abc.json",
        ".next/cache/webpack/chunk.json",
        ".gradle/caches/modules-2/meta.json",
        "target/debug/.fingerprint/pkg/dep-lib.json",
        "target/x86_64-pc-windows-msvc/release/.fingerprint/pkg/lib.json",
        ".pnpm-store/v3/files/ab/cd.json",
        "pnpm-store/v3/index.js",
        "npm-cache/_cacache/index-v5/a.json",
        ".cargo/registry/src/pkg/src/lib.rs",
        "node_modules/lodash/index.js",
        "node_modules/@scope/pkg/package.json",
    ];
    let cache_artifacts: Vec<WorkProductArtifact> = tool_cache_paths
        .iter()
        .enumerate()
        .map(|(index, path)| build_auto_artifact(path, 2048 + index as u64, None))
        .collect();
    for (path, artifact) in tool_cache_paths.iter().zip(cache_artifacts.iter()) {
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
            "{path} must not be auto-protected"
        );
    }
    let cache_preview = build_cleanup_preview(&cache_artifacts, &KeepRuleSet::new(), 1000);
    for path in tool_cache_paths {
        assert!(
            cache_preview
                .suggestions
                .iter()
                .any(|suggestion| suggestion.path.as_str() == path),
            "{path} should remain cleanup-suggestible"
        );
        assert!(
            !cache_preview.protected.contains(&path.to_string()),
            "{path} should not be protected"
        );
    }

    // Category 2: real work products inside build/temp directories are
    // unattributed and automatically protected.
    let work_products = [
        (
            "target/debug/report.pdf",
            ArtifactClassification::ExtractedSourceCopy,
        ),
        (
            "build/app.rs",
            ArtifactClassification::ExtractedSourceCopy,
        ),
        (
            "dist/spec.json",
            ArtifactClassification::ExtractedSourceCopy,
        ),
        (
            "tmp/draft.dwg",
            ArtifactClassification::ExtractedSourceCopy,
        ),
        (
            "cache/logo.png",
            ArtifactClassification::GeneratedMedia,
        ),
        (
            "target/debug/clip.mp4",
            ArtifactClassification::GeneratedMedia,
        ),
        (
            "build/config.toml",
            ArtifactClassification::ExtractedSourceCopy,
        ),
        (
            "dist/app.ts",
            ArtifactClassification::ExtractedSourceCopy,
        ),
        (
            "tmp/script.py",
            ArtifactClassification::ExtractedSourceCopy,
        ),
    ];
    for (path, expected_classification) in work_products.iter() {
        let artifact = build_auto_artifact(path, 4096, None);
        assert_eq!(
            &artifact.classification, expected_classification,
            "expected {expected_classification:?} for {path}"
        );
        assert_eq!(
            artifact.attribution_status,
            AttributionStatus::Unattributed,
            "expected Unattributed for {path}"
        );
        assert!(
            is_auto_protected_work_product(path),
            "{path} must be auto-protected"
        );
    }
    let work_product_artifacts: Vec<WorkProductArtifact> = work_products
        .iter()
        .map(|(path, _)| build_auto_artifact(path, 4096, None))
        .collect();
    let work_product_preview =
        build_cleanup_preview(&work_product_artifacts, &KeepRuleSet::new(), 1000);
    assert!(work_product_preview.suggestions.is_empty());
    for (path, _) in work_products.iter() {
        assert!(
            work_product_preview.protected.contains(&path.to_string()),
            "{path} should be protected"
        );
    }

    // Category 3: unknown source files are unattributed, auto-protected and
    // listed separately instead of being cleanup-suggested.
    let unknown_paths = [
        "data/random.dat",
        "archive/mystery.xyz",
        "blob/unknown_file",
    ];
    let unknown_artifacts: Vec<WorkProductArtifact> = unknown_paths
        .iter()
        .map(|path| build_auto_artifact(path, 512, None))
        .collect();
    for (path, artifact) in unknown_paths.iter().zip(unknown_artifacts.iter()) {
        assert_eq!(
            artifact.classification,
            ArtifactClassification::UntrackedProjectFile,
            "expected UntrackedProjectFile for {path}"
        );
        assert_eq!(
            artifact.attribution_status,
            AttributionStatus::Unattributed,
            "expected Unattributed for {path}"
        );
        assert!(
            is_auto_protected_work_product(path),
            "{path} must be auto-protected"
        );
    }
    let unknown_preview = build_cleanup_preview(&unknown_artifacts, &KeepRuleSet::new(), 1000);
    assert!(unknown_preview.suggestions.is_empty());
    for path in unknown_paths {
        assert!(
            unknown_preview.separately_listed.contains(&path.to_string()),
            "{path} should be listed separately"
        );
    }
}

#[test]
fn p4a_1_hardlink_alias_propagation_protects_shared_inode_in_preview_and_ruleset() {
    // Test 1: locking one BuildCache path protects its hardlink alias too.
    let artifacts = [
        build_auto_artifact(
            "target/debug/deps/a.d",
            2048,
            Some("ino-shared-1".to_string()),
        ),
        build_auto_artifact(
            "target/debug/deps/b.d",
            2048,
            Some("ino-shared-1".to_string()),
        ),
    ];
    assert_eq!(
        artifacts[0].classification,
        ArtifactClassification::BuildCache
    );
    assert_eq!(
        artifacts[1].classification,
        ArtifactClassification::BuildCache
    );

    let mut rules = KeepRuleSet::new();
    rules.lock("target/debug/deps/a.d");
    let preview = build_cleanup_preview(&artifacts, &rules, 1000);
    assert!(preview.suggestions.is_empty());
    assert!(preview
        .protected
        .contains(&"target/debug/deps/a.d".to_string()));
    assert!(preview
        .protected
        .contains(&"target/debug/deps/b.d".to_string()));
    assert!(rules.is_protected_with_aliases(
        "target/debug/deps/b.d",
        1000,
        Some(&artifacts[1]),
        &artifacts,
    ));

    // Test 2: an auto-protected work product protects a BuildCache hardlink
    // alias and the alias is never suggested.
    let primary = build_auto_artifact(
        "src/main.rs",
        2048,
        Some("ino-shared-2".to_string()),
    );
    let alias = build_auto_artifact(
        "target/debug/deps/alias.d",
        2048,
        Some("ino-shared-2".to_string()),
    );
    let preview = build_cleanup_preview(&[primary, alias], &KeepRuleSet::new(), 1000);
    assert!(preview.suggestions.is_empty());
    assert!(preview.protected.contains(&"src/main.rs".to_string()));
    assert!(preview
        .protected
        .contains(&"target/debug/deps/alias.d".to_string()));

    // Test 3: directly protected inode keys match artifacts carrying that key.
    let mut rules = KeepRuleSet::new();
    rules.protect_inode("ino-direct-3");
    let artifact_with_inode = build_auto_artifact(
        "target/debug/deps/x.d",
        1000,
        Some("ino-direct-3".to_string()),
    );
    assert!(rules.is_protected(
        "target/debug/deps/x.d",
        1000,
        Some(&artifact_with_inode),
    ));
}

#[test]
fn p4a_1_agent_junk_rules_and_fallback_discovery() {
    let single_segments = [
        "target",
        "node_modules",
        ".venv",
        "venv",
        "dist",
        "build",
        ".cache",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".turbo",
        ".pnpm-store",
        "pnpm-store",
        "npm-cache",
        "cmake-build-debug",
        "cmake-build-release",
        "tmp",
        "temp",
        ".tmp",
        ".pi-staging",
        "win-unpacked",
        "extract-123",
        ".pytest_tmp",
        "test-sandbox-1",
    ];
    for segment in single_segments {
        assert!(
            is_agent_junk_dir_segment(segment),
            "{segment} should be recognized as an Agent junk directory segment"
        );
    }

    for (parent, child) in [
        (".next", "cache"),
        (".gradle", "caches"),
        (".cargo", "registry"),
    ] {
        assert!(
            is_agent_junk_dir_pair(parent, child),
            "{parent}/{child} should be recognized as an Agent junk directory pair"
        );
    }

    for rel_path in [
        "target/x86_64-unknown-linux-gnu/release/app.o",
        ".next/cache/chunk.bin",
        "cmake-build-debug/a.o",
        "win-unpacked/temp.bin",
        "test-sandbox-9/blob.dat",
    ] {
        assert!(
            is_agent_junk_rel_path(rel_path),
            "{rel_path} should be recognized as an Agent junk path"
        );
    }

    let defaults = default_agent_junk_dir_names();
    assert!(!defaults.is_empty());
    let default_names: Vec<String> = defaults.iter().map(|name| name.to_string()).collect();
    assert!(
        default_names.iter().any(|name| name.as_str() == ".venv"),
        "default Agent junk dir names should include .venv: {default_names:?}"
    );

    let guard = TempDirGuard::new("agent-junk-discovery");
    let root = &guard.path;
    let files = [
        ".venv/lib/x.pyc",
        "cmake-build-debug/a.o",
        ".next/cache/chunk.bin",
        "win-unpacked/temp.bin",
        "test-sandbox-9/blob.dat",
        "Cargo.toml",
        "target/debug/deps/foo.d",
    ];
    for rel in files {
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create fixture parent directory");
        }
        let contents = if rel == "Cargo.toml" {
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"
                .to_string()
        } else {
            format!("fixture:{rel}")
        };
        fs::write(&path, contents.as_bytes()).expect("write fixture file");
    }
    let snapshots: Vec<(PathBuf, Vec<u8>)> = files
        .iter()
        .map(|rel| {
            let path = root.join(rel);
            let bytes = fs::read(&path).expect("read fixture snapshot");
            (path, bytes)
        })
        .collect();

    let discovered = discover_build_cache_projects(root.as_path(), false);
    let rendered = normalized_debug(&discovered);
    for expected in [
        "target",
        ".venv",
        "cmake-build-debug",
        ".next/cache",
        "win-unpacked",
        "test-sandbox-9",
    ] {
        assert!(
            rendered.contains(expected),
            "discovery should include {expected}; got: {rendered}"
        );
    }

    for (path, expected_bytes) in &snapshots {
        let actual = fs::read(path).expect("fixture file should still exist after discovery");
        assert_eq!(
            &actual, expected_bytes,
            "discovery must not modify {}",
            path.display()
        );
    }
    for dir in [
        ".venv",
        "cmake-build-debug",
        ".next/cache",
        "win-unpacked",
        "test-sandbox-9",
        "target",
    ] {
        assert!(
            root.join(dir).exists(),
            "discovery must not delete {dir}"
        );
    }
}
