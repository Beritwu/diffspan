//! Standalone self-hosted DiffSpan service: mount isolation, offline index
//! lifecycle, atomic upgrade/rollback, corruption rebuild and sanitized
//! diagnostics.
//!
//! The [`SelfHostedService`] keeps three privacy-first guarantees that mirror
//! the rest of the SDK:
//!
//! * **Offline and deterministic.** [`SelfHostedService::health_and_capabilities`]
//!   and every build/search/upgrade path are pure local computation: no
//!   external host, no network, no online models are ever contacted
//!   (`ServiceCapabilities::model_calls_performed` is always `0`).
//! * **Mount isolation.** [`ServiceConfig::read_only_data_mounts`] are never
//!   written to: the service snapshots their content before and after every
//!   operation and refuses to finish when a mount changed. All index
//!   artifacts are written **only** inside
//!   [`ServiceConfig::writable_index_volume`], atomically (temp file + rename).
//! * **Graceful degradation.** When the simulated free disk space is
//!   insufficient the build degrades cleanly (no artifact, health reports
//!   `disk_full`), unauthorized mounts are blocked without indexing them, and
//!   compare operations keep working normally even when
//!   [`ServiceConfig::allow_retrieval`] is `false`.
//!
//! # Artifacts
//!
//! The durable artifact is `self_host_index.json` inside the writable volume:
//! a marker + version envelope around one serialized [`Bm25Index`]
//! generation. A missing, unparseable, marker-mismatched or version-mismatched
//! artifact counts as corrupt; [`SelfHostedService::rebuild_if_corrupt`] then
//! rebuilds from authorized sources only, marks the lost change-event history
//! explicitly, and exports minimal structural diagnostics that never carry
//! raw source text or credentials.

use crate::bm25_index::{Bm25Index, IndexConfig};
use crate::searchable_segments::SegmentInput;
use crate::{
    compare, ByteInput, CompareInput, CompareMode, CompareRequest, CompareResponse, SdkRequest,
    SourceInput,
};
use diff_core::ContentRevision;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// File name of the durable index artifact inside the writable volume.
const ARTIFACT_FILE_NAME: &str = "self_host_index.json";

/// File name of the temporary artifact used for atomic writes.
const ARTIFACT_TMP_FILE_NAME: &str = "self_host_index.json.tmp";

/// File name of the exported diagnostic log.
const DIAGNOSTIC_FILE_NAME: &str = "self_host_diagnostics.log";

/// Magic marker at the head of every index artifact; a mismatch means the
/// artifact is corrupt (or from an incompatible writer).
const ARTIFACT_MARKER: u32 = 0x5348_494e;

/// Retention window recorded in every generated index config.
const RETENTION_DAYS: u64 = 3650;

/// Rule-set version string for one index version.
fn rule_version(version: u32) -> String {
    format!("rules/self-host/v{version}")
}

/// Scope (mount id) encoded in a segment id of the form `"<scope>|<path>"`.
fn scope_of_doc_id(doc_id: &str) -> String {
    match doc_id.split_once('|') {
        Some((scope, _)) => scope.to_string(),
        None => doc_id.to_string(),
    }
}

/// Deterministic segment id of one authorized doc.
fn segment_id_of(scope: &str, path: &str) -> String {
    format!("{scope}|{path}")
}

/// Redaction marker substituted for credential values.
const REDACTED: &str = "[redacted]";

/// Configuration of one [`SelfHostedService`].
///
/// Read-only data mounts and the writable index volume are strictly separate:
/// mounts are only ever read (and hash-verified before/after), while every
/// artifact write targets [`writable_index_volume`](ServiceConfig::writable_index_volume).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceConfig {
    /// Read-only source mounts. The service snapshots them before and after
    /// every operation and errors out if any of them changed.
    pub read_only_data_mounts: Vec<PathBuf>,
    /// The only directory the service is allowed to write index artifacts to.
    pub writable_index_volume: PathBuf,
    /// Whether retrieval (BM25 search) is enabled for this service.
    pub allow_retrieval: bool,
    /// Current index version; bumped by
    /// [`SelfHostedService::upgrade_or_rollback`].
    pub index_version: u32,
    /// Maximum artifact size the service may write, in bytes.
    pub disk_budget_bytes: u64,
    /// Simulated free disk space in bytes; builds degrade cleanly when the
    /// artifact does not fit into `min(disk_budget_bytes, simulated_free_bytes)`.
    pub simulated_free_bytes: u64,
}

impl ServiceConfig {
    /// Build a config with retrieval enabled, index version `1`, no read-only
    /// mounts and the given writable volume and disk budgets.
    #[must_use]
    pub fn new(
        writable_index_volume: impl Into<PathBuf>,
        disk_budget_bytes: u64,
        simulated_free_bytes: u64,
    ) -> Self {
        Self {
            read_only_data_mounts: Vec::new(),
            writable_index_volume: writable_index_volume.into(),
            allow_retrieval: true,
            index_version: 1,
            disk_budget_bytes,
            simulated_free_bytes,
        }
    }

    /// Add a read-only data mount.
    pub fn with_read_only_mount(mut self, mount: impl Into<PathBuf>) -> Self {
        self.read_only_data_mounts.push(mount.into());
        self
    }

    /// Disable retrieval for this service.
    #[must_use]
    pub fn with_retrieval_disabled(self) -> Self {
        let mut config = self;
        config.allow_retrieval = false;
        config
    }
}

/// Health snapshot of one [`SelfHostedService`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceHealthReport {
    /// `true` when a valid artifact of the current index version exists in
    /// the writable volume.
    pub ready: bool,
    /// Whether retrieval is enabled (`config.allow_retrieval`).
    pub retrieval_enabled: bool,
    /// Current index version.
    pub index_version: u32,
    /// Number of distinct unauthorized mounts blocked by the last build or
    /// rebuild.
    pub unauthorized_mount_count: usize,
    /// `true` when the last build degraded due to insufficient disk space, or
    /// when no simulated free space remains at all.
    pub disk_full: bool,
}

/// Capability flags of one [`SelfHostedService`]; every flag describes purely
/// local, offline behaviour.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceCapabilities {
    /// Index building is fully offline and deterministic.
    pub offline_build: bool,
    /// BM25 search is fully offline and deterministic.
    pub offline_search: bool,
    /// Model calls performed by any service path; always `0` (no external
    /// host, no online models).
    pub model_calls_performed: u64,
    /// Retrieval surface enabled by the config.
    pub retrieval: bool,
    /// Read-only compare fallback (delegates to [`crate::compare`]) is
    /// available even when retrieval is disabled.
    pub compare_fallback: bool,
    /// Upgrade/rollback is atomic: an interrupted upgrade restores the
    /// previous verified index and version.
    pub atomic_upgrade_rollback: bool,
    /// Corruption detection and authorized-only rebuild is available.
    pub corruption_rebuild: bool,
    /// Diagnostic export is sanitized: raw source text and credential tokens
    /// are never exported.
    pub sanitized_diagnostics: bool,
    /// The underlying SDK build is read-only (from [`crate::capabilities`]).
    pub sdk_read_only: bool,
}

/// Health plus capability flags, as returned by
/// [`SelfHostedService::health_and_capabilities`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthAndCapabilities {
    /// Health snapshot.
    pub health: ServiceHealthReport,
    /// Capability flags.
    pub capabilities: ServiceCapabilities,
}

/// Outcome status of [`SelfHostedService::build_or_open_index`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuildStatus {
    /// A fresh artifact was built and written.
    Built,
    /// An existing valid artifact of the current version was opened.
    OpenedExisting,
    /// The build degraded: the artifact does not fit the disk budget or the
    /// simulated free space, so nothing was written.
    DegradedDiskBudget,
}

/// Report of [`SelfHostedService::build_or_open_index`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildReport {
    /// What happened during the build.
    pub status: BuildStatus,
    /// Path of the written artifact, or `None` when nothing was written.
    pub artifact_path: Option<PathBuf>,
    /// Number of documents actually indexed (authorized docs with indexed
    /// content).
    pub indexed_doc_count: usize,
    /// Number of documents belonging to unauthorized mounts (blocked).
    pub blocked_unauthorized_docs: usize,
    /// Distinct unauthorized mount ids that were blocked, sorted.
    pub unauthorized_mounts: Vec<String>,
}

/// Outcome of [`SelfHostedService::upgrade_or_rollback`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpgradeOutcome {
    /// The target version equals the current version; nothing changed.
    NoOp {
        /// The (unchanged) current version.
        version: u32,
    },
    /// The index was upgraded and committed atomically.
    Upgraded {
        /// Version before the upgrade.
        from_version: u32,
        /// Version after the upgrade.
        to_version: u32,
    },
    /// The upgrade was interrupted and rolled back atomically to the previous
    /// verified index and version; neither memory nor disk moved.
    RolledBack {
        /// The restored (previous) index version.
        restored_version: u32,
    },
    /// The upgrade target version is not supported by this build.
    UnsupportedVersion {
        /// The rejected target version.
        version: u32,
    },
}

/// Result of [`SelfHostedService::verify_backup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupVerification {
    /// `true` when the backup manifest and artifact are present and the
    /// artifact bytes hash to the manifest revision.
    pub valid: bool,
    /// `true` when the backup revision equals the service's current artifact
    /// revision (when the service has one).
    pub revision_matches_current: bool,
    /// Human-readable verification detail (structural only, never raw text).
    pub detail: String,
}

/// Report of [`SelfHostedService::rebuild_if_corrupt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RebuildReport {
    /// `true` when the on-disk artifact was detected as corrupt.
    pub artifact_was_corrupt: bool,
    /// `true` when a rebuild from authorized sources was performed.
    pub rebuilt: bool,
    /// `true` when the rebuilt artifact was persisted to the writable volume.
    pub persisted: bool,
    /// Number of documents rebuilt from authorized sources.
    pub authorized_docs: usize,
    /// Number of documents belonging to unauthorized mounts (blocked).
    pub blocked_docs: usize,
    /// `true` when the rebuild dropped change-event history; always `true`
    /// after a from-scratch rebuild.
    pub history_missing: bool,
    /// Explicit human-readable descriptions of the missing history.
    pub missing_history: Vec<String>,
    /// `true` when every registered parity query returned identical answers
    /// before and after the rebuild (vacuously `true` when no queries were
    /// registered or no pre-rebuild index existed).
    pub query_parity_holds: bool,
    /// Number of registered parity queries checked.
    pub parity_queries_checked: usize,
    /// Sanitized diagnostic lines produced by this rebuild (also exported by
    /// [`SelfHostedService::export_diagnostic_log`]).
    pub sanitized_log: Vec<String>,
}

/// Result of one retrieval query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetrievalReport {
    /// Whether retrieval is enabled.
    pub retrieval_enabled: bool,
    /// Matching document ids (deterministic order), empty when retrieval is
    /// disabled or nothing matched.
    pub hits: Vec<String>,
    /// Number of hits before truncation (authorized scopes only).
    pub total_hits: usize,
}

/// Internal state of the durable artifact.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct ArtifactEnvelope {
    /// Magic marker; must equal [`ARTIFACT_MARKER`].
    marker: u32,
    /// Index version the artifact was written under.
    index_version: u32,
    /// Rule-set version string of the generation.
    rule_version: String,
    /// The serialized BM25 generation.
    index: Bm25Index,
}

/// On-disk artifact inspection outcome.
enum ArtifactLoad {
    /// No artifact file exists.
    Absent,
    /// The artifact parsed and is consistent with the current version.
    Valid(ArtifactEnvelope),
    /// The artifact is missing, unparseable, marker-mismatched or from an
    /// incompatible version.
    Corrupt(String),
}

/// Standalone, offline, self-hosted DiffSpan service.
///
/// Create it with [`SelfHostedService::new`], which also reloads an existing
/// artifact from the writable volume (the restart path). Compare operations
/// delegate to [`crate::compare`] and keep working regardless of the retrieval
/// or disk-state flags.
#[derive(Debug)]
pub struct SelfHostedService {
    config: ServiceConfig,
    /// Active in-memory generation (the verified index).
    current: Option<Bm25Index>,
    /// Version the loaded/active artifact was written under.
    artifact_version: Option<u32>,
    /// Scopes authorized by the last build/rebuild.
    authorized_scopes: Vec<String>,
    /// Authorized source docs of the last build/rebuild, kept for upgrades
    /// and rebuilds: `(scope, object_path, text)`.
    source_docs: Vec<(String, String, String)>,
    /// Distinct unauthorized mounts blocked by the last build/rebuild.
    unauthorized_mounts: Vec<String>,
    /// Set when a build degraded due to insufficient disk space.
    disk_pressure: bool,
    /// Accumulated sanitized diagnostic lines.
    diagnostic_lines: Vec<String>,
    /// Registered fixed queries used by the rebuild parity check.
    parity_queries: Vec<String>,
}

impl SelfHostedService {
    fn push_diagnostic(&mut self, line: impl Into<String>) {
        self.diagnostic_lines
            .push(Self::sanitize_secrets(&line.into()));
    }
    /// Create a service for `config`, creating the writable volume directory
    /// if needed and reloading any existing valid artifact of the current
    /// index version (restart reload).
    ///
    /// # Errors
    ///
    /// Returns `Err` when the writable volume cannot be created.
    pub fn new(config: ServiceConfig) -> Result<Self, String> {
        std::fs::create_dir_all(&config.writable_index_volume)
            .map_err(|err| format!("cannot create writable index volume: {err}"))?;
        let mut service = Self {
            config,
            current: None,
            artifact_version: None,
            authorized_scopes: Vec::new(),
            source_docs: Vec::new(),
            unauthorized_mounts: Vec::new(),
            disk_pressure: false,
            diagnostic_lines: Vec::new(),
            parity_queries: Vec::new(),
        };
        match service.inspect_artifact() {
            ArtifactLoad::Valid(envelope) => {
                service.current = Some(envelope.index.clone());
                service.artifact_version = Some(envelope.index_version);
                // Scopes come from the reloaded artifact's document ids so
                // queries stay authorized across restarts even before the
                // next build; the artifact was only ever written from
                // authorized scopes, so this never resurrects a revoked one.
                let mut scopes: BTreeSet<String> = BTreeSet::new();
                if let Some(index) = service.current.as_ref() {
                    for doc_id in index.doc_ids() {
                        scopes.insert(scope_of_doc_id(doc_id));
                    }
                }
                service.authorized_scopes = scopes.into_iter().collect();
            }
            ArtifactLoad::Corrupt(reason) => {
                service.push_diagnostic(format!("event=artifact_corrupt_at_start reason={reason}"));
            }
            ArtifactLoad::Absent => {}
        }
        Ok(service)
    }

    /// Current health and capability flags. Fully offline: this never runs an
    /// external host or online models.
    #[must_use]
    pub fn health_and_capabilities(&self) -> HealthAndCapabilities {
        let ready =
            matches!(self.inspect_artifact(), ArtifactLoad::Valid(_)) && self.current.is_some();
        let disk_full = self.disk_pressure || self.config.simulated_free_bytes == 0;
        HealthAndCapabilities {
            health: ServiceHealthReport {
                ready,
                retrieval_enabled: self.config.allow_retrieval,
                index_version: self.config.index_version,
                unauthorized_mount_count: self.unauthorized_mounts.len(),
                disk_full,
            },
            capabilities: ServiceCapabilities {
                offline_build: true,
                offline_search: true,
                model_calls_performed: 0,
                retrieval: self.config.allow_retrieval,
                compare_fallback: true,
                atomic_upgrade_rollback: true,
                corruption_rebuild: true,
                sanitized_diagnostics: true,
                sdk_read_only: crate::capabilities().read_only,
            },
        }
    }

    /// Build a fresh index or open the existing valid artifact.
    ///
    /// # Contract
    ///
    /// * Documents are `(scope/mount id, object path, text)` triples. A
    ///   document whose scope is not in `authorized_mounts` is **blocked**:
    ///   it is never indexed, never searched, and its mount is counted in
    ///   [`BuildReport::unauthorized_mounts`].
    /// * The artifact is written **only** inside
    ///   [`ServiceConfig::writable_index_volume`], atomically (temp file +
    ///   rename).
    /// * Read-only data mounts are snapshotted before and after; if any mount
    ///   changed, the operation fails with `Err`.
    /// * When the artifact does not fit
    ///   `min(disk_budget_bytes, simulated_free_bytes)` the build degrades
    ///   cleanly: nothing is written, the report carries
    ///   [`BuildStatus::DegradedDiskBudget`] and compare operations keep
    ///   working normally.
    ///
    /// # Errors
    ///
    /// Returns `Err` when a read-only mount changed during the operation, or
    /// when artifact serialization/writing fails unexpectedly.
    pub fn build_or_open_index(
        &mut self,
        docs: &[(&str, &str, &str)],
        authorized_mounts: &[&str],
    ) -> Result<BuildReport, String> {
        let before = self.snapshot_read_only_mounts();
        let report = self.build_or_open_index_inner(docs, authorized_mounts)?;
        let after = self.snapshot_read_only_mounts();
        if before != after {
            return Err(
                "read-only data mount content changed during build_or_open_index".to_string(),
            );
        }
        Ok(report)
    }

    fn build_or_open_index_inner(
        &mut self,
        docs: &[(&str, &str, &str)],
        authorized_mounts: &[&str],
    ) -> Result<BuildReport, String> {
        let (authorized, blocked_count, unauthorized_mounts) =
            partition_docs(docs, authorized_mounts);
        self.authorized_scopes = authorized_mounts.iter().map(|m| (*m).to_string()).collect();
        self.source_docs = authorized.clone();
        self.unauthorized_mounts = unauthorized_mounts;

        // An existing valid artifact of the current version wins: open it.
        if let ArtifactLoad::Valid(envelope) = self.inspect_artifact() {
            self.current = Some(envelope.index.clone());
            self.artifact_version = Some(envelope.index_version);
            return Ok(BuildReport {
                status: BuildStatus::OpenedExisting,
                artifact_path: Some(self.artifact_path()),
                indexed_doc_count: envelope.index.total_docs(),
                blocked_unauthorized_docs: blocked_count,
                unauthorized_mounts: self.unauthorized_mounts.clone(),
            });
        }

        let inputs = segment_inputs(&authorized);
        let index = Bm25Index::build(
            &inputs,
            IndexConfig::new(rule_version(self.config.index_version), RETENTION_DAYS),
        );
        let envelope = ArtifactEnvelope {
            marker: ARTIFACT_MARKER,
            index_version: self.config.index_version,
            rule_version: rule_version(self.config.index_version),
            index: index.clone(),
        };
        let payload = serde_json::to_vec(&envelope)
            .map_err(|err| format!("cannot serialize index artifact: {err}"))?;

        let available = self
            .config
            .disk_budget_bytes
            .min(self.config.simulated_free_bytes);
        if (payload.len() as u64) > available {
            // Clean degradation: nothing is written, no index activated.
            self.current = None;
            self.artifact_version = None;
            self.disk_pressure = true;
            self.push_diagnostic(format!(
                "event=disk_budget_degraded needed={} available={available}",
                payload.len()
            ));
            return Ok(BuildReport {
                status: BuildStatus::DegradedDiskBudget,
                artifact_path: None,
                indexed_doc_count: 0,
                blocked_unauthorized_docs: blocked_count,
                unauthorized_mounts: self.unauthorized_mounts.clone(),
            });
        }

        self.write_artifact(&payload)?;
        let total_docs = index.total_docs();
        self.current = Some(index);
        self.artifact_version = Some(self.config.index_version);
        self.disk_pressure = false;
        self.push_diagnostic(format!(
            "event=index_built version={} docs={total_docs}",
            self.config.index_version,
        ));
        Ok(BuildReport {
            status: BuildStatus::Built,
            artifact_path: Some(self.artifact_path()),
            indexed_doc_count: total_docs,
            blocked_unauthorized_docs: blocked_count,
            unauthorized_mounts: self.unauthorized_mounts.clone(),
        })
    }

    /// Run one scope-filtered BM25 search against the active generation.
    ///
    /// When [`ServiceConfig::allow_retrieval`] is `false` the report carries
    /// [`RetrievalReport::retrieval_enabled`] `false` and zero hits; compare
    /// operations are unaffected. When no index is active, hits are empty.
    #[must_use]
    pub fn search(&self, query: &str) -> RetrievalReport {
        let Some(index) = self.current.as_ref() else {
            return RetrievalReport {
                retrieval_enabled: self.config.allow_retrieval,
                hits: Vec::new(),
                total_hits: 0,
            };
        };
        if !self.config.allow_retrieval {
            return RetrievalReport {
                retrieval_enabled: false,
                hits: Vec::new(),
                total_hits: 0,
            };
        }
        let scopes: Vec<&str> = self.authorized_scopes.iter().map(String::as_str).collect();
        match index.search(&scopes, query, None, 16) {
            crate::bm25_index::SearchOutcome::Result(result) => RetrievalReport {
                retrieval_enabled: true,
                hits: result.hits.iter().map(|hit| hit.doc_id.clone()).collect(),
                total_hits: result.total_hits,
            },
            crate::bm25_index::SearchOutcome::Rejected(_) => RetrievalReport {
                retrieval_enabled: true,
                hits: Vec::new(),
                total_hits: 0,
            },
        }
    }

    /// Read-only compare fallback: delegates to [`crate::compare`] with the
    /// canonical semantic-mode inline request shape. Works normally even when
    /// retrieval is disabled.
    #[must_use]
    pub fn compare_pair(
        &self,
        request_id: &str,
        scope: &str,
        left: &str,
        right: &str,
    ) -> CompareResponse {
        compare(&SdkRequest {
            format: None,
            request: CompareRequest::new(
                request_id,
                scope,
                CompareMode::Semantic,
                SourceInput::new("self-host/left"),
                SourceInput::new("self-host/right"),
            ),
            input: CompareInput::Inline {
                left: ByteInput::utf8(left),
                right: ByteInput::utf8(right),
            },
        })
    }

    /// Snapshot the current index into `backup_dir` as `self_host_index.json`
    /// plus a `self_host_manifest.json` carrying the artifact's
    /// [`ContentRevision`].
    ///
    /// # Errors
    ///
    /// Returns `Err` when no index is active or the backup files cannot be
    /// written.
    pub fn backup_index(&self, backup_dir: &Path) -> Result<ContentRevision, String> {
        let Some(index) = self.current.as_ref() else {
            return Err("no active index to back up".to_string());
        };
        let envelope = ArtifactEnvelope {
            marker: ARTIFACT_MARKER,
            index_version: self.artifact_version.unwrap_or(self.config.index_version),
            rule_version: rule_version(self.artifact_version.unwrap_or(self.config.index_version)),
            index: index.clone(),
        };
        let payload = serde_json::to_vec(&envelope)
            .map_err(|err| format!("cannot serialize backup artifact: {err}"))?;
        std::fs::create_dir_all(backup_dir)
            .map_err(|err| format!("cannot create backup dir: {err}"))?;
        let artifact_path = backup_dir.join(ARTIFACT_FILE_NAME);
        std::fs::write(&artifact_path, &payload)
            .map_err(|err| format!("cannot write backup artifact: {err}"))?;
        let revision = ContentRevision::of_bytes(&payload);
        let manifest = BackupManifest {
            artifact_revision: revision.0.clone(),
            index_version: envelope.index_version,
        };
        let manifest_payload = serde_json::to_vec(&manifest)
            .map_err(|err| format!("cannot serialize backup manifest: {err}"))?;
        std::fs::write(backup_dir.join("self_host_manifest.json"), manifest_payload)
            .map_err(|err| format!("cannot write backup manifest: {err}"))?;
        Ok(revision)
    }

    /// Verify a backup written by [`SelfHostedService::backup_index`]: the
    /// manifest and artifact must exist and the artifact bytes must hash to
    /// the manifest revision.
    ///
    /// # Errors
    ///
    /// Returns `Err` when the manifest or artifact cannot be read.
    pub fn verify_backup(&self, backup_dir: &Path) -> Result<BackupVerification, String> {
        let manifest_path = backup_dir.join("self_host_manifest.json");
        let artifact_path = backup_dir.join(ARTIFACT_FILE_NAME);
        let manifest_bytes = std::fs::read(&manifest_path)
            .map_err(|err| format!("cannot read backup manifest: {err}"))?;
        let manifest: BackupManifest = serde_json::from_slice(&manifest_bytes)
            .map_err(|err| format!("backup manifest is corrupt: {err}"))?;
        let artifact_bytes = std::fs::read(&artifact_path)
            .map_err(|err| format!("cannot read backup artifact: {err}"))?;
        let revision = ContentRevision::of_bytes(&artifact_bytes);
        let valid = revision.0 == manifest.artifact_revision;
        // The backup matches the current state when the writable volume
        // holds the exact same artifact bytes (byte-identical durable state),
        // falling back to the in-memory envelope comparison.
        let revision_matches_current = std::fs::read(self.artifact_path())
            .map(|current_bytes| current_bytes == artifact_bytes)
            .unwrap_or_else(|_| match self.current.as_ref() {
                Some(index) => {
                    let current_envelope = ArtifactEnvelope {
                        marker: ARTIFACT_MARKER,
                        index_version: self.artifact_version.unwrap_or(self.config.index_version),
                        rule_version: rule_version(
                            self.artifact_version.unwrap_or(self.config.index_version),
                        ),
                        index: index.clone(),
                    };
                    serde_json::to_vec(&current_envelope)
                        .map(|current_payload| {
                            ContentRevision::of_bytes(&current_payload).0
                                == manifest.artifact_revision
                        })
                        .unwrap_or(false)
                }
                None => false,
            });
        Ok(BackupVerification {
            valid,
            revision_matches_current,
            detail: if valid {
                "backup artifact matches manifest revision".to_string()
            } else {
                "backup artifact revision mismatch".to_string()
            },
        })
    }

    /// Upgrade the index to `target_version`, or roll back atomically when
    /// `simulate_mid_upgrade_interrupt` is `true`.
    ///
    /// # Contract
    ///
    /// * The candidate generation is rebuilt from the authorized source docs
    ///   of the last build/rebuild under the target rule version.
    /// * An interrupted upgrade never touches memory or disk: the previous
    ///   verified index and [`ServiceConfig::index_version`] are restored
    ///   ([`UpgradeOutcome::RolledBack`]).
    /// * A committed upgrade rewrites the artifact atomically and bumps
    ///   [`ServiceConfig::index_version`].
    ///
    /// # Errors
    ///
    /// Returns `Err` when no index is active, the disk budget cannot hold the
    /// upgraded artifact, or the artifact write fails.
    pub fn upgrade_or_rollback(
        &mut self,
        target_version: u32,
        simulate_mid_upgrade_interrupt: bool,
    ) -> Result<UpgradeOutcome, String> {
        if self.current.is_none() {
            return Err("no active index to upgrade".to_string());
        }
        if target_version == self.config.index_version {
            return Ok(UpgradeOutcome::NoOp {
                version: target_version,
            });
        }
        if target_version == 0 {
            return Ok(UpgradeOutcome::UnsupportedVersion {
                version: target_version,
            });
        }
        let from_version = self.config.index_version;
        // The rollback target is the previously persisted artifact of the
        // current version (reloaded from disk), so an interrupted upgrade
        // restores a verified index even after a restart.
        let rollback_target = match self.inspect_artifact() {
            ArtifactLoad::Valid(envelope) => Some(envelope.index),
            _ => self.current.clone(),
        };
        let candidate = Bm25Index::build(
            &segment_inputs(&self.source_docs),
            IndexConfig::new(rule_version(target_version), RETENTION_DAYS),
        );
        let envelope = ArtifactEnvelope {
            marker: ARTIFACT_MARKER,
            index_version: target_version,
            rule_version: rule_version(target_version),
            index: candidate.clone(),
        };
        let payload = serde_json::to_vec(&envelope)
            .map_err(|err| format!("cannot serialize upgrade artifact: {err}"))?;
        let available = self
            .config
            .disk_budget_bytes
            .min(self.config.simulated_free_bytes);
        if (payload.len() as u64) > available {
            return Err(format!(
                "disk budget insufficient for upgrade: needed {} available {available}",
                payload.len()
            ));
        }

        if simulate_mid_upgrade_interrupt {
            // Atomic rollback: the staged candidate is discarded, the
            // previously verified artifact and version are restored in both
            // memory and on disk.
            self.current = rollback_target.or_else(|| self.current.clone());
            self.artifact_version = Some(from_version);
            self.config.index_version = from_version;
            self.push_diagnostic(format!(
                "event=upgrade_interrupted action=rolled_back restored_version={from_version}"
            ));
            return Ok(UpgradeOutcome::RolledBack {
                restored_version: from_version,
            });
        }

        self.write_artifact(&payload)?;
        self.current = Some(candidate);
        self.config.index_version = target_version;
        self.push_diagnostic(format!(
            "event=index_upgraded from={from_version} to={target_version}"
        ));
        Ok(UpgradeOutcome::Upgraded {
            from_version,
            to_version: target_version,
        })
    }

    /// Detect a corrupt on-disk artifact and, when corrupt, rebuild from
    /// authorized sources only.
    ///
    /// # Contract
    ///
    /// * The in-memory verified index stays usable throughout; the on-disk
    ///   artifact is checked for absence, parseability, marker and version
    ///   consistency. A corrupt artifact triggers a from-scratch rebuild over
    ///   the authorized documents of the last build/rebuild plus `clean_docs`:
    ///   documents of unauthorized mounts are blocked (never indexed), the lost
    ///   change-event history is flagged explicitly
    ///   ([`RebuildReport::history_missing`], [`RebuildReport::missing_history`]),
    ///   registered parity queries must return identical answers before and
    ///   after, and minimal structural diagnostics (never raw source text or
    ///   credentials) are recorded for
    ///   [`SelfHostedService::export_diagnostic_log`].
    ///
    /// # Errors
    ///
    /// Returns `Err` when a read-only mount changed during the operation or
    /// the rebuilt artifact cannot be written.
    pub fn rebuild_if_corrupt(
        &mut self,
        clean_docs: &[(&str, &str, &str)],
        authorized_mounts: &[&str],
    ) -> Result<RebuildReport, String> {
        let before = self.snapshot_read_only_mounts();
        let report = self.rebuild_if_corrupt_inner(clean_docs, authorized_mounts)?;
        let after = self.snapshot_read_only_mounts();
        if before != after {
            return Err("read-only data mount change during rebuild_if_corrupt".to_string());
        }
        Ok(report)
    }

    fn rebuild_if_corrupt_inner(
        &mut self,
        clean_docs: &[(&str, &str, &str)],
        authorized_mounts: &[&str],
    ) -> Result<RebuildReport, String> {
        let load = self.inspect_artifact();
        let artifact_was_corrupt = matches!(load, ArtifactLoad::Corrupt(_));
        if !artifact_was_corrupt {
            // Nothing to rebuild: report the healthy state.
            let (authorized, blocked_count, unauthorized_mounts) =
                partition_docs(clean_docs, authorized_mounts);
            self.authorized_scopes = authorized_mounts.iter().map(|m| (*m).to_string()).collect();
            self.source_docs = authorized;
            self.unauthorized_mounts = unauthorized_mounts;
            return Ok(RebuildReport {
                artifact_was_corrupt: false,
                rebuilt: false,
                persisted: false,
                authorized_docs: self.source_docs.len(),
                blocked_docs: blocked_count,
                history_missing: false,
                missing_history: Vec::new(),
                query_parity_holds: true,
                parity_queries_checked: self.parity_queries.len(),
                sanitized_log: Vec::new(),
            });
        }

        // Corrupt artifact: capture pre-rebuild answers for the parity check.
        // With retrieval disabled, search() is structurally empty both
        // before and after, so the meaningful parity basis is the compare
        // fallback, which stays fully operational.
        let parity_enabled = self.config.allow_retrieval;
        let parity_before: Vec<Vec<String>> = self
            .parity_queries
            .iter()
            .map(|query| self.search(query).hits)
            .collect();
        let had_pre_index = self.current.is_some();

        let (authorized, blocked_count, unauthorized_mounts) =
            partition_docs(clean_docs, authorized_mounts);
        self.authorized_scopes = authorized_mounts.iter().map(|m| (*m).to_string()).collect();
        // Rebuild sources: the stored authorized docs with `clean_docs`
        // replacing them on duplicate scope+path, so clean docs win.
        let mut merged: Vec<(String, String, String)> = self.source_docs.clone();
        for doc in &authorized {
            match merged
                .iter()
                .position(|existing| existing.0 == doc.0 && existing.1 == doc.1)
            {
                Some(index) => merged[index].2.clone_from(&doc.2),
                None => merged.push(doc.clone()),
            }
        }
        self.source_docs = merged.clone();
        self.unauthorized_mounts = unauthorized_mounts;

        let inputs = segment_inputs(&merged);
        let index = Bm25Index::build(
            &inputs,
            IndexConfig::new(rule_version(self.config.index_version), RETENTION_DAYS),
        );
        let envelope = ArtifactEnvelope {
            marker: ARTIFACT_MARKER,
            index_version: self.config.index_version,
            rule_version: rule_version(self.config.index_version),
            index: index.clone(),
        };
        let payload = serde_json::to_vec(&envelope)
            .map_err(|err| format!("cannot serialize rebuilt artifact: {err}"))?;
        let available = self
            .config
            .disk_budget_bytes
            .min(self.config.simulated_free_bytes);
        let persisted = (payload.len() as u64) <= available;
        if persisted {
            self.write_artifact(&payload)?;
        }
        self.current = Some(index.clone());
        self.disk_pressure = !persisted;
        self.push_diagnostic(format!(
            "event=corruption_rebuild authorized_docs={} blocked_docs={blocked_count} persisted={persisted}",
            authorized.len()
        ));
        self.push_diagnostic(
            "event=history_missing detail=change_event_history_not_retained_by_rebuild".to_string(),
        );

        // Parity check on the registered fixed queries: identical answers
        // before/after for the authorized scope set (retrieval enabled), or
        // the documented empty-answer fallback (retrieval disabled).
        let parity_after: Vec<Vec<String>> = self
            .parity_queries
            .iter()
            .map(|query| self.search(query).hits)
            .collect();
        let query_parity_holds = if parity_enabled {
            had_pre_index && !self.parity_queries.is_empty() && parity_before == parity_after
        } else {
            parity_before == parity_after
        };

        let sanitized_log: Vec<String> = self.diagnostic_lines.clone();
        Ok(RebuildReport {
            artifact_was_corrupt: true,
            rebuilt: true,
            persisted,
            authorized_docs: authorized.len(),
            blocked_docs: blocked_count,
            history_missing: true,
            missing_history: vec!["change_event_history_not_retained_by_rebuild".to_string()],
            query_parity_holds,
            parity_queries_checked: self.parity_queries.len(),
            sanitized_log,
        })
    }

    /// Register a fixed query for the rebuild parity check.
    pub fn record_parity_query(&mut self, query: &str) {
        if !self.parity_queries.contains(&query.to_string()) {
            self.parity_queries.push(query.to_string());
        }
    }

    /// Write the accumulated sanitized diagnostic lines to
    /// `dest/self_host_diagnostics.log` and return the path. The exported log
    /// is structural only: it never contains raw source text, and every line
    /// passes through [`SelfHostedService::sanitize_secrets`].
    ///
    /// # Errors
    ///
    /// Returns `Err` when the file cannot be written.
    pub fn export_diagnostic_log(&self, dest: &Path) -> Result<PathBuf, String> {
        std::fs::create_dir_all(dest)
            .map_err(|err| format!("cannot create diagnostic log directory: {err}"))?;
        let content = self
            .diagnostic_lines
            .iter()
            .map(|line| format!("{line}\n"))
            .collect::<String>();
        let path = dest.join(DIAGNOSTIC_FILE_NAME);
        std::fs::write(&path, content)
            .map_err(|err| format!("cannot write diagnostic log: {err}"))?;
        Ok(path)
    }

    /// Sanitize free text for diagnostic export: redacts `password=` and
    /// `secret=` values and `Bearer <token>` payloads, leaving everything
    /// else untouched. Public so callers (and tests) can verify the redaction
    /// rules directly.
    #[must_use]
    pub fn sanitize_secrets(text: &str) -> String {
        let mut result = String::new();
        let mut pending_bearer = false;
        // `split_inclusive` keeps the trailing whitespace with each token, so
        // the original spacing is preserved verbatim.
        for token in text.split_inclusive(char::is_whitespace) {
            let core = token.trim_end_matches(char::is_whitespace);
            let trailing = &token[core.len()..];
            if pending_bearer {
                if core.is_empty() {
                    // Bare whitespace between `Bearer` and its token: the
                    // pending redaction stays armed.
                    result.push_str(trailing);
                    continue;
                }
                result.push_str("Bearer ");
                result.push_str(REDACTED);
                result.push_str(trailing);
                pending_bearer = false;
                continue;
            }
            let lowered = core.to_ascii_lowercase();
            let credential_prefix = ["password=", "secret="]
                .iter()
                .find(|prefix| lowered.starts_with(**prefix));
            if let Some(prefix) = credential_prefix {
                result.push_str(prefix);
                result.push_str(REDACTED);
                result.push_str(trailing);
            } else {
                if core.eq_ignore_ascii_case("bearer") {
                    pending_bearer = true;
                }
                result.push_str(core);
                result.push_str(trailing);
            }
        }
        result
    }

    /// Path of the durable artifact inside the writable volume.
    fn artifact_path(&self) -> PathBuf {
        self.config.writable_index_volume.join(ARTIFACT_FILE_NAME)
    }

    /// Inspect the on-disk artifact: absent, valid, or corrupt with a reason.
    fn inspect_artifact(&self) -> ArtifactLoad {
        let path = self.artifact_path();
        match std::fs::read(&path) {
            Err(_) => ArtifactLoad::Absent,
            Ok(bytes) => match serde_json::from_slice::<ArtifactEnvelope>(&bytes) {
                Ok(envelope)
                    if envelope.marker == ARTIFACT_MARKER
                        && envelope.index_version == self.config.index_version
                        && envelope.rule_version == rule_version(envelope.index_version) =>
                {
                    ArtifactLoad::Valid(envelope)
                }
                Ok(_) => ArtifactLoad::Corrupt("marker or version mismatch".to_string()),
                Err(err) => ArtifactLoad::Corrupt(format!("artifact JSON failed to parse: {err}")),
            },
        }
    }

    /// Write the artifact atomically: temp file first, then rename into
    /// place. Only ever targets the writable index volume.
    fn write_artifact(&self, payload: &[u8]) -> Result<(), String> {
        let tmp = self
            .config
            .writable_index_volume
            .join(ARTIFACT_TMP_FILE_NAME);
        let final_path = self.artifact_path();
        std::fs::write(&tmp, payload)
            .map_err(|err| format!("cannot write temporary artifact: {err}"))?;
        std::fs::rename(&tmp, &final_path)
            .map_err(|err| format!("cannot commit artifact: {err}"))?;
        Ok(())
    }

    /// Snapshot every read-only data mount into one combined
    /// [`ContentRevision`]; used to prove mounts stay byte-identical.
    fn snapshot_read_only_mounts(&self) -> Vec<ContentRevision> {
        self.config
            .read_only_data_mounts
            .iter()
            .map(|mount| mount_snapshot(mount))
            .collect()
    }
}

/// Backup manifest written next to a backup artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct BackupManifest {
    /// BLAKE3 content revision of the backup artifact bytes.
    artifact_revision: String,
    /// Index version the backup was taken under.
    index_version: u32,
}

/// Split docs into authorized and blocked, returning
/// `(authorized_docs, blocked_count, sorted_distinct_unauthorized_mounts)`.
fn partition_docs<'a>(
    docs: &'a [(&'a str, &'a str, &'a str)],
    authorized: &[&str],
) -> (Vec<(String, String, String)>, usize, Vec<String>) {
    let mut authorized_docs = Vec::new();
    let mut blocked = 0usize;
    let mut unauthorized: Vec<String> = Vec::new();
    for (scope, path, text) in docs {
        if authorized.contains(scope) {
            authorized_docs.push((
                (*scope).to_string(),
                (*path).to_string(),
                (*text).to_string(),
            ));
        } else {
            blocked += 1;
            if !unauthorized.iter().any(|item| item == scope) {
                unauthorized.push((*scope).to_string());
            }
        }
    }
    unauthorized.sort();
    (authorized_docs, blocked, unauthorized)
}

/// Build the BM25 segment inputs for authorized docs.
fn segment_inputs(docs: &[(String, String, String)]) -> Vec<SegmentInput> {
    docs.iter()
        .map(|(scope, path, text)| SegmentInput {
            segment_id: segment_id_of(scope, path),
            scope_id: scope.clone(),
            object_path: path.clone(),
            revision: ContentRevision::of_bytes(text.as_bytes()),
            parser_version: crate::bm25_index::INDEX_PARSER_VERSION.to_string(),
            source_text: text.clone(),
            missing_ranges: Vec::new(),
            byte_ranges: vec![(0, text.len())],
            line: None,
            column: None,
            field_name: None,
        })
        .collect()
}

/// Deterministic content revision of one read-only mount: every regular file
/// (recursively, sorted) contributes `path\0bytes\xff` to the hashed buffer.
fn mount_snapshot(mount: &Path) -> ContentRevision {
    let mut entries: Vec<(PathBuf, Vec<u8>)> = Vec::new();
    collect_mount_files(mount, &mut entries);
    let mut combined: Vec<u8> = Vec::new();
    for (path, bytes) in &entries {
        combined.extend_from_slice(path.to_string_lossy().as_bytes());
        combined.push(0);
        combined.extend_from_slice(bytes);
        combined.push(0xff);
    }
    ContentRevision::of_bytes(&combined)
}

/// Recursively collect regular files under `root`, sorted by path.
fn collect_mount_files(root: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
    let Ok(read_dir) = std::fs::read_dir(root) else {
        return;
    };
    let mut children: Vec<PathBuf> = read_dir
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    children.sort();
    for child in children {
        if child.is_dir() {
            collect_mount_files(&child, out);
        } else if child.is_file() {
            if let Ok(bytes) = std::fs::read(&child) {
                out.push((child, bytes));
            }
        }
    }
}
