//! Cross-platform legacy application residual and safe-cache read-only rule engine.
//!
//! This module implements a strictly read-only scanner for legacy application
//! residuals and application caches on Windows, macOS, and Linux. It reuses the
//! audited directory cleanup engine from [`crate::work_product_guard`] without
//! following symbolic links or reparse points, and it redacts all host paths
//! from every user-visible field.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use crate::cleanup_quarantine::{
    canonical_manifest_digest, observe_entries, plan_cleanup_preflight, BlockerCode,
    BudgetSnapshot, CleanupAuthorization, CleanupBudget, CleanupItemRequest, CleanupPreflightPlan,
    CleanupRequest, Observation, ObservedEntry, PurgePlan, PurgeReceipt, QuarantineSandboxExecutor,
    ReadOnlyOverrides, RestoreOutcome, RunReport, BUDGET_FILE_NAME, CLEANUP_QUARANTINE_SCHEMA,
    JOURNAL_DIR_NAME, JOURNAL_FILE_NAME,
};
use crate::work_product_guard::reverify_directory_before_cleanup;
use crate::work_product_guard::{
    audit_candidate_directory_cleanup, DirectoryCleanupAudit, KeepRuleSet,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Maximum directory depth used by the lightweight sensitive-file scan.
///
/// This mirrors the audited cleanup engine limit of `MAX_SCAN_DEPTH = 64`.
const MAX_SCAN_DEPTH: usize = 64;

/// Schema version emitted in [`AppResidualScanReport`].
pub const APP_RESIDUAL_SCAN_SCHEMA_VERSION: &str = "diffspan.app_residual.v1";

/// Maximum size in bytes for an XML macOS `Info.plist`.
const MAX_PLIST_BYTES: u64 = 512 * 1024;

/// Maximum size in bytes for a Linux `.desktop` entry.
const MAX_DESKTOP_BYTES: u64 = 256 * 1024;

/// Operating-system target simulated or detected by this rule engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetPlatform {
    /// Microsoft Windows directory conventions.
    Windows,
    /// Apple macOS directory conventions.
    MacOs,
    /// Linux and XDG Base Directory conventions.
    Linux,
}

impl TargetPlatform {
    fn as_str(self) -> &'static str {
        match self {
            TargetPlatform::Windows => "windows",
            TargetPlatform::MacOs => "macos",
            TargetPlatform::Linux => "linux",
        }
    }
}

/// Risk classification for a discovered application residual candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResidualRiskTier {
    /// A known-safe application cache or temporary cache directory.
    SafeAppCache,
    /// Application data whose owning application was not discovered as installed.
    OrphanAppResidual,
    /// Active or installed application data that must not be preselected.
    ActiveAppData,
    /// Protected system, personal, credential, or audit-locked data.
    SystemOrPersonalProtected,
}

/// Logical directory layout for a simulated tree or a read-only host probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformLayout {
    /// Operating-system convention represented by this layout.
    pub platform: TargetPlatform,
    /// Logical container boundary root. For simulated trees this is the tree root.
    pub container_root: PathBuf,
    /// User home directory.
    pub home_dir: PathBuf,
    /// Application data roots (`APPDATA`, `LOCALAPPDATA`, XDG data/config, etc.).
    pub app_data_roots: Vec<PathBuf>,
    /// Application cache roots.
    pub cache_roots: Vec<PathBuf>,
    /// Temporary roots. The root itself is never treated as a deletable item.
    pub temp_roots: Vec<PathBuf>,
    /// Installed-application discovery roots.
    pub installed_app_roots: Vec<PathBuf>,
    /// Explicit installed application names supplied by the caller.
    #[serde(default)]
    pub explicit_installed_apps: Vec<String>,
    /// Explicitly active/running application names supplied by the caller.
    #[serde(default)]
    pub active_running_apps: Vec<String>,
}

/// Normalized read-only inventory of installed and active applications.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledAppInventory {
    /// Operating-system convention used for discovery.
    pub platform: TargetPlatform,
    /// Deduplicated and sorted application names or basenames (never host paths).
    pub raw_app_names: Vec<String>,
    /// Normalized compact and reverse-domain tokens for installed applications.
    pub normalized_tokens: BTreeSet<String>,
    /// Normalized tokens for active/running applications.
    pub active_tokens: BTreeSet<String>,
}

impl InstalledAppInventory {
    /// Returns `true` if `name` matches any installed application token.
    pub fn matches_app(&self, name: &str) -> bool {
        normalize_app_tokens(name)
            .iter()
            .any(|token| self.normalized_tokens.contains(token))
    }

    /// Returns `true` if `name` matches any active/running application token.
    pub fn is_active_running(&self, name: &str) -> bool {
        normalize_app_tokens(name)
            .iter()
            .any(|token| self.active_tokens.contains(token))
    }
}

/// Configuration for a read-only residual scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidualScanConfig {
    /// Platform layout and directory roots to scan.
    pub layout: PlatformLayout,
    /// Work-product keep rules applied by the audited cleanup engine.
    #[serde(default)]
    pub keep_rules: KeepRuleSet,
    /// Whether known protected personal/system directories should be reported.
    #[serde(default = "default_true")]
    pub include_active_and_protected: bool,
    /// Optional explicit candidate directories for verification or fail-closed checks.
    #[serde(default)]
    pub extra_candidate_dirs: Vec<PathBuf>,
}

fn default_true() -> bool {
    true
}

/// One classified application residual or protected directory candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppResidualCandidate {
    /// Deterministic identifier derived from platform and container-relative path.
    pub candidate_id: String,
    /// Operating-system convention used for this candidate.
    pub platform: TargetPlatform,
    /// Strictly redacted logical display path.
    pub display_path: String,
    /// Path relative to `container_root`, or `<outside-workspace>`.
    pub container_rel_path: String,
    /// Best-effort application name hint.
    pub app_hint: String,
    /// Risk tier assigned to this candidate.
    pub risk_tier: ResidualRiskTier,
    /// Whether this candidate may be preselected for cleanup.
    pub preselected: bool,
    /// Whether the owning application is absent from the installed inventory.
    pub orphan_hint: bool,
    /// Audited directory cleanup result with redacted paths.
    pub audit: DirectoryCleanupAudit,
    /// Number of additional sensitive credential/database files discovered.
    pub sensitive_data_count: usize,
    /// Number of regular files that are neither sensitive nor registered safe cache files.
    #[serde(default)]
    pub unrecognized_file_count: usize,
    /// Human-readable classification and protection reasons (host-path free).
    pub reasons: Vec<String>,
}

/// Deterministically sorted report produced by a read-only residual scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppResidualScanReport {
    /// Report schema version.
    pub schema_version: String,
    /// Operating-system convention used for this scan.
    pub platform: TargetPlatform,
    /// Deterministic fingerprint of the scanned platform layout.
    #[serde(default)]
    pub layout_fingerprint: String,
    /// Number of discovered installed application names.
    pub installed_app_count: usize,
    /// Deterministically sorted residual candidates.
    pub candidates: Vec<AppResidualCandidate>,
    /// Total logical bytes across all `SafeAppCache` candidates.
    pub safe_cache_bytes: u64,
    /// Total logical bytes across all `OrphanAppResidual` candidates.
    pub orphan_residual_bytes: u64,
    /// Count of `ActiveAppData` and `SystemOrPersonalProtected` candidates.
    pub protected_or_active_count: usize,
    /// Always `true`: all host paths are redacted.
    pub host_paths_redacted: bool,
}

/// Returns `true` when a directory name is a known generic or questionable name.
fn is_generic_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    let compact: String = lower
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    const GENERIC: &[&str] = &[
        "install",
        "installer",
        "settings",
        "setting",
        "config",
        "configuration",
        "users",
        "user",
        "data",
        "common",
        "commonfiles",
        "shared",
        "default",
        "temp",
        "tmp",
        "logs",
        "log",
        "cache",
        "caches",
        "local",
        "roaming",
        "programs",
        "program",
        "packages",
        "package",
        "crashdumps",
        "crashpad",
        "current",
        "public",
        "profile",
        "profiles",
        "appdata",
        "localappdata",
        "programdata",
    ];
    GENERIC.contains(&lower.as_str()) || GENERIC.contains(&compact.as_str())
}

/// Normalizes an application name into deterministic matching tokens.
///
/// The returned tokens include a compact punctuation-free name, a full reverse
/// domain identifier when present, and its final segment. Very short and
/// generic directory names are ignored.
pub fn normalize_app_tokens(raw: &str) -> Vec<String> {
    let base = raw
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim();
    if base.is_empty() {
        return Vec::new();
    }
    let mut lower = base.to_ascii_lowercase();
    for _ in 0..3 {
        let mut changed = false;
        for suffix in [".savedstate", ".desktop", ".exe", ".app"] {
            if lower.ends_with(suffix) && lower.len() > suffix.len() {
                lower.truncate(lower.len() - suffix.len());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    lower = lower
        .trim_matches(|c| c == '.' || c == ' ' || c == '-' || c == '_')
        .to_string();
    if lower.is_empty() {
        return Vec::new();
    }

    let mut out = BTreeSet::new();
    let compact: String = lower
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    if compact.len() >= 2 && !is_generic_name(&compact) {
        out.insert(compact);
    }
    if lower.contains('.') && !is_generic_name(&lower) {
        if lower.len() >= 2 {
            out.insert(lower.clone());
        }
        if let Some(tail) = lower.rsplit('.').next() {
            let tail = tail.trim();
            if tail.len() >= 2 && !is_generic_name(tail) {
                out.insert(tail.to_string());
            }
        }
    } else if lower.len() >= 2 && !is_generic_name(&lower) && !out.contains(&lower) {
        // Keep the lower-case basename for short names such as "kv" where the
        // compact token is identical and already present.
        out.insert(lower.clone());
    }
    out.into_iter().collect()
}

fn clean_app_raw_name(raw: &str) -> Option<String> {
    let base = raw
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim();
    if base.is_empty() {
        return None;
    }
    let mut value = base.to_string();
    let lower = value.to_ascii_lowercase();
    for suffix in [".savedstate", ".desktop", ".exe", ".app"] {
        if lower.ends_with(suffix) && lower.len() > suffix.len() {
            value.truncate(value.len() - suffix.len());
            break;
        }
    }
    let value = value.trim().to_string();
    if value.is_empty() || normalize_app_tokens(&value).is_empty() {
        return None;
    }
    Some(value)
}

struct InventoryBuilder {
    raw: BTreeSet<String>,
    tokens: BTreeSet<String>,
    active: BTreeSet<String>,
}

impl InventoryBuilder {
    fn new() -> Self {
        Self {
            raw: BTreeSet::new(),
            tokens: BTreeSet::new(),
            active: BTreeSet::new(),
        }
    }

    fn add_name(&mut self, raw: &str) {
        if let Some(cleaned) = clean_app_raw_name(raw) {
            let tokens = normalize_app_tokens(&cleaned);
            if tokens.is_empty() {
                return;
            }
            self.raw.insert(cleaned);
            self.tokens.extend(tokens);
        }
    }

    fn add_active(&mut self, raw: &str) {
        if let Some(cleaned) = clean_app_raw_name(raw) {
            let tokens = normalize_app_tokens(&cleaned);
            if tokens.is_empty() {
                return;
            }
            self.raw.insert(cleaned);
            self.active.extend(tokens.clone());
            self.tokens.extend(tokens);
        }
    }

    fn finish(self, platform: TargetPlatform) -> InstalledAppInventory {
        InstalledAppInventory {
            platform,
            raw_app_names: self.raw.into_iter().collect(),
            normalized_tokens: self.tokens,
            active_tokens: self.active,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FsKind {
    Dir,
    File,
    Link,
    Other,
}

#[cfg(windows)]
fn is_link_or_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_type().is_symlink() || (meta.file_attributes() & 0x0400) != 0
}

#[cfg(not(windows))]
fn is_link_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

fn fs_kind(path: &Path) -> Option<FsKind> {
    let meta = fs::symlink_metadata(path).ok()?;
    if is_link_or_reparse(&meta) {
        Some(FsKind::Link)
    } else if meta.is_dir() {
        Some(FsKind::Dir)
    } else if meta.is_file() {
        Some(FsKind::File)
    } else {
        Some(FsKind::Other)
    }
}

fn sorted_entries(dir: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            out.push((
                entry.file_name().to_string_lossy().to_string(),
                entry.path(),
            ));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn push_if_exists(out: &mut Vec<PathBuf>, path: PathBuf) {
    if path.as_os_str().is_empty() {
        return;
    }
    if !out.iter().any(|p| p == &path) {
        out.push(path);
    }
}

fn push_dir_if_exists(out: &mut Vec<PathBuf>, path: PathBuf) {
    if path.as_os_str().is_empty() {
        return;
    }
    if fs::symlink_metadata(&path)
        .map(|m| !is_link_or_reparse(&m) && m.is_dir())
        .unwrap_or(false)
    {
        push_if_exists(out, path);
    }
}

fn env_path(name: &str) -> Option<PathBuf> {
    let value = std::env::var_os(name)?;
    if value.is_empty() {
        None
    } else {
        Some(PathBuf::from(value))
    }
}

fn env_abs_path(name: &str) -> Option<PathBuf> {
    let path = env_path(name)?;
    if path.is_absolute() {
        Some(path)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Installed application discovery
// ---------------------------------------------------------------------------

/// Discovers installed applications in a strictly read-only manner.
pub fn discover_installed_apps_readonly(layout: &PlatformLayout) -> InstalledAppInventory {
    let mut builder = InventoryBuilder::new();
    match layout.platform {
        TargetPlatform::Windows => discover_windows(layout, &mut builder),
        TargetPlatform::MacOs => discover_macos(layout, &mut builder),
        TargetPlatform::Linux => discover_linux(layout, &mut builder),
    }
    for name in &layout.explicit_installed_apps {
        builder.add_name(name);
    }
    for name in &layout.active_running_apps {
        builder.add_active(name);
    }
    builder.finish(layout.platform)
}

fn windows_blacklisted(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    const BLACKLIST: &[&str] = &[
        "windows",
        "system32",
        "syswow64",
        "winsxs",
        "program files",
        "program files (x86)",
        "windowsapps",
        "installer",
        "common files",
        "microsoft",
        "windows defender",
        "directx",
        "reference assemblies",
        "uninstall information",
        "installshield installation information",
        "$recycle.bin",
        "system volume information",
        "recovery",
        "boot",
        "perflogs",
        "msocache",
        "config.msi",
        "documents and settings",
        "internet explorer",
        "windows nt",
        "windows mail",
    ];
    BLACKLIST.contains(&lower.as_str()) || is_generic_name(&lower) || is_hard_protected_name(&lower)
}

fn is_windows_non_app_subdir(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "bin"
            | "resources"
            | "locales"
            | "policies"
            | "tools"
            | "lib"
            | "libs"
            | "plugins"
            | "extensions"
            | "assets"
            | "icons"
            | "docs"
            | "doc"
            | "help"
            | "include"
            | "share"
            | "sdk"
            | "redist"
            | "runtime"
            | "runtimes"
            | "dictionaries"
            | "swiftshader"
            | "metadata"
            | "support"
    )
}

fn is_windows_generic_exe_stem(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    let mut stem = lower.as_str();
    for suffix in [".exe", ".lnk"] {
        if stem.ends_with(suffix) {
            stem = &stem[..stem.len() - suffix.len()];
            break;
        }
    }
    const GENERIC: &[&str] = &[
        "uninstall",
        "uninst",
        "setup",
        "install",
        "installer",
        "update",
        "updater",
        "elevate",
        "launcher",
        "helper",
        "crashpad_handler",
        "crashreporter",
        "maintenanceservice",
        "pingsender",
        "minidump-analyzer",
        "default-browser-agent",
        "private_browsing",
    ];
    GENERIC.contains(&stem) || stem.starts_with("unins")
}

fn add_windows_multiword_segments(name: &str, builder: &mut InventoryBuilder) {
    const STOPWORDS: &[&str] = &[
        "microsoft",
        "windows",
        "adobe",
        "google",
        "apple",
        "inc",
        "corp",
        "corporation",
        "ltd",
        "llc",
        "software",
        "systems",
        "technologies",
        "studio",
        "edition",
        "pro",
        "plus",
        "free",
        "x64",
        "x86",
        "arm64",
        "win64",
        "win32",
        "64-bit",
        "32-bit",
        "desktop",
        "client",
        "app",
        "apps",
        "viewer",
        "player",
        "editor",
        "tools",
        "tool",
        "utility",
        "utilities",
        "program",
        "programs",
        "files",
        "common",
        "shared",
        "runtime",
        "redistributable",
        "update",
        "updater",
        "installer",
        "setup",
        "visual",
        "office",
        "server",
        "service",
        "services",
        "driver",
        "drivers",
        "framework",
        "sdk",
        "kit",
        "pack",
        "suite",
        "for",
        "the",
        "and",
    ];

    let mut segments: Vec<String> = Vec::new();
    for word in name.split_whitespace() {
        let lower_word = word.trim().to_ascii_lowercase();
        if lower_word.is_empty() {
            continue;
        }
        if STOPWORDS.contains(&lower_word.as_str()) {
            continue;
        }
        if lower_word.contains('-') {
            for piece in lower_word.split('-') {
                if !piece.is_empty() {
                    segments.push(piece.to_string());
                }
            }
        } else {
            segments.push(lower_word);
        }
    }
    if segments.len() < 2 {
        return;
    }
    for segment in segments {
        if segment.chars().count() < 3
            || !segment.chars().all(|c| c.is_ascii_alphanumeric())
            || STOPWORDS.contains(&segment.as_str())
            || windows_blacklisted(&segment)
            || is_generic_name(&segment)
        {
            continue;
        }
        builder.add_name(&segment);
    }
}

fn discover_windows(layout: &PlatformLayout, builder: &mut InventoryBuilder) {
    for root in &layout.installed_app_roots {
        for (name, path) in sorted_entries(root) {
            match fs_kind(&path) {
                Some(FsKind::File) => {
                    let lower = name.to_ascii_lowercase();
                    if (lower.ends_with(".exe") || lower.ends_with(".lnk"))
                        && !is_windows_generic_exe_stem(&name)
                    {
                        builder.add_name(&name);
                    }
                }
                Some(FsKind::Dir) => {
                    if windows_blacklisted(&name) {
                        continue;
                    }
                    builder.add_name(&name);
                    add_windows_multiword_segments(&name, builder);
                    for (child_name, child_path) in sorted_entries(&path) {
                        match fs_kind(&child_path) {
                            Some(FsKind::File) => {
                                let lower = child_name.to_ascii_lowercase();
                                if (lower.ends_with(".exe") || lower.ends_with(".lnk"))
                                    && !is_windows_generic_exe_stem(&child_name)
                                {
                                    builder.add_name(&child_name);
                                }
                            }
                            Some(FsKind::Dir) => {
                                if windows_blacklisted(&child_name)
                                    || is_windows_non_app_subdir(&child_name)
                                {
                                    continue;
                                }
                                builder.add_name(&child_name);
                                add_windows_multiword_segments(&child_name, builder);
                                for (grand_name, grand_path) in sorted_entries(&child_path) {
                                    if fs_kind(&grand_path) != Some(FsKind::File) {
                                        continue;
                                    }
                                    let lower = grand_name.to_ascii_lowercase();
                                    if (lower.ends_with(".exe") || lower.ends_with(".lnk"))
                                        && !is_windows_generic_exe_stem(&grand_name)
                                    {
                                        builder.add_name(&grand_name);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

fn parse_info_plist_values(xml: &str) -> Vec<String> {
    use quick_xml::events::Event;
    use quick_xml::Reader as XmlReader;

    let mut reader = XmlReader::from_str(xml);
    let mut values = Vec::new();
    let mut in_key = false;
    let mut in_string = false;
    let mut buf = String::new();
    let mut last_key = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Eof) => break,
            Ok(Event::Start(start)) => {
                let name = start.name();
                let tag = name.as_ref();
                if tag.eq_ignore_ascii_case("key") {
                    in_key = true;
                    buf.clear();
                } else if tag.eq_ignore_ascii_case("string") {
                    in_string = true;
                    buf.clear();
                }
            }
            Ok(Event::Text(chunk)) => {
                let text = chunk.xml10_content();
                if in_key || in_string {
                    buf.push_str(&text);
                }
            }
            Ok(Event::CData(cdata)) => {
                if in_key || in_string {
                    buf.push_str(cdata.as_ref());
                }
            }
            Ok(Event::GeneralRef(entity)) => {
                let name = entity.as_ref();
                let escaped = match name {
                    "amp" => '&',
                    "lt" => '<',
                    "gt" => '>',
                    "apos" => '\'',
                    "quot" => '"',
                    _ => {
                        if in_key || in_string {
                            buf.push_str(name);
                        }
                        continue;
                    }
                };
                if in_key || in_string {
                    buf.push(escaped);
                }
            }
            Ok(Event::End(end)) => {
                let name = end.name();
                let tag = name.as_ref();
                if tag.eq_ignore_ascii_case("key") && in_key {
                    in_key = false;
                    last_key = buf.trim().to_string();
                    buf.clear();
                } else if tag.eq_ignore_ascii_case("string") && in_string {
                    in_string = false;
                    let value = buf.trim().to_string();
                    if matches!(
                        last_key.as_str(),
                        "CFBundleIdentifier" | "CFBundleName" | "CFBundleDisplayName"
                    ) && !value.is_empty()
                    {
                        values.push(value);
                    }
                    buf.clear();
                }
            }
            Err(_) => break,
            _ => {}
        }
    }
    values
}
fn discover_macos(layout: &PlatformLayout, builder: &mut InventoryBuilder) {
    for root in &layout.installed_app_roots {
        let root_name = root
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        for (name, path) in sorted_entries(root) {
            if let Some(FsKind::Dir) = fs_kind(&path) {
                let lower = name.to_ascii_lowercase();
                if lower.ends_with(".app") {
                    add_macos_app(&path, &name, builder);
                } else if root_name == "utilities" {
                    continue;
                } else if lower == "utilities" {
                    for (sub_name, sub_path) in sorted_entries(&path) {
                        if sub_name.to_ascii_lowercase().ends_with(".app")
                            && fs_kind(&sub_path) == Some(FsKind::Dir)
                        {
                            add_macos_app(&sub_path, &sub_name, builder);
                        }
                    }
                }
            }
        }
    }
}

fn add_macos_app(app_path: &Path, dir_name: &str, builder: &mut InventoryBuilder) {
    builder.add_name(dir_name);
    let plist_path = app_path.join("Contents").join("Info.plist");
    if let Some(FsKind::File) = fs_kind(&plist_path) {
        let meta = match fs::symlink_metadata(&plist_path) {
            Ok(m) => m,
            Err(_) => return,
        };
        if meta.len() > MAX_PLIST_BYTES {
            return;
        }
        let bytes = match fs::read(&plist_path) {
            Ok(b) => b,
            Err(_) => return,
        };
        if bytes.starts_with(b"bplist00") {
            return;
        }
        let first_non_ws = bytes
            .iter()
            .copied()
            .find(|b| !b.is_ascii_whitespace())
            .unwrap_or(0);
        if first_non_ws != b'<' {
            return;
        }
        let xml = match std::str::from_utf8(&bytes) {
            Ok(s) => s,
            Err(_) => return,
        };
        for value in parse_info_plist_values(xml) {
            builder.add_name(&value);
        }
    }
}

fn exec_basename(exec: &str) -> Option<String> {
    let mut parts = exec.split_whitespace().peekable();
    let mut first = parts
        .next()?
        .trim_matches(|c| c == '"' || c == '\'')
        .to_string();
    if first == "env" || first.ends_with("/env") {
        for next in parts {
            if next.contains('=') {
                continue;
            }
            first = next.trim_matches(|c| c == '"' || c == '\'').to_string();
            break;
        }
    }
    let base = first.rsplit(['/', '\\']).next().unwrap_or("").trim();
    if base.is_empty() {
        None
    } else {
        Some(base.to_string())
    }
}

fn parse_desktop_entry(text: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut in_desktop_entry = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_desktop_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_desktop_entry {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            let key = key.trim();
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            match key {
                "Name" | "StartupWMClass" | "Icon" | "X-Flatpak" => values.push(value.to_string()),
                "Exec" => {
                    if let Some(base) = exec_basename(value) {
                        values.push(base);
                    }
                }
                _ => {}
            }
        }
    }
    values
}

fn discover_linux(layout: &PlatformLayout, builder: &mut InventoryBuilder) {
    for root in &layout.installed_app_roots {
        let root_lower = root
            .to_string_lossy()
            .to_ascii_lowercase()
            .replace('\\', "/");
        let root_name = root
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let is_application_dir = root_name == "applications";
        let is_app_container = root_name == "opt"
            || root_name == "snap"
            || root_name == "app"
            || root_lower.ends_with("/flatpak/app")
            || root_lower.ends_with("/flatpak/apps");

        for (name, path) in sorted_entries(root) {
            match fs_kind(&path) {
                Some(FsKind::File) => {
                    if name.to_ascii_lowercase().ends_with(".desktop") {
                        let meta = match fs::symlink_metadata(&path) {
                            Ok(m) => m,
                            Err(_) => continue,
                        };
                        if meta.len() > MAX_DESKTOP_BYTES {
                            continue;
                        }
                        let bytes = match fs::read(&path) {
                            Ok(b) => b,
                            Err(_) => continue,
                        };
                        let text = match std::str::from_utf8(&bytes) {
                            Ok(s) => s,
                            Err(_) => continue,
                        };
                        let values = parse_desktop_entry(text);
                        if values.is_empty() {
                            builder.add_name(&name);
                        } else {
                            for value in values {
                                builder.add_name(&value);
                            }
                        }
                    }
                }
                Some(FsKind::Dir) => {
                    if !is_application_dir && (is_app_container || !name.starts_with('.')) {
                        builder.add_name(&name);
                    }
                }
                _ => {}
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Host probe and path redaction
// ---------------------------------------------------------------------------

fn home_from_env() -> PathBuf {
    if let Some(home) = env_abs_path("HOME") {
        return home;
    }
    if let Some(profile) = env_abs_path("USERPROFILE") {
        return profile;
    }
    let drive = env_path("HOMEDRIVE").unwrap_or_default();
    let rest = env_path("HOMEPATH").unwrap_or_default();
    if !drive.as_os_str().is_empty() || !rest.as_os_str().is_empty() {
        let mut joined = drive;
        joined.push(rest);
        if joined.is_absolute() {
            return joined;
        }
    }
    std::env::temp_dir()
}

/// Probes the current host's standard directories in a strictly read-only way.
///
/// The function only calls `std::env::var_os` and standard path construction.
/// It never writes to disk and never mutates process environment variables.
pub fn probe_host_platform_layout_readonly() -> PlatformLayout {
    let home = home_from_env();
    if cfg!(target_os = "windows") {
        let appdata =
            env_abs_path("APPDATA").unwrap_or_else(|| home.join("AppData").join("Roaming"));
        let localappdata =
            env_abs_path("LOCALAPPDATA").unwrap_or_else(|| home.join("AppData").join("Local"));
        let locallow = home.join("AppData").join("LocalLow");
        let programdata = env_abs_path("ProgramData")
            .or_else(|| env_abs_path("PROGRAMDATA"))
            .unwrap_or_else(|| PathBuf::from("C:\\ProgramData"));

        let mut app_data_roots = Vec::new();
        for p in [
            appdata.clone(),
            localappdata.clone(),
            locallow,
            programdata.clone(),
        ] {
            push_dir_if_exists(&mut app_data_roots, p);
        }

        let mut cache_roots = Vec::new();
        push_dir_if_exists(&mut cache_roots, localappdata.join("Temp"));

        let mut temp_roots = Vec::new();
        if let Some(temp) = env_abs_path("TEMP") {
            push_dir_if_exists(&mut temp_roots, temp);
        }
        if let Some(tmp) = env_abs_path("TMP") {
            push_dir_if_exists(&mut temp_roots, tmp);
        }
        push_dir_if_exists(&mut temp_roots, localappdata.join("Temp"));

        let mut installed_app_roots = Vec::new();
        for var in ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"] {
            if let Some(p) = env_abs_path(var) {
                push_dir_if_exists(&mut installed_app_roots, p);
            }
        }
        push_dir_if_exists(&mut installed_app_roots, localappdata.join("Programs"));
        push_dir_if_exists(&mut installed_app_roots, appdata.join("Programs"));
        push_dir_if_exists(&mut installed_app_roots, home.join("scoop").join("apps"));

        PlatformLayout {
            platform: TargetPlatform::Windows,
            container_root: home.clone(),
            home_dir: home,
            app_data_roots,
            cache_roots,
            temp_roots,
            installed_app_roots,
            explicit_installed_apps: Vec::new(),
            active_running_apps: Vec::new(),
        }
    } else if cfg!(target_os = "macos") {
        let mut app_data_roots = Vec::new();
        push_dir_if_exists(
            &mut app_data_roots,
            home.join("Library").join("Application Support"),
        );
        let mut cache_roots = Vec::new();
        push_dir_if_exists(&mut cache_roots, home.join("Library").join("Caches"));
        push_dir_if_exists(&mut cache_roots, home.join("Library").join("Logs"));
        push_dir_if_exists(
            &mut cache_roots,
            home.join("Library").join("Saved Application State"),
        );
        let mut temp_roots = Vec::new();
        if let Some(tmpdir) = env_abs_path("TMPDIR") {
            push_dir_if_exists(&mut temp_roots, tmpdir);
        }
        push_dir_if_exists(&mut temp_roots, PathBuf::from("/tmp"));
        let mut installed_app_roots = Vec::new();
        push_dir_if_exists(&mut installed_app_roots, PathBuf::from("/Applications"));
        push_dir_if_exists(&mut installed_app_roots, home.join("Applications"));
        PlatformLayout {
            platform: TargetPlatform::MacOs,
            container_root: home.clone(),
            home_dir: home,
            app_data_roots,
            cache_roots,
            temp_roots,
            installed_app_roots,
            explicit_installed_apps: Vec::new(),
            active_running_apps: Vec::new(),
        }
    } else {
        let xdg_data =
            env_abs_path("XDG_DATA_HOME").unwrap_or_else(|| home.join(".local").join("share"));
        let xdg_config = env_abs_path("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config"));
        let xdg_cache = env_abs_path("XDG_CACHE_HOME").unwrap_or_else(|| home.join(".cache"));
        let mut app_data_roots = Vec::new();
        push_dir_if_exists(&mut app_data_roots, xdg_data);
        push_dir_if_exists(&mut app_data_roots, xdg_config);
        let mut cache_roots = Vec::new();
        push_dir_if_exists(&mut cache_roots, xdg_cache);
        let mut temp_roots = Vec::new();
        push_dir_if_exists(&mut temp_roots, PathBuf::from("/tmp"));
        push_dir_if_exists(&mut temp_roots, PathBuf::from("/var/tmp"));
        let mut installed_app_roots = Vec::new();
        push_dir_if_exists(
            &mut installed_app_roots,
            PathBuf::from("/usr/share/applications"),
        );
        push_dir_if_exists(
            &mut installed_app_roots,
            home.join(".local").join("share").join("applications"),
        );
        push_dir_if_exists(&mut installed_app_roots, PathBuf::from("/opt"));
        push_dir_if_exists(
            &mut installed_app_roots,
            home.join(".local")
                .join("share")
                .join("flatpak")
                .join("app"),
        );
        push_dir_if_exists(
            &mut installed_app_roots,
            PathBuf::from("/var/lib/flatpak/app"),
        );
        push_dir_if_exists(&mut installed_app_roots, PathBuf::from("/snap"));
        PlatformLayout {
            platform: TargetPlatform::Linux,
            container_root: home.clone(),
            home_dir: home,
            app_data_roots,
            cache_roots,
            temp_roots,
            installed_app_roots,
            explicit_installed_apps: Vec::new(),
            active_running_apps: Vec::new(),
        }
    }
}

fn normalize_path_string(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let raw = raw.strip_prefix("//?/").unwrap_or(&raw);
    let raw = raw.strip_prefix("//./").unwrap_or(raw);
    let mut out = String::with_capacity(raw.len());
    let mut prev_slash = false;
    for ch in raw.chars() {
        if ch == '/' {
            if !prev_slash || out.is_empty() {
                out.push('/');
            }
            prev_slash = true;
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    while out.len() > 1 && out.ends_with('/') {
        if out.len() == 3 && out.as_bytes()[1] == b':' {
            break;
        }
        out.pop();
    }
    out
}

fn root_placeholder(layout: &PlatformLayout, root: &Path, category: &str) -> Option<&'static str> {
    let norm = normalize_path_string(root).to_ascii_lowercase();
    let last = norm.rsplit('/').next().unwrap_or("");
    let home_norm = normalize_path_string(&layout.home_dir).to_ascii_lowercase();
    let under_home =
        norm.starts_with(&format!("{}/", home_norm.trim_end_matches('/'))) || norm == home_norm;
    match category {
        "home" => return Some("<HOME>"),
        "sandbox" => return Some("<SANDBOX>"),
        _ => {}
    }
    match layout.platform {
        TargetPlatform::Windows => match category {
            "installed" => {
                let comps: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
                if comps.contains(&"program files (x86)") {
                    Some("<PROGRAM_FILES_X86>")
                } else if comps.contains(&"program files") {
                    Some("<PROGRAM_FILES>")
                } else if norm.contains("/scoop/apps")
                    || comps.windows(2).any(|w| w[0] == "scoop" && w[1] == "apps")
                {
                    Some("<SCOOP_APPS>")
                } else if norm.contains("/local/programs")
                    || norm.contains("/localappdata/programs")
                {
                    Some("<LOCAL_PROGRAMS>")
                } else if norm.contains("/roaming/programs") {
                    Some("<APPDATA_PROGRAMS>")
                } else {
                    Some("<INSTALLED_APPS>")
                }
            }
            "app_data" => {
                let comps: Vec<&str> = norm.split('/').collect();
                if comps.last() == Some(&"locallow") {
                    Some("<LOCALLOW>")
                } else if comps.last() == Some(&"roaming") {
                    Some("<APPDATA>")
                } else if comps.last() == Some(&"local") {
                    Some("<LOCALAPPDATA>")
                } else if norm.contains("programdata") {
                    Some("<PROGRAMDATA>")
                } else {
                    Some("<APPDATA>")
                }
            }
            "cache" => {
                if last == "temp" {
                    Some("<TEMP>")
                } else {
                    Some("<LOCALAPPDATA>")
                }
            }
            "temp" => Some("<TEMP>"),
            _ => None,
        },
        TargetPlatform::MacOs => match category {
            "installed" => {
                if under_home && last == "applications" {
                    Some("<USER_APPLICATIONS>")
                } else if last == "applications" {
                    Some("<APPLICATIONS>")
                } else {
                    Some("<INSTALLED_APPS>")
                }
            }
            "app_data" | "cache" => {
                if under_home {
                    None
                } else {
                    Some("<SANDBOX>")
                }
            }
            "temp" => Some("<TEMP>"),
            _ => None,
        },
        TargetPlatform::Linux => match category {
            "installed" => {
                if norm == "/usr/share/applications" || norm.ends_with("/usr/share/applications") {
                    Some("<SYSTEM_APPLICATIONS>")
                } else if under_home && last == "applications" {
                    Some("<USER_APPLICATIONS>")
                } else if norm.contains("flatpak/app") {
                    Some("<FLATPAK_APPS>")
                } else if norm == "/snap" || norm.starts_with("/snap/") || last == "snap" {
                    Some("<SNAP_APPS>")
                } else if norm == "/opt" || norm.starts_with("/opt/") || last == "opt" {
                    Some("<OPT>")
                } else {
                    Some("<INSTALLED_APPS>")
                }
            }
            "app_data" => {
                if norm.contains("/.config") || last == "config" || last == "xdg_config_home" {
                    Some("<XDG_CONFIG_HOME>")
                } else {
                    Some("<XDG_DATA_HOME>")
                }
            }
            "cache" => Some("<XDG_CACHE_HOME>"),
            "temp" => Some("<TEMP>"),
            _ => None,
        },
    }
}

fn root_mappings(layout: &PlatformLayout) -> Vec<(String, &'static str)> {
    let mut mappings: Vec<(String, &'static str)> = Vec::new();
    let mut add = |root: &Path, category: &str| {
        if let Some(ph) = root_placeholder(layout, root, category) {
            let norm = normalize_path_string(root);
            if !norm.is_empty() && !mappings.iter().any(|(p, _)| p == &norm) {
                mappings.push((norm, ph));
            }
        }
    };
    for root in &layout.app_data_roots {
        add(root, "app_data");
    }
    for root in &layout.cache_roots {
        add(root, "cache");
    }
    for root in &layout.temp_roots {
        add(root, "temp");
    }
    for root in &layout.installed_app_roots {
        add(root, "installed");
    }
    add(&layout.home_dir, "home");
    add(&layout.container_root, "sandbox");
    mappings.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
    mappings
}

fn strip_prefix_boundary(norm: &str, prefix: &str, case_insensitive: bool) -> Option<String> {
    if prefix.is_empty() {
        return None;
    }
    if case_insensitive {
        let n_lower = norm.to_ascii_lowercase();
        let p_lower = prefix.to_ascii_lowercase();
        if n_lower == p_lower {
            return Some(String::new());
        }
        let p_slash = format!("{}/", p_lower.trim_end_matches('/'));
        if n_lower.starts_with(&p_slash) {
            let start = p_slash.len();
            return norm.get(start..).map(|s| s.to_string());
        }
    } else {
        if norm == prefix {
            return Some(String::new());
        }
        let p_slash = format!("{}/", prefix.trim_end_matches('/'));
        if norm.starts_with(&p_slash) {
            return Some(norm[p_slash.len()..].to_string());
        }
    }
    None
}

fn replace_ascii_case_insensitive(text: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return text.to_string();
    }
    if !needle.is_ascii() {
        return text.replace(needle, replacement);
    }
    let hay = text.to_ascii_lowercase();
    let needle_lower = needle.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    while cursor < text.len() {
        if let Some(rel) = hay[cursor..].find(&needle_lower) {
            let start = cursor + rel;
            out.push_str(&text[cursor..start]);
            out.push_str(replacement);
            cursor = start + needle_lower.len();
        } else {
            out.push_str(&text[cursor..]);
            break;
        }
    }
    out
}

fn host_usernames() -> Vec<String> {
    let mut names = Vec::new();
    for key in ["USERNAME", "USER"] {
        if let Some(value) = std::env::var_os(key) {
            let s = value.to_string_lossy().trim().to_string();
            if s.chars().count() >= 3 && !names.iter().any(|n| n == &s) {
                names.push(s);
            }
        }
    }
    names
}

fn redact_usernames(text: &str, case_insensitive: bool) -> String {
    let mut result = text.to_string();
    for name in host_usernames() {
        if case_insensitive {
            result = replace_ascii_case_insensitive(&result, &name, "<user>");
        } else {
            result = result.replace(&name, "<user>");
        }
    }
    result
}

/// Redacts a host path into a logical placeholder path.
///
/// Longest declared-root prefixes are replaced with logical placeholders and
/// any residual host username is replaced with `<user>`.
pub fn redact_host_path(path: &Path, layout: &PlatformLayout) -> String {
    let norm = normalize_path_string(path);
    let case_insensitive = layout.platform == TargetPlatform::Windows;
    let mappings = root_mappings(layout);
    let mut result = norm.clone();
    for (prefix, placeholder) in mappings {
        if let Some(rest) = strip_prefix_boundary(&norm, &prefix, case_insensitive) {
            if rest.is_empty() {
                result = placeholder.to_string();
            } else {
                result = format!("{}/{}", placeholder, rest.trim_start_matches('/'));
            }
            break;
        }
    }
    redact_usernames(&result, case_insensitive)
}

fn redact_text(text: &str, layout: &PlatformLayout) -> String {
    let case_insensitive = layout.platform == TargetPlatform::Windows;
    let mut result = text.replace('\\', "/");
    if let Some(stripped) = result.strip_prefix("//?/") {
        result = stripped.to_string();
    }
    for (prefix, placeholder) in root_mappings(layout) {
        if case_insensitive {
            result = replace_ascii_case_insensitive(&result, &prefix, placeholder);
        } else {
            result = result.replace(&prefix, placeholder);
        }
    }
    redact_usernames(&result, case_insensitive)
}

// ---------------------------------------------------------------------------
// Protection rules
// ---------------------------------------------------------------------------

fn is_hard_protected_name(lower: &str) -> bool {
    const WINDOWS: &[&str] = &[
        "windows",
        "system32",
        "syswow64",
        "winsxs",
        "program files",
        "program files (x86)",
        "windowsapps",
        "installer",
        "common files",
        "microsoft",
        "windows defender",
        "directx",
        "reference assemblies",
        "uninstall information",
        "installshield installation information",
    ];
    const MACOS: &[&str] = &[
        "system",
        "keychains",
        "mail",
        "messages",
        "safari",
        "mobilesync",
        "addressbook",
        "accounts",
        "calendars",
        "contacts",
        "apple",
        "cloudkit",
        "group containers",
    ];
    const LINUX: &[&str] = &[
        "etc",
        "usr",
        "boot",
        "bin",
        "sbin",
        "lib",
        "lib64",
        "proc",
        "sys",
        "dev",
        "keyrings",
        "systemd",
        "dconf",
        "pulse",
        "pipewire",
        "applications",
        "icons",
        "mime",
        "trash",
    ];
    const SHARED: &[&str] = &[
        "desktop",
        "documents",
        "downloads",
        "pictures",
        "music",
        "videos",
        "my games",
        ".ssh",
        ".gnupg",
        ".pki",
        ".aws",
        ".azure",
        ".kube",
        ".docker",
        "credentials",
        "crypto",
        "protect",
        "1password",
        "bitwarden",
        "keepass",
        "keepassxc",
        ".diffspan",
    ];
    WINDOWS.contains(&lower)
        || MACOS.contains(&lower)
        || LINUX.contains(&lower)
        || SHARED.contains(&lower)
        || lower.starts_with("com.apple.")
        || lower.starts_with("cloudkit.")
        || lower.starts_with("apple.")
}

fn is_hard_protected_path(platform: TargetPlatform, path: &Path) -> bool {
    let comps: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os.to_string_lossy().to_ascii_lowercase()),
            _ => None,
        })
        .collect();
    for (idx, comp) in comps.iter().enumerate() {
        if comp.starts_with("com.apple.")
            || comp.starts_with("cloudkit.")
            || comp.starts_with("apple.")
        {
            return true;
        }
        let protected_by_platform = match platform {
            TargetPlatform::Windows => matches!(
                comp.as_str(),
                "windows"
                    | "system32"
                    | "syswow64"
                    | "winsxs"
                    | "program files"
                    | "program files (x86)"
                    | "windowsapps"
                    | "installer"
                    | "common files"
                    | "microsoft"
                    | "windows defender"
                    | "directx"
                    | "reference assemblies"
                    | "uninstall information"
                    | "installshield installation information"
            ),
            TargetPlatform::MacOs => matches!(
                comp.as_str(),
                "system"
                    | "keychains"
                    | "mail"
                    | "messages"
                    | "safari"
                    | "mobilesync"
                    | "addressbook"
                    | "accounts"
                    | "calendars"
                    | "contacts"
                    | "apple"
                    | "cloudkit"
                    | "group containers"
            ),
            TargetPlatform::Linux => matches!(
                comp.as_str(),
                "etc"
                    | "usr"
                    | "boot"
                    | "bin"
                    | "sbin"
                    | "lib"
                    | "lib64"
                    | "proc"
                    | "sys"
                    | "dev"
                    | "keyrings"
                    | "systemd"
                    | "dconf"
                    | "pulse"
                    | "pipewire"
                    | "applications"
                    | "icons"
                    | "mime"
                    | "trash"
            ),
        };
        if protected_by_platform || is_hard_protected_name(comp) {
            return true;
        }
        if idx + 1 < comps.len() {
            let next = comps[idx + 1].as_str();
            if comp == "library" && next == "apple" {
                return true;
            }
            if comp == "var" && next == "lib" {
                return true;
            }
        }
    }
    false
}

fn is_safe_cache_subdir_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "cache"
            | "caches"
            | "code cache"
            | "gpu cache"
            | "gpucache"
            | "shadercache"
            | "shader cache"
            | "dawncache"
            | "crashpad"
            | "crashdumps"
            | "logs"
            | "log"
            | "temp"
            | "tmp"
            | "updatecache"
            | "blob_storage"
            | "deriveddata"
    )
}

fn is_registered_safe_cache_file(file_name: &str) -> bool {
    let lower = file_name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    const EXTENSIONS: &[&str] = &[
        "cache",
        "tmp",
        "temp",
        "log",
        "dmp",
        "mdmp",
        "etl",
        "idx",
        "pak",
        "dat",
        "bin",
        "blob",
        "ldb",
        "sst",
        "v8",
        "jsc",
        "pyc",
        "pyo",
        "part",
        "crdownload",
        "lck",
        "pid",
        "gz",
        "br",
        "zst",
        "lz4",
        "map",
        "tlog",
        "pch",
        "ilk",
        "pdb",
        "obj",
        "o",
        "d",
        "rmeta",
        "rlib",
        "chk",
        "old",
    ];
    if let Some((_, ext)) = lower.rsplit_once('.') {
        if EXTENSIONS.contains(&ext) {
            return true;
        }
    }
    if matches!(lower.as_str(), "index" | "current" | "lock" | "log") {
        return true;
    }
    if let Some(rest) = lower.strip_prefix("data_") {
        if rest.len() == 1 && rest.as_bytes()[0].is_ascii_digit() {
            return true;
        }
    }
    if let Some(rest) = lower.strip_prefix("f_") {
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return true;
        }
    }
    lower.starts_with("manifest-") || lower.starts_with("gpu_cache")
}

fn is_sensitive_extension(ext: &str) -> bool {
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "kdbx"
            | "key"
            | "pem"
            | "p12"
            | "pfx"
            | "sqlite"
            | "sqlite3"
            | "sqlite-wal"
            | "sqlite-shm"
            | "db"
            | "db3"
            | "mdb"
            | "accdb"
            | "vscdb"
            | "storedata"
            | "env"
            | "gpg"
            | "asc"
            | "ovpn"
            | "pst"
            | "ost"
            | "mbox"
            | "eml"
            | "ppk"
            | "jks"
            | "keystore"
            | "netrc"
            | "wallet"
    )
}

fn is_sensitive_file(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if name.is_empty() {
        return false;
    }
    if name == ".env" || name.ends_with(".env") {
        return true;
    }
    const EXACT: &[&str] = &[
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "authorized_keys",
        "known_hosts",
        "credentials",
        ".netrc",
    ];
    if EXACT.contains(&name.as_str()) {
        return true;
    }
    path.extension()
        .map(|e| e.to_string_lossy().to_string())
        .map(|e| is_sensitive_extension(&e))
        .unwrap_or(false)
}

fn inspect_residual_files(dir: &Path) -> (usize, usize) {
    let mut sensitive_count = 0usize;
    let mut unrecognized_count = 0usize;
    let mut stack = vec![(dir.to_path_buf(), 0usize)];
    while let Some((current, depth)) = stack.pop() {
        let rd = match fs::read_dir(&current) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for entry in rd.flatten() {
            let path = entry.path();
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if is_link_or_reparse(&meta) {
                continue;
            }
            if meta.is_dir() {
                if depth < MAX_SCAN_DEPTH {
                    stack.push((path, depth + 1));
                }
            } else if meta.is_file() {
                if is_sensitive_file(&path) {
                    sensitive_count += 1;
                } else {
                    let file_name = path
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_default();
                    if !is_registered_safe_cache_file(&file_name) {
                        unrecognized_count += 1;
                    }
                }
            }
        }
    }
    (sensitive_count, unrecognized_count)
}

// ---------------------------------------------------------------------------
// Scanning
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RootCategory {
    AppData,
    AppDataInternalCache,
    Cache,
    Temp,
    ProtectedHome,
    Extra,
}

#[derive(Debug, Clone)]
struct ScanTarget {
    path: PathBuf,
    category: RootCategory,
    app_name: String,
    parent_running: bool,
    internal_cache: bool,
    force_protected: bool,
}

impl ScanTarget {
    fn priority(&self) -> u8 {
        match self.category {
            RootCategory::ProtectedHome => 5,
            RootCategory::AppDataInternalCache => 4,
            RootCategory::Cache | RootCategory::Temp => 3,
            RootCategory::Extra => 2,
            RootCategory::AppData => 1,
        }
    }
}

fn path_key(path: &Path, platform: TargetPlatform) -> String {
    let norm = normalize_path_string(path);
    if platform == TargetPlatform::Windows {
        norm.to_ascii_lowercase()
    } else {
        norm
    }
}

fn has_parent_dir(path: &Path) -> bool {
    path.components().any(|c| matches!(c, Component::ParentDir))
}

fn path_under_root(path: &Path, root: &Path, platform: TargetPlatform) -> bool {
    let p = normalize_path_string(path);
    let r = normalize_path_string(root);
    if r.is_empty() {
        return false;
    }
    strip_prefix_boundary(&p, &r, platform == TargetPlatform::Windows).is_some()
}

fn relative_under_root(path: &Path, root: &Path, platform: TargetPlatform) -> Option<String> {
    let p = normalize_path_string(path);
    let r = normalize_path_string(root);
    let rest = strip_prefix_boundary(&p, &r, platform == TargetPlatform::Windows)?;
    if rest.is_empty() {
        Some(String::new())
    } else {
        Some(rest.trim_start_matches('/').to_string())
    }
}

fn declared_roots(layout: &PlatformLayout) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    roots.push(layout.container_root.clone());
    roots.push(layout.home_dir.clone());
    roots.extend(layout.app_data_roots.iter().cloned());
    roots.extend(layout.cache_roots.iter().cloned());
    roots.extend(layout.temp_roots.iter().cloned());
    roots.extend(layout.installed_app_roots.iter().cloned());
    roots
}

fn longest_containing_root(
    path: &Path,
    roots: &[PathBuf],
    platform: TargetPlatform,
) -> Option<PathBuf> {
    let mut best: Option<(usize, PathBuf)> = None;
    for root in roots {
        if path_under_root(path, root, platform) {
            let len = normalize_path_string(root).len();
            if best.as_ref().map(|(l, _)| len > *l).unwrap_or(true) {
                best = Some((len, root.clone()));
            }
        }
    }
    best.map(|(_, p)| p)
}

fn symlink_component_below(base: &Path, path: &Path, platform: TargetPlatform) -> bool {
    let rel = match relative_under_root(path, base, platform) {
        Some(r) => r,
        None => return true,
    };
    let segments: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() <= 1 {
        return false;
    }
    let mut current = base.to_path_buf();
    for segment in &segments[..segments.len() - 1] {
        current.push(*segment);
        match fs::symlink_metadata(&current) {
            Ok(meta) if is_link_or_reparse(&meta) => return true,
            Ok(_) => {}
            Err(_) => return true,
        }
    }
    false
}
fn build_outside_candidate(
    platform: TargetPlatform,
    reason: &str,
    index: usize,
) -> AppResidualCandidate {
    let rel = "<outside-workspace>".to_string();
    let seed = format!("{}:{}:{}", platform.as_str(), rel, index);
    let rev = diff_core::ContentRevision::of_bytes(seed.as_bytes());
    AppResidualCandidate {
        candidate_id: format!("appres-{}", rev.as_str()),
        platform,
        display_path: rel.clone(),
        container_rel_path: rel.clone(),
        app_hint: "<outside-workspace>".to_string(),
        risk_tier: ResidualRiskTier::SystemOrPersonalProtected,
        preselected: false,
        orphan_hint: false,
        audit: DirectoryCleanupAudit {
            candidate_rel_path: rel,
            total_files: 0,
            total_logical_bytes: 0,
            total_allocated_bytes: 0,
            allocated_bytes_verified: false,
            protected_file_count: 0,
            unknown_file_count: 0,
            symlink_or_reparse_count: 0,
            traversal_complete: false,
            safe_to_auto_delete: false,
            locked_mixed_directory: false,
            preselected: false,
            skip_reasons: vec!["candidate path rejected by container boundary policy".to_string()],
            snapshot_fingerprint: rev,
        },
        sensitive_data_count: 0,
        unrecognized_file_count: 0,
        reasons: vec![reason.to_string()],
    }
}

fn synthetic_link_audit(platform: TargetPlatform, rel: &str) -> DirectoryCleanupAudit {
    let seed = format!("symlink:{}:{}", platform.as_str(), rel);
    let rev = diff_core::ContentRevision::of_bytes(seed.as_bytes());
    DirectoryCleanupAudit {
        candidate_rel_path: rel.to_string(),
        total_files: 0,
        total_logical_bytes: 0,
        total_allocated_bytes: 0,
        allocated_bytes_verified: false,
        protected_file_count: 0,
        unknown_file_count: 0,
        symlink_or_reparse_count: 1,
        traversal_complete: false,
        safe_to_auto_delete: false,
        locked_mixed_directory: false,
        preselected: false,
        skip_reasons: vec!["candidate path is a symlink or reparse point; not followed".to_string()],
        snapshot_fingerprint: rev,
    }
}

fn choose_audit_workspace(path: &Path, layout: &PlatformLayout) -> PathBuf {
    if path_under_root(path, &layout.container_root, layout.platform) {
        return layout.container_root.clone();
    }
    let mut roots = Vec::new();
    roots.extend(layout.app_data_roots.iter().cloned());
    roots.extend(layout.cache_roots.iter().cloned());
    roots.extend(layout.temp_roots.iter().cloned());
    roots.push(layout.home_dir.clone());
    if let Some(root) = longest_containing_root(path, &roots, layout.platform) {
        root
    } else {
        layout.container_root.clone()
    }
}

fn candidate_display_and_rel(path: &Path, layout: &PlatformLayout) -> (String, String) {
    let display = redact_host_path(path, layout);
    let rel = if let Some(rel) = relative_under_root(path, &layout.container_root, layout.platform)
    {
        if rel.is_empty() {
            display.clone()
        } else {
            redact_text(&rel, layout)
        }
    } else {
        display.clone()
    };
    (display, rel)
}

fn insert_target(
    map: &mut BTreeMap<String, ScanTarget>,
    target: ScanTarget,
    platform: TargetPlatform,
) {
    let key = path_key(&target.path, platform);
    match map.get(&key) {
        Some(existing) if existing.priority() >= target.priority() => {}
        _ => {
            map.insert(key, target);
        }
    }
}

fn is_declared_root_path(path: &Path, roots: &[PathBuf], platform: TargetPlatform) -> bool {
    roots
        .iter()
        .any(|root| path_key(root, platform) == path_key(path, platform))
}

fn enumerate_targets(
    config: &ResidualScanConfig,
    inventory: &InstalledAppInventory,
) -> Vec<ScanTarget> {
    let layout = &config.layout;
    let platform = layout.platform;
    let mut map: BTreeMap<String, ScanTarget> = BTreeMap::new();
    let other_roots: Vec<PathBuf> = layout
        .cache_roots
        .iter()
        .chain(layout.temp_roots.iter())
        .cloned()
        .collect();

    for root in &layout.app_data_roots {
        for (name, path) in sorted_entries(root) {
            let kind = fs_kind(&path);
            if !matches!(kind, Some(FsKind::Dir) | Some(FsKind::Link)) {
                continue;
            }
            if is_declared_root_path(&path, &other_roots, platform) {
                continue;
            }
            let target = ScanTarget {
                path: path.clone(),
                category: RootCategory::AppData,
                app_name: name.clone(),
                parent_running: false,
                internal_cache: false,
                force_protected: false,
            };
            insert_target(&mut map, target, platform);

            if matches!(kind, Some(FsKind::Dir))
                && !is_hard_protected_path(platform, &path)
                && !is_generic_name(&name)
            {
                for (child_name, child_path) in sorted_entries(&path) {
                    if !is_safe_cache_subdir_name(&child_name) {
                        continue;
                    }
                    let child_kind = fs_kind(&child_path);
                    if !matches!(child_kind, Some(FsKind::Dir) | Some(FsKind::Link)) {
                        continue;
                    }
                    let parent_running = inventory.is_active_running(&name);
                    let target = ScanTarget {
                        path: child_path,
                        category: RootCategory::AppDataInternalCache,
                        app_name: name.clone(),
                        parent_running,
                        internal_cache: true,
                        force_protected: false,
                    };
                    insert_target(&mut map, target, platform);
                }
            }
        }
    }

    for root in &layout.cache_roots {
        for (name, path) in sorted_entries(root) {
            let kind = fs_kind(&path);
            if !matches!(kind, Some(FsKind::Dir) | Some(FsKind::Link)) {
                continue;
            }
            let target = ScanTarget {
                path,
                category: RootCategory::Cache,
                app_name: name,
                parent_running: false,
                internal_cache: false,
                force_protected: false,
            };
            insert_target(&mut map, target, platform);
        }
    }

    for root in &layout.temp_roots {
        for (name, path) in sorted_entries(root) {
            let kind = fs_kind(&path);
            if !matches!(kind, Some(FsKind::Dir) | Some(FsKind::Link)) {
                continue;
            }
            let target = ScanTarget {
                path,
                category: RootCategory::Temp,
                app_name: name,
                parent_running: false,
                internal_cache: false,
                force_protected: false,
            };
            insert_target(&mut map, target, platform);
        }
    }

    if config.include_active_and_protected && !layout.app_data_roots.is_empty() {
        let home = &layout.home_dir;
        let home_names = [
            "Desktop",
            "Documents",
            "Downloads",
            "Pictures",
            "Music",
            "Videos",
            "My Games",
            ".ssh",
            ".gnupg",
            ".pki",
            ".aws",
            ".azure",
            ".kube",
            ".docker",
            ".diffspan",
        ];
        for name in home_names {
            let path = home.join(name);
            if matches!(fs_kind(&path), Some(FsKind::Dir) | Some(FsKind::Link)) {
                insert_target(
                    &mut map,
                    ScanTarget {
                        path,
                        category: RootCategory::ProtectedHome,
                        app_name: name.to_string(),
                        parent_running: false,
                        internal_cache: false,
                        force_protected: true,
                    },
                    platform,
                );
            }
        }
        if platform == TargetPlatform::MacOs {
            let library = home.join("Library");
            for name in [
                "Keychains",
                "Mail",
                "Messages",
                "Safari",
                "MobileSync",
                "AddressBook",
                "Accounts",
                "Calendars",
                "Contacts",
                "Group Containers",
            ] {
                let path = library.join(name);
                if matches!(fs_kind(&path), Some(FsKind::Dir) | Some(FsKind::Link)) {
                    insert_target(
                        &mut map,
                        ScanTarget {
                            path,
                            category: RootCategory::ProtectedHome,
                            app_name: name.to_string(),
                            parent_running: false,
                            internal_cache: false,
                            force_protected: true,
                        },
                        platform,
                    );
                }
            }
        }
    }

    let mut targets: Vec<ScanTarget> = map.into_values().collect();
    targets.sort_by(|a, b| path_key(&a.path, platform).cmp(&path_key(&b.path, platform)));
    targets
}
fn classify_extra_path(path: &Path, layout: &PlatformLayout) -> Result<ScanTarget, &'static str> {
    let platform = layout.platform;
    if has_parent_dir(path) {
        return Err("candidate path contains parent-directory traversal");
    }
    if !path.is_absolute() {
        return Err("candidate path is not absolute and cannot be attributed");
    }
    let roots = declared_roots(layout);
    let base = longest_containing_root(path, &roots, platform)
        .ok_or("candidate path is outside the declared layout roots")?;
    if symlink_component_below(&base, path, platform) {
        return Err("candidate path traverses a symlink or reparse point");
    }
    if fs::symlink_metadata(path)
        .map(|m| is_link_or_reparse(&m))
        .unwrap_or(false)
    {
        return Err("candidate path is a symlink or reparse point");
    }
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    if layout
        .cache_roots
        .iter()
        .any(|r| path_under_root(path, r, platform))
    {
        return Ok(ScanTarget {
            path: path.to_path_buf(),
            category: RootCategory::Cache,
            app_name: name,
            parent_running: false,
            internal_cache: false,
            force_protected: false,
        });
    }
    if layout
        .temp_roots
        .iter()
        .any(|r| path_under_root(path, r, platform))
    {
        return Ok(ScanTarget {
            path: path.to_path_buf(),
            category: RootCategory::Temp,
            app_name: name,
            parent_running: false,
            internal_cache: false,
            force_protected: false,
        });
    }
    if let Some(root) = layout
        .app_data_roots
        .iter()
        .find(|r| path_under_root(path, r, platform))
    {
        let rel = relative_under_root(path, root, platform).unwrap_or_default();
        let mut parts = rel.split('/').filter(|s| !s.is_empty());
        let first = parts.next().unwrap_or("").to_string();
        let last = rel.rsplit('/').next().unwrap_or("").to_string();
        let internal = is_safe_cache_subdir_name(&last) && first != last;
        let parent = if internal { first } else { last };
        let parent_running = false;
        return Ok(ScanTarget {
            path: path.to_path_buf(),
            category: if internal {
                RootCategory::AppDataInternalCache
            } else {
                RootCategory::AppData
            },
            app_name: if parent.is_empty() { name } else { parent },
            parent_running,
            internal_cache: internal,
            force_protected: false,
        });
    }
    if is_hard_protected_path(platform, path) {
        return Ok(ScanTarget {
            path: path.to_path_buf(),
            category: RootCategory::ProtectedHome,
            app_name: name,
            parent_running: false,
            internal_cache: false,
            force_protected: true,
        });
    }
    Ok(ScanTarget {
        path: path.to_path_buf(),
        category: RootCategory::Extra,
        app_name: name,
        parent_running: false,
        internal_cache: false,
        force_protected: false,
    })
}

fn evaluate_target(
    target: &ScanTarget,
    layout: &PlatformLayout,
    inventory: &InstalledAppInventory,
    config: &ResidualScanConfig,
) -> AppResidualCandidate {
    let platform = layout.platform;
    let (display_path, rel_path) = candidate_display_and_rel(&target.path, layout);
    let kind = fs_kind(&target.path);

    if kind == Some(FsKind::Link) {
        let mut audit = synthetic_link_audit(platform, &rel_path);
        audit.candidate_rel_path = rel_path.clone();
        let rev = diff_core::ContentRevision::of_bytes(
            format!("{}:{}", platform.as_str(), rel_path).as_bytes(),
        );
        return AppResidualCandidate {
            candidate_id: format!("appres-{}", rev.as_str()),
            platform,
            display_path,
            container_rel_path: rel_path,
            app_hint: redact_text(&target.app_name, layout),
            risk_tier: ResidualRiskTier::SystemOrPersonalProtected,
            preselected: false,
            orphan_hint: false,
            audit,
            sensitive_data_count: 0,
            unrecognized_file_count: 0,
            reasons: vec![
                "candidate path is a symlink or reparse point; not followed".to_string(),
                "locked as SystemOrPersonalProtected".to_string(),
            ],
        };
    }

    let hard_protected = target.force_protected
        || is_hard_protected_path(platform, &target.path)
        || (target.category == RootCategory::ProtectedHome);
    if hard_protected {
        let reason_tag = if target.category == RootCategory::ProtectedHome {
            "protected_home"
        } else {
            "hard_protected_path"
        };
        let reason = redact_text(&format!("hard_protected_directory: {}", reason_tag), layout);
        let rev = diff_core::ContentRevision::of_bytes(
            format!("hard_protected:{}:{}", platform.as_str(), rel_path).as_bytes(),
        );
        let snapshot_fingerprint = diff_core::ContentRevision::of_bytes(
            format!("hard_protected_audit:{}:{}", platform.as_str(), rel_path).as_bytes(),
        );
        let audit = DirectoryCleanupAudit {
            candidate_rel_path: rel_path.clone(),
            total_files: 0,
            total_logical_bytes: 0,
            total_allocated_bytes: 0,
            allocated_bytes_verified: false,
            protected_file_count: 0,
            unknown_file_count: 0,
            symlink_or_reparse_count: 0,
            traversal_complete: true,
            safe_to_auto_delete: false,
            locked_mixed_directory: true,
            preselected: false,
            skip_reasons: vec![reason.clone()],
            snapshot_fingerprint,
        };
        return AppResidualCandidate {
            candidate_id: format!("appres-{}", rev.as_str()),
            platform,
            display_path,
            container_rel_path: rel_path,
            app_hint: redact_text(&target.app_name, layout),
            risk_tier: ResidualRiskTier::SystemOrPersonalProtected,
            preselected: false,
            orphan_hint: false,
            audit,
            sensitive_data_count: 0,
            unrecognized_file_count: 0,
            reasons: vec![reason],
        };
    }

    if target.category == RootCategory::AppData
        && !is_generic_name(&target.app_name)
        && (inventory.matches_app(&target.app_name)
            || inventory.is_active_running(&target.app_name))
    {
        let app_hint = redact_text(&target.app_name, layout);
        let reason = redact_text(&format!("active_app_protected: {}", app_hint), layout);
        let rev = diff_core::ContentRevision::of_bytes(
            format!("active_app:{}:{}", platform.as_str(), rel_path).as_bytes(),
        );
        let snapshot_fingerprint = diff_core::ContentRevision::of_bytes(
            format!("active_app_audit:{}:{}", platform.as_str(), rel_path).as_bytes(),
        );
        let audit = DirectoryCleanupAudit {
            candidate_rel_path: rel_path.clone(),
            total_files: 0,
            total_logical_bytes: 0,
            total_allocated_bytes: 0,
            allocated_bytes_verified: false,
            protected_file_count: 0,
            unknown_file_count: 0,
            symlink_or_reparse_count: 0,
            traversal_complete: true,
            safe_to_auto_delete: false,
            locked_mixed_directory: false,
            preselected: false,
            skip_reasons: vec![reason.clone()],
            snapshot_fingerprint,
        };
        return AppResidualCandidate {
            candidate_id: format!("appres-{}", rev.as_str()),
            platform,
            display_path,
            container_rel_path: rel_path,
            app_hint,
            risk_tier: ResidualRiskTier::ActiveAppData,
            preselected: false,
            orphan_hint: false,
            audit,
            sensitive_data_count: 0,
            unrecognized_file_count: 0,
            reasons: vec![reason],
        };
    }

    let audit_workspace = choose_audit_workspace(&target.path, layout);
    let mut audit =
        audit_candidate_directory_cleanup(&audit_workspace, &target.path, &config.keep_rules);
    audit.candidate_rel_path = rel_path.clone();
    audit.skip_reasons = audit
        .skip_reasons
        .iter()
        .map(|reason| redact_text(reason, layout))
        .collect();

    let (sensitive_count, unrecognized_count) = inspect_residual_files(&target.path);

    let mut reasons: Vec<String> = Vec::new();
    let mut locked = false;

    if sensitive_count > 0 {
        locked = true;
        reasons.push(format!("sensitive_data_files: {}", sensitive_count));
    }
    if unrecognized_count > 0 {
        locked = true;
        reasons.push(format!(
            "unrecognized_non_cache_files: {}",
            unrecognized_count
        ));
    }
    if audit.protected_file_count > 0 {
        locked = true;
        reasons.push(format!(
            "audit found {} protected work or personal file(s)",
            audit.protected_file_count
        ));
    }
    if audit.symlink_or_reparse_count > 0 {
        locked = true;
        reasons.push(format!(
            "audit found {} symlink or reparse point(s); not followed",
            audit.symlink_or_reparse_count
        ));
    }
    if !audit.traversal_complete {
        locked = true;
        reasons.push(
            "directory traversal incomplete due to depth limit or unreadable entries".to_string(),
        );
    }
    if has_non_unknown_skip_reason(&audit) {
        locked = true;
        reasons.push("directory contains non-ignorable audit skip reason(s)".to_string());
    }
    let strict_preselected = audit.safe_to_auto_delete
        && audit.preselected
        && audit.total_files > 0
        && sensitive_count == 0
        && unrecognized_count == 0;

    let app_hint = redact_text(&target.app_name, layout);
    let orphan_hint_default =
        !inventory.matches_app(&target.app_name) && !inventory.is_active_running(&target.app_name);

    let (risk_tier, preselected, orphan_hint) = if locked {
        (ResidualRiskTier::SystemOrPersonalProtected, false, false)
    } else {
        match target.category {
            RootCategory::AppDataInternalCache => {
                if target.parent_running {
                    (ResidualRiskTier::ActiveAppData, false, false)
                } else {
                    (
                        ResidualRiskTier::SafeAppCache,
                        strict_preselected,
                        orphan_hint_default,
                    )
                }
            }
            RootCategory::Cache | RootCategory::Temp => (
                ResidualRiskTier::SafeAppCache,
                strict_preselected,
                orphan_hint_default,
            ),
            RootCategory::AppData => {
                let installed = inventory.matches_app(&target.app_name);
                let active = inventory.is_active_running(&target.app_name);
                if is_generic_name(&target.app_name) {
                    reasons.push(
                        "generic directory name is not treated as an orphan application"
                            .to_string(),
                    );
                    (ResidualRiskTier::SystemOrPersonalProtected, false, false)
                } else if installed || active {
                    (ResidualRiskTier::ActiveAppData, false, false)
                } else {
                    (ResidualRiskTier::OrphanAppResidual, false, true)
                }
            }
            RootCategory::ProtectedHome => {
                (ResidualRiskTier::SystemOrPersonalProtected, false, false)
            }
            RootCategory::Extra => {
                if is_generic_name(&target.app_name) {
                    (ResidualRiskTier::SystemOrPersonalProtected, false, false)
                } else if is_safe_cache_subdir_name(&target.app_name) {
                    (
                        ResidualRiskTier::SafeAppCache,
                        strict_preselected,
                        orphan_hint_default,
                    )
                } else {
                    (ResidualRiskTier::OrphanAppResidual, false, true)
                }
            }
        }
    };

    // Keep the embedded audit consistent with the final safety decision.
    // Never upgrade a conservative audit from `false` to `true`.
    if !preselected {
        audit.preselected = false;
        audit.safe_to_auto_delete = false;
    }

    let classification_reason = match risk_tier {
        ResidualRiskTier::SafeAppCache => {
            if target.internal_cache {
                "safe application cache subdirectory with no protected, sensitive, symlink, or incomplete entries"
                    .to_string()
            } else {
                "safe application cache directory with no protected, sensitive, symlink, or incomplete entries"
                    .to_string()
            }
        }
        ResidualRiskTier::OrphanAppResidual => {
            "orphaned application data directory; owning application not found in installed inventory"
                .to_string()
        }
        ResidualRiskTier::ActiveAppData => {
            if target.parent_running {
                "cache subdirectory belongs to an active/running application; locked"
                    .to_string()
            } else {
                "application data matches an installed or active application; not preselected"
                    .to_string()
            }
        }
        ResidualRiskTier::SystemOrPersonalProtected => {
            "locked as SystemOrPersonalProtected; not preselected".to_string()
        }
    };
    reasons.insert(0, classification_reason);

    for skip in &audit.skip_reasons {
        let sanitized = redact_text(skip, layout);
        if !reasons.iter().any(|r| r == &sanitized) {
            reasons.push(sanitized);
        }
    }

    let rev = diff_core::ContentRevision::of_bytes(
        format!("{}:{}", platform.as_str(), rel_path).as_bytes(),
    );
    AppResidualCandidate {
        candidate_id: format!("appres-{}", rev.as_str()),
        platform,
        display_path,
        container_rel_path: rel_path,
        app_hint,
        risk_tier,
        preselected,
        orphan_hint,
        audit,
        sensitive_data_count: sensitive_count,
        unrecognized_file_count: unrecognized_count,
        reasons,
    }
}

/// Scans application residuals and caches in a strictly read-only way.
///
/// Any path containing parent traversal, traversing a symlink, or escaping the
/// declared layout boundary is rejected fail-closed and reported as
/// [`ResidualRiskTier::SystemOrPersonalProtected`] with redacted paths.
pub fn scan_app_residuals_readonly(
    config: &ResidualScanConfig,
) -> Result<AppResidualScanReport, String> {
    let layout = &config.layout;
    let platform = layout.platform;
    let inventory = discover_installed_apps_readonly(layout);
    let mut candidates: Vec<AppResidualCandidate> = Vec::new();
    let mut outside_index = 0usize;

    let targets = enumerate_targets(config, &inventory);
    for target in &targets {
        if has_parent_dir(&target.path) {
            outside_index += 1;
            candidates.push(build_outside_candidate(
                platform,
                "candidate path contains parent-directory traversal",
                outside_index,
            ));
            continue;
        }
        let roots = declared_roots(layout);
        let base = longest_containing_root(&target.path, &roots, platform);
        let is_outside = base.is_none()
            || base
                .as_ref()
                .map(|b| symlink_component_below(b, &target.path, platform))
                .unwrap_or(true);
        if is_outside {
            outside_index += 1;
            candidates.push(build_outside_candidate(
                platform,
                "candidate path is outside the declared workspace boundary or traverses a symlink",
                outside_index,
            ));
            continue;
        }
        candidates.push(evaluate_target(target, layout, &inventory, config));
    }

    for extra in &config.extra_candidate_dirs {
        match classify_extra_path(extra, layout) {
            Ok(target) => candidates.push(evaluate_target(&target, layout, &inventory, config)),
            Err(reason) => {
                outside_index += 1;
                candidates.push(build_outside_candidate(platform, reason, outside_index));
            }
        }
    }

    // Deduplicate identical candidate paths while keeping the strongest tier.
    let mut dedup: BTreeMap<String, AppResidualCandidate> = BTreeMap::new();
    for candidate in candidates {
        let key = format!(
            "{}|{}",
            candidate.container_rel_path, candidate.display_path
        );
        match dedup.get(&key) {
            Some(existing) if tier_rank(existing.risk_tier) > tier_rank(candidate.risk_tier) => {
                // Keep existing stronger classification.
            }
            _ => {
                dedup.insert(key, candidate);
            }
        }
    }
    let mut candidates: Vec<AppResidualCandidate> = dedup.into_values().collect();

    // Ensure deterministic unique candidate IDs even for repeated outside entries.
    candidates.sort_by(|a, b| {
        a.container_rel_path
            .cmp(&b.container_rel_path)
            .then_with(|| a.display_path.cmp(&b.display_path))
            .then_with(|| tier_rank(a.risk_tier).cmp(&tier_rank(b.risk_tier)))
            .then_with(|| a.candidate_id.cmp(&b.candidate_id))
    });
    let mut seen_ids: BTreeMap<String, usize> = BTreeMap::new();
    for candidate in &mut candidates {
        let count = seen_ids.entry(candidate.candidate_id.clone()).or_insert(0);
        *count += 1;
        if *count > 1 {
            candidate.candidate_id = format!("{}-{}", candidate.candidate_id, *count);
        }
    }

    let mut safe_cache_bytes = 0u64;
    let mut orphan_residual_bytes = 0u64;
    let mut protected_or_active_count = 0usize;
    for candidate in &candidates {
        match candidate.risk_tier {
            ResidualRiskTier::SafeAppCache => {
                safe_cache_bytes =
                    safe_cache_bytes.saturating_add(candidate.audit.total_logical_bytes);
            }
            ResidualRiskTier::OrphanAppResidual => {
                orphan_residual_bytes =
                    orphan_residual_bytes.saturating_add(candidate.audit.total_logical_bytes);
            }
            ResidualRiskTier::ActiveAppData | ResidualRiskTier::SystemOrPersonalProtected => {
                protected_or_active_count += 1;
            }
        }
    }

    let mut visible_strings: Vec<&str> = Vec::new();
    for candidate in &candidates {
        visible_strings.push(&candidate.display_path);
        visible_strings.push(&candidate.container_rel_path);
        visible_strings.push(&candidate.app_hint);
        for reason in &candidate.reasons {
            visible_strings.push(reason);
        }
        visible_strings.push(&candidate.audit.candidate_rel_path);
        for reason in &candidate.audit.skip_reasons {
            visible_strings.push(reason);
        }
    }
    let host_paths_redacted = verify_strings_redacted(&visible_strings, layout);

    Ok(AppResidualScanReport {
        schema_version: APP_RESIDUAL_SCAN_SCHEMA_VERSION.to_string(),
        platform,
        layout_fingerprint: layout_fingerprint(layout),
        installed_app_count: inventory.raw_app_names.len(),
        candidates,
        safe_cache_bytes,
        orphan_residual_bytes,
        protected_or_active_count,
        host_paths_redacted,
    })
}

fn tier_rank(tier: ResidualRiskTier) -> u8 {
    match tier {
        ResidualRiskTier::SafeAppCache => 1,
        ResidualRiskTier::OrphanAppResidual => 2,
        ResidualRiskTier::ActiveAppData => 3,
        ResidualRiskTier::SystemOrPersonalProtected => 4,
    }
}

/// Schema identifier for an app residual quarantine plan.
pub const RESIDUAL_QUARANTINE_PLAN_SCHEMA: &str = "diffspan.app_residual.quarantine_plan.v1";
/// Schema identifier for an app residual quarantine receipt.
pub const RESIDUAL_QUARANTINE_RECEIPT_SCHEMA: &str = "diffspan.app_residual.quarantine_receipt.v1";
/// Default savings ledger path relative to the staging root.
const DEFAULT_LEDGER_REL_PATH: &str = ".diffspan/savings_ledger.json";

/// Serializable, path-redacted mirror of a single quarantined item outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidualQuarantineItemExecution {
    /// Relative path of the quarantined item, redacted for display.
    pub rel_path: String,
    /// Relative path inside quarantine staging, redacted for display.
    pub staging_rel: String,
    /// Logical bytes moved into quarantine.
    pub quarantined_bytes: u64,
    /// Reclaimed bytes reported for a same-volume quarantine move.
    pub reclaimed_bytes: u64,
    /// Whether the item was already quarantined before this execution.
    pub already_quarantined: bool,
}

/// Serializable, path-redacted mirror of a quarantine execution report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidualQuarantineExecution {
    /// Per-item quarantine outcomes.
    pub quarantined: Vec<ResidualQuarantineItemExecution>,
    /// Total logical bytes moved into quarantine.
    pub quarantined_bytes: u64,
    /// Total reclaimed bytes; same-volume quarantine moves always report zero.
    pub reclaimed_bytes: u64,
    /// Number of journal entries appended by the execution.
    pub journal_appended: usize,
}

/// Cleanup session context for app residual quarantine, restore, and purge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppResidualCleanupSession {
    /// Platform layout describing the sandbox container and user locations.
    pub layout: PlatformLayout,
    /// Root directory used for quarantine staging.
    pub staging_root: PathBuf,
    /// Keep rules used while re-verifying candidate directories.
    #[serde(default)]
    pub keep_rules: KeepRuleSet,
    /// Optional explicit savings ledger path. Defaults to staging/.diffspan/savings_ledger.json.
    #[serde(default)]
    pub savings_ledger_path: Option<PathBuf>,
}

/// A deterministic, preflighted quarantine plan for selected app residual candidates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidualQuarantinePlan {
    /// Schema identifier for this plan.
    pub schema_version: String,
    /// Platform for which the plan was prepared.
    pub platform: TargetPlatform,
    /// Deterministic fingerprint of the session platform layout.
    #[serde(default)]
    pub layout_fingerprint: String,
    /// Deterministic token that must be echoed to confirm execution.
    pub confirmation_token: String,
    /// Manifest digest of the underlying cleanup request.
    pub manifest_digest: String,
    /// Sorted, deduplicated relative paths selected for quarantine.
    pub selected_rel_paths: Vec<String>,
    /// Total logical bytes of the selected candidate directories.
    pub total_logical_bytes: u64,
    /// Total allocated bytes reported for the selected candidate directories.
    pub total_allocated_bytes: u64,
    /// True when every selected candidate reported verified allocated bytes.
    pub allocated_bytes_verified: bool,
    /// Preflight plan produced by the cleanup preflight planner.
    pub preflight: CleanupPreflightPlan,
    /// Audited candidate snapshots bound to this plan.
    pub candidate_audits: Vec<AppResidualCandidate>,
}

/// Receipt for a completed app residual quarantine operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidualQuarantineReceipt {
    /// Schema identifier for this receipt.
    pub schema_version: String,
    /// Platform for which the quarantine was executed.
    pub platform: TargetPlatform,
    /// Confirmation token that authorized this execution.
    pub confirmation_token: String,
    /// Redacted relative paths that were quarantined.
    pub quarantined_paths: Vec<String>,
    /// Total logical bytes moved into quarantine.
    pub quarantined_bytes: u64,
    /// Reclaimed bytes; always zero for same-volume quarantine moves.
    pub reclaimed_bytes: u64,
    /// Redacted relative path to the quarantine journal.
    pub journal_rel_path: String,
    /// Serializable execution details with redacted paths.
    pub execution: ResidualQuarantineExecution,
}

/// Returns true when any audit skip reason is not the ignorable unknown-source-file reason.
fn has_non_unknown_skip_reason(audit: &DirectoryCleanupAudit) -> bool {
    audit
        .skip_reasons
        .iter()
        .any(|reason| !reason.ends_with(": unknown source file (untracked_project_file)"))
}

/// Returns true when an audit snapshot must block cleanup.
fn residual_audit_blocked(audit: &DirectoryCleanupAudit) -> bool {
    audit.protected_file_count > 0
        || audit.symlink_or_reparse_count > 0
        || !audit.traversal_complete
        || has_non_unknown_skip_reason(audit)
}

/// Computes a deterministic fingerprint for a platform layout.
pub fn layout_fingerprint(layout: &PlatformLayout) -> String {
    let ci = layout.platform == TargetPlatform::Windows;
    let normalize = |path: &Path| {
        let normalized = normalize_path_string(path);
        if ci {
            normalized.to_ascii_lowercase()
        } else {
            normalized
        }
    };
    let normalize_text = |text: &str| {
        if ci {
            text.to_ascii_lowercase()
        } else {
            text.to_string()
        }
    };

    let mut seed = String::new();
    seed.push_str(layout.platform.as_str());
    seed.push('\n');
    seed.push_str(&normalize(&layout.container_root));
    seed.push('\n');
    seed.push_str(&normalize(&layout.home_dir));
    seed.push('\n');

    for roots in [
        &layout.app_data_roots,
        &layout.cache_roots,
        &layout.temp_roots,
        &layout.installed_app_roots,
    ] {
        let mut normalized: Vec<String> = roots.iter().map(|p| normalize(p)).collect();
        normalized.sort();
        for entry in normalized {
            seed.push_str(&entry);
            seed.push('\n');
        }
    }

    let mut explicit: Vec<String> = layout
        .explicit_installed_apps
        .iter()
        .map(|name| normalize_text(name))
        .collect();
    explicit.sort();
    for name in explicit {
        seed.push_str(&name);
        seed.push('\n');
    }

    let mut active: Vec<String> = layout
        .active_running_apps
        .iter()
        .map(|name| normalize_text(name))
        .collect();
    active.sort();
    for name in active {
        seed.push_str(&name);
        seed.push('\n');
    }

    diff_core::ContentRevision::of_bytes(seed.as_bytes())
        .as_str()
        .to_string()
}

/// Verifies that no user-visible string leaks a declared host path, host username, or drive root.
pub fn verify_strings_redacted(strings: &[&str], layout: &PlatformLayout) -> bool {
    let ci = layout.platform == TargetPlatform::Windows;

    let mut path_needles: Vec<String> = Vec::new();
    let mut push_path = |path: &Path| {
        let normalized = normalize_path_string(path);
        if normalized.chars().count() > 1 {
            path_needles.push(if ci {
                normalized.to_ascii_lowercase()
            } else {
                normalized
            });
        }
    };
    push_path(&layout.home_dir);
    push_path(&layout.container_root);
    for root in layout
        .app_data_roots
        .iter()
        .chain(layout.cache_roots.iter())
        .chain(layout.temp_roots.iter())
        .chain(layout.installed_app_roots.iter())
    {
        push_path(root);
    }

    let usernames: Vec<String> = host_usernames()
        .into_iter()
        .map(|name| if ci { name.to_ascii_lowercase() } else { name })
        .collect();

    for raw in strings {
        let mut hay = raw.replace('\\', "/");
        if let Some(stripped) = hay.strip_prefix("//?/") {
            hay = stripped.to_string();
        }
        if let Some(stripped) = hay.strip_prefix("//./") {
            hay = stripped.to_string();
        }
        let hay = if ci { hay.to_ascii_lowercase() } else { hay };

        for needle in &path_needles {
            if hay.contains(needle.as_str()) {
                return false;
            }
        }
        for username in &usernames {
            if hay.contains(username.as_str()) {
                return false;
            }
        }
        let lower_hay = hay.to_ascii_lowercase();
        for letter in b'c'..=b'z' {
            let prefix = format!("{}:", letter as char);
            if let Some(index) = lower_hay.find(&prefix) {
                let rest = &lower_hay[index + prefix.len()..];
                if rest.starts_with('/') || rest.starts_with('\\') {
                    return false;
                }
            }
        }
    }
    true
}

fn nearest_existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut current = Some(path);
    while let Some(candidate) = current {
        if fs::symlink_metadata(candidate).is_ok() {
            return Some(candidate.to_path_buf());
        }
        current = candidate.parent();
    }
    None
}

fn canonical_ancestor_path(path: &Path) -> Option<PathBuf> {
    let ancestor = nearest_existing_ancestor(path)?;
    let canonical = fs::canonicalize(&ancestor).ok()?;
    if ancestor == path {
        return Some(canonical);
    }
    let remainder = path.strip_prefix(&ancestor).ok()?;
    let mut out = canonical;
    for component in remainder.components() {
        match component {
            Component::Normal(segment) => out.push(segment),
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(out)
}

#[cfg(windows)]
fn windows_volume_prefix_key(path: &Path) -> Option<String> {
    for component in path.components() {
        if let Component::Prefix(prefix) = component {
            let raw = prefix.as_os_str().to_string_lossy().replace('/', "\\");
            let upper = raw.to_ascii_uppercase();
            let key = upper
                .strip_prefix("\\\\?\\UNC\\")
                .map(|rest| format!("\\\\UNC\\{}", rest))
                .or_else(|| upper.strip_prefix("\\\\?\\").map(|rest| rest.to_string()))
                .unwrap_or(upper);
            return Some(key);
        }
    }
    None
}

#[cfg(windows)]
fn is_same_volume(a: &Path, b: &Path) -> Option<bool> {
    let resolve = |path: &Path| -> PathBuf {
        match nearest_existing_ancestor(path) {
            Some(ancestor) => fs::canonicalize(&ancestor).unwrap_or(ancestor),
            None => path.to_path_buf(),
        }
    };
    let left = windows_volume_prefix_key(&resolve(a))?;
    let right = windows_volume_prefix_key(&resolve(b))?;
    Some(left == right)
}

#[cfg(unix)]
fn is_same_volume(a: &Path, b: &Path) -> Option<bool> {
    use std::os::unix::fs::MetadataExt;
    let left_ancestor = nearest_existing_ancestor(a)?;
    let right_ancestor = nearest_existing_ancestor(b)?;
    let left_meta = fs::metadata(&left_ancestor).ok()?;
    let right_meta = fs::metadata(&right_ancestor).ok()?;
    Some(left_meta.dev() == right_meta.dev())
}

#[cfg(not(any(windows, unix)))]
fn is_same_volume(_a: &Path, _b: &Path) -> Option<bool> {
    None
}

fn probe_volume_free_bytes_real(path: &Path) -> Option<u64> {
    #[cfg(feature = "directory")]
    {
        let ancestor = nearest_existing_ancestor(path)?;
        diff_local::space_dups::probe_volume_free_bytes(&ancestor)
    }
    #[cfg(not(feature = "directory"))]
    {
        let _ = path;
        None
    }
}

fn evaluate_budget_limits(
    same_volume: Option<bool>,
    staging_free: Option<u64>,
    recovery_free: Option<u64>,
    required_bytes: u64,
) -> Result<CleanupBudget, String> {
    if same_volume != Some(true) {
        return Err(
            "budget_blocked: staging_root must reside on the same volume as container_root"
                .to_string(),
        );
    }

    #[cfg(feature = "directory")]
    let (staging_free_bytes, recovery_free_bytes) = {
        let staging = staging_free
            .ok_or_else(|| "budget_blocked: unable to probe volume free space".to_string())?;
        let recovery = recovery_free
            .ok_or_else(|| "budget_blocked: unable to probe volume free space".to_string())?;
        if staging < required_bytes || recovery < required_bytes {
            return Err(
                "budget_blocked: insufficient volume free space for quarantine or recovery"
                    .to_string(),
            );
        }
        (staging, recovery)
    };

    #[cfg(not(feature = "directory"))]
    let (staging_free_bytes, recovery_free_bytes) = {
        if let (Some(staging), Some(recovery)) = (staging_free, recovery_free) {
            if staging < required_bytes || recovery < required_bytes {
                return Err(
                    "budget_blocked: insufficient volume free space for quarantine or recovery"
                        .to_string(),
                );
            }
            (staging, recovery)
        } else {
            (required_bytes, required_bytes)
        }
    };

    Ok(CleanupBudget {
        staging_free_bytes,
        recovery_free_bytes,
        required_staging_free_bytes: required_bytes,
        required_recovery_free_bytes: required_bytes,
    })
}

fn probe_cleanup_budget_and_volume(
    container_root: &Path,
    staging_root: &Path,
    total_bytes: u64,
) -> Result<(CleanupBudget, BudgetSnapshot, bool), String> {
    let same_volume = is_same_volume(container_root, staging_root);
    let staging_free = probe_volume_free_bytes_real(staging_root);
    let recovery_free = probe_volume_free_bytes_real(container_root);
    let required_bytes = total_bytes.saturating_add(64 * 1024);
    let budget = evaluate_budget_limits(same_volume, staging_free, recovery_free, required_bytes)?;
    let snapshot = BudgetSnapshot {
        schema_version: CLEANUP_QUARANTINE_SCHEMA.to_string(),
        same_volume: true,
        budget: budget.clone(),
    };
    Ok((budget, snapshot, true))
}

fn normalized_overlaps(a: &Path, b: &Path, platform: TargetPlatform) -> bool {
    let ci = platform == TargetPlatform::Windows;
    let a_norm = normalize_path_string(a);
    let b_norm = normalize_path_string(b);
    strip_prefix_boundary(&a_norm, &b_norm, ci).is_some()
        || strip_prefix_boundary(&b_norm, &a_norm, ci).is_some()
}

fn validate_alternate_restore_path(
    layout: &PlatformLayout,
    staging_root: &Path,
    resolved_alt: &Path,
) -> Result<(), String> {
    let violation = || {
        Err("protected_path: alternate_path escapes container or overlaps staging_root".to_string())
    };
    if resolved_alt.as_os_str().is_empty() || has_parent_dir(resolved_alt) {
        return violation();
    }
    if !resolved_alt.is_absolute() {
        return violation();
    }
    if symlink_component_below(&layout.container_root, resolved_alt, layout.platform) {
        return violation();
    }
    if fs::symlink_metadata(resolved_alt)
        .map(|meta| is_link_or_reparse(&meta))
        .unwrap_or(false)
    {
        return violation();
    }
    let container_canon = match fs::canonicalize(&layout.container_root) {
        Ok(path) => path,
        Err(_) => return violation(),
    };
    let alt_canon = match canonical_ancestor_path(resolved_alt) {
        Some(path) => path,
        None => return violation(),
    };
    match relative_under_root(&alt_canon, &container_canon, layout.platform) {
        Some(rel) if !rel.is_empty() => {}
        _ => return violation(),
    }
    match relative_under_root(resolved_alt, &layout.container_root, layout.platform) {
        Some(rel) if !rel.is_empty() => {}
        _ => return violation(),
    }
    if normalized_overlaps(resolved_alt, staging_root, layout.platform) {
        return violation();
    }
    if let Some(staging_canon) = canonical_ancestor_path(staging_root) {
        if normalized_overlaps(&alt_canon, &staging_canon, layout.platform) {
            return violation();
        }
    } else if normalized_overlaps(&alt_canon, staging_root, layout.platform) {
        return violation();
    }
    if is_hard_protected_path(layout.platform, resolved_alt)
        || is_hard_protected_path(layout.platform, &alt_canon)
    {
        return violation();
    }
    Ok(())
}

fn observe_selected_candidates(
    container_root: &Path,
    selected_rels: &[String],
    overrides: &ReadOnlyOverrides,
) -> Result<Observation, String> {
    let mut entries = BTreeMap::new();
    for norm in selected_rels {
        let selected_dir = container_root.join(norm);
        let sub_observation = observe_entries(&selected_dir, overrides)?;
        let mut stream: Vec<u8> = Vec::new();
        for (sub_rel, sub_entry) in &sub_observation.entries {
            if sub_entry.is_dir {
                continue;
            }
            stream.extend_from_slice(sub_rel.as_bytes());
            stream.push(0);
            stream.extend_from_slice(sub_entry.physical_identity.as_str().as_bytes());
            stream.push(0);
        }
        let dir_digest = diff_core::ContentRevision::of_bytes(&stream);
        entries.insert(
            norm.clone(),
            ObservedEntry {
                physical_identity: dir_digest.clone(),
                source_revision: dir_digest,
                size_bytes: 0,
                is_dir: true,
                read_only: false,
            },
        );
        for (sub_rel, sub_entry) in sub_observation.entries {
            entries.insert(format!("{}/{}", norm, sub_rel), sub_entry);
        }
    }
    Ok(Observation { entries })
}

/// Returns true when the raw path has a Windows drive prefix.
fn has_windows_drive_prefix(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Normalizes and validates a selected relative path.
fn normalize_selected_rel_path(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("selected_rel_path must not be empty".to_string());
    }
    if raw.contains('<') || raw.contains('>') {
        return Err(format!("selected_rel_path contains placeholder: {}", raw));
    }
    if raw.starts_with('/') || raw.starts_with('\\') || has_windows_drive_prefix(raw) {
        return Err(format!("selected_rel_path must be relative: {}", raw));
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in raw.split(['/', '\\']) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(format!("selected_rel_path escapes workspace: {}", raw));
        }
        if part.contains(':') {
            return Err(format!(
                "selected_rel_path contains invalid component: {}",
                raw
            ));
        }
        parts.push(part);
    }
    if parts.is_empty() {
        return Err(format!("selected_rel_path must not be empty: {}", raw));
    }
    Ok(parts.join("/"))
}

/// Normalizes a path string to forward slashes for comparison.
fn normalized_rel_for_compare(raw: &str) -> String {
    raw.split(['/', '\\'])
        .filter(|part| !part.is_empty() && *part != ".")
        .collect::<Vec<_>>()
        .join("/")
}

/// Returns true when a reported candidate matches the requested normalized path.
fn candidate_matches(candidate: &AppResidualCandidate, norm_rel: &str) -> bool {
    candidate.container_rel_path == norm_rel
        || normalized_rel_for_compare(&candidate.container_rel_path) == norm_rel
}

/// Redacts a session path so no host absolute path is returned.
#[cfg(feature = "directory")]
fn redact_session_path(path: &Path, layout: &PlatformLayout, staging_root: &Path) -> String {
    let norm = normalize_path_string(path);
    let ci = layout.platform == TargetPlatform::Windows;
    let staging_norm = normalize_path_string(staging_root);
    if let Some(rel) = strip_prefix_boundary(&norm, &staging_norm, ci) {
        let rel = rel.trim_start_matches('/').to_string();
        let text = if rel.is_empty() {
            "<STAGING>".to_string()
        } else {
            format!("<STAGING>/{}", rel)
        };
        return redact_text(&text, layout);
    }
    let container_norm = normalize_path_string(&layout.container_root);
    if let Some(rel) = strip_prefix_boundary(&norm, &container_norm, ci) {
        let rel = rel.trim_start_matches('/').to_string();
        let text = if rel.is_empty() {
            "<CONTAINER>".to_string()
        } else {
            rel
        };
        return redact_text(&text, layout);
    }
    let home_norm = normalize_path_string(&layout.home_dir);
    if let Some(rel) = strip_prefix_boundary(&norm, &home_norm, ci) {
        let rel = rel.trim_start_matches('/').to_string();
        let text = if rel.is_empty() {
            "<HOME>".to_string()
        } else {
            format!("<HOME>/{}", rel)
        };
        return redact_text(&text, layout);
    }
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| "redacted".to_string());
    redact_text(&format!("<external>/{}", file_name), layout)
}

/// Sanitizes error text by redacting usernames and known absolute roots.
fn sanitize_session_error(
    layout: &PlatformLayout,
    staging_root: &Path,
    ledger_path: &Path,
    message: impl Into<String>,
) -> String {
    let raw_message: String = message.into();
    let mut text = raw_message.replace('\\', "/");
    text = text.replace("//?/", "").replace("//./", "");

    let mut replacements: Vec<(String, String)> = Vec::new();
    let mut push_path = |path: &Path, placeholder: &str| {
        let norm = normalize_path_string(path)
            .replace('\\', "/")
            .replace("//?/", "")
            .replace("//./", "");
        if !norm.is_empty() {
            replacements.push((norm, placeholder.to_string()));
        }
        let raw = path
            .to_string_lossy()
            .replace('\\', "/")
            .replace("//?/", "")
            .replace("//./", "");
        if !raw.is_empty() {
            replacements.push((raw, placeholder.to_string()));
        }
    };

    push_path(ledger_path, "<LEDGER>");
    push_path(staging_root, "<STAGING>");
    push_path(&layout.container_root, "<SANDBOX>");
    push_path(&layout.home_dir, "<HOME>");
    for (root, placeholder) in root_mappings(layout) {
        push_path(Path::new(&root), placeholder);
    }
    push_path(&std::env::temp_dir(), "<TEMP>");
    push_path(&home_from_env(), "<HOME>");

    replacements.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
    for (needle, placeholder) in &replacements {
        if !needle.is_empty() {
            text = replace_ascii_case_insensitive(&text, needle, placeholder);
        }
    }
    redact_text(&text, layout)
}

/// Computes the deterministic confirmation token for a quarantine plan.
#[allow(clippy::too_many_arguments)]
fn compute_plan_confirmation_token(
    schema_version: &str,
    platform: TargetPlatform,
    layout_fp: &str,
    selected_rel_paths: &[String],
    manifest_digest: &str,
    total_logical_bytes: u64,
    total_allocated_bytes: u64,
    candidate_audits: &[AppResidualCandidate],
) -> String {
    let mut selected = selected_rel_paths.to_vec();
    selected.sort();
    let mut candidates: Vec<&AppResidualCandidate> = candidate_audits.iter().collect();
    candidates.sort_by(|left, right| {
        left.container_rel_path
            .cmp(&right.container_rel_path)
            .then_with(|| left.candidate_id.cmp(&right.candidate_id))
    });

    let mut seed = String::new();
    seed.push_str(schema_version);
    seed.push('\n');
    seed.push_str(platform.as_str());
    seed.push('\n');
    seed.push_str(layout_fp);
    seed.push('\n');
    for path in &selected {
        seed.push_str(path);
        seed.push('\n');
    }
    seed.push_str(manifest_digest);
    seed.push('\n');
    seed.push_str(&total_logical_bytes.to_string());
    seed.push('\n');
    seed.push_str(&total_allocated_bytes.to_string());
    seed.push('\n');
    for candidate in candidates {
        seed.push_str(&candidate.container_rel_path);
        seed.push('=');
        seed.push_str(candidate.audit.snapshot_fingerprint.as_str());
        seed.push('\n');
    }
    diff_core::ContentRevision::of_bytes(seed.as_bytes())
        .as_str()
        .to_string()
}

/// Validates a candidate directory's live filesystem containment and type.
fn validate_candidate_directory(
    layout: &PlatformLayout,
    candidate_abs: &Path,
    norm_rel: &str,
) -> Result<(), String> {
    let metadata = fs::symlink_metadata(candidate_abs)
        .map_err(|_| format!("candidate_missing: {}", norm_rel))?;
    if is_link_or_reparse(&metadata) || !metadata.is_dir() {
        return Err(format!(
            "protected_path: not a real directory: {}",
            norm_rel
        ));
    }
    if symlink_component_below(&layout.container_root, candidate_abs, layout.platform) {
        return Err(format!(
            "protected_path: symlink component below container: {}",
            norm_rel
        ));
    }
    let root_canon = fs::canonicalize(&layout.container_root)
        .map_err(|_| "candidate containment verification failed".to_string())?;
    let candidate_canon = fs::canonicalize(candidate_abs)
        .map_err(|_| format!("candidate_containment_failed: {}", norm_rel))?;
    if candidate_canon == root_canon || !candidate_canon.starts_with(&root_canon) {
        return Err(format!(
            "protected_path: candidate escapes container: {}",
            norm_rel
        ));
    }
    if is_hard_protected_path(layout.platform, candidate_abs) {
        return Err(format!("protected_path: hard protected path: {}", norm_rel));
    }
    Ok(())
}

impl AppResidualCleanupSession {
    /// Creates a new cleanup session for app residual candidates.
    pub fn new(
        layout: PlatformLayout,
        staging_root: PathBuf,
        keep_rules: KeepRuleSet,
        savings_ledger_path: Option<PathBuf>,
    ) -> Self {
        Self {
            layout,
            staging_root,
            keep_rules,
            savings_ledger_path,
        }
    }

    /// Returns the savings ledger path, falling back to the default staging location.
    pub fn resolved_ledger_path(&self) -> PathBuf {
        match &self.savings_ledger_path {
            Some(path) => path.clone(),
            None => self.staging_root.join(DEFAULT_LEDGER_REL_PATH),
        }
    }

    /// Sanitizes an error message for this session.
    fn sanitize_error(&self, message: impl Into<String>) -> String {
        sanitize_session_error(
            &self.layout,
            &self.staging_root,
            &self.resolved_ledger_path(),
            message,
        )
    }

    /// Returns true when the quarantine journal exists in staging.
    fn journal_exists(&self) -> bool {
        self.staging_root
            .join(JOURNAL_DIR_NAME)
            .join(JOURNAL_FILE_NAME)
            .is_file()
    }

    /// Returns the redacted relative journal path.
    fn journal_rel_path(&self) -> String {
        format!("<STAGING>/{}/{}", JOURNAL_DIR_NAME, JOURNAL_FILE_NAME)
    }

    /// Returns the budget snapshot to use for executor operations, enforcing live checks first.
    fn resolve_executor_budget_snapshot(
        &self,
        required_bytes: u64,
    ) -> Result<BudgetSnapshot, String> {
        let (_budget, live_snapshot, _) = probe_cleanup_budget_and_volume(
            &self.layout.container_root,
            &self.staging_root,
            required_bytes,
        )?;
        let budget_path = self
            .staging_root
            .join(JOURNAL_DIR_NAME)
            .join(BUDGET_FILE_NAME);
        if budget_path.is_file() {
            let bytes = fs::read(&budget_path).map_err(|error| {
                self.sanitize_error(format!(
                    "budget_blocked: unable to read persisted staging budget: {}",
                    error
                ))
            })?;
            let existing: BudgetSnapshot = serde_json::from_slice(&bytes).map_err(|error| {
                self.sanitize_error(format!(
                    "budget_blocked: invalid persisted staging budget: {}",
                    error
                ))
            })?;
            if !existing.same_volume {
                return Err(
                    "budget_blocked: persisted staging budget is not same_volume".to_string(),
                );
            }
            return Ok(existing);
        }
        Ok(live_snapshot)
    }

    /// Classifies a live candidate path and applies active-running cache semantics.
    fn classify_live_target(
        &self,
        candidate_abs: &Path,
        norm: &str,
        live_inventory: &InstalledAppInventory,
    ) -> Result<ScanTarget, String> {
        let mut target = classify_extra_path(candidate_abs, &self.layout)
            .map_err(|reason| format!("protected_path: {} ({})", norm, reason))?;
        if target.internal_cache {
            target.parent_running = live_inventory.is_active_running(&target.app_name);
        }
        Ok(target)
    }

    /// Re-evaluates one candidate against the live filesystem and inventory.
    fn evaluate_live_candidate_for_session(
        &self,
        candidate_abs: &Path,
        norm: &str,
        live_inventory: &InstalledAppInventory,
    ) -> Result<AppResidualCandidate, String> {
        let target = self.classify_live_target(candidate_abs, norm, live_inventory)?;
        let live_config = ResidualScanConfig {
            layout: self.layout.clone(),
            keep_rules: self.keep_rules.clone(),
            include_active_and_protected: true,
            extra_candidate_dirs: Vec::new(),
        };
        Ok(evaluate_target(
            &target,
            &self.layout,
            live_inventory,
            &live_config,
        ))
    }

    /// Prepares a read-only quarantine plan for the selected residual candidates.
    pub fn prepare_quarantine(
        &self,
        scan: &AppResidualScanReport,
        selected_rel_paths: &[String],
    ) -> Result<ResidualQuarantinePlan, String> {
        if selected_rel_paths.is_empty() {
            return Err("selected_rel_paths must not be empty".to_string());
        }
        if scan.schema_version != APP_RESIDUAL_SCAN_SCHEMA_VERSION {
            return Err("plan_mismatch: scan schema_version mismatch".to_string());
        }
        if scan.platform != self.layout.platform {
            return Err("plan_mismatch: scan platform does not match session".to_string());
        }
        let session_layout_fingerprint = layout_fingerprint(&self.layout);
        if scan.layout_fingerprint.is_empty()
            || scan.layout_fingerprint != session_layout_fingerprint
        {
            return Err("plan_mismatch: scan report does not match session layout".to_string());
        }

        let mut seen = BTreeSet::new();
        let mut normalized_paths = Vec::with_capacity(selected_rel_paths.len());
        for raw in selected_rel_paths {
            let norm = normalize_selected_rel_path(raw)?;
            if !seen.insert(norm.clone()) {
                return Err(format!("duplicate selected_rel_path: {}", norm));
            }
            normalized_paths.push(norm);
        }

        let live_inventory = discover_installed_apps_readonly(&self.layout);

        let mut selected_pairs: Vec<(String, AppResidualCandidate)> = Vec::new();
        for norm in normalized_paths {
            let candidate = scan
                .candidates
                .iter()
                .find(|candidate| candidate_matches(candidate, &norm))
                .cloned()
                .ok_or_else(|| format!("candidate_not_found: {}", norm))?;
            let candidate_abs = self.layout.container_root.join(&norm);
            validate_candidate_directory(&self.layout, &candidate_abs, &norm)?;

            let live =
                self.evaluate_live_candidate_for_session(&candidate_abs, &norm, &live_inventory)?;
            match live.risk_tier {
                ResidualRiskTier::ActiveAppData => {
                    return Err(format!("active_app_protected: {}", norm));
                }
                ResidualRiskTier::SystemOrPersonalProtected => {
                    let mixed = live.audit.locked_mixed_directory
                        || live.audit.protected_file_count > 0
                        || live.sensitive_data_count > 0
                        || live.unrecognized_file_count > 0;
                    if mixed {
                        return Err(format!("protected_path: {} mixed_directory_locked", norm));
                    }
                    return Err(format!("protected_path: {}", norm));
                }
                ResidualRiskTier::SafeAppCache | ResidualRiskTier::OrphanAppResidual => {}
            }
            if live.sensitive_data_count > 0
                || live.unrecognized_file_count > 0
                || residual_audit_blocked(&live.audit)
            {
                return Err(format!("protected_path: {} mixed_directory_locked", norm));
            }

            match candidate.risk_tier {
                ResidualRiskTier::ActiveAppData => {
                    return Err(format!(
                        "active_app_protected: {}",
                        candidate.container_rel_path
                    ));
                }
                ResidualRiskTier::SystemOrPersonalProtected => {
                    let mixed = candidate.audit.locked_mixed_directory
                        || candidate.audit.protected_file_count > 0;
                    let suffix = if mixed { " mixed_directory_locked" } else { "" };
                    return Err(format!(
                        "protected_path: {}{}",
                        candidate.container_rel_path, suffix
                    ));
                }
                ResidualRiskTier::SafeAppCache | ResidualRiskTier::OrphanAppResidual => {}
            }
            if candidate.sensitive_data_count > 0 {
                return Err(format!(
                    "protected_path: sensitive data present in {}",
                    candidate.container_rel_path
                ));
            }
            if residual_audit_blocked(&candidate.audit) {
                return Err(format!(
                    "protected_path: blocked audit for {}",
                    candidate.container_rel_path
                ));
            }
            let audit_workspace = choose_audit_workspace(&candidate_abs, &self.layout);
            let reverify = reverify_directory_before_cleanup(
                &audit_workspace,
                &candidate_abs,
                &self.keep_rules,
                &candidate.audit,
            );
            if reverify.drifted {
                return Err(format!("toctou_drift: {}", norm));
            }
            if residual_audit_blocked(&reverify.current_audit) {
                return Err(format!("toctou_drift: audit changed for {}", norm));
            }
            let (reverify_sensitive, _) = inspect_residual_files(&candidate_abs);
            if reverify_sensitive > 0 {
                return Err(format!("toctou_drift: sensitive file detected in {}", norm));
            }
            selected_pairs.push((norm, candidate));
        }
        selected_pairs.sort_by(|left, right| left.0.cmp(&right.0));

        let selected_rels: Vec<String> = selected_pairs
            .iter()
            .map(|(norm, _)| norm.clone())
            .collect();
        let observation = observe_selected_candidates(
            &self.layout.container_root,
            &selected_rels,
            &ReadOnlyOverrides::default(),
        )
        .map_err(|error| self.sanitize_error(format!("observe_failed: {}", error)))?;

        let mut items = Vec::with_capacity(selected_pairs.len());
        for (norm, candidate) in &selected_pairs {
            let observed = observation
                .entries
                .get(norm)
                .or_else(|| {
                    observation
                        .entries
                        .iter()
                        .find(|(key, _)| normalized_rel_for_compare(key) == *norm)
                        .map(|(_, value)| value)
                })
                .ok_or_else(|| format!("observe_failed: selected path not observed: {}", norm))?;
            items.push(CleanupItemRequest {
                rel_path: norm.clone(),
                physical_identity: observed.physical_identity.clone(),
                source_revision: observed.source_revision.clone(),
                declared_bytes: candidate.audit.total_logical_bytes,
                exact_match: true,
                keep_marked: false,
            });
        }

        let required_bytes = selected_pairs.iter().fold(0u64, |total, (_, candidate)| {
            total.saturating_add(candidate.audit.total_logical_bytes)
        });
        let (cleanup_budget, _, same_volume_ok) = probe_cleanup_budget_and_volume(
            &self.layout.container_root,
            &self.staging_root,
            required_bytes,
        )?;
        let now_unix_seconds = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs() as i64)
            .unwrap_or(0);
        let mut request = CleanupRequest {
            root: self.layout.container_root.clone(),
            staging_root: self.staging_root.clone(),
            items,
            authorization: None,
            budget: cleanup_budget,
            same_volume: same_volume_ok,
            now_unix_seconds,
            protected_rel_paths: Vec::new(),
        };
        let manifest_digest = canonical_manifest_digest(&request);
        request.authorization = Some(CleanupAuthorization {
            authorized: true,
            actor_subject: "diffspan.app_residual".to_string(),
            manifest_digest: manifest_digest.clone(),
            deadline_unix_seconds: now_unix_seconds + 3600,
            allowed_actions: vec!["quarantine".to_string()],
        });
        let preflight = plan_cleanup_preflight(&request, &observation);
        if let Some(blocker) = preflight
            .blockers
            .iter()
            .find(|blocker| blocker.code != BlockerCode::LastRemainingCopy.as_str())
        {
            return Err(format!("preflight_blocked: {}", blocker.code));
        }
        if !preflight.conflicts.is_empty() {
            return Err("preflight_conflict: cleanup conflicts detected".to_string());
        }
        if preflight.execution_order.is_empty() {
            return Err("preflight_empty: no executable cleanup items".to_string());
        }

        let selected_rel_paths: Vec<String> = selected_pairs
            .iter()
            .map(|(norm, _)| norm.clone())
            .collect();
        let candidate_audits: Vec<AppResidualCandidate> = selected_pairs
            .iter()
            .map(|(_, candidate)| candidate.clone())
            .collect();
        let total_logical_bytes = candidate_audits.iter().fold(0u64, |total, candidate| {
            total.saturating_add(candidate.audit.total_logical_bytes)
        });
        let total_allocated_bytes = candidate_audits.iter().fold(0u64, |total, candidate| {
            total.saturating_add(candidate.audit.total_allocated_bytes)
        });
        let allocated_bytes_verified = candidate_audits
            .iter()
            .all(|candidate| candidate.audit.allocated_bytes_verified);
        let manifest_digest_string = manifest_digest.as_str().to_string();
        let confirmation_token = compute_plan_confirmation_token(
            RESIDUAL_QUARANTINE_PLAN_SCHEMA,
            self.layout.platform,
            &session_layout_fingerprint,
            &selected_rel_paths,
            &manifest_digest_string,
            total_logical_bytes,
            total_allocated_bytes,
            &candidate_audits,
        );

        Ok(ResidualQuarantinePlan {
            schema_version: RESIDUAL_QUARANTINE_PLAN_SCHEMA.to_string(),
            platform: self.layout.platform,
            layout_fingerprint: session_layout_fingerprint,
            confirmation_token,
            manifest_digest: manifest_digest_string,
            selected_rel_paths,
            total_logical_bytes,
            total_allocated_bytes,
            allocated_bytes_verified,
            preflight,
            candidate_audits,
        })
    }

    /// Re-verifies every candidate bound to a plan before touching disk.
    fn verify_plan_candidates_before_execution(
        &self,
        plan: &ResidualQuarantinePlan,
    ) -> Result<(), String> {
        let live_inventory = discover_installed_apps_readonly(&self.layout);
        for candidate in &plan.candidate_audits {
            let norm = normalize_selected_rel_path(&candidate.container_rel_path)?;
            let candidate_abs = self.layout.container_root.join(&norm);
            validate_candidate_directory(&self.layout, &candidate_abs, &norm)?;

            // Step A: reject active application data before any TOCTOU shortcut.
            let target = self.classify_live_target(&candidate_abs, &norm, &live_inventory)?;
            let active_app = target.category == RootCategory::AppData
                && !is_generic_name(&target.app_name)
                && (live_inventory.matches_app(&target.app_name)
                    || live_inventory.is_active_running(&target.app_name));
            let active_cache =
                target.category == RootCategory::AppDataInternalCache && target.parent_running;
            if active_app || active_cache {
                return Err(format!("active_app_protected: {}", norm));
            }

            // Step B: preserve genuine TOCTOU drift reporting for safe caches.
            let audit_workspace = choose_audit_workspace(&candidate_abs, &self.layout);
            let reverify = reverify_directory_before_cleanup(
                &audit_workspace,
                &candidate_abs,
                &self.keep_rules,
                &candidate.audit,
            );
            if reverify.drifted {
                return Err(format!("toctou_drift: {}", norm));
            }

            // Step C: full server-side live re-evaluation of the candidate.
            let live =
                self.evaluate_live_candidate_for_session(&candidate_abs, &norm, &live_inventory)?;
            if matches!(live.risk_tier, ResidualRiskTier::ActiveAppData) {
                return Err(format!("active_app_protected: {}", norm));
            } else if matches!(live.risk_tier, ResidualRiskTier::SystemOrPersonalProtected) {
                if live.audit.locked_mixed_directory
                    || live.audit.protected_file_count > 0
                    || live.sensitive_data_count > 0
                    || live.unrecognized_file_count > 0
                {
                    return Err(format!("protected_path: {} mixed_directory_locked", norm));
                }
                return Err(format!("protected_path: {}", norm));
            } else if matches!(
                live.risk_tier,
                ResidualRiskTier::SafeAppCache | ResidualRiskTier::OrphanAppResidual
            ) {
                if live.sensitive_data_count > 0
                    || live.unrecognized_file_count > 0
                    || residual_audit_blocked(&live.audit)
                {
                    return Err(format!("protected_path: {} mixed_directory_locked", norm));
                }
            } else {
                return Err(format!("protected_path: {}", norm));
            }

            // Defense in depth: reject forged plan snapshots even if live checks pass.
            if !matches!(
                candidate.risk_tier,
                ResidualRiskTier::SafeAppCache | ResidualRiskTier::OrphanAppResidual
            ) {
                return Err(format!(
                    "protected_path: plan contains non-removable candidate {}",
                    candidate.container_rel_path
                ));
            }
            if candidate.sensitive_data_count > 0
                || candidate.unrecognized_file_count > 0
                || residual_audit_blocked(&candidate.audit)
            {
                return Err(format!(
                    "protected_path: plan candidate audit is blocked: {}",
                    candidate.container_rel_path
                ));
            }
        }
        Ok(())
    }

    /// Executes a prepared quarantine plan after explicit confirmation.
    pub fn confirm_quarantine(
        &self,
        plan: &ResidualQuarantinePlan,
        confirmation_token: &str,
        explicit_confirm: bool,
    ) -> Result<ResidualQuarantineReceipt, String> {
        if !explicit_confirm {
            return Err("explicit_confirmation_required".to_string());
        }
        if confirmation_token.is_empty() {
            return Err("confirmation_token_required".to_string());
        }
        if confirmation_token != plan.confirmation_token {
            return Err("confirmation_token_mismatch".to_string());
        }
        if plan.schema_version != RESIDUAL_QUARANTINE_PLAN_SCHEMA {
            return Err("plan_mismatch: plan schema_version mismatch".to_string());
        }
        if plan.platform != self.layout.platform {
            return Err("plan_mismatch: plan platform does not match session".to_string());
        }
        let session_layout_fp = layout_fingerprint(&self.layout);
        if plan.layout_fingerprint.is_empty() || plan.layout_fingerprint != session_layout_fp {
            return Err("plan_mismatch: plan does not match session layout".to_string());
        }
        if plan.selected_rel_paths.is_empty() {
            return Err("selected_rel_paths must not be empty".to_string());
        }
        if plan.candidate_audits.len() != plan.selected_rel_paths.len() {
            return Err("plan_candidate_count_mismatch".to_string());
        }
        if plan.manifest_digest != plan.preflight.manifest_digest.as_str() {
            return Err("plan_manifest_mismatch".to_string());
        }

        let mut selected_set = BTreeSet::new();
        for raw in &plan.selected_rel_paths {
            let norm = normalize_selected_rel_path(raw)?;
            if !selected_set.insert(norm) {
                return Err("plan_contains_duplicate_paths".to_string());
            }
        }
        for candidate in &plan.candidate_audits {
            let norm = normalize_selected_rel_path(&candidate.container_rel_path)?;
            if !selected_set.contains(&norm) {
                return Err(format!("plan_candidate_not_selected: {}", norm));
            }
        }
        for item in &plan.preflight.execution_order {
            let norm = normalize_selected_rel_path(&item.rel_path)?;
            if !selected_set.contains(&norm) {
                return Err(format!("preflight_plan_mismatch: {}", norm));
            }
        }
        let expected_token = compute_plan_confirmation_token(
            &plan.schema_version,
            plan.platform,
            &plan.layout_fingerprint,
            &plan.selected_rel_paths,
            &plan.manifest_digest,
            plan.total_logical_bytes,
            plan.total_allocated_bytes,
            &plan.candidate_audits,
        );
        if expected_token != plan.confirmation_token {
            return Err("confirmation_token_mismatch".to_string());
        }
        if let Some(blocker) = plan
            .preflight
            .blockers
            .iter()
            .find(|blocker| blocker.code != BlockerCode::LastRemainingCopy.as_str())
        {
            return Err(format!("preflight_blocked: {}", blocker.code));
        }
        if !plan.preflight.conflicts.is_empty() {
            return Err("preflight_conflict: cleanup conflicts detected".to_string());
        }
        if plan.preflight.execution_order.is_empty() {
            return Err("preflight_empty: no executable cleanup items".to_string());
        }

        self.verify_plan_candidates_before_execution(plan)?;

        let budget_snapshot = self.resolve_executor_budget_snapshot(plan.total_logical_bytes)?;
        let mut executor = QuarantineSandboxExecutor::open(
            &self.layout.container_root,
            &self.staging_root,
            budget_snapshot,
            ReadOnlyOverrides::default(),
        )
        .map_err(|error| self.sanitize_error(format!("quarantine_open_failed: {}", error)))?;

        let report: RunReport = if plan.preflight.executable {
            executor
                .quarantine_plan(&plan.preflight)
                .map_err(|error| self.sanitize_error(format!("quarantine_failed: {}", error)))?
        } else {
            let mut outcomes = Vec::new();
            let mut quarantined_bytes = 0u64;
            for item in &plan.preflight.execution_order {
                let outcome = executor.quarantine_item(&item.rel_path).map_err(|error| {
                    self.sanitize_error(format!("quarantine_failed: {}", error))
                })?;
                quarantined_bytes = quarantined_bytes.saturating_add(outcome.quarantined_bytes);
                outcomes.push(outcome);
            }
            let journal_appended = outcomes
                .iter()
                .filter(|outcome| !outcome.already_quarantined)
                .count();
            RunReport {
                quarantined: outcomes,
                quarantined_bytes,
                reclaimed_bytes: 0,
                restored: Vec::new(),
                journal_appended,
            }
        };

        let execution_items: Vec<ResidualQuarantineItemExecution> = report
            .quarantined
            .iter()
            .map(|outcome| ResidualQuarantineItemExecution {
                rel_path: redact_text(&outcome.rel_path, &self.layout),
                staging_rel: redact_text(&outcome.staging_rel, &self.layout),
                quarantined_bytes: outcome.quarantined_bytes,
                reclaimed_bytes: 0,
                already_quarantined: outcome.already_quarantined,
            })
            .collect();
        let quarantined_paths: Vec<String> = report
            .quarantined
            .iter()
            .map(|outcome| redact_text(&outcome.rel_path, &self.layout))
            .collect();
        let execution = ResidualQuarantineExecution {
            quarantined: execution_items,
            quarantined_bytes: report.quarantined_bytes,
            reclaimed_bytes: 0,
            journal_appended: report.journal_appended,
        };
        Ok(ResidualQuarantineReceipt {
            schema_version: RESIDUAL_QUARANTINE_RECEIPT_SCHEMA.to_string(),
            platform: self.layout.platform,
            confirmation_token: plan.confirmation_token.clone(),
            quarantined_paths,
            quarantined_bytes: report.quarantined_bytes,
            reclaimed_bytes: 0,
            journal_rel_path: self.journal_rel_path(),
            execution,
        })
    }

    /// Restores a quarantined item, optionally to an alternate path.
    pub fn restore_quarantined(
        &self,
        rel_path: &str,
        alternate_path: Option<&Path>,
    ) -> Result<RestoreOutcome, String> {
        let norm = normalize_selected_rel_path(rel_path)?;
        let resolved_alternate: Option<PathBuf> = match alternate_path {
            Some(alternate) => {
                if alternate.as_os_str().is_empty() || has_parent_dir(alternate) {
                    return Err(
                        "alternate_path_invalid: parent directory components are not allowed"
                            .to_string(),
                    );
                }
                let resolved_alt = if alternate.is_absolute() {
                    alternate.to_path_buf()
                } else {
                    self.layout.container_root.join(alternate)
                };
                validate_alternate_restore_path(&self.layout, &self.staging_root, &resolved_alt)?;
                Some(resolved_alt)
            }
            None => None,
        };
        if !self.journal_exists() {
            return Err("no active quarantine items".to_string());
        }
        let mut executor = QuarantineSandboxExecutor::open(
            &self.layout.container_root,
            &self.staging_root,
            self.resolve_executor_budget_snapshot(0)?,
            ReadOnlyOverrides::default(),
        )
        .map_err(|error| self.sanitize_error(format!("quarantine_open_failed: {}", error)))?;
        let mut outcome = executor
            .restore_item(&norm, resolved_alternate.as_deref())
            .map_err(|error| self.sanitize_error(format!("restore_failed: {}", error)))?;
        outcome.rel_path = redact_text(&outcome.rel_path, &self.layout);
        Ok(outcome)
    }

    /// Prepares a read-only purge plan for quarantined items.
    pub fn prepare_purge(&self, rel_paths: Option<&[String]>) -> Result<PurgePlan, String> {
        let normalized: Option<Vec<String>> = match rel_paths {
            Some(paths) => {
                if paths.is_empty() {
                    return Err("rel_paths must not be empty".to_string());
                }
                let mut seen = BTreeSet::new();
                let mut normalized = Vec::with_capacity(paths.len());
                for raw in paths {
                    let norm = normalize_selected_rel_path(raw)?;
                    if seen.insert(norm.clone()) {
                        normalized.push(norm);
                    }
                }
                Some(normalized)
            }
            None => None,
        };
        if !self.journal_exists() {
            return Err("no active quarantine items".to_string());
        }
        let executor = QuarantineSandboxExecutor::open(
            &self.layout.container_root,
            &self.staging_root,
            self.resolve_executor_budget_snapshot(0)?,
            ReadOnlyOverrides::default(),
        )
        .map_err(|error| self.sanitize_error(format!("quarantine_open_failed: {}", error)))?;
        executor
            .prepare_purge(normalized.as_deref())
            .map_err(|error| self.sanitize_error(format!("prepare_purge_failed: {}", error)))
    }

    /// Confirms and executes a purge plan after explicit confirmation.
    pub fn confirm_purge(
        &self,
        plan: &PurgePlan,
        confirmation_token: &str,
        explicit_confirm: bool,
    ) -> Result<PurgeReceipt, String> {
        if !explicit_confirm {
            return Err("explicit_confirmation_required".to_string());
        }
        if plan.items.is_empty() {
            return Err("purge_plan_empty".to_string());
        }
        if confirmation_token.is_empty() {
            return Err("confirmation_token_required".to_string());
        }
        if confirmation_token != plan.confirmation_token {
            return Err("confirmation_token_mismatch".to_string());
        }
        if !self.journal_exists() {
            return Err("no active quarantine items".to_string());
        }

        let ledger_path = self.resolved_ledger_path();
        let _ = &ledger_path;
        #[cfg(feature = "directory")]
        {
            let ledger_file_exists = match fs::symlink_metadata(&ledger_path) {
                Ok(metadata) => {
                    if is_link_or_reparse(&metadata) || metadata.is_dir() {
                        return Err(
                            "savings_ledger_corrupt: ledger path is not a regular file".to_string()
                        );
                    }
                    metadata.is_file()
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
                Err(error) => {
                    return Err(self.sanitize_error(format!("savings_ledger_corrupt: {}", error)));
                }
            };
            if let Some(parent) = ledger_path.parent() {
                if !parent.as_os_str().is_empty() {
                    match fs::metadata(parent) {
                        Ok(metadata) if !metadata.is_dir() => {
                            return Err("savings_ledger_corrupt: ledger parent is not a directory"
                                .to_string());
                        }
                        Ok(_) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(error) => {
                            return Err(
                                self.sanitize_error(format!("savings_ledger_corrupt: {}", error))
                            );
                        }
                    }
                }
            }
            if ledger_file_exists {
                let loaded =
                    crate::workbench_hub::LongTermSavingsLedger::load_from_path(&ledger_path)
                        .map_err(|error| {
                            self.sanitize_error(format!("savings_ledger_corrupt: {}", error))
                        })?;
                let _ = loaded;
            }
        }

        let mut executor = QuarantineSandboxExecutor::open(
            &self.layout.container_root,
            &self.staging_root,
            self.resolve_executor_budget_snapshot(0)?,
            ReadOnlyOverrides::default(),
        )
        .map_err(|error| self.sanitize_error(format!("quarantine_open_failed: {}", error)))?;
        let requested_rels: Vec<String> = plan
            .items
            .iter()
            .map(|item| item.rel_path.clone())
            .collect();
        let expected_plan = executor
            .prepare_purge(Some(&requested_rels))
            .map_err(|error| self.sanitize_error(format!("plan_mismatch: {}", error)))?;
        if expected_plan.confirmation_token != plan.confirmation_token
            || expected_plan.items != plan.items
            || expected_plan.total_bytes != plan.total_bytes
        {
            return Err(
                "plan_mismatch: purge plan does not match active quarantine state".to_string(),
            );
        }
        #[allow(unused_mut)]
        let mut receipt = executor
            .confirm_purge(plan, confirmation_token, explicit_confirm)
            .map_err(|error| self.sanitize_error(format!("purge_failed: {}", error)))?;

        #[cfg(feature = "directory")]
        {
            let redacted_purged: Vec<String> = receipt
                .purged
                .iter()
                .map(|path| redact_text(path, &self.layout))
                .collect();
            let ledger_outcome: Result<
                (String, crate::cleanup_quarantine::PurgeLedgerSummary),
                String,
            > = (|| {
                let mut ledger =
                    crate::workbench_hub::LongTermSavingsLedger::load_from_path(&ledger_path)
                        .map_err(|error| {
                            self.sanitize_error(format!("savings_ledger_corrupt: {}", error))
                        })?;
                let event_id = format!("app-residual-purge-{}", plan.confirmation_token);
                let project_id = format!("app_residual:{}", self.layout.platform.as_str());
                let rel_label = if receipt.purged.len() == 1 {
                    receipt.purged[0].clone()
                } else {
                    receipt.purged.join(",")
                };
                let timestamp_unix_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|duration| duration.as_millis() as u64)
                    .unwrap_or(0);
                ledger
                    .record_purge_receipt(
                        &event_id,
                        &project_id,
                        &rel_label,
                        &receipt,
                        timestamp_unix_ms,
                    )
                    .map_err(|error| {
                        self.sanitize_error(format!("savings_ledger_write_failed: {}", error))
                    })?;
                ledger.save_to_path(&ledger_path).map_err(|error| {
                    self.sanitize_error(format!("savings_ledger_write_failed: {}", error))
                })?;
                let summary = ledger.summary();
                let ledger_summary = crate::cleanup_quarantine::PurgeLedgerSummary {
                    actually_freed_bytes: summary.actually_freed_bytes,
                    purged_events: summary.purged_events,
                    total_entries: summary.total_entries,
                    last_updated_unix_ms: summary.last_updated_unix_ms,
                };
                Ok((event_id, ledger_summary))
            })();
            match ledger_outcome {
                Ok((event_id, ledger_summary)) => {
                    receipt.ledger_path = Some(redact_session_path(
                        &ledger_path,
                        &self.layout,
                        &self.staging_root,
                    ));
                    receipt.ledger_event_id = Some(event_id);
                    receipt.ledger_summary = Some(ledger_summary);
                }
                Err(err) => {
                    return Err(self.sanitize_error(format!(
                        "savings_ledger_write_failed: permanent deletion already completed; purged_count={} deleted_logical_bytes={} freed_allocated_bytes={} purged_items=[{}] ledger_error={}",
                        receipt.purged.len(),
                        receipt.space_release_metrics.deleted_logical_bytes,
                        receipt.space_release_metrics.freed_allocated_bytes,
                        redacted_purged.join(","),
                        err
                    )));
                }
            }
        }

        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    use std::process::Command;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempTree {
        root: PathBuf,
    }

    impl TempTree {
        fn new(label: &str) -> Self {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let base = std::env::temp_dir();
            let mut root = base;
            for _ in 0..100 {
                let candidate = root.join(format!(
                    "diffspan-appres-{}-{}-{}",
                    label,
                    std::process::id(),
                    stamp
                ));
                if fs::create_dir(&candidate).is_ok() {
                    return Self { root: candidate };
                }
                root = candidate;
            }
            panic!("unable to create temporary test directory");
        }

        fn path(&self) -> &Path {
            &self.root
        }
    }

    impl Drop for TempTree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn mkdir(path: &Path) {
        fs::create_dir_all(path).expect("create test directory");
    }

    fn write_file(path: &Path, bytes: &[u8]) {
        if let Some(parent) = path.parent() {
            mkdir(parent);
        }
        fs::write(path, bytes).expect("write test file");
    }

    fn sample_layout(
        container: PathBuf,
        home: PathBuf,
        platform: TargetPlatform,
    ) -> PlatformLayout {
        PlatformLayout {
            platform,
            container_root: container,
            home_dir: home,
            app_data_roots: Vec::new(),
            cache_roots: Vec::new(),
            temp_roots: Vec::new(),
            installed_app_roots: Vec::new(),
            explicit_installed_apps: Vec::new(),
            active_running_apps: Vec::new(),
        }
    }

    fn find_candidate<'a>(
        report: &'a AppResidualScanReport,
        display_path: &str,
    ) -> &'a AppResidualCandidate {
        report
            .candidates
            .iter()
            .find(|c| c.display_path == display_path)
            .unwrap_or_else(|| {
                panic!(
                    "candidate {display_path} not found; candidates: {:?}",
                    report
                        .candidates
                        .iter()
                        .map(|c| (&c.display_path, c.risk_tier))
                        .collect::<Vec<_>>()
                )
            })
    }

    fn write_desktop(path: &Path) {
        write_file(
            path,
            b"[Desktop Entry]\nName=Note App\nExec=/usr/bin/noteapp --open %U\nStartupWMClass=noteapp\nIcon=noteapp\nX-Flatpak=org.example.NoteApp\n",
        );
    }

    #[test]
    fn windows_simulated_tree_classifies_active_cache_orphan_mixed_and_protected() {
        let tree = TempTree::new("win");
        let root = tree.path().to_path_buf();
        let home = root.join("Users").join("alice");
        let appdata = home.join("AppData").join("Roaming");
        let localappdata = home.join("AppData").join("Local");
        let program_files = root.join("Program Files");

        // Installed ActiveApp with one executable.
        mkdir(&program_files.join("ActiveApp"));
        write_file(
            &program_files.join("ActiveApp").join("ActiveApp.exe"),
            b"MZ",
        );

        mkdir(&appdata.join("ActiveApp"));
        write_file(&appdata.join("ActiveApp").join("state.dat"), b"state");

        let gpu = localappdata.join("ActiveApp").join("GPUCache");
        mkdir(&gpu);
        write_file(&gpu.join("shader_0.bin"), b"shader");
        write_file(&gpu.join("index.dat"), b"idx");

        let temp_dir = localappdata.join("Temp");
        let cache_pack = temp_dir.join("CachePack");
        mkdir(&cache_pack);
        write_file(&cache_pack.join("pack.tmp"), b"tmp");

        mkdir(&appdata.join("OldUninstalledApp"));
        write_file(&appdata.join("OldUninstalledApp").join("app.log"), b"log");
        write_file(&appdata.join("OldUninstalledApp").join("state.dat"), b"st");

        mkdir(&appdata.join("OldAppWithWork"));
        write_file(&appdata.join("OldAppWithWork").join("report.docx"), b"doc");
        write_file(
            &appdata.join("OldAppWithWork").join("weights.safetensors"),
            b"weights",
        );

        mkdir(&appdata.join("OldAppWithVault"));
        write_file(
            &appdata.join("OldAppWithVault").join("vault.kdbx"),
            b"vault",
        );
        write_file(&appdata.join("OldAppWithVault").join("key.pem"), b"key");

        mkdir(&appdata.join("Microsoft"));
        write_file(&appdata.join("Microsoft").join("app.log"), b"log");

        mkdir(&home.join("Documents"));
        write_file(&home.join("Documents").join("letter.docx"), b"doc");

        mkdir(&home.join(".ssh"));
        write_file(&home.join(".ssh").join("id_rsa"), b"key");

        mkdir(&home.join(".diffspan"));
        write_file(&home.join(".diffspan").join("state.dat"), b"st");

        let mut layout = sample_layout(root.clone(), home.clone(), TargetPlatform::Windows);
        layout.app_data_roots = vec![appdata.clone(), localappdata.clone()];
        layout.temp_roots = vec![temp_dir.clone()];
        layout.installed_app_roots = vec![program_files.clone()];

        let config = ResidualScanConfig {
            layout,
            keep_rules: KeepRuleSet::default(),
            include_active_and_protected: true,
            extra_candidate_dirs: Vec::new(),
        };
        let report = scan_app_residuals_readonly(&config).expect("scan succeeds");
        assert_eq!(report.schema_version, APP_RESIDUAL_SCAN_SCHEMA_VERSION);
        assert!(report.host_paths_redacted);

        let active = find_candidate(&report, "<APPDATA>/ActiveApp");
        assert_eq!(active.risk_tier, ResidualRiskTier::ActiveAppData);
        assert!(!active.preselected);

        let cache = find_candidate(&report, "<LOCALAPPDATA>/ActiveApp/GPUCache");
        assert_eq!(cache.risk_tier, ResidualRiskTier::SafeAppCache);
        assert!(!cache.preselected);
        assert!(!cache.audit.safe_to_auto_delete);

        let temp_cache = find_candidate(&report, "<TEMP>/CachePack");
        assert_eq!(temp_cache.risk_tier, ResidualRiskTier::SafeAppCache);
        assert!(temp_cache.preselected);
        assert!(temp_cache.audit.safe_to_auto_delete);

        let orphan = find_candidate(&report, "<APPDATA>/OldUninstalledApp");
        assert_eq!(orphan.risk_tier, ResidualRiskTier::OrphanAppResidual);
        assert!(!orphan.preselected);
        assert!(orphan.orphan_hint);

        let mixed = find_candidate(&report, "<APPDATA>/OldAppWithWork");
        assert_eq!(mixed.risk_tier, ResidualRiskTier::SystemOrPersonalProtected);
        assert!(mixed.audit.protected_file_count >= 2);

        let vault = find_candidate(&report, "<APPDATA>/OldAppWithVault");
        assert_eq!(vault.risk_tier, ResidualRiskTier::SystemOrPersonalProtected);
        assert!(vault.sensitive_data_count >= 2);

        for path in [
            "<APPDATA>/Microsoft",
            "<HOME>/Documents",
            "<HOME>/.ssh",
            "<HOME>/.diffspan",
        ] {
            let candidate = find_candidate(&report, path);
            assert_eq!(
                candidate.risk_tier,
                ResidualRiskTier::SystemOrPersonalProtected,
                "{path}"
            );
            assert!(!candidate.preselected);
        }
    }

    #[test]
    fn macos_simulated_tree_parses_xml_info_plist_and_protects_apple_sensitive_dirs() {
        let tree = TempTree::new("mac");
        let root = tree.path().to_path_buf();
        let home = root.join("Users").join("alice");
        let apps = root.join("Applications");
        let app_support = home.join("Library").join("Application Support");
        let caches = home.join("Library").join("Caches");

        // XML Info.plist application.
        let focus = apps.join("AcmeFocus.app");
        write_file(
            &focus.join("Contents").join("Info.plist"),
            b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist><dict><key>CFBundleIdentifier</key><string>com.acme.focus</string><key>CFBundleName</key><string>Acme Focus</string></dict></plist>",
        );
        // Binary plist application; fallback to .app directory name.
        let binary = apps.join("BinaryTool.app");
        write_file(
            &binary.join("Contents").join("Info.plist"),
            b"bplist00\x01\x02\x03binary",
        );
        // CDATA plist application.
        let cdata_tool = apps.join("CDataTool.app");
        write_file(
            &cdata_tool.join("Contents").join("Info.plist"),
            b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist><dict><key>CFBundleIdentifier</key><string><![CDATA[com.acme.cdata]]></string></dict></plist>",
        );

        mkdir(&app_support.join("com.acme.focus"));
        write_file(
            &app_support.join("com.acme.focus").join("state.dat"),
            b"state",
        );

        mkdir(&caches.join("com.acme.focus"));
        write_file(
            &caches.join("com.acme.focus").join("cache_001.cache"),
            b"cache",
        );

        mkdir(&app_support.join("com.acme.cdata"));
        write_file(
            &app_support.join("com.acme.cdata").join("state.dat"),
            b"state",
        );

        mkdir(&app_support.join("OldMacTool"));
        write_file(&app_support.join("OldMacTool").join("app.log"), b"log");

        mkdir(&home.join("Library").join("Keychains"));
        write_file(
            &home
                .join("Library")
                .join("Keychains")
                .join("login.keychain-db"),
            b"key",
        );
        mkdir(&home.join("Library").join("Safari"));
        write_file(
            &home.join("Library").join("Safari").join("history.db"),
            b"db",
        );
        mkdir(&caches.join("com.apple.CloudKit"));
        write_file(
            &caches.join("com.apple.CloudKit").join("cache_001.cache"),
            b"cache",
        );
        mkdir(&caches.join("CloudKit"));
        write_file(&caches.join("CloudKit").join("c.cache"), b"cache");
        mkdir(&caches.join("Apple"));
        write_file(&caches.join("Apple").join("a.cache"), b"cache");
        let group_containers = home.join("Library").join("Group Containers");
        mkdir(&group_containers.join("g.dat"));
        write_file(&group_containers.join("g.dat").join("state.dat"), b"data");

        let mut layout = sample_layout(root.clone(), home.clone(), TargetPlatform::MacOs);
        layout.app_data_roots = vec![app_support.clone(), group_containers.clone()];
        layout.cache_roots = vec![caches.clone()];
        layout.installed_app_roots = vec![apps.clone()];

        let config = ResidualScanConfig {
            layout,
            keep_rules: KeepRuleSet::default(),
            include_active_and_protected: true,
            extra_candidate_dirs: Vec::new(),
        };
        let report = scan_app_residuals_readonly(&config).expect("scan succeeds");

        let active = find_candidate(&report, "<HOME>/Library/Application Support/com.acme.focus");
        assert_eq!(active.risk_tier, ResidualRiskTier::ActiveAppData);
        assert!(!active.preselected);

        let cache = find_candidate(&report, "<HOME>/Library/Caches/com.acme.focus");
        assert_eq!(cache.risk_tier, ResidualRiskTier::SafeAppCache);
        assert!(!cache.preselected);
        assert!(!cache.audit.safe_to_auto_delete);

        let cdata = find_candidate(&report, "<HOME>/Library/Application Support/com.acme.cdata");
        assert_eq!(cdata.risk_tier, ResidualRiskTier::ActiveAppData);
        assert!(!cdata.preselected);

        let orphan = find_candidate(&report, "<HOME>/Library/Application Support/OldMacTool");
        assert_eq!(orphan.risk_tier, ResidualRiskTier::OrphanAppResidual);
        assert!(orphan.orphan_hint);

        queue_protected_mac_checks(&report);
    }

    fn queue_protected_mac_checks(report: &AppResidualScanReport) {
        for path in [
            "<HOME>/Library/Keychains",
            "<HOME>/Library/Safari",
            "<HOME>/Library/Caches/com.apple.CloudKit",
            "<HOME>/Library/Caches/CloudKit",
            "<HOME>/Library/Caches/Apple",
            "<HOME>/Library/Group Containers/g.dat",
        ] {
            let candidate = find_candidate(report, path);
            assert_eq!(
                candidate.risk_tier,
                ResidualRiskTier::SystemOrPersonalProtected,
                "{path}"
            );
            assert!(!candidate.preselected);
        }
    }

    #[test]
    fn linux_simulated_tree_parses_desktop_entries_xdg_and_protects_credentials() {
        let tree = TempTree::new("linux");
        let root = tree.path().to_path_buf();
        let home = root.join("home").join("alice");
        let apps = root.join("usr").join("share").join("applications");
        let opt = root.join("opt");
        let data_home = home.join(".local").join("share");
        let config_home = home.join(".config");
        let cache_home = home.join(".cache");

        write_desktop(&apps.join("noteapp.desktop"));
        mkdir(&opt.join("notepad"));
        mkdir(&root.join("flatpak").join("app").join("org.example.NoteApp"));

        mkdir(&config_home.join("noteapp"));
        write_file(&config_home.join("noteapp").join("state.dat"), b"state");

        mkdir(&cache_home.join("noteapp"));
        write_file(
            &cache_home.join("noteapp").join("cache_001.cache"),
            b"cache",
        );

        mkdir(&data_home.join("legacytool"));
        write_file(&data_home.join("legacytool").join("app.log"), b"log");

        mkdir(&home.join(".ssh"));
        write_file(&home.join(".ssh").join("id_ed25519"), b"key");
        mkdir(&home.join(".gnupg"));
        write_file(&home.join(".gnupg").join("pubring.kbx"), b"key");
        mkdir(&data_home.join("keyrings"));
        write_file(&data_home.join("keyrings").join("login.keyring"), b"key");
        mkdir(&config_home.join("systemd"));
        write_file(&config_home.join("systemd").join("user.conf"), b"conf");

        let mut layout = sample_layout(root.clone(), home.clone(), TargetPlatform::Linux);
        layout.app_data_roots = vec![data_home.clone(), config_home.clone()];
        layout.cache_roots = vec![cache_home.clone()];
        layout.installed_app_roots = vec![apps.clone(), opt.clone()];

        let config = ResidualScanConfig {
            layout,
            keep_rules: KeepRuleSet::default(),
            include_active_and_protected: true,
            extra_candidate_dirs: Vec::new(),
        };
        let report = scan_app_residuals_readonly(&config).expect("scan succeeds");

        let active = find_candidate(&report, "<XDG_CONFIG_HOME>/noteapp");
        assert_eq!(active.risk_tier, ResidualRiskTier::ActiveAppData);
        assert!(!active.preselected);

        let cache = find_candidate(&report, "<XDG_CACHE_HOME>/noteapp");
        assert_eq!(cache.risk_tier, ResidualRiskTier::SafeAppCache);
        assert!(cache.preselected);

        let orphan = find_candidate(&report, "<XDG_DATA_HOME>/legacytool");
        assert_eq!(orphan.risk_tier, ResidualRiskTier::OrphanAppResidual);
        assert!(orphan.orphan_hint);

        for path in [
            "<HOME>/.ssh",
            "<HOME>/.gnupg",
            "<XDG_DATA_HOME>/keyrings",
            "<XDG_CONFIG_HOME>/systemd",
        ] {
            let candidate = find_candidate(&report, path);
            assert_eq!(
                candidate.risk_tier,
                ResidualRiskTier::SystemOrPersonalProtected,
                "{path}"
            );
            assert!(!candidate.preselected);
        }
    }

    fn create_dir_link(link: &Path, target: &Path) -> bool {
        if let Some(parent) = link.parent() {
            mkdir(parent);
        }
        #[cfg(windows)]
        {
            if std::os::windows::fs::symlink_dir(target, link).is_ok() {
                return true;
            }
            let status = Command::new("cmd")
                .arg("/C")
                .arg("mklink")
                .arg("/J")
                .arg(link)
                .arg(target)
                .status();
            return status.map(|s| s.success()).unwrap_or(false);
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link).is_ok()
        }
        #[cfg(not(any(windows, unix)))]
        {
            let _ = (link, target);
            false
        }
    }

    #[test]
    fn negative_controls_820_files_deep_mixed_depth66_escape_symlink_empty_and_host_redaction() {
        let tree = TempTree::new("neg");
        let root = tree.path().to_path_buf();
        let home = root.join("Users").join("alice");
        let appdata = home.join("AppData").join("Roaming");
        let localappdata = home.join("AppData").join("Local");

        // 820 files with the 805th item being a protected .pdf.
        let deep820 = appdata.join("Deep820");
        mkdir(&deep820);
        for i in 0..820usize {
            let name = if i == 804 {
                "item_0805.pdf".to_string()
            } else {
                format!("cache_{:04}.dat", i)
            };
            write_file(&deep820.join(name), b"x");
        }

        // 66 levels of nested directories.
        let mut nested = appdata.join("Deep66");
        mkdir(&nested);
        for _ in 0..66 {
            nested = nested.join("d");
            mkdir(&nested);
        }
        write_file(&nested.join("state.dat"), b"x");

        // Junction/symlink scenario.
        let external = root.join("outside-target-for-link");
        mkdir(&external);
        write_file(&external.join("secret.dat"), b"secret");
        let link_parent = appdata.join("LinkResidual");
        mkdir(&link_parent);
        let link_path = link_parent.join("GPUCache");
        assert!(
            create_dir_link(&link_path, &external),
            "failed to create symlink or junction for test"
        );

        let mut layout = sample_layout(root.clone(), home.clone(), TargetPlatform::Windows);
        layout.app_data_roots = vec![appdata.clone(), localappdata.clone()];

        let escape = root.join("..").join("outside-escape-target");
        let config = ResidualScanConfig {
            layout,
            keep_rules: KeepRuleSet::default(),
            include_active_and_protected: true,
            extra_candidate_dirs: vec![escape],
        };
        let report = scan_app_residuals_readonly(&config).expect("scan succeeds");

        let deep = find_candidate(&report, "<APPDATA>/Deep820");
        assert_eq!(deep.risk_tier, ResidualRiskTier::SystemOrPersonalProtected);
        assert_eq!(deep.audit.total_files, 820);
        assert!(deep.audit.protected_file_count >= 1);

        let depth = find_candidate(&report, "<APPDATA>/Deep66");
        assert_eq!(depth.risk_tier, ResidualRiskTier::SystemOrPersonalProtected);
        assert!(!depth.audit.traversal_complete);

        let link_parent_candidate = find_candidate(&report, "<APPDATA>/LinkResidual");
        assert_eq!(
            link_parent_candidate.risk_tier,
            ResidualRiskTier::SystemOrPersonalProtected
        );
        assert!(link_parent_candidate.audit.symlink_or_reparse_count >= 1);

        let link_candidate = find_candidate(&report, "<APPDATA>/LinkResidual/GPUCache");
        assert_eq!(
            link_candidate.risk_tier,
            ResidualRiskTier::SystemOrPersonalProtected
        );

        let outside = report
            .candidates
            .iter()
            .find(|c| c.display_path == "<outside-workspace>")
            .expect("outside escape candidate present");
        assert_eq!(outside.container_rel_path, "<outside-workspace>");
        assert_eq!(
            outside.risk_tier,
            ResidualRiskTier::SystemOrPersonalProtected
        );
        assert!(!outside.preselected);
        let serialized = serde_json::to_string(&report).expect("serialize report");
        assert!(!serialized.contains("outside-escape-target"));
        assert!(!serialized.contains("outside-target-for-link"));

        // Empty directory tree gives zero candidates without panic.
        let empty_tree = TempTree::new("empty");
        let empty_root = empty_tree.path().to_path_buf();
        let empty_home = empty_root.join("home");
        mkdir(&empty_home);
        let mut empty_layout = sample_layout(empty_root, empty_home, TargetPlatform::Linux);
        empty_layout.app_data_roots = Vec::new();
        empty_layout.cache_roots = Vec::new();
        empty_layout.temp_roots = Vec::new();
        empty_layout.installed_app_roots = Vec::new();
        let empty_config = ResidualScanConfig {
            layout: empty_layout,
            keep_rules: KeepRuleSet::default(),
            include_active_and_protected: true,
            extra_candidate_dirs: Vec::new(),
        };
        let empty_report = scan_app_residuals_readonly(&empty_config).expect("empty scan");
        assert!(empty_report.candidates.is_empty());

        // Host probe and redaction: no host username or absolute home path leaks.
        let host_layout = probe_host_platform_layout_readonly();
        let redacted_home = redact_host_path(&host_layout.home_dir, &host_layout);
        assert!(redacted_home.starts_with('<'));
        let sample = host_layout.home_dir.join("SomeApp").join("Cache");
        let redacted = redact_host_path(&sample, &host_layout);
        assert!(redacted.starts_with('<'));
        let home_abs = normalize_path_string(&host_layout.home_dir);
        assert!(!redacted.contains(&home_abs));
        for key in ["USERNAME", "USER"] {
            if let Some(value) = std::env::var_os(key) {
                let name = value.to_string_lossy().trim().to_string();
                if name.chars().count() >= 3 {
                    assert!(
                        !redacted
                            .to_ascii_lowercase()
                            .contains(&name.to_ascii_lowercase()),
                        "redacted path leaked username from {key}"
                    );
                    assert!(
                        !redacted_home
                            .to_ascii_lowercase()
                            .contains(&name.to_ascii_lowercase()),
                        "redacted home leaked username from {key}"
                    );
                }
            }
        }
    }

    fn p4b2_scan_report(
        layout: &PlatformLayout,
        include_active_and_protected: bool,
    ) -> AppResidualScanReport {
        let config = ResidualScanConfig {
            layout: layout.clone(),
            keep_rules: KeepRuleSet::default(),
            include_active_and_protected,
            extra_candidate_dirs: Vec::new(),
        };
        scan_app_residuals_readonly(&config).expect("scan should succeed")
    }

    fn p4b2_candidate_containing<'a>(
        report: &'a AppResidualScanReport,
        needle: &str,
    ) -> &'a AppResidualCandidate {
        report
            .candidates
            .iter()
            .find(|candidate| candidate.container_rel_path.contains(needle))
            .unwrap_or_else(|| {
                let paths: Vec<String> = report
                    .candidates
                    .iter()
                    .map(|candidate| candidate.container_rel_path.clone())
                    .collect();
                panic!("candidate containing {needle} not found; candidates={paths:?}")
            })
    }

    fn p4b2_add_cache_root(layout: &mut PlatformLayout, root_label: &str) -> PathBuf {
        let root = layout.container_root.join(root_label);
        mkdir(&root);
        layout.cache_roots.push(root.clone());
        root
    }

    fn p4b2_add_app_data_root(layout: &mut PlatformLayout, root_label: &str) -> PathBuf {
        let root = layout.container_root.join(root_label);
        mkdir(&root);
        layout.app_data_roots.push(root.clone());
        root
    }

    fn p4b2_base_layout(tree: &TempTree) -> (PlatformLayout, PathBuf) {
        let container = tree.path().join("container");
        let home = container.join("home");
        mkdir(&container);
        mkdir(&home);
        let layout = sample_layout(container.clone(), home, TargetPlatform::Linux);
        (layout, container)
    }

    #[test]
    fn p4b_2_quarantine_restore_purge_and_ledger_full_lifecycle() {
        let tree = TempTree::new("p4b2_lifecycle");
        let (mut layout, container) = p4b2_base_layout(&tree);
        let root = p4b2_add_cache_root(&mut layout, "p4b2_lifecycle_root");
        let residual = root.join("P4b2ResidualApp");
        mkdir(&residual);
        mkdir(&residual.join("nested"));
        let payload = vec![0x41u8; 4096];
        let inner = vec![0x42u8; 2048];
        write_file(&residual.join("payload.dat"), &payload);
        write_file(&residual.join("nested").join("inner.log"), &inner);
        let expected_bytes = (payload.len() + inner.len()) as u64;

        let staging = tree.path().join("p4b2_lifecycle_staging");
        let session = AppResidualCleanupSession::new(
            layout.clone(),
            staging.clone(),
            KeepRuleSet::default(),
            None,
        );
        let report = p4b2_scan_report(&layout, false);
        let candidate = p4b2_candidate_containing(&report, "p4b2_lifecycle_root");
        let rel = candidate.container_rel_path.clone();
        assert_eq!(candidate.audit.total_logical_bytes, expected_bytes);

        let plan = session
            .prepare_quarantine(&report, std::slice::from_ref(&rel))
            .expect("prepare quarantine");
        assert!(!plan.confirmation_token.is_empty());
        assert_eq!(plan.selected_rel_paths, vec![rel.clone()]);
        assert!(!staging.exists(), "prepare_quarantine must not touch disk");
        assert_eq!(fs::read(residual.join("payload.dat")).unwrap(), payload);
        assert_eq!(
            fs::read(residual.join("nested").join("inner.log")).unwrap(),
            inner
        );

        let receipt = session
            .confirm_quarantine(&plan, &plan.confirmation_token, true)
            .expect("confirm quarantine");
        assert_eq!(receipt.reclaimed_bytes, 0);
        assert_eq!(receipt.quarantined_bytes, expected_bytes);
        assert_eq!(receipt.execution.reclaimed_bytes, 0);
        assert!(!residual.exists(), "quarantined directory should be gone");
        assert_eq!(receipt.execution.quarantined.len(), 1);
        let staged_dir = staging.join(&receipt.execution.quarantined[0].staging_rel);
        assert!(staged_dir.is_dir(), "staged dir missing at {staged_dir:?}");
        assert!(staged_dir.join("payload.dat").is_file());
        assert!(staged_dir.join("nested").join("inner.log").is_file());

        let json = serde_json::to_string(&receipt).expect("receipt json");
        assert!(!json.contains(&normalize_path_string(&container)));
        assert!(!json.contains(&normalize_path_string(&staging)));
        assert!(!json.contains(&normalize_path_string(tree.path())));
        assert!(!json.contains(&container.to_string_lossy().to_string()));
        assert!(!json.contains(&staging.to_string_lossy().to_string()));
        assert!(!json.contains(&normalize_path_string(&layout.home_dir)));

        let restored = session
            .restore_quarantined(&rel, None)
            .expect("restore quarantined item");
        assert!(restored.verified);
        assert_eq!(fs::read(residual.join("payload.dat")).unwrap(), payload);
        assert_eq!(
            fs::read(residual.join("nested").join("inner.log")).unwrap(),
            inner
        );

        let report_again = p4b2_scan_report(&layout, false);
        let candidate_again = p4b2_candidate_containing(&report_again, "p4b2_lifecycle_root");
        let rel_again = candidate_again.container_rel_path.clone();
        let plan_again = session
            .prepare_quarantine(&report_again, std::slice::from_ref(&rel_again))
            .expect("prepare quarantine again");
        let receipt_again = session
            .confirm_quarantine(&plan_again, &plan_again.confirmation_token, true)
            .expect("confirm quarantine again");
        assert_eq!(receipt_again.quarantined_bytes, expected_bytes);
        let staged_again = staging.join(&receipt_again.execution.quarantined[0].staging_rel);
        assert!(staged_again.exists());

        let purge_plan = session.prepare_purge(None).expect("prepare purge");
        assert!(!purge_plan.items.is_empty());
        let purge_receipt = session
            .confirm_purge(&purge_plan, &purge_plan.confirmation_token, true)
            .expect("confirm purge");
        assert!(
            !staged_again.exists(),
            "purged staged dir should be removed"
        );
        assert_eq!(
            purge_receipt.space_release_metrics.deleted_logical_bytes,
            expected_bytes
        );

        #[cfg(feature = "directory")]
        {
            let ledger_path = session.resolved_ledger_path();
            assert!(ledger_path.is_file(), "savings ledger should be persisted");
            let summary = purge_receipt
                .ledger_summary
                .as_ref()
                .expect("ledger summary should be populated");
            assert_eq!(summary.purged_events, 1);
            assert_eq!(
                summary.actually_freed_bytes,
                purge_receipt.space_release_metrics.freed_allocated_bytes
            );
            let loaded = crate::workbench_hub::LongTermSavingsLedger::load_from_path(&ledger_path)
                .expect("load ledger");
            let loaded_summary = loaded.summary();
            assert_eq!(loaded_summary.purged_events, 1);
            assert_eq!(
                loaded_summary.actually_freed_bytes,
                summary.actually_freed_bytes
            );
        }
    }

    #[test]
    fn p4b_2_negative_blocks_active_protected_mixed_toctou_drift_and_bad_token() {
        let tree = TempTree::new("p4b2_negative");
        let (mut layout, _container) = p4b2_base_layout(&tree);
        layout.active_running_apps = vec!["ActiveApp".to_string()];

        let active_root = p4b2_add_app_data_root(&mut layout, "p4b2_active_root");
        let active_dir = active_root.join("ActiveApp");
        mkdir(&active_dir);
        mkdir(&active_dir.join("GPUCache"));
        write_file(
            &active_dir.join("GPUCache").join("active.dat"),
            b"active-cache",
        );
        write_file(&active_dir.join("state.dat"), b"active-state");

        let protected_root = p4b2_add_app_data_root(&mut layout, "p4b2_protected_root");
        let protected_dir = protected_root.join("MixedWorkProduct");
        mkdir(&protected_dir);
        write_file(&protected_dir.join("report.pdf"), b"%PDF-1.4 protected");
        write_file(&protected_dir.join("notes.txt"), b"notes");

        let valid_root = p4b2_add_cache_root(&mut layout, "p4b2_valid_one_root");
        let valid_dir = valid_root.join("ValidOne");
        mkdir(&valid_dir);
        write_file(&valid_dir.join("payload.dat"), b"valid-one-original");

        let valid_two_root = p4b2_add_cache_root(&mut layout, "p4b2_valid_two_root");
        let valid_two_dir = valid_two_root.join("ValidTwo");
        mkdir(&valid_two_dir);
        write_file(&valid_two_dir.join("payload.dat"), b"valid-two-original");

        let staging = tree.path().join("p4b2_negative_staging");
        let session = AppResidualCleanupSession::new(
            layout.clone(),
            staging.clone(),
            KeepRuleSet::default(),
            None,
        );
        let report = p4b2_scan_report(&layout, true);
        let active_rel = p4b2_candidate_containing(&report, "p4b2_active_root")
            .container_rel_path
            .clone();
        let protected_rel = p4b2_candidate_containing(&report, "p4b2_protected_root")
            .container_rel_path
            .clone();
        let valid_rel = p4b2_candidate_containing(&report, "p4b2_valid_one_root")
            .container_rel_path
            .clone();

        let err = session
            .prepare_quarantine(&report, std::slice::from_ref(&active_rel))
            .expect_err("active app must be blocked");
        assert!(err.contains("active_app_protected"), "err={err}");
        assert_eq!(
            fs::read(active_dir.join("GPUCache").join("active.dat")).unwrap(),
            b"active-cache"
        );
        assert_eq!(
            fs::read(active_dir.join("state.dat")).unwrap(),
            b"active-state"
        );

        let err = session
            .prepare_quarantine(&report, std::slice::from_ref(&protected_rel))
            .expect_err("protected mixed dir must be blocked");
        assert!(err.contains("protected_path"), "err={err}");
        assert!(err.contains("mixed_directory_locked"), "err={err}");
        assert_eq!(
            fs::read(protected_dir.join("report.pdf")).unwrap(),
            b"%PDF-1.4 protected"
        );
        assert_eq!(fs::read(protected_dir.join("notes.txt")).unwrap(), b"notes");

        let plan = session
            .prepare_quarantine(&report, std::slice::from_ref(&valid_rel))
            .expect("valid candidate should prepare");
        assert!(!staging.exists());

        let err = session
            .confirm_quarantine(&plan, "wrong-token", true)
            .expect_err("wrong token must fail");
        assert!(err.contains("confirmation_token"), "err={err}");
        assert!(!staging.exists());
        assert_eq!(
            fs::read(valid_dir.join("payload.dat")).unwrap(),
            b"valid-one-original"
        );

        let err = session
            .confirm_quarantine(&plan, &plan.confirmation_token, false)
            .expect_err("explicit confirmation is required");
        assert!(err.contains("explicit_confirmation"), "err={err}");
        assert!(!staging.exists());
        assert_eq!(
            fs::read(valid_dir.join("payload.dat")).unwrap(),
            b"valid-one-original"
        );

        write_file(&valid_dir.join("report.pdf"), b"%PDF-1.4 late drift");
        let err = session
            .confirm_quarantine(&plan, &plan.confirmation_token, true)
            .expect_err("toctou drift must fail");
        assert!(err.contains("toctou_drift"), "err={err}");
        assert!(!staging.exists());
        assert_eq!(
            fs::read(valid_dir.join("payload.dat")).unwrap(),
            b"valid-one-original"
        );
        assert_eq!(
            fs::read(valid_dir.join("report.pdf")).unwrap(),
            b"%PDF-1.4 late drift"
        );

        let report_b = p4b2_scan_report(&layout, true);
        let valid_b_rel = p4b2_candidate_containing(&report_b, "p4b2_valid_two_root")
            .container_rel_path
            .clone();
        let plan_b = session
            .prepare_quarantine(&report_b, std::slice::from_ref(&valid_b_rel))
            .expect("prepare second valid candidate");
        let receipt_b = session
            .confirm_quarantine(&plan_b, &plan_b.confirmation_token, true)
            .expect("confirm second valid candidate");
        let staged_b = staging.join(&receipt_b.execution.quarantined[0].staging_rel);
        assert!(staged_b.is_dir());
        let purge_plan = session.prepare_purge(None).expect("prepare purge");
        assert!(!purge_plan.items.is_empty());

        let err = session
            .confirm_purge(&purge_plan, "wrong-token", true)
            .expect_err("wrong purge token must fail");
        assert!(err.contains("confirmation_token"), "err={err}");
        assert!(staged_b.exists());
        assert_eq!(
            fs::read(staged_b.join("payload.dat")).unwrap(),
            b"valid-two-original"
        );

        let err = session
            .confirm_purge(&purge_plan, &purge_plan.confirmation_token, false)
            .expect_err("explicit purge confirmation is required");
        assert!(err.contains("explicit_confirmation"), "err={err}");
        assert!(staged_b.exists());
        assert_eq!(
            fs::read(staged_b.join("payload.dat")).unwrap(),
            b"valid-two-original"
        );
    }

    #[test]
    fn p4b_2_purge_hardlink_does_not_fabricate_freed_allocated_bytes() {
        let tree = TempTree::new("p4b2_hardlink");
        let (mut layout, _container) = p4b2_base_layout(&tree);
        let root = p4b2_add_cache_root(&mut layout, "p4b2_hardlink_root");
        let residual = root.join("HardlinkResidual");
        mkdir(&residual);
        let retained = tree.path().join("retained-hardlink.bin");
        let contents = vec![0x5Au8; 8192];
        write_file(&retained, &contents);
        fs::hard_link(&retained, residual.join("linked.bin")).expect("hard_link should succeed");
        let file_len = contents.len() as u64;

        let staging = tree.path().join("p4b2_hardlink_staging");
        let session = AppResidualCleanupSession::new(
            layout.clone(),
            staging.clone(),
            KeepRuleSet::default(),
            None,
        );
        let report = p4b2_scan_report(&layout, false);
        let rel = p4b2_candidate_containing(&report, "p4b2_hardlink_root")
            .container_rel_path
            .clone();
        let plan = session
            .prepare_quarantine(&report, std::slice::from_ref(&rel))
            .expect("prepare quarantine");
        let quarantine_receipt = session
            .confirm_quarantine(&plan, &plan.confirmation_token, true)
            .expect("confirm quarantine");
        assert_eq!(quarantine_receipt.quarantined_bytes, file_len);

        let purge_plan = session.prepare_purge(None).expect("prepare purge");
        let receipt = session
            .confirm_purge(&purge_plan, &purge_plan.confirmation_token, true)
            .expect("confirm purge");
        assert_eq!(
            receipt.space_release_metrics.deleted_logical_bytes,
            file_len
        );
        assert_eq!(receipt.space_release_metrics.freed_allocated_bytes, 0);
        assert_eq!(fs::read(&retained).unwrap(), contents);

        #[cfg(feature = "directory")]
        {
            let summary = receipt
                .ledger_summary
                .as_ref()
                .expect("ledger summary should be populated");
            assert_eq!(summary.actually_freed_bytes, 0);
        }

        #[cfg(all(not(feature = "directory"), not(unix)))]
        {
            assert!(!receipt.space_release_metrics.allocated_bytes_verified);
            assert_eq!(receipt.space_release_metrics.freed_allocated_bytes, 0);
        }
    }

    #[test]
    fn p4b_2_purge_replay_rejected_and_ledger_idempotent() {
        let tree = TempTree::new("p4b2_replay");
        let (mut layout, _container) = p4b2_base_layout(&tree);
        let root = p4b2_add_cache_root(&mut layout, "p4b2_replay_one_root");
        let residual = root.join("ReplayOne");
        mkdir(&residual);
        let payload = vec![0x33u8; 4096];
        write_file(&residual.join("payload.dat"), &payload);
        let expected_bytes = payload.len() as u64;

        let staging = tree.path().join("p4b2_replay_staging");
        let session = AppResidualCleanupSession::new(
            layout.clone(),
            staging.clone(),
            KeepRuleSet::default(),
            None,
        );
        let report = p4b2_scan_report(&layout, false);
        let rel = p4b2_candidate_containing(&report, "p4b2_replay_one_root")
            .container_rel_path
            .clone();
        let plan = session
            .prepare_quarantine(&report, std::slice::from_ref(&rel))
            .expect("prepare quarantine");
        let receipt = session
            .confirm_quarantine(&plan, &plan.confirmation_token, true)
            .expect("confirm quarantine");
        let staged = staging.join(&receipt.execution.quarantined[0].staging_rel);
        assert!(staged.is_dir());

        let purge_plan = session.prepare_purge(None).expect("prepare purge");
        let first_purge = session
            .confirm_purge(&purge_plan, &purge_plan.confirmation_token, true)
            .expect("confirm first purge");
        assert!(!staged.exists());
        assert_eq!(
            first_purge.space_release_metrics.deleted_logical_bytes,
            expected_bytes
        );

        #[cfg(feature = "directory")]
        let first_freed_bytes = {
            let ledger = crate::workbench_hub::LongTermSavingsLedger::load_from_path(
                &session.resolved_ledger_path(),
            )
            .expect("load ledger after first purge");
            let summary = ledger.summary();
            assert_eq!(summary.purged_events, 1);
            let receipt_summary = first_purge
                .ledger_summary
                .as_ref()
                .expect("ledger summary should be populated");
            assert_eq!(receipt_summary.purged_events, 1);
            summary.actually_freed_bytes
        };

        let replay_error = session
            .confirm_purge(&purge_plan, &purge_plan.confirmation_token, true)
            .expect_err("replaying purge must be rejected");
        assert!(!replay_error.is_empty());

        #[cfg(feature = "directory")]
        {
            let ledger = crate::workbench_hub::LongTermSavingsLedger::load_from_path(
                &session.resolved_ledger_path(),
            )
            .expect("load ledger after replay");
            let summary = ledger.summary();
            assert_eq!(summary.purged_events, 1);
            assert_eq!(summary.actually_freed_bytes, first_freed_bytes);

            let residual_two =
                p4b2_add_cache_root(&mut layout, "p4b2_replay_two_root").join("ReplayTwo");
            mkdir(&residual_two);
            write_file(&residual_two.join("second.dat"), b"second item");
            let report_two = p4b2_scan_report(&layout, false);
            let rel_two = p4b2_candidate_containing(&report_two, "p4b2_replay_two_root")
                .container_rel_path
                .clone();
            let mismatch_error = session
                .prepare_quarantine(&report_two, std::slice::from_ref(&rel_two))
                .expect_err("old session must reject report scanned with mutated layout");
            assert!(
                mismatch_error.contains("plan_mismatch"),
                "err={mismatch_error}"
            );
            let session_two = AppResidualCleanupSession::new(
                layout.clone(),
                staging.clone(),
                KeepRuleSet::default(),
                None,
            );
            let plan_two = session_two
                .prepare_quarantine(&report_two, std::slice::from_ref(&rel_two))
                .expect("prepare second quarantine");
            let receipt_two = session_two
                .confirm_quarantine(&plan_two, &plan_two.confirmation_token, true)
                .expect("confirm second quarantine");
            let staged_two = staging.join(&receipt_two.execution.quarantined[0].staging_rel);
            assert!(staged_two.is_dir());
            let purge_plan_two = session_two
                .prepare_purge(None)
                .expect("prepare second purge");

            write_file(&session_two.resolved_ledger_path(), b"{corrupt");
            let corrupt_error = session_two
                .confirm_purge(&purge_plan_two, &purge_plan_two.confirmation_token, true)
                .expect_err("corrupt ledger must block purge before deletion");
            assert!(
                corrupt_error.contains("savings_ledger_corrupt"),
                "err={corrupt_error}"
            );
            assert!(staged_two.is_dir());
            assert_eq!(
                fs::read(staged_two.join("second.dat")).unwrap(),
                b"second item"
            );
            assert!(corrupt_error.contains("<LEDGER>"), "err={corrupt_error}");
            let corrupt_lower = corrupt_error.to_ascii_lowercase();
            assert!(!corrupt_lower.contains("users/"), "err={corrupt_error}");
            assert!(
                !corrupt_lower.contains("appdata/local/temp/"),
                "err={corrupt_error}"
            );
            assert!(!corrupt_lower.contains("c:/"), "err={corrupt_error}");
            assert!(!corrupt_lower.contains("c:\\"), "err={corrupt_error}");
        }
    }

    #[test]
    fn p4b4_hard_protected_personal_directory_is_short_circuited() {
        let base = std::env::temp_dir().join(format!(
            "diffspan_p4b4_hard_protected_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let home = base.join("home");
        let appdata = base.join("appdata");
        let cache = base.join("cache");
        let temp = base.join("temp");
        let container = base.join("container");
        for dir in [&home, &appdata, &cache, &temp, &container] {
            fs::create_dir_all(dir).expect("create test root");
        }
        let nested = home.join("Documents").join("sub").join("deep");
        fs::create_dir_all(&nested).expect("create nested personal dir");
        for idx in 0..64 {
            fs::write(
                nested.join(format!("secret_personal_nested_file_{}_private.pdf", idx)),
                b"private",
            )
            .expect("write personal file");
        }
        fs::write(
            nested.join("secret_personal_nested_file_999.pdf"),
            b"private",
        )
        .expect("write named personal file");

        let mixed = appdata.join("OldAppWithWork");
        fs::create_dir_all(&mixed).expect("create mixed dir");
        fs::write(mixed.join("work.pdf"), b"pdf").expect("write mixed pdf");
        fs::write(mixed.join("other.dat"), b"data").expect("write mixed file");

        let layout = PlatformLayout {
            platform: TargetPlatform::Windows,
            home_dir: home.clone(),
            app_data_roots: vec![appdata.clone()],
            cache_roots: vec![cache.clone()],
            temp_roots: vec![temp.clone()],
            container_root: container.clone(),
            installed_app_roots: Vec::new(),
            explicit_installed_apps: Vec::new(),
            active_running_apps: Vec::new(),
        };

        let report = p4b2_scan_report(&layout, true);
        let docs = p4b2_candidate_containing(&report, "Documents");
        assert!(matches!(
            docs.risk_tier,
            ResidualRiskTier::SystemOrPersonalProtected
        ));
        assert!(!docs.preselected);
        assert_eq!(docs.audit.total_files, 0);
        assert!(docs.audit.traversal_complete);
        assert!(docs.audit.locked_mixed_directory);
        for reason in docs.audit.skip_reasons.iter().chain(docs.reasons.iter()) {
            assert!(
                !reason.contains("secret_personal_nested_file_999.pdf"),
                "personal filename leaked: {reason}"
            );
            assert!(
                !reason.contains("secret_personal_nested_file_0"),
                "personal filename leaked: {reason}"
            );
        }

        let mixed_candidate = p4b2_candidate_containing(&report, "OldAppWithWork");
        assert!(
            mixed_candidate.audit.protected_file_count >= 1,
            "mixed candidate must keep full recursive audit"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn p4b4_sanitize_session_error_replaces_ledger_before_redaction() {
        let layout = PlatformLayout {
            platform: TargetPlatform::Windows,
            home_dir: std::path::PathBuf::from(r"C:\Users\alice"),
            app_data_roots: vec![std::path::PathBuf::from(r"C:\Users\alice\AppData\Roaming")],
            cache_roots: vec![std::path::PathBuf::from(r"C:\Users\alice\AppData\Local")],
            temp_roots: vec![std::path::PathBuf::from(
                r"C:\Users\alice\AppData\Local\Temp",
            )],
            container_root: std::path::PathBuf::from(
                r"C:\Users\alice\AppData\Local\Temp\diffspan\sandbox",
            ),
            installed_app_roots: Vec::new(),
            explicit_installed_apps: Vec::new(),
            active_running_apps: Vec::new(),
        };
        let staging_root =
            std::path::PathBuf::from(r"C:\Users\alice\AppData\Local\Temp\diffspan\staging");
        let ledger_path = staging_root.join("savings_ledger.json");
        let message = format!(
            "savings_ledger_corrupt: failed to parse {} (raw \\\\?\\{}) in {} under {}",
            ledger_path.display(),
            ledger_path.display(),
            staging_root.display(),
            layout.home_dir.display()
        );
        let sanitized = sanitize_session_error(&layout, &staging_root, &ledger_path, message);
        assert!(sanitized.contains("savings_ledger_corrupt"), "{sanitized}");
        assert!(sanitized.contains("<LEDGER>"), "{sanitized}");
        let lower = sanitized.to_ascii_lowercase();
        assert!(!lower.contains("alice"), "{sanitized}");
        assert!(!lower.contains("users/"), "{sanitized}");
        assert!(!lower.contains("appdata/local/temp/"), "{sanitized}");
        assert!(!lower.contains("c:/"), "{sanitized}");
        assert!(!lower.contains("c:\\"), "{sanitized}");
    }

    fn test_staging_root(tree: &TempTree) -> PathBuf {
        let name = tree
            .path()
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or("appres");
        tree.path().with_file_name(format!("{}-staging", name))
    }

    fn scan_config(layout: &PlatformLayout) -> ResidualScanConfig {
        ResidualScanConfig {
            layout: layout.clone(),
            keep_rules: KeepRuleSet::default(),
            include_active_and_protected: true,
            extra_candidate_dirs: Vec::new(),
        }
    }

    fn test_session(layout: &PlatformLayout, staging_root: PathBuf) -> AppResidualCleanupSession {
        AppResidualCleanupSession::new(layout.clone(), staging_root, KeepRuleSet::default(), None)
    }

    fn find_candidate_with_suffix<'a>(
        report: &'a AppResidualScanReport,
        suffix: &str,
    ) -> &'a AppResidualCandidate {
        let normalized_suffix = suffix.replace('\\', "/");
        report
            .candidates
            .iter()
            .find(|candidate| {
                candidate
                    .container_rel_path
                    .replace('\\', "/")
                    .ends_with(&normalized_suffix)
            })
            .unwrap_or_else(|| panic!("missing candidate ending with {suffix}"))
    }

    fn find_candidate_with_suffix_mut<'a>(
        report: &'a mut AppResidualScanReport,
        suffix: &str,
    ) -> &'a mut AppResidualCandidate {
        let normalized_suffix = suffix.replace('\\', "/");
        report
            .candidates
            .iter_mut()
            .find(|candidate| {
                candidate
                    .container_rel_path
                    .replace('\\', "/")
                    .ends_with(&normalized_suffix)
            })
            .unwrap_or_else(|| panic!("missing candidate ending with {suffix}"))
    }

    fn count_files_recursive(path: &Path) -> usize {
        let Ok(entries) = std::fs::read_dir(path) else {
            return 0;
        };
        let mut count = 0;
        for entry in entries.flatten() {
            let entry_path = entry.path();
            if entry_path.is_dir() {
                count += count_files_recursive(&entry_path);
            } else {
                count += 1;
            }
        }
        count
    }

    #[test]
    fn rework1_b1_unrecognized_temp_file_locked_and_rejected_from_quarantine() {
        let tree = TempTree::new("b1");
        let root = tree.path().to_path_buf();
        let home = root.join("Users").join("alice");
        let localappdata = home.join("AppData").join("Local");
        let temp_dir = localappdata.join("Temp");
        let mystery = temp_dir.join("Mystery");
        mkdir(&mystery);
        write_file(&mystery.join("mystery.xyz"), b"mystery");

        let mut layout = sample_layout(root.clone(), home.clone(), TargetPlatform::Windows);
        layout.temp_roots = vec![temp_dir.clone()];
        let report = scan_app_residuals_readonly(&scan_config(&layout)).expect("scan succeeds");
        let candidate = find_candidate_with_suffix(&report, "Mystery");
        assert_eq!(
            candidate.risk_tier,
            ResidualRiskTier::SystemOrPersonalProtected
        );
        assert!(candidate.unrecognized_file_count >= 1);
        assert!(!candidate.preselected);

        let staging = test_staging_root(&tree);
        let session = test_session(&layout, staging.clone());
        let error = session
            .prepare_quarantine(&report, std::slice::from_ref(&candidate.container_rel_path))
            .expect_err("unrecognized temp file must be rejected");
        assert!(
            error.contains("protected_path")
                || error.contains("locked")
                || error.contains("unrecognized"),
            "{error}"
        );
        assert!(mystery.join("mystery.xyz").exists());
        assert!(!staging.exists());
    }

    #[test]
    fn rework1_b2_windows_exe_stem_and_multiword_detects_vscode_and_firefox() {
        let tree = TempTree::new("b2");
        let root = tree.path().to_path_buf();
        let home = root.join("Users").join("alice");
        let appdata = home.join("AppData").join("Roaming");
        let program_files = root.join("Program Files");
        let program_files_x86 = root.join("Program Files (x86)");

        mkdir(&program_files.join("Microsoft VS Code"));
        write_file(
            &program_files.join("Microsoft VS Code").join("Code.exe"),
            b"MZ",
        );
        mkdir(&program_files.join("Mozilla Firefox"));
        write_file(
            &program_files.join("Mozilla Firefox").join("firefox.exe"),
            b"MZ",
        );
        mkdir(&program_files.join("ToolKit"));
        write_file(&program_files.join("ToolKit").join("unins000.exe"), b"MZ");
        mkdir(&program_files.join("ToolKit").join("resources"));
        write_file(
            &program_files
                .join("ToolKit")
                .join("resources")
                .join("app.dat"),
            b"res",
        );

        for dir_name in ["Code", "Mozilla", "unins000", "resources"] {
            mkdir(&appdata.join(dir_name));
            write_file(&appdata.join(dir_name).join("state.dat"), b"state");
        }

        let mut layout = sample_layout(root.clone(), home.clone(), TargetPlatform::Windows);
        layout.app_data_roots = vec![appdata.clone()];
        layout.installed_app_roots = vec![program_files.clone(), program_files_x86.clone()];
        let report = scan_app_residuals_readonly(&scan_config(&layout)).expect("scan succeeds");

        assert_eq!(
            find_candidate_with_suffix(&report, "Code").risk_tier,
            ResidualRiskTier::ActiveAppData
        );
        assert_eq!(
            find_candidate_with_suffix(&report, "Mozilla").risk_tier,
            ResidualRiskTier::ActiveAppData
        );
        assert_ne!(
            find_candidate_with_suffix(&report, "unins000").risk_tier,
            ResidualRiskTier::ActiveAppData
        );
        assert_ne!(
            find_candidate_with_suffix(&report, "resources").risk_tier,
            ResidualRiskTier::ActiveAppData
        );
    }

    #[test]
    fn rework1_b3_k10_forged_scan_and_plan_rejected_server_side_zero_writes() {
        let tree = TempTree::new("b3");
        let root = tree.path().to_path_buf();
        let home = root.join("Users").join("alice");
        let appdata = home.join("AppData").join("Roaming");
        let localappdata = home.join("AppData").join("Local");
        let temp_dir = localappdata.join("Temp");
        let program_files = root.join("Program Files");

        mkdir(&program_files.join("ActiveApp"));
        write_file(
            &program_files.join("ActiveApp").join("ActiveApp.exe"),
            b"MZ",
        );
        mkdir(&appdata.join("ActiveApp"));
        write_file(&appdata.join("ActiveApp").join("state.dat"), b"state");
        mkdir(&appdata.join("OldAppWithWork"));
        write_file(&appdata.join("OldAppWithWork").join("report.docx"), b"doc");
        let safe_cache = temp_dir.join("SafeCache");
        mkdir(&safe_cache);
        write_file(&safe_cache.join("cache_001.cache"), b"cache");

        let mut layout = sample_layout(root.clone(), home.clone(), TargetPlatform::Windows);
        layout.app_data_roots = vec![appdata.clone()];
        layout.temp_roots = vec![temp_dir.clone()];
        layout.installed_app_roots = vec![program_files.clone()];
        let report = scan_app_residuals_readonly(&scan_config(&layout)).expect("scan succeeds");
        let active = find_candidate_with_suffix(&report, "ActiveApp").clone();
        assert_eq!(active.risk_tier, ResidualRiskTier::ActiveAppData);
        let mixed = find_candidate_with_suffix(&report, "OldAppWithWork").clone();
        let safe = find_candidate_with_suffix(&report, "SafeCache").clone();
        assert_eq!(safe.risk_tier, ResidualRiskTier::SafeAppCache);

        let staging = test_staging_root(&tree);
        let session = test_session(&layout, staging.clone());

        let mut forged_active_scan = report.clone();
        find_candidate_with_suffix_mut(&mut forged_active_scan, "ActiveApp").risk_tier =
            ResidualRiskTier::SafeAppCache;
        let err = session
            .prepare_quarantine(
                &forged_active_scan,
                std::slice::from_ref(&active.container_rel_path),
            )
            .expect_err("forged active scan must be rejected");
        assert!(err.contains("active_app_protected"), "{err}");
        assert!(!staging.exists());

        let mut forged_schema = report.clone();
        forged_schema.schema_version = "diffspan.app_residual.v0".to_string();
        let err = session
            .prepare_quarantine(
                &forged_schema,
                std::slice::from_ref(&safe.container_rel_path),
            )
            .expect_err("forged schema must be rejected");
        assert!(err.contains("plan_mismatch"), "{err}");

        let mut forged_layout_scan = report.clone();
        forged_layout_scan.layout_fingerprint = "forged-layout".to_string();
        let err = session
            .prepare_quarantine(
                &forged_layout_scan,
                std::slice::from_ref(&safe.container_rel_path),
            )
            .expect_err("forged layout fingerprint must be rejected");
        assert!(err.contains("plan_mismatch"), "{err}");

        let baseline = session
            .prepare_quarantine(&report, std::slice::from_ref(&safe.container_rel_path))
            .expect("baseline plan");
        assert!(!staging.exists());

        let mut forged_active_plan = baseline.clone();
        forged_active_plan.selected_rel_paths = vec![active.container_rel_path.clone()];
        let mut active_candidate = active.clone();
        active_candidate.risk_tier = ResidualRiskTier::SafeAppCache;
        forged_active_plan.candidate_audits = vec![active_candidate];
        let mut item = forged_active_plan.preflight.execution_order[0].clone();
        item.rel_path = active.container_rel_path.clone();
        forged_active_plan.preflight.execution_order = vec![item];
        forged_active_plan.manifest_digest = forged_active_plan
            .preflight
            .manifest_digest
            .as_str()
            .to_string();
        forged_active_plan.confirmation_token = compute_plan_confirmation_token(
            &forged_active_plan.schema_version,
            forged_active_plan.platform,
            &forged_active_plan.layout_fingerprint,
            &forged_active_plan.selected_rel_paths,
            &forged_active_plan.manifest_digest,
            forged_active_plan.total_logical_bytes,
            forged_active_plan.total_allocated_bytes,
            &forged_active_plan.candidate_audits,
        );
        let err = session
            .confirm_quarantine(
                &forged_active_plan,
                &forged_active_plan.confirmation_token,
                true,
            )
            .expect_err("forged active plan must be rejected");
        assert!(err.contains("active_app_protected"), "{err}");
        assert!(appdata.join("ActiveApp").join("state.dat").exists());
        assert_eq!(count_files_recursive(&staging), 0);

        let mut forged_mixed_plan = baseline.clone();
        forged_mixed_plan.selected_rel_paths = vec![mixed.container_rel_path.clone()];
        forged_mixed_plan.candidate_audits = vec![mixed.clone()];
        let mut item = forged_mixed_plan.preflight.execution_order[0].clone();
        item.rel_path = mixed.container_rel_path.clone();
        forged_mixed_plan.preflight.execution_order = vec![item];
        forged_mixed_plan.manifest_digest = forged_mixed_plan
            .preflight
            .manifest_digest
            .as_str()
            .to_string();
        forged_mixed_plan.confirmation_token = compute_plan_confirmation_token(
            &forged_mixed_plan.schema_version,
            forged_mixed_plan.platform,
            &forged_mixed_plan.layout_fingerprint,
            &forged_mixed_plan.selected_rel_paths,
            &forged_mixed_plan.manifest_digest,
            forged_mixed_plan.total_logical_bytes,
            forged_mixed_plan.total_allocated_bytes,
            &forged_mixed_plan.candidate_audits,
        );
        let err = session
            .confirm_quarantine(
                &forged_mixed_plan,
                &forged_mixed_plan.confirmation_token,
                true,
            )
            .expect_err("forged mixed plan must be rejected");
        assert!(err.contains("protected_path"), "{err}");
        assert!(appdata.join("OldAppWithWork").join("report.docx").exists());
        assert_eq!(count_files_recursive(&staging), 0);
    }

    #[test]
    fn rework1_b4_cross_volume_and_insufficient_budget_fail_closed() {
        let err = evaluate_budget_limits(Some(false), Some(100_000), Some(100_000), 1024)
            .expect_err("cross-volume must fail");
        assert!(err.contains("budget_blocked"), "{err}");
        let err = evaluate_budget_limits(None, Some(100_000), Some(100_000), 1024)
            .expect_err("unknown volume must fail");
        assert!(err.contains("budget_blocked"), "{err}");
        let err = evaluate_budget_limits(Some(true), Some(512), Some(100_000), 65_536)
            .expect_err("insufficient staging must fail");
        assert!(err.contains("budget_blocked"), "{err}");

        #[cfg(windows)]
        {
            let tree = TempTree::new("b4");
            let root = tree.path().to_path_buf();
            let home = root.join("Users").join("alice");
            let localappdata = home.join("AppData").join("Local");
            let temp_dir = localappdata.join("Temp");
            let safe_cache = temp_dir.join("SafeCache");
            mkdir(&safe_cache);
            write_file(&safe_cache.join("cache_001.cache"), b"cache");

            let mut layout = sample_layout(root.clone(), home.clone(), TargetPlatform::Windows);
            layout.temp_roots = vec![temp_dir.clone()];
            let report = scan_app_residuals_readonly(&scan_config(&layout)).expect("scan succeeds");
            let safe = find_candidate_with_suffix(&report, "SafeCache");
            let container_drive = layout
                .container_root
                .to_string_lossy()
                .chars()
                .next()
                .unwrap_or('C');
            let mut other_drive = 'Z';
            for letter in ['Z', 'Y', 'X', 'W', 'V'] {
                if letter != container_drive {
                    other_drive = letter;
                    break;
                }
            }
            let staging = PathBuf::from(format!("{}:\\", other_drive))
                .join(format!("diffspan-appres-b4-{}", std::process::id()));
            let session = test_session(&layout, staging.clone());
            let err = session
                .prepare_quarantine(&report, std::slice::from_ref(&safe.container_rel_path))
                .expect_err("cross-volume staging must fail");
            assert!(err.contains("budget_blocked"), "{err}");
            assert!(!staging.exists());
        }
    }

    #[test]
    fn rework1_k1_prepare_quarantine_only_observes_selected_candidate() {
        let tree = TempTree::new("k1");
        let root = tree.path().to_path_buf();
        let home = root.join("Users").join("alice");
        let mut layout = sample_layout(root.clone(), home.clone(), TargetPlatform::Windows);
        let container_root = layout.container_root.clone();
        let sibling = container_root.join("PersonalSibling");
        mkdir(&sibling);
        for index in 0..50usize {
            write_file(&sibling.join(format!("personal_{index:02}.docx")), b"doc");
        }
        let safe_cache = container_root.join("SafeCache");
        mkdir(&safe_cache);
        write_file(&safe_cache.join("cache_001.cache"), b"cache");

        layout.app_data_roots = Vec::new();
        layout.cache_roots = vec![container_root.clone()];
        layout.temp_roots = Vec::new();
        layout.installed_app_roots = Vec::new();
        let report = scan_app_residuals_readonly(&scan_config(&layout)).expect("scan succeeds");
        let safe = find_candidate_with_suffix(&report, "SafeCache");
        assert_eq!(safe.risk_tier, ResidualRiskTier::SafeAppCache);

        let session = test_session(&layout, test_staging_root(&tree));
        let plan = session
            .prepare_quarantine(&report, std::slice::from_ref(&safe.container_rel_path))
            .expect("prepare succeeds");
        assert!(!plan.preflight.execution_order.is_empty());
        for item in &plan.preflight.execution_order {
            let normalized = item.rel_path.replace('\\', "/");
            assert!(normalized.ends_with("SafeCache"), "{normalized}");
            assert!(!normalized.contains("PersonalSibling"), "{normalized}");
        }
        assert!(plan.candidate_audits.iter().all(|candidate| candidate
            .container_rel_path
            .replace('\\', "/")
            .ends_with("SafeCache")));
        assert!(plan
            .selected_rel_paths
            .iter()
            .all(|path| path.replace('\\', "/").ends_with("SafeCache")));
    }

    #[test]
    fn rework1_k2_k3_k6_k9_k12_alternate_restore_idempotent_and_guards() {
        // K-2: alternate restore, idempotency, and alternate path guards.
        let tree = TempTree::new("k2");
        let root = tree.path().to_path_buf();
        let home = root.join("Users").join("alice");
        let localappdata = home.join("AppData").join("Local");
        let temp_dir = localappdata.join("Temp");
        let safe_cache = temp_dir.join("RestoreCache");
        mkdir(&safe_cache);
        write_file(&safe_cache.join("cache_001.cache"), b"cache");
        let mut layout = sample_layout(root.clone(), home.clone(), TargetPlatform::Windows);
        layout.temp_roots = vec![temp_dir.clone()];
        let report = scan_app_residuals_readonly(&scan_config(&layout)).expect("scan succeeds");
        let safe = find_candidate_with_suffix(&report, "RestoreCache");
        let staging = test_staging_root(&tree);
        let session = test_session(&layout, staging.clone());
        let plan = session
            .prepare_quarantine(&report, std::slice::from_ref(&safe.container_rel_path))
            .expect("plan");
        session
            .confirm_quarantine(&plan, &plan.confirmation_token, true)
            .expect("quarantine");
        let original = layout.container_root.join(&safe.container_rel_path);
        if let Some(parent) = original.parent() {
            mkdir(parent);
        }
        write_file(&original, b"occupying");

        let alternate = layout.container_root.join("RestoredAlternate");
        let err = session
            .restore_quarantined(&safe.container_rel_path, Some(&staging.join("bad-restore")))
            .expect_err("staging alternate must fail");
        assert!(err.contains("protected_path"), "{err}");
        let outside = tree.path().with_file_name(format!(
            "{}-outside",
            tree.path()
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("k2")
        ));
        let err = session
            .restore_quarantined(&safe.container_rel_path, Some(&outside))
            .expect_err("outside alternate must fail");
        assert!(err.contains("protected_path"), "{err}");

        let outcome = session
            .restore_quarantined(&safe.container_rel_path, Some(&alternate))
            .expect("alternate restore");
        assert_eq!(outcome.restored_to, alternate);
        assert!(outcome.used_alternate_path);
        assert!(outcome.verified);
        assert!(alternate.join("cache_001.cache").exists());
        let again = session
            .restore_quarantined(&safe.container_rel_path, Some(&alternate))
            .expect("idempotent restore");
        assert!(again.already_restored);
        assert_eq!(again.restored_to, alternate);

        // K-3: sensitive extensions and credential names lock directories.
        let k3_tree = TempTree::new("k3");
        let k3_root = k3_tree.path().to_path_buf();
        let k3_home = k3_root.join("Users").join("alice");
        let k3_appdata = k3_home.join("AppData").join("Roaming");
        for (dir_name, file_name) in [
            ("DbDir", "state.vscdb"),
            ("Db3Dir", "state.db3"),
            ("PpkDir", "key.ppk"),
            ("WalDir", "state.sqlite-wal"),
            ("SshDir", "id_ed25519"),
            ("CredentialsDir", "credentials"),
        ] {
            let dir = k3_appdata.join(dir_name);
            mkdir(&dir);
            write_file(&dir.join(file_name), b"sensitive");
        }
        let mut k3_layout =
            sample_layout(k3_root.clone(), k3_home.clone(), TargetPlatform::Windows);
        k3_layout.app_data_roots = vec![k3_appdata.clone()];
        let k3_report =
            scan_app_residuals_readonly(&scan_config(&k3_layout)).expect("scan succeeds");
        for dir_name in [
            "DbDir",
            "Db3Dir",
            "PpkDir",
            "WalDir",
            "SshDir",
            "CredentialsDir",
        ] {
            let candidate = find_candidate_with_suffix(&k3_report, dir_name);
            assert_eq!(
                candidate.risk_tier,
                ResidualRiskTier::SystemOrPersonalProtected,
                "{dir_name}"
            );
            assert!(candidate.sensitive_data_count >= 1, "{dir_name}");
        }

        // K-6: tampered purge plans are rejected without touching staged files.
        let k6_tree = TempTree::new("k6");
        let k6_root = k6_tree.path().to_path_buf();
        let k6_home = k6_root.join("Users").join("alice");
        let k6_local = k6_home.join("AppData").join("Local");
        let k6_temp = k6_local.join("Temp");
        let k6_cache = k6_temp.join("PurgeCache");
        mkdir(&k6_cache);
        write_file(&k6_cache.join("cache_001.cache"), b"cache");
        let mut k6_layout =
            sample_layout(k6_root.clone(), k6_home.clone(), TargetPlatform::Windows);
        k6_layout.temp_roots = vec![k6_temp.clone()];
        let k6_report =
            scan_app_residuals_readonly(&scan_config(&k6_layout)).expect("scan succeeds");
        let k6_safe = find_candidate_with_suffix(&k6_report, "PurgeCache");
        let k6_staging = test_staging_root(&k6_tree);
        let k6_session = test_session(&k6_layout, k6_staging.clone());
        let k6_rel = k6_safe.container_rel_path.clone();
        let k6_plan = k6_session
            .prepare_quarantine(&k6_report, std::slice::from_ref(&k6_rel))
            .expect("plan");
        k6_session
            .confirm_quarantine(&k6_plan, &k6_plan.confirmation_token, true)
            .expect("quarantine");
        let staged_before = count_files_recursive(&k6_staging);
        assert!(staged_before > 0);
        let purge_plan = k6_session
            .prepare_purge(Some(std::slice::from_ref(&k6_rel)))
            .expect("prepare purge");
        let mut tampered_item = purge_plan.clone();
        tampered_item.items[0].rel_path = "tampered/rel".to_string();
        let err = k6_session
            .confirm_purge(&tampered_item, &tampered_item.confirmation_token, true)
            .expect_err("tampered purge item must fail");
        assert!(
            err.contains("plan_mismatch") || err.contains("confirmation_token_mismatch"),
            "{err}"
        );
        assert_eq!(count_files_recursive(&k6_staging), staged_before);
        let mut tampered_token = purge_plan.clone();
        tampered_token.confirmation_token = "tampered-token".to_string();
        let err = k6_session
            .confirm_purge(&tampered_token, &tampered_token.confirmation_token, true)
            .expect_err("tampered purge token must fail");
        assert!(
            err.contains("plan_mismatch") || err.contains("confirmation_token_mismatch"),
            "{err}"
        );
        assert_eq!(count_files_recursive(&k6_staging), staged_before);

        // K-9: host path placeholders for Windows, macOS, and Linux roots.
        let k9_root = tree.path().to_path_buf();
        let k9_home = k9_root.join("Users").join("alice");
        let k9_program_files = k9_root.join("Program Files");
        let k9_program_files_x86 = k9_root.join("Program Files (x86)");
        let k9_local_programs = k9_home.join("AppData").join("Local").join("Programs");
        let mut k9_windows =
            sample_layout(k9_root.clone(), k9_home.clone(), TargetPlatform::Windows);
        k9_windows.installed_app_roots = vec![
            k9_program_files.clone(),
            k9_program_files_x86.clone(),
            k9_local_programs.clone(),
        ];
        let pf = redact_host_path(&k9_program_files.join("App").join("app.exe"), &k9_windows);
        assert!(pf.contains("<PROGRAM_FILES>"), "{pf}");
        let pf86 = redact_host_path(
            &k9_program_files_x86.join("App").join("app.exe"),
            &k9_windows,
        );
        assert!(pf86.contains("<PROGRAM_FILES_X86>"), "{pf86}");
        let lp = redact_host_path(&k9_local_programs.join("App").join("app.exe"), &k9_windows);
        assert!(lp.contains("<LOCAL_PROGRAMS>"), "{lp}");

        let k9_mac_root = k9_root.join("mac");
        let k9_mac_home = k9_mac_root.join("Users").join("alice");
        let k9_apps = k9_mac_root.join("Applications");
        let mut k9_mac = sample_layout(
            k9_mac_root.clone(),
            k9_mac_home.clone(),
            TargetPlatform::MacOs,
        );
        k9_mac.installed_app_roots = vec![k9_apps.clone()];
        let mac_redacted = redact_host_path(&k9_apps.join("App.app").join("Contents"), &k9_mac);
        assert!(mac_redacted.contains("<APPLICATIONS>"), "{mac_redacted}");

        let k9_linux_root = k9_root.join("linux");
        let k9_linux_home = k9_linux_root.join("home").join("alice");
        let k9_opt = k9_linux_root.join("opt");
        let mut k9_linux = sample_layout(
            k9_linux_root.clone(),
            k9_linux_home.clone(),
            TargetPlatform::Linux,
        );
        k9_linux.installed_app_roots = vec![k9_opt.clone()];
        let opt_redacted = redact_host_path(&k9_opt.join("app").join("bin"), &k9_linux);
        assert!(opt_redacted.contains("<OPT>"), "{opt_redacted}");

        // K-12: missing intermediate components fail closed.
        let missing = k9_root.join("missing").join("child");
        assert!(symlink_component_below(
            &k9_root,
            &missing,
            TargetPlatform::Windows
        ));
    }
}
