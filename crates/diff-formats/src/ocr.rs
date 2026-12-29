//! Optional OCR support backed by the pure-Rust `ocrs` and RTen stacks.
//!
//! This module discovers local OCR model files and exposes small, thread-safe
//! helpers for recognizing text in RGB buffers, decoded images, and images
//! extracted from PDFs.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::VecDeque;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use rten_tensor::prelude::*;
use rten_tensor::NdTensor;

/// Environment variable naming an explicit directory containing OCR models.
pub const OCR_MODEL_DIR_ENV: &str = "DIFFSPAN_OCR_MODEL_DIR";

/// Filename of the text-detection ONNX model.
pub const DETECTION_MODEL_FILENAME: &str = "text-detection.onnx";

/// Filename of the text-recognition ONNX model.
pub const RECOGNITION_MODEL_FILENAME: &str = "text-recognition.onnx";

/// Filename of the PP-OCRv5 text-detection ONNX model.
pub const PPOCR_V5_DET_FILENAME: &str = "ch_PP-OCRv5_det_mobile.onnx";

/// Filename of the PP-OCRv5 text-recognition ONNX model.
pub const PPOCR_V5_REC_FILENAME: &str = "ch_PP-OCRv5_rec_mobile.onnx";

/// Filename of the PP-OCRv5 character dictionary.
pub const PPOCR_V5_DICT_FILENAME: &str = "ppocrv5_dict.txt";

/// Filename of the PP-OCRv4 text-detection ONNX model.
pub const PPOCR_V4_DET_FILENAME: &str = "ch_PP-OCRv4_det_mobile.onnx";

/// Filename of the PP-OCRv4 text-recognition ONNX model.
pub const PPOCR_V4_REC_FILENAME: &str = "ch_PP-OCRv4_rec_mobile.onnx";

/// Filename of the PP-OCRv4 character dictionary.
pub const PPOCR_V4_DICT_FILENAME: &str = "ppocr_keys_v1.txt";

/// Filename of the generic PaddleOCR text-detection ONNX model.
pub const PPOCR_GENERIC_DET_FILENAME: &str = "ppocr_det.onnx";

/// Filename of the generic PaddleOCR text-recognition ONNX model.
pub const PPOCR_GENERIC_REC_FILENAME: &str = "ppocr_rec.onnx";

/// Filename of the generic PaddleOCR character dictionary.
pub const PPOCR_GENERIC_DICT_FILENAME: &str = "ppocr_dict.txt";

/// Configuration for OCR model discovery and per-operation resource budgets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OcrConfig {
    /// Explicit directory containing both OCR model files.
    ///
    /// When set, only this directory is checked; no environment or cache
    /// fallback is attempted.
    pub model_dir: Option<PathBuf>,
    /// Maximum number of pixels permitted for a single image.
    pub max_image_pixels: u64,
    /// Maximum number of embedded images permitted for one PDF page.
    pub max_images_per_page: usize,
    /// Maximum number of detected text boxes permitted for a single page or image.
    pub max_boxes_per_page: usize,
    /// Maximum wall-clock OCR budget in milliseconds for a single page or
    /// image.
    ///
    /// Defaults to 120,000 ms (2 minutes) as a hard per-page cap. Callers that
    /// need tighter latency bounds may set a smaller value explicitly.
    pub max_page_ocr_ms: u64,
}

impl Default for OcrConfig {
    fn default() -> Self {
        Self {
            model_dir: None,
            max_image_pixels: 16_000_000,
            max_images_per_page: 8,
            max_boxes_per_page: 256,
            max_page_ocr_ms: 120_000,
        }
    }
}

/// Errors returned by OCR model discovery and inference operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OcrError {
    /// No directory containing both required OCR models could be found.
    ModelsNotFound(String),
    /// Loading or initializing an OCR model failed.
    ModelLoad(String),
    /// An image or page exceeded a configured processing budget.
    BudgetExceeded(String),
    /// Image decoding, validation, or conversion failed.
    ImageDecode(String),
    /// OCR input preparation or inference failed.
    InferenceFailed(String),
}

impl std::fmt::Display for OcrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ModelsNotFound(message) => write!(f, "OCR models not found: {message}"),
            Self::ModelLoad(message) => write!(f, "OCR model load failed: {message}"),
            Self::BudgetExceeded(message) => write!(f, "OCR budget exceeded: {message}"),
            Self::ImageDecode(message) => write!(f, "OCR image decode failed: {message}"),
            Self::InferenceFailed(message) => write!(f, "OCR inference failed: {message}"),
        }
    }
}

impl std::error::Error for OcrError {}

/// Resolves the directory containing the OCR detection and recognition models.
///
/// Resolution order:
/// 1. `config.model_dir`, if explicitly set. An invalid explicit directory
///    returns `None` without falling back.
/// 2. `DIFFSPAN_OCR_MODEL_DIR`, if set and non-empty. An invalid explicit
///    directory returns `None` without falling back.
/// 3. Standard read-only per-user cache locations for the current platform.
pub fn resolve_ocr_model_dir(config: &OcrConfig) -> Option<PathBuf> {
    if let Some(dir) = config.model_dir.as_ref() {
        return if dir_has_models(dir) {
            Some(dir.clone())
        } else {
            None
        };
    }

    if let Some(env_val) = std::env::var_os(OCR_MODEL_DIR_ENV) {
        if !env_val.is_empty() {
            let dir = PathBuf::from(env_val);
            return if dir_has_models(&dir) {
                Some(dir)
            } else {
                None
            };
        }
    }

    candidate_model_dirs()
        .into_iter()
        .find(|dir| dir_has_models(dir))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModelSuite {
    Paddle {
        det: &'static str,
        rec: &'static str,
        dict: &'static str,
    },
    Ocrs,
}

fn detect_model_suite(dir: &Path) -> Option<ModelSuite> {
    const PADDLE_SUITES: [(&str, &str, &str); 3] = [
        (
            PPOCR_V5_DET_FILENAME,
            PPOCR_V5_REC_FILENAME,
            PPOCR_V5_DICT_FILENAME,
        ),
        (
            PPOCR_V4_DET_FILENAME,
            PPOCR_V4_REC_FILENAME,
            PPOCR_V4_DICT_FILENAME,
        ),
        (
            PPOCR_GENERIC_DET_FILENAME,
            PPOCR_GENERIC_REC_FILENAME,
            PPOCR_GENERIC_DICT_FILENAME,
        ),
    ];

    for (det, rec, dict) in PADDLE_SUITES {
        if dir.join(det).is_file() && dir.join(rec).is_file() && dir.join(dict).is_file() {
            return Some(ModelSuite::Paddle { det, rec, dict });
        }
    }

    if describe_partial_paddle_suite(dir).is_some() {
        return None;
    }

    if dir.join(DETECTION_MODEL_FILENAME).is_file()
        && dir.join(RECOGNITION_MODEL_FILENAME).is_file()
    {
        return Some(ModelSuite::Ocrs);
    }

    None
}

fn enforce_box_and_deadline_budget(
    box_count: usize,
    elapsed: std::time::Duration,
    config: &OcrConfig,
) -> Result<(), OcrError> {
    if box_count > config.max_boxes_per_page {
        return Err(OcrError::BudgetExceeded(format!(
            "OCR detected more than {} text boxes on one page",
            config.max_boxes_per_page
        )));
    }
    if elapsed > std::time::Duration::from_millis(config.max_page_ocr_ms) {
        return Err(OcrError::BudgetExceeded(format!(
            "OCR page timeout after {} ms",
            config.max_page_ocr_ms
        )));
    }
    Ok(())
}

fn dir_has_models(dir: &Path) -> bool {
    detect_model_suite(dir).is_some()
}

fn describe_partial_paddle_suite(dir: &Path) -> Option<String> {
    let suites = [
        [
            PPOCR_V5_DET_FILENAME,
            PPOCR_V5_REC_FILENAME,
            PPOCR_V5_DICT_FILENAME,
        ],
        [
            PPOCR_V4_DET_FILENAME,
            PPOCR_V4_REC_FILENAME,
            PPOCR_V4_DICT_FILENAME,
        ],
        [
            PPOCR_GENERIC_DET_FILENAME,
            PPOCR_GENERIC_REC_FILENAME,
            PPOCR_GENERIC_DICT_FILENAME,
        ],
    ];

    for suite in suites {
        let present = suite
            .iter()
            .copied()
            .filter(|name| dir.join(*name).is_file())
            .count();
        if present > 0 && present < suite.len() {
            let mut missing = Vec::new();
            for name in suite {
                if !dir.join(name).is_file() {
                    missing.push(name);
                }
            }
            return Some(missing.join(", "));
        }
    }

    None
}

fn missing_models_message(config: &OcrConfig) -> String {
    let explicit_dir = if let Some(dir) = config.model_dir.as_ref() {
        Some(dir.clone())
    } else {
        std::env::var_os(OCR_MODEL_DIR_ENV)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    };

    let partial_note = explicit_dir
        .as_deref()
        .and_then(describe_partial_paddle_suite)
        .map(|missing| format!("; the configured directory is missing: {missing}"))
        .unwrap_or_default();

    format!(
        "no complete OCR model set was found{partial_note}; set {OCR_MODEL_DIR_ENV} to a directory containing PP-OCRv5 models ({PPOCR_V5_DET_FILENAME}, {PPOCR_V5_REC_FILENAME}, {PPOCR_V5_DICT_FILENAME}) or legacy ocrs models ({DETECTION_MODEL_FILENAME} and {RECOGNITION_MODEL_FILENAME})"
    )
}

fn is_path_delimiter(ch: char) -> bool {
    matches!(
        ch,
        ')' | ']' | '}' | ',' | ';' | '"' | '\'' | '\n' | '\r' | '\t' | '<' | '>'
    )
}

fn is_path_start(text: &str, index: usize) -> bool {
    let bytes = text.as_bytes();
    if index + 2 < bytes.len()
        && bytes[index].is_ascii_alphabetic()
        && bytes[index + 1] == b':'
        && (bytes[index + 2] == b'\\' || bytes[index + 2] == b'/')
    {
        return true;
    }

    let rest = &text[index..];
    let rest_bytes = rest.as_bytes();
    if rest_bytes.len() > 2 && rest_bytes[0] == b'\\' && rest_bytes[1] == b'\\' {
        let third = rest_bytes[2];
        if !(third == b'\\'
            || third.is_ascii_whitespace()
            || third.is_ascii_control()
            || (third.is_ascii() && is_path_delimiter(third as char)))
        {
            return true;
        }
    }

    const POSIX_PREFIXES: [&str; 8] = [
        "/Users/",
        "/home/",
        "/tmp/",
        "/var/",
        "/private/",
        "/mnt/",
        "/opt/",
        "/etc/",
    ];
    let matches_prefix = POSIX_PREFIXES.iter().any(|prefix| rest.starts_with(prefix));
    if !matches_prefix {
        return false;
    }
    if index == 0 {
        return true;
    }
    let previous = bytes[index - 1];
    !(previous.is_ascii_alphanumeric() || previous == b'_' || previous == b'.')
}

fn space_belongs_to_path(text: &str, space_index: usize) -> bool {
    let bytes = text.as_bytes();
    let mut index = space_index;
    while index < bytes.len() && bytes[index] == b' ' {
        index += 1;
    }
    if index >= bytes.len() {
        return false;
    }

    let next = match text[index..].chars().next() {
        Some(ch) => ch,
        None => return false,
    };
    if next.is_whitespace() || next.is_control() || is_path_delimiter(next) {
        return false;
    }

    let mut cursor = index;
    while cursor < bytes.len() {
        let Some(ch) = text[cursor..].chars().next() else {
            break;
        };
        if ch == ' ' {
            cursor += 1;
            continue;
        }
        if ch.is_whitespace() || ch.is_control() || is_path_delimiter(ch) {
            break;
        }
        if ch == '/' || ch == '\\' {
            return true;
        }
        cursor += ch.len_utf8();
    }

    false
}

fn find_path_end(text: &str, start: usize) -> usize {
    let bytes = text.as_bytes();
    let mut index = start;
    while index < bytes.len() {
        let Some(ch) = text[index..].chars().next() else {
            break;
        };
        if ch == ' ' {
            if space_belongs_to_path(text, index) {
                index += ch.len_utf8();
                continue;
            }
            break;
        }
        if ch.is_whitespace() || ch.is_control() || is_path_delimiter(ch) {
            break;
        }
        index += ch.len_utf8();
    }
    index
}

fn redact_paths(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut index = 0;
    while index < raw.len() {
        if is_path_start(raw, index) {
            let end = find_path_end(raw, index);
            if end > index {
                out.push_str("<redacted-path>");
                index = end;
                continue;
            }
        }
        let Some(ch) = raw[index..].chars().next() else {
            break;
        };
        out.push(ch);
        index += ch.len_utf8();
    }
    out
}

fn ascii_lower(byte: u8) -> u8 {
    if byte.is_ascii_uppercase() {
        byte + 32
    } else {
        byte
    }
}

fn bytes_match_ascii(haystack: &[u8], needle: &[u8], case_insensitive: bool) -> bool {
    if haystack.len() != needle.len() {
        return false;
    }
    if case_insensitive {
        haystack
            .iter()
            .zip(needle.iter())
            .all(|(left, right)| ascii_lower(*left) == ascii_lower(*right))
    } else {
        haystack == needle
    }
}

fn word_boundary_ok(text: &str, start: usize, end: usize) -> bool {
    let bytes = text.as_bytes();
    let left_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
    let right_ok = end >= bytes.len() || !bytes[end].is_ascii_alphanumeric();
    left_ok && right_ok
}

fn replace_literal(
    text: &str,
    needle: &str,
    replacement: &str,
    case_insensitive: bool,
    require_word_boundary: bool,
) -> String {
    if needle.is_empty() || needle == replacement {
        return text.to_string();
    }

    let needle_bytes = needle.as_bytes();
    let text_bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut index = 0;

    while index < text.len() {
        let end = index.saturating_add(needle_bytes.len());
        let matches = end <= text.len()
            && text.is_char_boundary(end)
            && bytes_match_ascii(&text_bytes[index..end], needle_bytes, case_insensitive)
            && (!require_word_boundary || word_boundary_ok(text, index, end));

        if matches {
            out.push_str(replacement);
            index = end;
        } else {
            let Some(ch) = text[index..].chars().next() else {
                break;
            };
            out.push(ch);
            index += ch.len_utf8();
        }
    }

    out
}

fn slash_flipped(value: &str) -> Option<String> {
    if !value.contains('\\') && !value.contains('/') {
        return None;
    }
    let flipped: String = value
        .chars()
        .map(|ch| match ch {
            '\\' => '/',
            '/' => '\\',
            other => other,
        })
        .collect();
    if flipped == value {
        None
    } else {
        Some(flipped)
    }
}

fn scrub_path_literal(text: String, value: &str, case_insensitive: bool) -> String {
    if value.len() < 2 || value == "/" || value == "\\" {
        return text;
    }
    let mut result = replace_literal(&text, value, "<redacted-path>", case_insensitive, false);
    if let Some(flipped) = slash_flipped(value) {
        result = replace_literal(
            &result,
            &flipped,
            "<redacted-path>",
            case_insensitive,
            false,
        );
    }
    result
}

fn scrub_env_path(text: String, var_name: &str, case_insensitive: bool) -> String {
    match std::env::var(var_name) {
        Ok(value) if !value.is_empty() => scrub_path_literal(text, &value, case_insensitive),
        _ => text,
    }
}

fn scrub_env_user(text: String, var_name: &str, case_insensitive: bool) -> String {
    let value = match std::env::var(var_name) {
        Ok(value) if value.chars().count() >= 3 => value,
        _ => return text,
    };
    replace_literal(&text, &value, "<redacted-user>", case_insensitive, true)
}

/// Removes local filesystem paths and usernames from an OCR diagnostic message.
pub(crate) fn sanitize_diagnostic_message(raw: &str) -> String {
    let mut text = redact_paths(raw);
    let case_insensitive = cfg!(windows);
    text = scrub_env_path(text, "USERPROFILE", case_insensitive);
    text = scrub_env_path(text, "HOME", case_insensitive);
    text = scrub_env_path(text, "LOCALAPPDATA", case_insensitive);
    text = scrub_env_user(text, "USERNAME", case_insensitive);
    text = scrub_env_user(text, "USER", case_insensitive);
    text
}

#[cfg(windows)]
fn candidate_model_dirs() -> Vec<PathBuf> {
    let mut candidates = Vec::new();

    if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") {
        if !local_app_data.is_empty() {
            candidates.push(
                PathBuf::from(local_app_data)
                    .join("diffspan")
                    .join("ocr-models"),
            );
        }
    }

    if let Some(user_profile) = std::env::var_os("USERPROFILE") {
        if !user_profile.is_empty() {
            let user_profile = PathBuf::from(user_profile);
            candidates.push(
                user_profile
                    .join(".cache")
                    .join("diffspan")
                    .join("ocr-models"),
            );
            candidates.push(user_profile.join(".cache").join("ocrs"));
        }
    }

    candidates
}

#[cfg(not(windows))]
fn candidate_model_dirs() -> Vec<PathBuf> {
    let mut candidates = Vec::new();

    #[cfg(target_os = "macos")]
    if let Some(home) = std::env::var_os("HOME") {
        if !home.is_empty() {
            candidates.push(
                PathBuf::from(home)
                    .join("Library")
                    .join("Caches")
                    .join("diffspan")
                    .join("ocr-models"),
            );
        }
    }

    if let Some(xdg_cache_home) = std::env::var_os("XDG_CACHE_HOME") {
        if !xdg_cache_home.is_empty() {
            candidates.push(
                PathBuf::from(xdg_cache_home)
                    .join("diffspan")
                    .join("ocr-models"),
            );
        }
    }

    if let Some(home) = std::env::var_os("HOME") {
        if !home.is_empty() {
            let home = PathBuf::from(home);
            candidates.push(home.join(".cache").join("diffspan").join("ocr-models"));
            candidates.push(home.join(".cache").join("ocrs"));
        }
    }

    candidates
}

/// Axis-aligned text box in source image coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TextBox {
    x0: u32,
    y0: u32,
    x1: u32,
    y1: u32,
}

struct PaddleOcrEngine {
    det_model: rten::Model,
    rec_model: rten::Model,
    dict: Vec<String>,
}

enum LoadedOcrBackend {
    Paddle(Box<PaddleOcrEngine>),
    Ocrs(Box<ocrs::OcrEngine>),
}

type EngineCacheEntry = (PathBuf, ModelSuite, Arc<LoadedOcrBackend>);

static ENGINE_CACHE: OnceLock<Mutex<Option<EngineCacheEntry>>> = OnceLock::new();

fn load_or_get_engine(config: &OcrConfig) -> Result<Arc<LoadedOcrBackend>, OcrError> {
    let model_dir = resolve_ocr_model_dir(config)
        .ok_or_else(|| OcrError::ModelsNotFound(missing_models_message(config)))?;
    let suite = detect_model_suite(&model_dir)
        .ok_or_else(|| OcrError::ModelsNotFound(missing_models_message(config)))?;

    let cache = ENGINE_CACHE.get_or_init(|| Mutex::new(None));
    let mut guard = cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    if let Some((cached_dir, cached_suite, engine)) = guard.as_ref() {
        if cached_dir == &model_dir && *cached_suite == suite {
            return Ok(Arc::clone(engine));
        }
    }

    let loaded = match &suite {
        ModelSuite::Paddle { det, rec, dict } => {
            let det_name = *det;
            let rec_name = *rec;
            let dict_name = *dict;
            let entries = load_character_dict(&model_dir.join(dict_name), dict_name)?;

            let loaded = catch_unwind(AssertUnwindSafe(
                || -> Result<LoadedOcrBackend, OcrError> {
                    let det_model =
                        rten::Model::load_file(model_dir.join(det_name)).map_err(|error| {
                            OcrError::ModelLoad(format!(
                                "failed to load OCR detection model {det_name}: {}",
                                sanitize_diagnostic_message(&error.to_string())
                            ))
                        })?;
                    let rec_model =
                        rten::Model::load_file(model_dir.join(rec_name)).map_err(|error| {
                            OcrError::ModelLoad(format!(
                                "failed to load OCR recognition model {rec_name}: {}",
                                sanitize_diagnostic_message(&error.to_string())
                            ))
                        })?;

                    Ok(LoadedOcrBackend::Paddle(Box::new(PaddleOcrEngine {
                        det_model,
                        rec_model,
                        dict: entries,
                    })))
                },
            ));

            match loaded {
                Ok(Ok(backend)) => backend,
                Ok(Err(error)) => return Err(error),
                Err(payload) => {
                    return Err(OcrError::ModelLoad(format!(
                        "OCR engine initialization panicked: {}",
                        sanitize_diagnostic_message(&panic_payload_message(payload.as_ref()))
                    )));
                }
            }
        }
        ModelSuite::Ocrs => {
            let detection_path = model_dir.join(DETECTION_MODEL_FILENAME);
            let recognition_path = model_dir.join(RECOGNITION_MODEL_FILENAME);

            let loaded = catch_unwind(AssertUnwindSafe(
                || -> Result<LoadedOcrBackend, OcrError> {
                    let detection_model =
                        rten::Model::load_file(&detection_path).map_err(|error| {
                            OcrError::ModelLoad(format!(
                                "failed to load OCR detection model {DETECTION_MODEL_FILENAME}: {}",
                                sanitize_diagnostic_message(&error.to_string())
                            ))
                        })?;
                    let recognition_model =
                        rten::Model::load_file(&recognition_path).map_err(|error| {
                            OcrError::ModelLoad(format!(
                                "failed to load OCR recognition model {RECOGNITION_MODEL_FILENAME}: {}",
                                sanitize_diagnostic_message(&error.to_string())
                            ))
                        })?;

                    let engine = ocrs::OcrEngine::new(ocrs::OcrEngineParams {
                        detection_model: Some(detection_model),
                        recognition_model: Some(recognition_model),
                        ..Default::default()
                    })
                    .map_err(|error| {
                        OcrError::ModelLoad(format!(
                            "failed to initialize OCR engine: {}",
                            sanitize_diagnostic_message(&error.to_string())
                        ))
                    })?;

                    Ok(LoadedOcrBackend::Ocrs(Box::new(engine)))
                },
            ));

            match loaded {
                Ok(Ok(backend)) => backend,
                Ok(Err(error)) => return Err(error),
                Err(payload) => {
                    return Err(OcrError::ModelLoad(format!(
                        "OCR engine initialization panicked: {}",
                        sanitize_diagnostic_message(&panic_payload_message(payload.as_ref()))
                    )));
                }
            }
        }
    };

    let engine = Arc::new(loaded);
    *guard = Some((model_dir, suite, Arc::clone(&engine)));
    Ok(engine)
}

fn load_character_dict(path: &Path, name: &str) -> Result<Vec<String>, OcrError> {
    let content = std::fs::read_to_string(path).map_err(|error| {
        OcrError::ModelLoad(format!(
            "failed to load OCR character dictionary {name}: {}",
            sanitize_diagnostic_message(&error.to_string())
        ))
    })?;

    let mut entries: Vec<String> = content
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line).to_string())
        .collect();

    while entries.last().is_some_and(|entry| entry.is_empty()) {
        entries.pop();
    }

    if entries.is_empty() {
        return Err(OcrError::ModelLoad(
            "OCR character dictionary is empty".to_string(),
        ));
    }

    Ok(entries)
}

fn panic_payload_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(message) = payload.downcast_ref::<&str>() {
        (*message).to_string()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "unknown panic payload".to_string()
    }
}

fn sort_boxes_reading_order(boxes: &mut [TextBox]) {
    if boxes.len() <= 1 {
        return;
    }

    struct LineAccumulator {
        items: Vec<usize>,
        center_sum: f64,
        min_height: f32,
        top_y: u32,
    }

    let mut order: Vec<usize> = (0..boxes.len()).collect();
    order.sort_by_key(|&index| (boxes[index].y0, boxes[index].x0));

    let mut lines: Vec<LineAccumulator> = Vec::new();

    for index in order {
        let b = boxes[index];
        let center_y = (b.y0 as f64 + b.y1 as f64) / 2.0;
        let height = b.y1.saturating_sub(b.y0) as f32;

        let mut placed = false;
        for line in lines.iter_mut() {
            let line_center = line.center_sum / line.items.len() as f64;
            let min_h = height.min(line.min_height);
            if (center_y - line_center).abs() < 0.6 * min_h as f64 {
                line.items.push(index);
                line.center_sum += center_y;
                if height < line.min_height {
                    line.min_height = height;
                }
                if b.y0 < line.top_y {
                    line.top_y = b.y0;
                }
                placed = true;
                break;
            }
        }

        if !placed {
            lines.push(LineAccumulator {
                items: vec![index],
                center_sum: center_y,
                min_height: height,
                top_y: b.y0,
            });
        }
    }

    for line in lines.iter_mut() {
        line.items
            .sort_by_key(|&index| (boxes[index].x0, boxes[index].y0));
    }

    lines.sort_by_key(|line| line.top_y);

    let mut sorted: Vec<TextBox> = Vec::with_capacity(boxes.len());
    for line in lines {
        for index in line.items {
            sorted.push(boxes[index]);
        }
    }

    for (dst, src) in boxes.iter_mut().zip(sorted) {
        *dst = src;
    }
}

fn ctc_greedy_decode_flat(
    logits: &[f32],
    seq_len: usize,
    num_classes: usize,
    dict: &[String],
) -> Result<String, OcrError> {
    if num_classes < 2 || (num_classes != dict.len() + 2 && num_classes != dict.len() + 1) {
        return Err(OcrError::ModelLoad(
            "OCR recognition model class count does not match dictionary size".to_string(),
        ));
    }

    let required = seq_len.checked_mul(num_classes).ok_or_else(|| {
        OcrError::InferenceFailed("OCR recognition output size overflow".to_string())
    })?;
    if logits.len() < required {
        return Err(OcrError::InferenceFailed(
            "OCR recognition output is shorter than expected".to_string(),
        ));
    }

    let mut result = String::new();
    let mut prev = 0usize;

    for t in 0..seq_len {
        let row = &logits[t * num_classes..(t + 1) * num_classes];
        let mut best_c = 0usize;
        let mut best_v = f32::NEG_INFINITY;

        for (c, &value) in row.iter().enumerate() {
            if value.is_nan() {
                continue;
            }
            if value > best_v {
                best_v = value;
                best_c = c;
            }
        }

        if best_c != 0 && best_c != prev {
            if best_c <= dict.len() {
                result.push_str(&dict[best_c - 1]);
            } else if best_c == dict.len() + 1 {
                result.push(' ');
            }
        }
        prev = best_c;
    }

    Ok(result)
}

fn ctc_greedy_decode(logits: &NdTensor<f32, 3>, dict: &[String]) -> Result<String, OcrError> {
    let shape = logits.shape();
    let seq_len = shape[1];
    let num_classes = shape[2];

    let required = seq_len.checked_mul(num_classes).ok_or_else(|| {
        OcrError::InferenceFailed("OCR recognition output size overflow".to_string())
    })?;
    let mut flat = Vec::with_capacity(required);

    for t in 0..seq_len {
        for c in 0..num_classes {
            flat.push(logits[[0, t, c]]);
        }
    }

    ctc_greedy_decode_flat(&flat, seq_len, num_classes, dict)
}

impl PaddleOcrEngine {
    fn recognize_rgb(
        &self,
        rgb: &[u8],
        width: u32,
        height: u32,
        config: &OcrConfig,
    ) -> Result<String, OcrError> {
        let started = std::time::Instant::now();
        let deadline = std::time::Duration::from_millis(config.max_page_ocr_ms);
        if config.max_page_ocr_ms == 0 || started.elapsed() > deadline {
            return Err(OcrError::BudgetExceeded(format!(
                "OCR page budget exceeded ({} ms)",
                config.max_page_ocr_ms
            )));
        }
        let rgb_img = image::RgbImage::from_raw(width, height, rgb.to_vec()).ok_or_else(|| {
            OcrError::ImageDecode(format!(
                "failed to construct RGB image buffer for {width}x{height}"
            ))
        })?;

        let max_side = width.max(height) as f32;
        let scale = if max_side > 1280.0 {
            1280.0 / max_side
        } else {
            1.0
        };
        let scaled_w = ((width as f32 * scale).round().max(1.0)) as u32;
        let scaled_h = ((height as f32 * scale).round().max(1.0)) as u32;
        let det_w = scaled_w.div_ceil(32).max(1) * 32;
        let det_h = scaled_h.div_ceil(32).max(1) * 32;

        let det_img = image::imageops::resize(
            &rgb_img,
            det_w,
            det_h,
            image::imageops::FilterType::Triangle,
        );

        const MEAN: [f32; 3] = [0.485, 0.456, 0.406];
        const STD: [f32; 3] = [0.229, 0.224, 0.225];
        const NEIGHBORS: [(isize, isize); 4] = [(-1, 0), (1, 0), (0, -1), (0, 1)];

        let mut det_input: NdTensor<f32, 4> =
            NdTensor::zeros([1, 3, det_h as usize, det_w as usize]);
        for y in 0..det_h as usize {
            for x in 0..det_w as usize {
                let pixel = det_img.get_pixel(x as u32, y as u32);
                let bgr = [pixel[2], pixel[1], pixel[0]];
                for c in 0..3 {
                    det_input[[0, c, y, x]] = (f32::from(bgr[c]) / 255.0 - MEAN[c]) / STD[c];
                }
            }
        }

        let det_result = catch_unwind(AssertUnwindSafe(
            || -> Result<NdTensor<f32, 4>, OcrError> {
                let in_id = *self.det_model.input_ids().first().ok_or_else(|| {
                    OcrError::ModelLoad("OCR detection model has no input".to_string())
                })?;
                let out_id = *self.det_model.output_ids().first().ok_or_else(|| {
                    OcrError::ModelLoad("OCR detection model has no output".to_string())
                })?;

                let mut outputs = self
                    .det_model
                    .run(vec![(in_id, det_input.view().into())], &[out_id], None)
                    .map_err(|error| {
                        OcrError::InferenceFailed(format!(
                            "OCR detection failed: {}",
                            sanitize_diagnostic_message(&error.to_string())
                        ))
                    })?;
                let output = outputs.pop().ok_or_else(|| {
                    OcrError::InferenceFailed("OCR detection produced no output tensor".to_string())
                })?;
                let prob: NdTensor<f32, 4> =
                    NdTensor::<f32, 4>::try_from(output).map_err(|error| {
                        OcrError::InferenceFailed(format!(
                            "unexpected OCR detection output: {}",
                            sanitize_diagnostic_message(&error.to_string())
                        ))
                    })?;
                Ok(prob)
            },
        ));

        let prob = match det_result {
            Ok(Ok(prob)) => prob,
            Ok(Err(error)) => return Err(error),
            Err(_) => {
                return Err(OcrError::InferenceFailed(
                    "OCR detection panicked during inference".to_string(),
                ));
            }
        };

        let shape = prob.shape();
        let mh = shape[2];
        let mw = shape[3];
        if mh == 0 || mw == 0 {
            return Err(OcrError::InferenceFailed(
                "OCR detection produced an empty probability map".to_string(),
            ));
        }

        let scale_x = width as f32 / mw as f32;
        let scale_y = height as f32 / mh as f32;
        let mut visited = vec![false; mh * mw];
        let mut boxes: Vec<TextBox> = Vec::new();

        for start_y in 0..mh {
            for start_x in 0..mw {
                let start_idx = start_y * mw + start_x;
                if visited[start_idx] || prob[[0, 0, start_y, start_x]] <= 0.3 {
                    continue;
                }

                visited[start_idx] = true;
                let mut queue: VecDeque<(usize, usize)> = VecDeque::new();
                queue.push_back((start_x, start_y));

                let mut count = 0usize;
                let mut sum_prob = 0.0f32;
                let mut min_x = start_x;
                let mut max_x = start_x;
                let mut min_y = start_y;
                let mut max_y = start_y;

                while let Some((x, y)) = queue.pop_front() {
                    count += 1;
                    sum_prob += prob[[0, 0, y, x]];
                    min_x = min_x.min(x);
                    max_x = max_x.max(x);
                    min_y = min_y.min(y);
                    max_y = max_y.max(y);

                    for (dx, dy) in NEIGHBORS {
                        let nx = x as isize + dx;
                        let ny = y as isize + dy;
                        if nx < 0 || ny < 0 || nx >= mw as isize || ny >= mh as isize {
                            continue;
                        }
                        let nx = nx as usize;
                        let ny = ny as usize;
                        let idx = ny * mw + nx;
                        if visited[idx] || prob[[0, 0, ny, nx]] <= 0.3 {
                            continue;
                        }
                        visited[idx] = true;
                        queue.push_back((nx, ny));
                    }
                }

                if count < 16 {
                    continue;
                }
                if sum_prob / (count as f32) < 0.5 {
                    continue;
                }

                let bh = (max_y - min_y + 1) as f32;
                let pad_y = (bh * 0.42).max(4.0);
                let pad_x = (bh * 0.55).max(6.0);

                let x0 = ((min_x as f32 - pad_x) * scale_x)
                    .clamp(0.0, width as f32)
                    .round() as u32;
                let y0 = ((min_y as f32 - pad_y) * scale_y)
                    .clamp(0.0, height as f32)
                    .round() as u32;
                let x1 = (((max_x + 1) as f32 + pad_x) * scale_x)
                    .clamp(0.0, width as f32)
                    .round() as u32;
                let y1 = (((max_y + 1) as f32 + pad_y) * scale_y)
                    .clamp(0.0, height as f32)
                    .round() as u32;

                if x1.saturating_sub(x0) < 4 || y1.saturating_sub(y0) < 4 {
                    continue;
                }

                boxes.push(TextBox { x0, y0, x1, y1 });
                enforce_box_and_deadline_budget(boxes.len(), started.elapsed(), config)?;
            }
        }

        enforce_box_and_deadline_budget(boxes.len(), started.elapsed(), config)?;
        sort_boxes_reading_order(&mut boxes);
        if boxes.is_empty() {
            return Ok(String::new());
        }

        const REC_H: u32 = 48;
        let mut lines: Vec<String> = Vec::new();

        for b in &boxes {
            if started.elapsed() > deadline {
                return Err(OcrError::BudgetExceeded(format!(
                    "OCR page timeout after {} ms",
                    config.max_page_ocr_ms
                )));
            }
            let box_w = b.x1 - b.x0;
            let box_h = b.y1 - b.y0;
            let crop = image::imageops::crop_imm(&rgb_img, b.x0, b.y0, box_w, box_h).to_image();

            let rec_w = ((REC_H as f32 * crop.width() as f32 / crop.height() as f32).ceil() as u32)
                .clamp(1, 2048);
            let pad_w = rec_w.max(320);
            let resized =
                image::imageops::resize(&crop, rec_w, REC_H, image::imageops::FilterType::Triangle);

            let mut rec_input: NdTensor<f32, 4> =
                NdTensor::zeros([1, 3, REC_H as usize, pad_w as usize]);
            for y in 0..REC_H as usize {
                for x in 0..rec_w as usize {
                    let pixel = resized.get_pixel(x as u32, y as u32);
                    let bgr = [pixel[2], pixel[1], pixel[0]];
                    for c in 0..3 {
                        rec_input[[0, c, y, x]] = (f32::from(bgr[c]) / 255.0 - 0.5) / 0.5;
                    }
                }
            }

            let rec_result = catch_unwind(AssertUnwindSafe(
                || -> Result<NdTensor<f32, 3>, OcrError> {
                    let in_id = *self.rec_model.input_ids().first().ok_or_else(|| {
                        OcrError::ModelLoad("OCR recognition model has no input".to_string())
                    })?;
                    let out_id = *self.rec_model.output_ids().first().ok_or_else(|| {
                        OcrError::ModelLoad("OCR recognition model has no output".to_string())
                    })?;

                    let mut outputs = self
                        .rec_model
                        .run(vec![(in_id, rec_input.view().into())], &[out_id], None)
                        .map_err(|error| {
                            OcrError::InferenceFailed(format!(
                                "OCR recognition failed: {}",
                                sanitize_diagnostic_message(&error.to_string())
                            ))
                        })?;
                    let output = outputs.pop().ok_or_else(|| {
                        OcrError::InferenceFailed(
                            "OCR recognition produced no output tensor".to_string(),
                        )
                    })?;
                    let logits: NdTensor<f32, 3> =
                        NdTensor::<f32, 3>::try_from(output).map_err(|error| {
                            OcrError::InferenceFailed(format!(
                                "unexpected OCR recognition output: {}",
                                sanitize_diagnostic_message(&error.to_string())
                            ))
                        })?;
                    Ok(logits)
                },
            ));

            let logits = match rec_result {
                Ok(Ok(logits)) => logits,
                Ok(Err(error)) => return Err(error),
                Err(_) => {
                    return Err(OcrError::InferenceFailed(
                        "OCR recognition panicked during inference".to_string(),
                    ));
                }
            };

            let line = ctc_greedy_decode(&logits, &self.dict)?;
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                lines.push(trimmed.to_string());
            }
        }

        Ok(lines.join("\n"))
    }
}

/// Recognizes text in a tightly packed RGB888 image buffer.
///
/// `rgb` must contain exactly `width * height * 3` bytes in RGB order.
pub fn ocr_rgb_bytes(
    rgb: &[u8],
    width: u32,
    height: u32,
    config: &OcrConfig,
) -> Result<String, OcrError> {
    if width == 0 || height == 0 {
        return Err(OcrError::ImageDecode(format!(
            "invalid image dimensions: {width}x{height}"
        )));
    }

    let pixel_count = u64::from(width).saturating_mul(u64::from(height));
    if pixel_count > config.max_image_pixels {
        return Err(OcrError::BudgetExceeded(format!(
            "image contains {pixel_count} pixels, exceeding the limit of {}",
            config.max_image_pixels
        )));
    }

    let expected_len = (width as usize)
        .checked_mul(height as usize)
        .and_then(|pixels| pixels.checked_mul(3));
    if expected_len != Some(rgb.len()) {
        return Err(OcrError::ImageDecode(format!(
            "RGB buffer length {} does not match {width}x{height}x3",
            rgb.len()
        )));
    }

    if config.max_page_ocr_ms == 0 {
        return Err(OcrError::BudgetExceeded(
            "OCR page timeout budget is 0 ms".to_string(),
        ));
    }

    let engine = load_or_get_engine(config)?;

    match engine.as_ref() {
        LoadedOcrBackend::Paddle(paddle) => paddle.recognize_rgb(rgb, width, height, config),
        LoadedOcrBackend::Ocrs(ocrs_engine) => {
            let started = std::time::Instant::now();
            let deadline = std::time::Duration::from_millis(config.max_page_ocr_ms);
            let inference = catch_unwind(AssertUnwindSafe(|| -> Result<String, OcrError> {
                let img_source =
                    ocrs::ImageSource::from_bytes(rgb, (width, height)).map_err(|error| {
                        OcrError::ImageDecode(format!(
                            "invalid RGB image source: {}",
                            sanitize_diagnostic_message(&error.to_string())
                        ))
                    })?;
                let ocr_input = ocrs_engine.prepare_input(img_source).map_err(|error| {
                    OcrError::InferenceFailed(format!(
                        "OCR input preparation failed: {}",
                        sanitize_diagnostic_message(&error.to_string())
                    ))
                })?;
                if started.elapsed() > deadline {
                    return Err(OcrError::BudgetExceeded(format!(
                        "OCR page timeout after {} ms",
                        config.max_page_ocr_ms
                    )));
                }
                let text = ocrs_engine.get_text(&ocr_input).map_err(|error| {
                    OcrError::InferenceFailed(format!(
                        "OCR inference failed: {}",
                        sanitize_diagnostic_message(&error.to_string())
                    ))
                })?;
                if started.elapsed() > deadline {
                    return Err(OcrError::BudgetExceeded(format!(
                        "OCR page timeout after {} ms",
                        config.max_page_ocr_ms
                    )));
                }
                Ok(text)
            }));

            match inference {
                Ok(result) => result,
                Err(_) => Err(OcrError::InferenceFailed(
                    "OCR engine panicked during inference".to_string(),
                )),
            }
        }
    }
}

/// Recognizes text in a decoded dynamic image.
///
/// Dimensions and pixel budgets are validated before converting the image to
/// an RGB buffer.
pub fn ocr_dynamic_image(
    image: &image::DynamicImage,
    config: &OcrConfig,
) -> Result<String, OcrError> {
    let width = image.width();
    let height = image.height();
    if width == 0 || height == 0 {
        return Err(OcrError::ImageDecode(format!(
            "invalid image dimensions: {width}x{height}"
        )));
    }

    let pixel_count = u64::from(width).saturating_mul(u64::from(height));
    if pixel_count > config.max_image_pixels {
        return Err(OcrError::BudgetExceeded(format!(
            "image contains {pixel_count} pixels, exceeding the limit of {}",
            config.max_image_pixels
        )));
    }

    let rgb = image.to_rgb8();
    ocr_rgb_bytes(rgb.as_raw(), rgb.width(), rgb.height(), config)
}

/// Recognizes text in all images extracted from a single PDF page.
///
/// Non-empty recognized chunks are joined with newline characters.
pub fn ocr_pdf_images(
    images: &[pdf_oxide::extractors::PdfImage],
    config: &OcrConfig,
) -> Result<String, OcrError> {
    if images.len() > config.max_images_per_page {
        return Err(OcrError::BudgetExceeded(format!(
            "PDF page contains {} images, exceeding the limit of {}",
            images.len(),
            config.max_images_per_page
        )));
    }

    let mut chunks = Vec::new();

    for image in images {
        let pixel_count = u64::from(image.width()).saturating_mul(u64::from(image.height()));
        if pixel_count > config.max_image_pixels {
            return Err(OcrError::BudgetExceeded(format!(
                "embedded PDF image contains {pixel_count} pixels, exceeding the limit of {}",
                config.max_image_pixels
            )));
        }

        let converted = catch_unwind(AssertUnwindSafe(|| image.to_dynamic_image()));
        let dynamic_image = match converted {
            Ok(Ok(dynamic_image)) => dynamic_image,
            Ok(Err(error)) => {
                return Err(OcrError::ImageDecode(format!(
                    "failed to decode embedded PDF image: {}",
                    sanitize_diagnostic_message(&error.to_string())
                )));
            }
            Err(payload) => {
                return Err(OcrError::ImageDecode(format!(
                    "embedded PDF image conversion panicked: {}",
                    sanitize_diagnostic_message(&panic_payload_message(payload.as_ref()))
                )));
            }
        };

        let text = ocr_dynamic_image(&dynamic_image, config)?;
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            chunks.push(trimmed.to_string());
        }
    }

    Ok(chunks.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn missing_temp_model_dir() -> PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "diffspan-missing-ocr-models-{}-{nonce}",
            std::process::id()
        ))
    }

    #[test]
    fn missing_model_dir_returns_models_not_found() {
        let config = OcrConfig {
            model_dir: Some(missing_temp_model_dir()),
            ..Default::default()
        };

        let result = ocr_rgb_bytes(&[255u8; 12], 2, 2, &config);
        let error = match result {
            Err(error) => error,
            Ok(_) => panic!("expected ModelsNotFound error"),
        };
        assert!(matches!(&error, OcrError::ModelsNotFound(_)));
        let message = error.to_string();
        assert!(message.contains(OCR_MODEL_DIR_ENV), "message: {message}");
        assert!(
            message.contains(DETECTION_MODEL_FILENAME),
            "message: {message}"
        );
        assert!(
            message.contains(RECOGNITION_MODEL_FILENAME),
            "message: {message}"
        );
    }

    #[test]
    fn pixel_budget_exceeded_returns_budget_exceeded() {
        let config = OcrConfig {
            max_image_pixels: 3,
            ..Default::default()
        };

        let result = ocr_rgb_bytes(&[255u8; 12], 2, 2, &config);
        assert!(matches!(result, Err(OcrError::BudgetExceeded(_))));
    }

    #[test]
    fn invalid_rgb_buffer_length_returns_image_decode() {
        let config = OcrConfig::default();
        let result = ocr_rgb_bytes(&[255u8; 11], 2, 2, &config);
        assert!(matches!(result, Err(OcrError::ImageDecode(_))));
    }

    #[test]
    fn real_model_recognizes_rendered_ascii_word() {
        let model_dir = std::env::var_os(OCR_MODEL_DIR_ENV)
            .map(PathBuf::from)
            .filter(|dir| dir_has_models(dir));

        let Some(model_dir) = model_dir else {
            // Safe skip: CI does not bundle the optional ONNX OCR models.
            return;
        };

        let width = 420u32;
        let height = 140u32;
        let rgb = render_word_rgb("HELLO", width, height);
        let config = OcrConfig {
            model_dir: Some(model_dir),
            ..Default::default()
        };

        let recognized = ocr_rgb_bytes(&rgb, width, height, &config)
            .expect("OCR should run with the located models");
        let normalized = recognized.trim().to_ascii_uppercase();
        assert!(
            normalized.contains("HELLO"),
            "expected OCR output to contain HELLO, got: {recognized:?}"
        );
    }

    fn render_word_rgb(word: &str, width: u32, height: u32) -> Vec<u8> {
        const SCALE: u32 = 8;
        const GLYPH_WIDTH: u32 = 5;
        const GLYPH_HEIGHT: u32 = 7;
        const GLYPH_GAP: u32 = 2;

        let chars: Vec<char> = word.chars().collect();
        let bitmap_width =
            (chars.len() as u32) * GLYPH_WIDTH + (chars.len().saturating_sub(1) as u32) * GLYPH_GAP;
        let rendered_width = bitmap_width * SCALE;
        let rendered_height = GLYPH_HEIGHT * SCALE;

        let mut rgb = vec![255u8; (width as usize) * (height as usize) * 3];
        let origin_x = width.saturating_sub(rendered_width) / 2;
        let origin_y = height.saturating_sub(rendered_height) / 2;

        for (char_index, ch) in chars.iter().enumerate() {
            let glyph = test_glyph(*ch).expect("test word uses supported glyphs");
            let glyph_origin_x = origin_x + (char_index as u32) * (GLYPH_WIDTH + GLYPH_GAP) * SCALE;

            for (row, pattern) in glyph.iter().enumerate() {
                for (col, bit) in pattern.bytes().enumerate() {
                    if bit != b'1' {
                        continue;
                    }

                    let pixel_x = glyph_origin_x + (col as u32) * SCALE;
                    let pixel_y = origin_y + (row as u32) * SCALE;

                    for dy in 0..SCALE {
                        for dx in 0..SCALE {
                            let x = pixel_x + dx;
                            let y = pixel_y + dy;
                            if x < width && y < height {
                                let offset = ((y as usize) * (width as usize) + (x as usize)) * 3;
                                rgb[offset] = 0;
                                rgb[offset + 1] = 0;
                                rgb[offset + 2] = 0;
                            }
                        }
                    }
                }
            }
        }

        rgb
    }

    fn test_glyph(ch: char) -> Option<[&'static str; 7]> {
        match ch {
            'H' => Some([
                "10001", "10001", "10001", "11111", "10001", "10001", "10001",
            ]),
            'E' => Some([
                "11111", "10000", "10000", "11110", "10000", "10000", "11111",
            ]),
            'L' => Some([
                "10000", "10000", "10000", "10000", "10000", "10000", "11111",
            ]),
            'O' => Some([
                "01110", "10001", "10001", "10001", "10001", "10001", "01110",
            ]),
            _ => None,
        }
    }

    fn unique_ocr_test_dir(label: &str) -> std::path::PathBuf {
        static NEXT_ID: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "diffspan-ocr-test-{}-{}-{}",
            label,
            std::process::id(),
            id
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn render_cjk_test_canvas() -> Vec<u8> {
        const W: u32 = 520;
        const H: u32 = 160;
        const SCALE: u32 = 4;
        const CELL: u32 = 16 * SCALE;
        const GAP: u32 = 24;

        let mut rgb = vec![255u8; (W * H * 3) as usize];
        let chars = ['王', '中', '十'];
        let total_w = chars.len() as u32 * CELL + (chars.len() as u32 - 1) * GAP;
        let start_x = (W - total_w) / 2;
        let start_y = (H - CELL) / 2;

        for (i, &ch) in chars.iter().enumerate() {
            let ox = start_x + i as u32 * (CELL + GAP);
            let oy = start_y;
            let strokes: &[(u32, u32, u32, u32)] = match ch {
                '王' => &[(3, 2, 10, 2), (4, 7, 8, 2), (2, 12, 12, 2), (7, 2, 2, 12)],
                '中' => &[
                    (3, 2, 2, 9),
                    (11, 2, 2, 9),
                    (3, 2, 10, 2),
                    (3, 9, 10, 2),
                    (7, 0, 2, 16),
                ],
                '十' => &[(2, 7, 12, 2), (7, 1, 2, 14)],
                _ => &[],
            };

            for &(rx, ry, rw, rh) in strokes {
                for yy in ry..(ry + rh) {
                    for xx in rx..(rx + rw) {
                        for sy in 0..SCALE {
                            for sx in 0..SCALE {
                                let px = ox + xx * SCALE + sx;
                                let py = oy + yy * SCALE + sy;
                                if px < W && py < H {
                                    let idx = ((py * W + px) * 3) as usize;
                                    rgb[idx] = 0;
                                    rgb[idx + 1] = 0;
                                    rgb[idx + 2] = 0;
                                }
                            }
                        }
                    }
                }
            }
        }

        rgb
    }

    #[test]
    fn incomplete_paddle_dir_missing_dict_fails_closed() {
        let dir = unique_ocr_test_dir("missing-dict");
        std::fs::write(dir.join(PPOCR_V5_DET_FILENAME), b"onnx").unwrap();
        std::fs::write(dir.join(PPOCR_V5_REC_FILENAME), b"onnx").unwrap();

        let config = OcrConfig {
            model_dir: Some(dir.clone()),
            ..Default::default()
        };

        let resolved = resolve_ocr_model_dir(&config);
        let result = ocr_rgb_bytes(&[255u8; 12], 2, 2, &config);
        let dir_display = dir.display().to_string();
        let _ = std::fs::remove_dir_all(&dir);

        assert!(resolved.is_none());
        match result {
            Err(OcrError::ModelsNotFound(msg)) => {
                assert!(
                    msg.contains(OCR_MODEL_DIR_ENV),
                    "missing env name in: {msg}"
                );
                assert!(
                    msg.contains(PPOCR_V5_DICT_FILENAME),
                    "missing v5 dict in: {msg}"
                );
                assert!(
                    msg.contains(PPOCR_V5_DET_FILENAME),
                    "missing v5 det in: {msg}"
                );
                assert!(
                    msg.contains(DETECTION_MODEL_FILENAME),
                    "missing generic det in: {msg}"
                );
                assert!(
                    !msg.contains(dir_display.as_str()),
                    "diagnostic leaked temp dir {dir_display:?}: {msg}"
                );
            }
            Err(_) => panic!("expected ModelsNotFound error"),
            Ok(_) => panic!("expected ModelsNotFound error, got Ok"),
        }
    }

    #[test]
    fn corrupt_onnx_and_empty_dict_return_model_load_sanitized() {
        let dir_a = unique_ocr_test_dir("empty-dict");
        std::fs::write(dir_a.join(PPOCR_V5_DET_FILENAME), b"not an onnx").unwrap();
        std::fs::write(dir_a.join(PPOCR_V5_REC_FILENAME), b"not an onnx").unwrap();
        std::fs::write(dir_a.join(PPOCR_V5_DICT_FILENAME), b"").unwrap();
        let config_a = OcrConfig {
            model_dir: Some(dir_a.clone()),
            ..Default::default()
        };
        let result_a = ocr_rgb_bytes(&[255u8; 12], 2, 2, &config_a);
        let dir_a_display = dir_a.display().to_string();
        let _ = std::fs::remove_dir_all(&dir_a);

        match result_a {
            Err(OcrError::ModelLoad(msg)) => {
                assert!(
                    !msg.contains(dir_a_display.as_str()),
                    "diagnostic leaked temp dir {dir_a_display:?}: {msg}"
                );
                assert!(
                    msg.contains("empty"),
                    "expected empty-dict diagnostic: {msg}"
                );
            }
            Err(_) => panic!("expected ModelLoad error for empty dict"),
            Ok(_) => panic!("expected ModelLoad error for empty dict, got Ok"),
        }

        let dir_b = unique_ocr_test_dir("corrupt-onnx");
        std::fs::write(dir_b.join(PPOCR_V5_DET_FILENAME), b"not an onnx").unwrap();
        std::fs::write(dir_b.join(PPOCR_V5_REC_FILENAME), b"not an onnx").unwrap();
        std::fs::write(dir_b.join(PPOCR_V5_DICT_FILENAME), "中\n文\n").unwrap();
        let config_b = OcrConfig {
            model_dir: Some(dir_b.clone()),
            ..Default::default()
        };
        let result_b = ocr_rgb_bytes(&[255u8; 12], 2, 2, &config_b);
        let dir_b_display = dir_b.display().to_string();
        let _ = std::fs::remove_dir_all(&dir_b);

        match result_b {
            Err(OcrError::ModelLoad(msg)) => {
                assert!(
                    !msg.contains(dir_b_display.as_str()),
                    "diagnostic leaked temp dir {dir_b_display:?}: {msg}"
                );
            }
            Err(_) => panic!("expected ModelLoad error for corrupt ONNX"),
            Ok(_) => panic!("expected ModelLoad error for corrupt ONNX, got Ok"),
        }
    }

    #[test]
    fn sanitize_diagnostic_message_redacts_paths_and_preserves_env_and_filenames() {
        let paths = [
            r"C:\Users\alice\Documents\Projects\model.onnx",
            r"D:/work/alice/doc.pdf",
            r"\\fileserver\share\private\doc.pdf",
            "/Users/alice/Library/Caches/diffspan/ocr-models/ch_PP-OCRv5_det_mobile.onnx",
            "/home/bob/data/file.pdf",
            "/tmp/foo/bar.onnx",
            "/var/folders/x/y",
            "/private/tmp/z",
        ];
        let leaks = ["alice", "bob", "fileserver", "Projects"];
        for path in paths {
            let raw = format!("cannot open {path} for reading");
            let sanitized = sanitize_diagnostic_message(&raw);
            assert!(
                sanitized.contains("<redacted-path>"),
                "path was not redacted: {path:?} -> {sanitized:?}"
            );
            for leak in leaks {
                assert!(
                    !sanitized.contains(leak),
                    "leaked {leak:?} from {path:?}: {sanitized:?}"
                );
            }
        }

        let keep = "DIFFSPAN_OCR_MODEL_DIR is unset; expected ch_PP-OCRv5_det_mobile.onnx, ppocrv5_dict.txt and text-detection.onnx";
        let sanitized = sanitize_diagnostic_message(keep);
        for expected in [
            "DIFFSPAN_OCR_MODEL_DIR",
            "ch_PP-OCRv5_det_mobile.onnx",
            "ppocrv5_dict.txt",
            "text-detection.onnx",
        ] {
            assert!(
                sanitized.contains(expected),
                "expected to preserve {expected:?}: {sanitized:?}"
            );
        }
    }

    #[test]
    fn ctc_greedy_decode_handles_blanks_repeats_cjk_and_space() {
        let dict = vec!["中".to_string(), "文".to_string()];
        let num_classes = 4usize;
        let seq = [0usize, 1, 1, 0, 1, 2, 3, 2];
        let mut logits = vec![0.0f32; seq.len() * num_classes];
        for (t, &cls) in seq.iter().enumerate() {
            for cls_idx in 0..num_classes {
                logits[t * num_classes + cls_idx] = if cls_idx == cls { 10.0 } else { 0.0 };
            }
        }

        let decoded = match ctc_greedy_decode_flat(&logits, seq.len(), num_classes, &dict) {
            Ok(text) => text,
            Err(_) => panic!("expected CTC decode to succeed"),
        };
        assert_eq!(decoded, "中中文 文");

        let mismatch_logits = vec![0.0f32; seq.len() * 5];
        match ctc_greedy_decode_flat(&mismatch_logits, seq.len(), 5, &dict) {
            Err(OcrError::ModelLoad(_)) => {}
            Err(_) => panic!("expected ModelLoad error for num_classes mismatch"),
            Ok(_) => panic!("expected ModelLoad error for num_classes mismatch, got Ok"),
        }
    }

    #[test]
    fn reading_order_sorts_multiline_and_columns() {
        let mut boxes = vec![
            TextBox {
                x0: 200,
                y0: 105,
                x1: 280,
                y1: 135,
            },
            TextBox {
                x0: 210,
                y0: 24,
                x1: 290,
                y1: 54,
            },
            TextBox {
                x0: 20,
                y0: 100,
                x1: 100,
                y1: 130,
            },
            TextBox {
                x0: 15,
                y0: 20,
                x1: 95,
                y1: 50,
            },
        ];

        sort_boxes_reading_order(&mut boxes);
        let order: Vec<(u32, u32)> = boxes.iter().map(|b| (b.x0, b.y0)).collect();
        assert_eq!(order, vec![(15, 20), (210, 24), (20, 100), (200, 105)]);
    }

    #[test]
    fn real_ppocrv5_model_recognizes_chinese_and_english_and_rejects_blank() {
        let Some(model_dir) = std::env::var_os(OCR_MODEL_DIR_ENV).map(PathBuf::from) else {
            return;
        };
        if !model_dir.join(PPOCR_V5_DET_FILENAME).is_file()
            || !model_dir.join(PPOCR_V5_REC_FILENAME).is_file()
            || !model_dir.join(PPOCR_V5_DICT_FILENAME).is_file()
        {
            return;
        }

        let config = OcrConfig {
            model_dir: Some(model_dir),
            ..Default::default()
        };

        let black = vec![0u8; 128 * 128 * 3];
        let blank_text = match ocr_rgb_bytes(&black, 128, 128, &config) {
            Ok(text) => text,
            Err(_) => panic!("expected blank image to decode"),
        };
        assert!(
            blank_text.trim().is_empty(),
            "blank image produced {blank_text:?}"
        );

        let hello = render_word_rgb("HELLO", 420, 140);
        let hello_text = match ocr_rgb_bytes(&hello, 420, 140, &config) {
            Ok(text) => text,
            Err(_) => panic!("expected HELLO image to decode"),
        };
        assert!(
            hello_text.to_ascii_uppercase().contains("HELLO"),
            "HELLO decode: {hello_text:?}"
        );

        let cjk_canvas = render_cjk_test_canvas();
        let cjk_text = match ocr_rgb_bytes(&cjk_canvas, 520, 160, &config) {
            Ok(text) => text,
            Err(_) => panic!("expected CJK image to decode"),
        };
        assert!(!cjk_text.trim().is_empty(), "CJK decode was empty");
        assert!(
            cjk_text
                .chars()
                .any(|ch| ('\u{4E00}'..='\u{9FFF}').contains(&ch)),
            "CJK decode had no CJK ideograph: {cjk_text:?}"
        );
    }

    #[test]
    fn mixed_partial_paddle_and_complete_ocrs_fails_closed_without_fallback() {
        let unique = format!(
            "diffspan-ocr-fail-closed-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&dir).expect("create temp OCR dir");
        std::fs::write(dir.join(DETECTION_MODEL_FILENAME), b"ocrs-det").expect("write det");
        std::fs::write(dir.join(RECOGNITION_MODEL_FILENAME), b"ocrs-rec").expect("write rec");
        std::fs::write(dir.join(PPOCR_V5_DET_FILENAME), b"paddle-det").expect("write paddle det");

        let config = OcrConfig {
            model_dir: Some(dir.clone()),
            ..Default::default()
        };
        assert!(
            detect_model_suite(&dir).is_none(),
            "partial Paddle suite must fail closed even when ocrs files are complete"
        );
        assert!(resolve_ocr_model_dir(&config).is_none());

        match ocr_rgb_bytes(&[255u8; 12], 2, 2, &config) {
            Err(OcrError::ModelsNotFound(msg)) => {
                assert!(
                    msg.contains(PPOCR_V5_REC_FILENAME),
                    "missing message should mention rec file: {msg}"
                );
                assert!(
                    msg.contains(PPOCR_V5_DICT_FILENAME),
                    "missing message should mention dict file: {msg}"
                );
            }
            Ok(_) => panic!("expected ModelsNotFound, got a successful OCR result"),
            Err(_) => panic!("expected ModelsNotFound, got a different OCR error"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ocr_budget_rejects_excess_boxes_and_zero_or_expired_deadline() {
        let zero_budget = OcrConfig {
            max_page_ocr_ms: 0,
            ..Default::default()
        };
        match ocr_rgb_bytes(&[255u8; 12], 2, 2, &zero_budget) {
            Err(OcrError::BudgetExceeded(_)) => {}
            Ok(_) => panic!("zero OCR page budget must be rejected"),
            Err(_) => panic!("zero OCR page budget must return BudgetExceeded"),
        }

        let config = OcrConfig {
            max_boxes_per_page: 2,
            max_page_ocr_ms: 30_000,
            ..Default::default()
        };
        assert!(matches!(
            enforce_box_and_deadline_budget(3, std::time::Duration::from_millis(1), &config),
            Err(OcrError::BudgetExceeded(_))
        ));
        assert!(matches!(
            enforce_box_and_deadline_budget(2, std::time::Duration::from_millis(30_001), &config),
            Err(OcrError::BudgetExceeded(_))
        ));
        assert!(
            enforce_box_and_deadline_budget(2, std::time::Duration::from_millis(10), &config)
                .is_ok()
        );

        let scratch_dir = std::path::PathBuf::from("../../../../scratch/p1b-zh-ocr-models");
        if scratch_dir.is_dir() {
            let scratch_config = OcrConfig {
                model_dir: Some(scratch_dir),
                max_boxes_per_page: 0,
                ..Default::default()
            };
            let rgb = render_word_rgb("HELLO", 420, 140);
            match ocr_rgb_bytes(&rgb, 420, 140, &scratch_config) {
                Err(OcrError::BudgetExceeded(_)) => {}
                Ok(_) => panic!("excess OCR boxes must be rejected"),
                Err(_) => panic!("excess OCR boxes must return BudgetExceeded"),
            }
        }
    }
}
