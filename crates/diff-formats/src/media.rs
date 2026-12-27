//! Read-only presentation-timestamp timeline validation, AV stream digest
//! checks, and bounded ISO-BMFF (`.mp4` / `.mov`) container inspection.
//!
//! This module implements requirement V67 (timeline validation) and V68
//! (stream-digest coverage comparison) as pure, read-only analyses over
//! caller-supplied manifest data. It never opens files, never mutates media,
//! and never infers stream completeness from filenames or container
//! metadata — completeness is derived exclusively from declared index
//! coverage, observed timestamps and verified byte digests.
//!
//! It additionally provides bounded, read-only container/track/codec/sample
//! metadata inspection for caller-supplied MP4/MOV bytes, using strict
//! byte/track/sample budgets and panic containment so untrusted media cannot
//! cause unbounded allocation or aborts.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};

/// A single video frame entry with its presentation timestamp and stream digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameEntry {
    /// Zero-based frame index within the media timeline.
    pub index: u64,
    /// Presentation timestamp in timebase units.
    pub pts: i64,
    /// Frame duration in timebase units.
    pub duration: i64,
    /// Hex-encoded digest covering this frame's stream bytes.
    pub digest_hex: String,
    /// True when the digest was computed over actually verified stream bytes.
    pub verified_bytes: bool,
}

/// A single audio chunk entry with its presentation timestamp and stream digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioChunkEntry {
    /// Zero-based chunk index within the audio stream.
    pub index: u64,
    /// Presentation timestamp in timebase units.
    pub pts: i64,
    /// Hex-encoded digest covering this chunk's stream bytes.
    pub digest_hex: String,
    /// True when the digest was computed over actually verified stream bytes.
    pub verified_bytes: bool,
}

/// Read-only manifest describing one A/V stream's timeline and digest coverage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaManifest {
    /// Timebase numerator; a zero numerator makes the timeline invalid.
    pub timebase_num: u32,
    /// Timebase denominator; a zero denominator makes the timeline invalid.
    pub timebase_den: u32,
    /// Number of video frames the delivery specification expects.
    pub expected_frame_count: u64,
    /// Video frame entries in observed order.
    pub video_frames: Vec<FrameEntry>,
    /// Audio chunk entries covering the audio stream, empty when no audio.
    pub audio_chunks: Vec<AudioChunkEntry>,
    /// True when the delivery specification requires an audio track.
    pub audio_track_required: bool,
}

/// Kind of a detected presentation-timestamp timeline anomaly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TimelineAnomalyKind {
    /// Video frame or audio chunk indices are not contiguous over their
    /// expected sequence (`0..expected_frame_count` for frames, `0..len` for
    /// audio chunks).
    MissingFrameIndex,
    /// Two video frames or audio chunks share the same presentation timestamp.
    DuplicateTimestamp,
    /// A presentation timestamp decreases relative to an earlier video frame
    /// or audio chunk.
    OutOfOrderTimestamp,
    /// The declared timebase has a zero numerator or zero denominator.
    InvalidTimebase,
}

/// A detected timeline anomaly with precise localization data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineAnomaly {
    /// Which structural rule was violated.
    pub kind: TimelineAnomalyKind,
    /// Position in `video_frames` (or in `audio_chunks` for an audio anomaly)
    /// of the first bad entry, or the missing entry index itself when the
    /// shortfall is detected after the scan.
    pub first_bad_index: usize,
    /// Entry index involved in the anomaly (the missing expected index for
    /// coverage shortfalls, otherwise the offending entry's index). For an
    /// audio anomaly this is the audio chunk index.
    pub frame_index: u64,
    /// Presentation timestamp of the offending entry, or 0 when no entry is involved.
    pub pts: i64,
    /// Human-readable description of the violation.
    pub detail: String,
}

/// Result of validating one manifest's presentation-timestamp timeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaTimelineReport {
    /// True when every structural check passed.
    pub timeline_valid: bool,
    /// True when frame durations vary across the timeline (variable frame rate).
    pub is_variable_frame_rate: bool,
    /// Number of frames cleanly validated before the first anomaly.
    pub verified_frame_count: usize,
    /// The first anomaly detected, or `None` when the timeline is valid.
    pub first_anomaly: Option<TimelineAnomaly>,
}

/// Result of comparing two manifests over a verified frame range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaComparisonReport {
    /// Whether the left manifest's timeline passed validation.
    pub left_timeline_valid: bool,
    /// Whether the right manifest's timeline passed validation.
    pub right_timeline_valid: bool,
    /// True only when both timelines are valid, frame counts agree, and no
    /// required audio track is missing.
    pub structure_compliant: bool,
    /// `Some(false)` when any verified digest differs; `Some(true)` only when
    /// every frame was verified with verified bytes and everything matched
    /// over the complete timeline; `None` when coverage was partial or
    /// structure was non-compliant.
    pub verified_content_equal: Option<bool>,
    /// True when a manifest declares an audio track as required but provides none.
    pub audio_track_missing_or_unprovided: bool,
    /// True when verification covered only a strict subset of the timeline
    /// (explicit range or unverified bytes inside the range).
    pub partial_coverage_only: bool,
    /// Frame indices whose verified digests differ between the manifests.
    pub changed_frame_indices: Vec<u64>,
    /// Human-readable notes explaining flags and coverage limits.
    pub notes: Vec<String>,
}

/// Validate the presentation-timestamp timeline of a single manifest (V67).
///
/// Checks are applied in order: timebase sanity (non-zero numerator and
/// denominator), contiguous frame indices covering `0..expected_frame_count`,
/// unique presentation timestamps, strictly increasing video `pts`, and then
/// the same contiguous-index, unique/strictly-increasing `pts` rules for
/// `audio_chunks` (`0..audio_chunks.len()`, each `index == position`, each
/// `pts > previous pts`). The first anomaly is reported together with the
/// number of cleanly validated frames preceding it. An empty `audio_chunks`
/// list imposes no audio constraint (required-track presence is checked by
/// [`compare_media_manifests`]). A valid variable frame rate timeline
/// (monotonically increasing `pts` with varying positive durations) passes
/// validation and is flagged via [`MediaTimelineReport::is_variable_frame_rate`].
pub fn validate_timeline(manifest: &MediaManifest) -> MediaTimelineReport {
    if manifest.timebase_num == 0 || manifest.timebase_den == 0 {
        return MediaTimelineReport {
            timeline_valid: false,
            is_variable_frame_rate: false,
            verified_frame_count: 0,
            first_anomaly: Some(TimelineAnomaly {
                kind: TimelineAnomalyKind::InvalidTimebase,
                first_bad_index: 0,
                frame_index: 0,
                pts: 0,
                detail: format!(
                    "invalid timebase {}/{}",
                    manifest.timebase_num, manifest.timebase_den
                ),
            }),
        };
    }

    let expected = manifest.expected_frame_count;
    let mut prev_pts: Option<i64> = None;
    let mut pts_seen: HashSet<i64> = HashSet::new();

    for (pos, entry) in manifest.video_frames.iter().enumerate() {
        // Index coverage: entries must appear at their own index positions.
        if entry.index as usize != pos {
            return invalid_report(
                TimelineAnomalyKind::MissingFrameIndex,
                pos,
                pos as u64,
                entry.pts,
                format!(
                    "expected frame index {} at position {}, found {}",
                    pos, pos, entry.index
                ),
            );
        }
        if entry.index >= expected {
            return invalid_report(
                TimelineAnomalyKind::MissingFrameIndex,
                pos,
                entry.index,
                entry.pts,
                format!(
                    "frame index {} exceeds expected_frame_count {}",
                    entry.index, expected
                ),
            );
        }
        if !pts_seen.insert(entry.pts) {
            return invalid_report(
                TimelineAnomalyKind::DuplicateTimestamp,
                pos,
                entry.index,
                entry.pts,
                format!("duplicate pts {} at position {}", entry.pts, pos),
            );
        }
        if let Some(prev) = prev_pts {
            if entry.pts < prev {
                return invalid_report(
                    TimelineAnomalyKind::OutOfOrderTimestamp,
                    pos,
                    entry.index,
                    entry.pts,
                    format!(
                        "pts {} at position {} decreases after {}",
                        entry.pts, pos, prev
                    ),
                );
            }
        }
        prev_pts = Some(entry.pts);
    }

    if (manifest.video_frames.len() as u64) != expected {
        let shortfall = manifest.video_frames.len() as u64;
        return invalid_report(
            TimelineAnomalyKind::MissingFrameIndex,
            shortfall as usize,
            shortfall,
            0,
            format!(
                "missing frame index {}: {} of {} expected frames present",
                shortfall, shortfall, expected
            ),
        );
    }

    // Audio chunk continuity: contiguous indices from 0 and strictly
    // increasing, unique presentation timestamps.
    let verified_frame_count = manifest.video_frames.len();
    let mut prev_audio_pts: Option<i64> = None;
    let mut audio_pts_seen: HashSet<i64> = HashSet::new();
    for (pos, chunk) in manifest.audio_chunks.iter().enumerate() {
        if chunk.index as usize != pos {
            return invalid_audio_report(
                TimelineAnomalyKind::MissingFrameIndex,
                pos,
                pos as u64,
                chunk.pts,
                format!(
                    "expected audio chunk index {} at position {}, found {}",
                    pos, pos, chunk.index
                ),
                verified_frame_count,
            );
        }
        if !audio_pts_seen.insert(chunk.pts) {
            return invalid_audio_report(
                TimelineAnomalyKind::DuplicateTimestamp,
                pos,
                chunk.index,
                chunk.pts,
                format!(
                    "duplicate audio chunk pts {} at position {}",
                    chunk.pts, pos
                ),
                verified_frame_count,
            );
        }
        if let Some(prev) = prev_audio_pts {
            if chunk.pts <= prev {
                return invalid_audio_report(
                    TimelineAnomalyKind::OutOfOrderTimestamp,
                    pos,
                    chunk.index,
                    chunk.pts,
                    format!(
                        "audio chunk pts {} at position {} does not increase after {}",
                        chunk.pts, pos, prev
                    ),
                    verified_frame_count,
                );
            }
        }
        prev_audio_pts = Some(chunk.pts);
    }

    // Variable frame rate: more than one distinct positive duration observed.
    let durations: HashSet<i64> = manifest
        .video_frames
        .iter()
        .filter(|f| f.duration > 0)
        .map(|f| f.duration)
        .collect();
    MediaTimelineReport {
        timeline_valid: true,
        is_variable_frame_rate: durations.len() > 1,
        verified_frame_count,
        first_anomaly: None,
    }
}

/// Compare two manifests over a verified frame range (V68).
///
/// Structure compliance is reported separately from content equality. A
/// missing required audio track (`audio_track_required` with no chunks) fails
/// structure and suppresses any equality claim. `verified_content_equal` is
/// `Some(false)` as soon as any verified digest (video or audio) differs;
/// `Some(true)` only when the complete timeline was verified with verified
/// bytes and everything matched; otherwise `None` — a partial slice whose
/// verified subset matches must never claim full media equality.
pub fn compare_media_manifests(
    left: &MediaManifest,
    right: &MediaManifest,
    verified_range: Option<(u64, u64)>,
) -> MediaComparisonReport {
    let left_report = validate_timeline(left);
    let right_report = validate_timeline(right);
    let mut notes: Vec<String> = Vec::new();

    let left_audio_missing = left.audio_track_required && left.audio_chunks.is_empty();
    let right_audio_missing = right.audio_track_required && right.audio_chunks.is_empty();
    let audio_track_missing_or_unprovided = left_audio_missing || right_audio_missing;

    let structure_compliant = left_report.timeline_valid
        && right_report.timeline_valid
        && left.video_frames.len() == right.video_frames.len()
        && !audio_track_missing_or_unprovided;

    if left_audio_missing {
        notes.push("left manifest requires an audio track but provides none".to_string());
    }
    if right_audio_missing {
        notes.push("right manifest requires an audio track but provides none".to_string());
    }
    if left.video_frames.len() != right.video_frames.len() {
        notes.push(format!(
            "frame counts differ ({} vs {})",
            left.video_frames.len(),
            right.video_frames.len()
        ));
    }

    if !structure_compliant {
        if !left_report.timeline_valid {
            notes.push(format!(
                "left timeline invalid ({})",
                anomaly_summary(&left_report.first_anomaly)
            ));
        }
        if !right_report.timeline_valid {
            notes.push(format!(
                "right timeline invalid ({})",
                anomaly_summary(&right_report.first_anomaly)
            ));
        }
        notes.push("content verification skipped: structure non-compliant".to_string());
        return MediaComparisonReport {
            left_timeline_valid: left_report.timeline_valid,
            right_timeline_valid: right_report.timeline_valid,
            structure_compliant: false,
            verified_content_equal: None,
            audio_track_missing_or_unprovided,
            partial_coverage_only: false,
            changed_frame_indices: Vec::new(),
            notes,
        };
    }

    // Effective inclusive range, clamped to the common frame count.
    let count = left.video_frames.len();
    let (lo, hi) = match verified_range {
        Some((a, b)) => {
            let (s, e) = if a <= b { (a, b) } else { (b, a) };
            (s.min(count as u64), e.min(count.saturating_sub(1) as u64))
        }
        None => (0, count.saturating_sub(1) as u64),
    };
    let range_partial = count > 0 && (lo > 0 || hi < count as u64 - 1);
    let mut coverage_partial = range_partial;

    // Video frame digest comparison across the verified range.
    let mut changed_frame_indices: Vec<u64> = Vec::new();
    let mut unverified_in_range = false;
    if count > 0 {
        for i in lo..=hi {
            let lf = &left.video_frames[i as usize];
            let rf = &right.video_frames[i as usize];
            if !(lf.verified_bytes && rf.verified_bytes) {
                unverified_in_range = true;
                continue;
            }
            if lf.digest_hex != rf.digest_hex {
                changed_frame_indices.push(i);
            }
        }
    }

    // Audio stream comparison: compared in full whenever either side has chunks.
    let mut audio_equal = true;
    if !left.audio_chunks.is_empty() || !right.audio_chunks.is_empty() {
        if left.audio_chunks.len() != right.audio_chunks.len() {
            audio_equal = false;
            notes.push("audio chunk counts differ".to_string());
        } else {
            for (a, b) in left.audio_chunks.iter().zip(right.audio_chunks.iter()) {
                if a.pts != b.pts || a.digest_hex != b.digest_hex {
                    audio_equal = false;
                    break;
                }
            }
        }
    }

    if unverified_in_range {
        coverage_partial = true;
        notes.push(
            "frames with unverified bytes inside the range were excluded from the equality claim"
                .to_string(),
        );
    }
    if coverage_partial {
        notes.push(format!(
            "coverage limited to frames [{}, {}] of {}; full-media equality is not asserted",
            lo,
            hi,
            count.saturating_sub(1)
        ));
    }

    let differs = !changed_frame_indices.is_empty() || !audio_equal;
    MediaComparisonReport {
        left_timeline_valid: true,
        right_timeline_valid: true,
        structure_compliant: true,
        verified_content_equal: if differs {
            Some(false)
        } else if coverage_partial {
            None
        } else {
            Some(true)
        },
        audio_track_missing_or_unprovided,
        partial_coverage_only: coverage_partial,
        changed_frame_indices,
        notes,
    }
}

fn invalid_report(
    kind: TimelineAnomalyKind,
    first_bad_index: usize,
    frame_index: u64,
    pts: i64,
    detail: String,
) -> MediaTimelineReport {
    invalid_audio_report(
        kind,
        first_bad_index,
        frame_index,
        pts,
        detail,
        first_bad_index,
    )
}

fn invalid_audio_report(
    kind: TimelineAnomalyKind,
    first_bad_index: usize,
    frame_index: u64,
    pts: i64,
    detail: String,
    verified_frame_count: usize,
) -> MediaTimelineReport {
    MediaTimelineReport {
        timeline_valid: false,
        is_variable_frame_rate: false,
        verified_frame_count,
        first_anomaly: Some(TimelineAnomaly {
            kind,
            first_bad_index,
            frame_index,
            pts,
            detail,
        }),
    }
}

fn anomaly_summary(anomaly: &Option<TimelineAnomaly>) -> String {
    match anomaly {
        Some(a) => format!("{:?}", a.kind),
        None => "none".to_string(),
    }
}

// ---------------------------------------------------------------------------
// Bounded ISO-BMFF (.mp4 / .mov) container inspection
// ---------------------------------------------------------------------------

/// Maximum input length accepted by [`inspect_mp4_bytes`] by default (64 MiB).
pub const DEFAULT_MAX_MP4_BYTES: usize = 64 * 1024 * 1024;

/// Maximum number of tracks accepted during MP4 inspection by default.
pub const DEFAULT_MAX_MP4_TRACKS: usize = 64;

/// Maximum sample count accepted per track during MP4 inspection by default.
pub const DEFAULT_MAX_MP4_SAMPLES_PER_TRACK: u32 = 500_000;

/// Hard resource budgets enforced while inspecting untrusted MP4/MOV bytes.
///
/// Every budget is fail-closed: exceeding any limit returns
/// [`Mp4InspectionError::BudgetExceeded`] rather than silently truncating the
/// result or allocating without bound.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mp4Budget {
    /// Maximum input length in bytes; larger inputs are rejected before any
    /// container parsing occurs.
    pub max_bytes: usize,
    /// Maximum number of tracks the container may declare.
    pub max_tracks: usize,
    /// Maximum sample count any single track may declare.
    pub max_samples_per_track: u32,
}

impl Default for Mp4Budget {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_MP4_BYTES,
            max_tracks: DEFAULT_MAX_MP4_TRACKS,
            max_samples_per_track: DEFAULT_MAX_MP4_SAMPLES_PER_TRACK,
        }
    }
}

/// Structured failure returned by bounded MP4 inspection and comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mp4InspectionError {
    /// The supplied byte slice was empty.
    EmptyInput,
    /// A configured resource budget was exceeded; inspection fails closed
    /// instead of truncating or allocating without bound.
    BudgetExceeded {
        /// Which budget field was violated (`max_bytes`, `max_tracks`, or
        /// `max_samples_per_track`).
        field: String,
        /// Configured allowance for that field.
        limit: u64,
        /// Observed value that exceeded the allowance.
        actual: u64,
    },
    /// The bytes did not form a readable ISO-BMFF container, or the underlying
    /// parser rejected/truncated them.
    InvalidOrCorruptContainer(String),
    /// The underlying MP4 parser panicked while processing untrusted input;
    /// the panic was caught and converted into this structured error.
    InternalPanic(String),
}

impl std::fmt::Display for Mp4InspectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Mp4InspectionError::EmptyInput => write!(f, "mp4 input is empty"),
            Mp4InspectionError::BudgetExceeded {
                field,
                limit,
                actual,
            } => write!(
                f,
                "mp4 inspection budget exceeded: {field} limit {limit}, actual {actual}"
            ),
            Mp4InspectionError::InvalidOrCorruptContainer(detail) => {
                write!(f, "invalid or corrupt mp4 container: {detail}")
            }
            Mp4InspectionError::InternalPanic(detail) => {
                write!(f, "mp4 inspection panicked internally: {detail}")
            }
        }
    }
}

impl std::error::Error for Mp4InspectionError {}

/// Summary of one ISO-BMFF track derived from container metadata and sample
/// tables. All numeric fields are integral so the type is `Eq` and stable for
/// deterministic comparison and serialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mp4TrackSummary {
    /// Track identifier from the container (`tkhd`/track map key).
    pub track_id: u32,
    /// Track category derived from the handler type (for example `video`,
    /// `audio`, `subtitle`, or `unknown`).
    pub track_type: String,
    /// Handler media type reported by the parser when available, or `None`
    /// when the parser reports it as an empty string.
    pub media_type: Option<String>,
    /// Codec sample-entry box type (for example `avc1` or `mp4a`), or `None`
    /// when the parser reports it as empty.
    pub codec_box: Option<String>,
    /// Visual track width in pixels (`0` for non-visual tracks).
    pub width: u16,
    /// Visual track height in pixels (`0` for non-visual tracks).
    pub height: u16,
    /// ISO-639-2/T language code declared by the track media header.
    pub language: String,
    /// Track media timescale in ticks per second.
    pub timescale: u32,
    /// Track duration in whole milliseconds.
    pub duration_ms: u64,
    /// Average track bitrate in bits per second as reported by the parser.
    pub bitrate: u32,
    /// Number of samples declared by the track sample table.
    pub sample_count: u32,
}

/// Read-only summary of one parsed ISO-BMFF container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mp4ContainerReport {
    /// `ftyp` major brand (for example `isom`).
    pub major_brand: String,
    /// `ftyp` minor version.
    pub minor_version: u32,
    /// `ftyp` compatible brands in file order.
    pub compatible_brands: Vec<String>,
    /// Movie timescale in ticks per second.
    pub timescale: u32,
    /// Movie duration in whole milliseconds.
    pub duration_ms: u64,
    /// True when the container contains fragmented movie data (`moof`).
    pub is_fragmented: bool,
    /// Track summaries sorted deterministically by [`Mp4TrackSummary::track_id`].
    pub tracks: Vec<Mp4TrackSummary>,
    /// True when the track list was truncated to fit the configured budget.
    /// Reports returned by this module always set this to `false`: budget
    /// violations fail closed with [`Mp4InspectionError::BudgetExceeded`]
    /// instead of returning a partial track list.
    pub truncated_tracks: bool,
    /// Human-readable notes about the inspection (fragmentation, empty track
    /// lists, metadata-only scope).
    pub notes: Vec<String>,
}

/// Result of comparing two ISO-BMFF containers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mp4ComparisonReport {
    /// Inspection report for the left container.
    pub left: Mp4ContainerReport,
    /// Inspection report for the right container.
    pub right: Mp4ContainerReport,
    /// True when major brand, minor version, compatible brands, movie
    /// timescale, movie duration, and fragmentation flag all match.
    pub container_metadata_equal: bool,
    /// True when the sorted track summaries (structure, codec, dimensions,
    /// timing, bitrate, and sample counts) are identical.
    pub track_structure_equal: bool,
    /// Human-readable list of detected container and track differences.
    pub differences: Vec<String>,
}

/// Inspect MP4/MOV bytes with the default [`Mp4Budget`].
///
/// This is a convenience wrapper around
/// [`inspect_mp4_bytes_with_budget`] using [`Mp4Budget::default`].
pub fn inspect_mp4_bytes(bytes: &[u8]) -> Result<Mp4ContainerReport, Mp4InspectionError> {
    inspect_mp4_bytes_with_budget(bytes, &Mp4Budget::default())
}

/// Inspect MP4/MOV bytes under explicit hard resource budgets.
///
/// The input is checked against `budget.max_bytes` before parsing. Header
/// parsing and every track property read run inside
/// [`std::panic::catch_unwind`] so panics in the underlying MP4 parser become
/// [`Mp4InspectionError::InternalPanic`] rather than unwinding. Track counts
/// above `budget.max_tracks` and per-track sample counts above
/// `budget.max_samples_per_track` fail closed with
/// [`Mp4InspectionError::BudgetExceeded`].
pub fn inspect_mp4_bytes_with_budget(
    bytes: &[u8],
    budget: &Mp4Budget,
) -> Result<Mp4ContainerReport, Mp4InspectionError> {
    if bytes.is_empty() {
        return Err(Mp4InspectionError::EmptyInput);
    }
    if bytes.len() > budget.max_bytes {
        return Err(Mp4InspectionError::BudgetExceeded {
            field: "max_bytes".to_string(),
            limit: budget.max_bytes as u64,
            actual: bytes.len() as u64,
        });
    }

    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        inspect_mp4_inner(bytes, budget)
    }));
    match outcome {
        Ok(result) => result,
        Err(_) => Err(Mp4InspectionError::InternalPanic(
            "mp4 parser panicked while reading header or track properties".to_string(),
        )),
    }
}

fn inspect_mp4_inner(
    bytes: &[u8],
    budget: &Mp4Budget,
) -> Result<Mp4ContainerReport, Mp4InspectionError> {
    let reader = mp4::Mp4Reader::read_header(std::io::Cursor::new(bytes), bytes.len() as u64)
        .map_err(|e| Mp4InspectionError::InvalidOrCorruptContainer(e.to_string()))?;

    let track_count = reader.tracks().len();
    if track_count > budget.max_tracks {
        return Err(Mp4InspectionError::BudgetExceeded {
            field: "max_tracks".to_string(),
            limit: budget.max_tracks as u64,
            actual: track_count as u64,
        });
    }

    let major_brand = format!("{}", reader.major_brand());
    let minor_version = reader.minor_version();
    let compatible_brands: Vec<String> = reader
        .compatible_brands()
        .iter()
        .map(|brand| format!("{}", brand))
        .collect();
    let timescale = reader.timescale();
    let duration_ms = mp4_duration_to_ms(reader.duration());
    let is_fragmented = reader.is_fragmented();

    let mut tracks: Vec<Mp4TrackSummary> = Vec::with_capacity(track_count);
    for (track_id, track) in reader.tracks() {
        let sample_count = track.sample_count();
        if sample_count > budget.max_samples_per_track {
            return Err(Mp4InspectionError::BudgetExceeded {
                field: "max_samples_per_track".to_string(),
                limit: budget.max_samples_per_track as u64,
                actual: sample_count as u64,
            });
        }

        let raw_media_type = track
            .media_type()
            .map(|m| m.to_string())
            .unwrap_or_default();
        let raw_codec_box = track.box_type().map(|b| b.to_string()).unwrap_or_default();
        tracks.push(Mp4TrackSummary {
            track_id: *track_id,
            track_type: track
                .track_type()
                .map(|t| format!("{t:?}").to_lowercase())
                .unwrap_or_else(|_| "unknown".to_string()),
            media_type: if raw_media_type.is_empty() {
                None
            } else {
                Some(raw_media_type)
            },
            codec_box: if raw_codec_box.is_empty() {
                None
            } else {
                Some(raw_codec_box)
            },
            width: track.width(),
            height: track.height(),
            language: track.language().to_string(),
            timescale: track.timescale(),
            duration_ms: mp4_duration_to_ms(track.duration()),
            bitrate: track.bitrate(),
            sample_count,
        });
    }
    tracks.sort_by_key(|track| track.track_id);

    let mut notes: Vec<String> = Vec::new();
    if is_fragmented {
        notes.push("container is fragmented (moof fragments present)".to_string());
    }
    if tracks.is_empty() {
        notes.push("container declares no tracks".to_string());
    }
    notes.push("inspection is metadata-only: sample payloads were not read or decoded".to_string());

    Ok(Mp4ContainerReport {
        major_brand,
        minor_version,
        compatible_brands,
        timescale,
        duration_ms,
        is_fragmented,
        tracks,
        truncated_tracks: false,
        notes,
    })
}

/// Compare two MP4/MOV containers under the given budget.
///
/// Both inputs are inspected with [`inspect_mp4_bytes_with_budget`]. Container
/// metadata equality (brand, version, compatible brands, movie timescale,
/// duration, fragmentation) is reported separately from track structure
/// equality, and every mismatch is explained in
/// [`Mp4ComparisonReport::differences`].
pub fn compare_mp4_containers(
    left: &[u8],
    right: &[u8],
    budget: &Mp4Budget,
) -> Result<Mp4ComparisonReport, Mp4InspectionError> {
    let left_report = inspect_mp4_bytes_with_budget(left, budget)?;
    let right_report = inspect_mp4_bytes_with_budget(right, budget)?;

    let mut differences: Vec<String> = Vec::new();

    if left_report.major_brand != right_report.major_brand {
        differences.push(format!(
            "major_brand differs: left={} right={}",
            left_report.major_brand, right_report.major_brand
        ));
    }
    if left_report.minor_version != right_report.minor_version {
        differences.push(format!(
            "minor_version differs: left={} right={}",
            left_report.minor_version, right_report.minor_version
        ));
    }
    if left_report.compatible_brands != right_report.compatible_brands {
        differences.push(format!(
            "compatible_brands differ: left={:?} right={:?}",
            left_report.compatible_brands, right_report.compatible_brands
        ));
    }
    if left_report.timescale != right_report.timescale {
        differences.push(format!(
            "timescale differs: left={} right={}",
            left_report.timescale, right_report.timescale
        ));
    }
    if left_report.duration_ms != right_report.duration_ms {
        differences.push(format!(
            "duration_ms differs: left={} right={}",
            left_report.duration_ms, right_report.duration_ms
        ));
    }
    if left_report.is_fragmented != right_report.is_fragmented {
        differences.push(format!(
            "is_fragmented differs: left={} right={}",
            left_report.is_fragmented, right_report.is_fragmented
        ));
    }

    let container_metadata_equal = left_report.major_brand == right_report.major_brand
        && left_report.minor_version == right_report.minor_version
        && left_report.compatible_brands == right_report.compatible_brands
        && left_report.timescale == right_report.timescale
        && left_report.duration_ms == right_report.duration_ms
        && left_report.is_fragmented == right_report.is_fragmented;

    let track_structure_equal = left_report.tracks == right_report.tracks;
    if !track_structure_equal {
        append_track_differences(&left_report.tracks, &right_report.tracks, &mut differences);
    }

    Ok(Mp4ComparisonReport {
        left: left_report,
        right: right_report,
        container_metadata_equal,
        track_structure_equal,
        differences,
    })
}

fn mp4_duration_to_ms(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn append_track_differences(
    left: &[Mp4TrackSummary],
    right: &[Mp4TrackSummary],
    differences: &mut Vec<String>,
) {
    if left.len() != right.len() {
        differences.push(format!(
            "track count differs: left={} right={}",
            left.len(),
            right.len()
        ));
    }

    let mut track_ids: BTreeSet<u32> = BTreeSet::new();
    for track in left {
        track_ids.insert(track.track_id);
    }
    for track in right {
        track_ids.insert(track.track_id);
    }

    for track_id in track_ids {
        let left_track = left.iter().find(|track| track.track_id == track_id);
        let right_track = right.iter().find(|track| track.track_id == track_id);
        match (left_track, right_track) {
            (Some(_), None) => {
                differences.push(format!("track {track_id} present only in left"));
            }
            (None, Some(_)) => {
                differences.push(format!("track {track_id} present only in right"));
            }
            (Some(l), Some(r)) if l != r => {
                if l.track_type != r.track_type {
                    differences.push(format!(
                        "track {track_id} track_type differs: left={} right={}",
                        l.track_type, r.track_type
                    ));
                }
                if l.media_type != r.media_type {
                    differences.push(format!(
                        "track {track_id} media_type differs: left={:?} right={:?}",
                        l.media_type, r.media_type
                    ));
                }
                if l.codec_box != r.codec_box {
                    differences.push(format!(
                        "track {track_id} codec_box differs: left={:?} right={:?}",
                        l.codec_box, r.codec_box
                    ));
                }
                if l.width != r.width || l.height != r.height {
                    differences.push(format!(
                        "track {track_id} dimensions differ: left={}x{} right={}x{}",
                        l.width, l.height, r.width, r.height
                    ));
                }
                if l.language != r.language {
                    differences.push(format!(
                        "track {track_id} language differs: left={} right={}",
                        l.language, r.language
                    ));
                }
                if l.timescale != r.timescale {
                    differences.push(format!(
                        "track {track_id} timescale differs: left={} right={}",
                        l.timescale, r.timescale
                    ));
                }
                if l.duration_ms != r.duration_ms {
                    differences.push(format!(
                        "track {track_id} duration_ms differs: left={} right={}",
                        l.duration_ms, r.duration_ms
                    ));
                }
                if l.bitrate != r.bitrate {
                    differences.push(format!(
                        "track {track_id} bitrate differs: left={} right={}",
                        l.bitrate, r.bitrate
                    ));
                }
                if l.sample_count != r.sample_count {
                    differences.push(format!(
                        "track {track_id} sample_count differs: left={} right={}",
                        l.sample_count, r.sample_count
                    ));
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(index: u64, pts: i64, duration: i64, digest: &str) -> FrameEntry {
        FrameEntry {
            index,
            pts,
            duration,
            digest_hex: digest.to_string(),
            verified_bytes: true,
        }
    }

    fn unverified_frame(index: u64, pts: i64, duration: i64, digest: &str) -> FrameEntry {
        FrameEntry {
            verified_bytes: false,
            ..frame(index, pts, duration, digest)
        }
    }

    fn chunk(index: u64, pts: i64, digest: &str) -> AudioChunkEntry {
        AudioChunkEntry {
            index,
            pts,
            digest_hex: digest.to_string(),
            verified_bytes: true,
        }
    }

    fn manifest(expected: u64, frames: Vec<FrameEntry>) -> MediaManifest {
        MediaManifest {
            timebase_num: 1,
            timebase_den: 90000,
            expected_frame_count: expected,
            video_frames: frames,
            audio_chunks: Vec::new(),
            audio_track_required: false,
        }
    }

    fn valid_frames(n: u64) -> Vec<FrameEntry> {
        (0..n)
            .map(|i| frame(i, (i as i64) * 3000, 3000, &format!("d{}", i)))
            .collect()
    }

    // ---------------- V67: timeline validation ----------------

    #[test]
    fn v67_zero_timebase_num_rejected() {
        let mut m = manifest(1, vec![frame(0, 0, 3000, "aa")]);
        m.timebase_num = 0;
        let r = validate_timeline(&m);
        assert!(!r.timeline_valid);
        assert_eq!(r.verified_frame_count, 0);
        assert_eq!(
            r.first_anomaly.unwrap().kind,
            TimelineAnomalyKind::InvalidTimebase
        );
    }

    #[test]
    fn v67_zero_timebase_den_rejected() {
        let mut m = manifest(1, vec![frame(0, 0, 3000, "aa")]);
        m.timebase_den = 0;
        let r = validate_timeline(&m);
        assert!(!r.timeline_valid);
        assert_eq!(
            r.first_anomaly.unwrap().kind,
            TimelineAnomalyKind::InvalidTimebase
        );
    }

    #[test]
    fn v67_missing_frame_index_pinpoints_gap() {
        // Expected 4 frames but index 2 is absent: observed 0, 1, 3.
        let m = manifest(
            4,
            vec![
                frame(0, 0, 3000, "a"),
                frame(1, 3000, 3000, "b"),
                frame(3, 9000, 3000, "d"),
            ],
        );
        let r = validate_timeline(&m);
        assert!(!r.timeline_valid);
        let a = r.first_anomaly.unwrap();
        assert_eq!(a.kind, TimelineAnomalyKind::MissingFrameIndex);
        assert_eq!(a.first_bad_index, 2);
        assert_eq!(a.frame_index, 2);
        assert_eq!(r.verified_frame_count, 2);
    }

    #[test]
    fn v67_trailing_frames_absent_reports_missing_index() {
        // Expected 4, only 0..3 declared as present (3 frames observed).
        let m = manifest(
            4,
            vec![
                frame(0, 0, 3000, "a"),
                frame(1, 3000, 3000, "b"),
                frame(2, 6000, 3000, "c"),
            ],
        );
        let r = validate_timeline(&m);
        assert!(!r.timeline_valid);
        let a = r.first_anomaly.unwrap();
        assert_eq!(a.kind, TimelineAnomalyKind::MissingFrameIndex);
        assert_eq!(a.frame_index, 3);
        assert_eq!(r.verified_frame_count, 3);
    }

    #[test]
    fn v67_duplicate_pts_pinpoints_position() {
        let m = manifest(
            3,
            vec![
                frame(0, 10, 3000, "a"),
                frame(1, 20, 3000, "b"),
                frame(2, 10, 3000, "c"),
            ],
        );
        let r = validate_timeline(&m);
        assert!(!r.timeline_valid);
        let a = r.first_anomaly.unwrap();
        assert_eq!(a.kind, TimelineAnomalyKind::DuplicateTimestamp);
        assert_eq!(a.first_bad_index, 2);
        assert_eq!(a.frame_index, 2);
        assert_eq!(a.pts, 10);
        assert_eq!(r.verified_frame_count, 2);
    }

    #[test]
    fn v67_out_of_order_pts_pinpoints_position() {
        let m = manifest(
            3,
            vec![
                frame(0, 10, 3000, "a"),
                frame(1, 30, 3000, "b"),
                frame(2, 20, 3000, "c"),
            ],
        );
        let r = validate_timeline(&m);
        assert!(!r.timeline_valid);
        let a = r.first_anomaly.unwrap();
        assert_eq!(a.kind, TimelineAnomalyKind::OutOfOrderTimestamp);
        assert_eq!(a.first_bad_index, 2);
        assert_eq!(a.frame_index, 2);
        assert_eq!(a.pts, 20);
        assert_eq!(r.verified_frame_count, 2);
    }

    #[test]
    fn v67_valid_constant_frame_rate_passes() {
        let m = manifest(3, valid_frames(3));
        let r = validate_timeline(&m);
        assert!(r.timeline_valid);
        assert!(!r.is_variable_frame_rate);
        assert_eq!(r.verified_frame_count, 3);
        assert_eq!(r.first_anomaly, None);
    }

    #[test]
    fn v67_valid_variable_frame_rate_must_pass() {
        // Monotonically increasing pts with varying positive durations.
        let m = manifest(
            3,
            vec![
                frame(0, 0, 1500, "a"),
                frame(1, 1500, 4500, "b"),
                frame(2, 6000, 2000, "c"),
            ],
        );
        let r = validate_timeline(&m);
        assert!(r.timeline_valid);
        assert!(r.is_variable_frame_rate);
        assert_eq!(r.verified_frame_count, 3);
        assert_eq!(r.first_anomaly, None);
    }

    #[test]
    fn v67_empty_manifest_with_zero_expectation_passes() {
        let m = manifest(0, Vec::new());
        let r = validate_timeline(&m);
        assert!(r.timeline_valid);
        assert_eq!(r.verified_frame_count, 0);
    }

    // ---------------- V68: stream-digest coverage comparison ----------------

    fn audio_manifest(
        expected: u64,
        frames: Vec<FrameEntry>,
        chunks: Vec<AudioChunkEntry>,
    ) -> MediaManifest {
        MediaManifest {
            audio_chunks: chunks,
            ..manifest(expected, frames)
        }
    }

    #[test]
    fn v68_single_changed_frame_digest_detected() {
        let left = manifest(3, valid_frames(3));
        let right = manifest(
            3,
            vec![
                frame(0, 0, 3000, "d0"),
                frame(1, 3000, 3000, "CHANGED"),
                frame(2, 6000, 3000, "d2"),
            ],
        );
        let r = compare_media_manifests(&left, &right, None);
        assert!(r.structure_compliant);
        assert_eq!(r.verified_content_equal, Some(false));
        assert_eq!(r.changed_frame_indices, vec![1]);
        assert!(!r.partial_coverage_only);
    }

    #[test]
    fn v68_identical_full_verification_claims_equality() {
        let left = manifest(3, valid_frames(3));
        let right = manifest(3, valid_frames(3));
        let r = compare_media_manifests(&left, &right, None);
        assert!(r.structure_compliant);
        assert_eq!(r.verified_content_equal, Some(true));
        assert!(r.changed_frame_indices.is_empty());
        assert!(!r.partial_coverage_only);
    }

    #[test]
    fn v68_missing_required_audio_track_fails_structure() {
        let mut left = manifest(2, valid_frames(2));
        left.audio_track_required = true; // required, but no audio chunks provided
        let right = manifest(2, valid_frames(2));
        let r = compare_media_manifests(&left, &right, None);
        assert!(!r.structure_compliant);
        assert!(r.audio_track_missing_or_unprovided);
        assert_eq!(r.verified_content_equal, None);
        assert!(r.changed_frame_indices.is_empty());
        assert!(r.notes.iter().any(|n| n.contains("audio track")));
    }

    #[test]
    fn v68_optional_audio_unprovided_keeps_structure_compliant() {
        let left = manifest(2, valid_frames(2)); // audio_track_required == false
        let right = manifest(2, valid_frames(2));
        let r = compare_media_manifests(&left, &right, None);
        assert!(r.structure_compliant);
        assert!(!r.audio_track_missing_or_unprovided);
        assert_eq!(r.verified_content_equal, Some(true));
    }

    #[test]
    fn v68_partial_slice_never_claims_full_equality() {
        // Identical bytes, but only frames 0..=1 of 3 were verified.
        let left = manifest(3, valid_frames(3));
        let right = manifest(3, valid_frames(3));
        let r = compare_media_manifests(&left, &right, Some((0, 1)));
        assert!(r.structure_compliant);
        assert!(r.partial_coverage_only);
        assert_eq!(r.verified_content_equal, None);
        assert!(r.changed_frame_indices.is_empty());
        assert!(r.notes.iter().any(|n| n.contains("full-media equality")));
    }

    #[test]
    fn v68_partial_slice_with_difference_still_reports_false() {
        let left = manifest(4, valid_frames(4));
        let right = manifest(
            4,
            vec![
                frame(0, 0, 3000, "d0"),
                frame(1, 3000, 3000, "X"),
                frame(2, 6000, 3000, "d2"),
                frame(3, 9000, 3000, "d3"),
            ],
        );
        let r = compare_media_manifests(&left, &right, Some((1, 2)));
        assert_eq!(r.verified_content_equal, Some(false));
        assert_eq!(r.changed_frame_indices, vec![1]);
        assert!(r.partial_coverage_only);
    }

    #[test]
    fn v68_unverified_bytes_force_partial_coverage() {
        let left = manifest(
            3,
            vec![
                frame(0, 0, 3000, "d0"),
                frame(1, 3000, 3000, "d1"),
                frame(2, 6000, 3000, "d2"),
            ],
        );
        let right = manifest(
            3,
            vec![
                frame(0, 0, 3000, "d0"),
                unverified_frame(1, 3000, 3000, "d1"),
                frame(2, 6000, 3000, "d2"),
            ],
        );
        let r = compare_media_manifests(&left, &right, None);
        assert!(r.structure_compliant);
        assert!(r.partial_coverage_only);
        assert_eq!(r.verified_content_equal, None);
        assert_eq!(r.changed_frame_indices, Vec::<u64>::new());
    }

    #[test]
    fn v68_two_valid_timelines_with_different_bytes_differ() {
        let left = manifest(3, valid_frames(3));
        let right = manifest(
            3,
            vec![
                frame(0, 0, 3000, "e0"),
                frame(1, 3000, 3000, "e1"),
                frame(2, 6000, 3000, "e2"),
            ],
        );
        let r = compare_media_manifests(&left, &right, None);
        assert!(r.left_timeline_valid && r.right_timeline_valid);
        assert!(r.structure_compliant);
        assert_eq!(r.verified_content_equal, Some(false));
        assert_eq!(r.changed_frame_indices, vec![0, 1, 2]);
        assert!(!r.partial_coverage_only);
    }

    #[test]
    fn v68_invalid_left_timeline_blocks_equality_claim() {
        let left = manifest(
            3,
            vec![
                frame(0, 50, 3000, "a"),
                frame(1, 20, 3000, "b"),
                frame(2, 60, 3000, "c"),
            ],
        );
        let right = manifest(3, valid_frames(3));
        let r = compare_media_manifests(&left, &right, None);
        assert!(!r.left_timeline_valid);
        assert!(!r.structure_compliant);
        assert_eq!(r.verified_content_equal, None);
        assert!(r.changed_frame_indices.is_empty());
    }

    #[test]
    fn v68_mismatched_frame_counts_block_equality_claim() {
        let left = manifest(3, valid_frames(3));
        let right = manifest(2, valid_frames(2));
        let r = compare_media_manifests(&left, &right, None);
        assert!(!r.structure_compliant);
        assert_eq!(r.verified_content_equal, None);
        assert!(r.notes.iter().any(|n| n.contains("frame counts differ")));
    }

    #[test]
    fn v68_audio_digest_difference_detected() {
        let left = audio_manifest(
            2,
            valid_frames(2),
            vec![chunk(0, 0, "a0"), chunk(1, 2000, "a1")],
        );
        let right = audio_manifest(
            2,
            valid_frames(2),
            vec![chunk(0, 0, "a0"), chunk(1, 2000, "DIFFERENT")],
        );
        let r = compare_media_manifests(&left, &right, None);
        assert!(r.structure_compliant);
        assert_eq!(r.verified_content_equal, Some(false));
        assert_eq!(r.changed_frame_indices, Vec::<u64>::new());
    }

    // ---------------- Audio chunk timeline validation ----------------

    #[test]
    fn audio_chunk_index_gap_or_out_of_order_fails_validation_and_blocks_equality() {
        let baseline = audio_manifest(
            2,
            valid_frames(2),
            vec![chunk(0, 0, "a0"), chunk(1, 2000, "a1")],
        );
        assert!(validate_timeline(&baseline).timeline_valid);

        // Gap: indices 0, 2 (missing index 1).
        let gapped = audio_manifest(
            2,
            valid_frames(2),
            vec![chunk(0, 0, "a0"), chunk(2, 2000, "a2")],
        );
        let r = validate_timeline(&gapped);
        assert!(!r.timeline_valid);
        let anomaly = r.first_anomaly.expect("audio gap anomaly");
        assert_eq!(anomaly.kind, TimelineAnomalyKind::MissingFrameIndex);
        assert_eq!(anomaly.first_bad_index, 1);
        assert_eq!(anomaly.frame_index, 1);
        assert!(anomaly.detail.contains("audio chunk"));
        let comparison = compare_media_manifests(&baseline, &gapped, None);
        assert!(comparison.left_timeline_valid);
        assert!(!comparison.right_timeline_valid);
        assert!(!comparison.structure_compliant);
        assert_eq!(comparison.verified_content_equal, None);

        // Out-of-order indices: 1 then 0.
        let reordered = audio_manifest(
            2,
            valid_frames(2),
            vec![chunk(1, 0, "a1"), chunk(0, 2000, "a0")],
        );
        let r = validate_timeline(&reordered);
        assert!(!r.timeline_valid);
        let anomaly = r.first_anomaly.expect("audio order anomaly");
        assert_eq!(anomaly.kind, TimelineAnomalyKind::MissingFrameIndex);
        assert_eq!(anomaly.first_bad_index, 0);
        assert_eq!(anomaly.frame_index, 0);
        assert!(anomaly.detail.contains("audio chunk"));
    }

    #[test]
    fn audio_chunk_duplicate_or_decreasing_pts_fails_validation_and_blocks_equality() {
        let baseline = audio_manifest(
            2,
            valid_frames(2),
            vec![chunk(0, 0, "a0"), chunk(1, 2000, "a1")],
        );

        // Duplicate pts: 10, 10.
        let duplicate = audio_manifest(
            2,
            valid_frames(2),
            vec![chunk(0, 10, "a0"), chunk(1, 10, "a1")],
        );
        let r = validate_timeline(&duplicate);
        assert!(!r.timeline_valid);
        let anomaly = r.first_anomaly.expect("duplicate audio pts anomaly");
        assert_eq!(anomaly.kind, TimelineAnomalyKind::DuplicateTimestamp);
        assert_eq!(anomaly.first_bad_index, 1);
        assert_eq!(anomaly.frame_index, 1);
        assert_eq!(anomaly.pts, 10);
        assert!(anomaly.detail.contains("audio chunk"));
        let comparison = compare_media_manifests(&baseline, &duplicate, None);
        assert!(!comparison.right_timeline_valid);
        assert!(!comparison.structure_compliant);
        assert_eq!(comparison.verified_content_equal, None);

        // Decreasing pts: 20, 10.
        let decreasing = audio_manifest(
            2,
            valid_frames(2),
            vec![chunk(0, 20, "a0"), chunk(1, 10, "a1")],
        );
        let r = validate_timeline(&decreasing);
        assert!(!r.timeline_valid);
        let anomaly = r.first_anomaly.expect("decreasing audio pts anomaly");
        assert_eq!(anomaly.kind, TimelineAnomalyKind::OutOfOrderTimestamp);
        assert_eq!(anomaly.first_bad_index, 1);
        assert_eq!(anomaly.frame_index, 1);
        assert_eq!(anomaly.pts, 10);
        assert!(anomaly.detail.contains("audio chunk"));
        let comparison = compare_media_manifests(&baseline, &decreasing, None);
        assert!(!comparison.right_timeline_valid);
        assert!(!comparison.structure_compliant);
        assert_eq!(comparison.verified_content_equal, None);
    }

    // ---------------- Bounded ISO-BMFF / MP4 inspection ----------------

    fn build_test_mp4(
        width: u16,
        height: u16,
        sample_duration: u32,
        sample_bytes: Vec<u8>,
    ) -> Vec<u8> {
        let config = mp4::Mp4Config {
            major_brand: "isom".parse().expect("parse major brand"),
            minor_version: 512,
            compatible_brands: vec![
                "isom".parse().expect("parse isom"),
                "iso2".parse().expect("parse iso2"),
                "avc1".parse().expect("parse avc1"),
                "mp41".parse().expect("parse mp41"),
            ],
            timescale: 1000,
        };
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut writer =
                mp4::Mp4Writer::write_start(&mut cursor, &config).expect("start mp4 writer");
            let track_config = mp4::TrackConfig {
                track_type: mp4::TrackType::Video,
                timescale: 1000,
                language: "und".to_string(),
                media_conf: mp4::MediaConfig::AvcConfig(mp4::AvcConfig {
                    width,
                    height,
                    seq_param_set: vec![0x67, 0x42, 0xc0, 0x1e],
                    pic_param_set: vec![0x68, 0xce, 0x3c, 0x80],
                }),
            };
            writer.add_track(&track_config).expect("add mp4 track");
            let track_id = 1u32;
            let sample = mp4::Mp4Sample {
                start_time: 0,
                duration: sample_duration,
                rendering_offset: 0,
                is_sync: true,
                bytes: sample_bytes.into(),
            };
            writer
                .write_sample(track_id, &sample)
                .expect("write mp4 sample");
            writer.write_end().expect("finish mp4 writer");
        }
        cursor.into_inner()
    }

    #[test]
    fn mp4_budget_defaults_match_public_constants() {
        let budget = Mp4Budget::default();
        assert_eq!(budget.max_bytes, DEFAULT_MAX_MP4_BYTES);
        assert_eq!(budget.max_tracks, DEFAULT_MAX_MP4_TRACKS);
        assert_eq!(
            budget.max_samples_per_track,
            DEFAULT_MAX_MP4_SAMPLES_PER_TRACK
        );
    }

    #[test]
    fn mp4_inspect_reports_writer_container_and_track_metadata() {
        let bytes = build_test_mp4(320, 240, 1000, vec![0u8; 8]);
        let report = inspect_mp4_bytes(&bytes).expect("inspect minimal mp4");

        assert_eq!(report.major_brand, "isom");
        assert_eq!(report.minor_version, 512);
        assert!(report.compatible_brands.iter().any(|brand| brand == "iso2"));
        assert_eq!(report.timescale, 1000);
        assert_eq!(report.duration_ms, 1000);
        assert!(!report.is_fragmented);
        assert!(!report.truncated_tracks);
        assert_eq!(report.tracks.len(), 1);

        let track = &report.tracks[0];
        assert!(track.track_id > 0);
        assert_eq!(track.track_type, "video");
        assert!(track
            .media_type
            .as_deref()
            .is_some_and(|media| !media.is_empty()));
        assert_eq!(track.codec_box.as_deref(), Some("avc1"));
        assert_eq!(track.width, 320);
        assert_eq!(track.height, 240);
        assert_eq!(track.language, "und");
        assert_eq!(track.timescale, 1000);
        assert_eq!(track.duration_ms, 1000);
        assert!(track.bitrate > 0);
        assert_eq!(track.sample_count, 1);

        let encoded = serde_json::to_string(&report).expect("serialize report");
        let decoded: Mp4ContainerReport =
            serde_json::from_str(&encoded).expect("deserialize report");
        assert_eq!(decoded, report);
    }

    #[test]
    fn mp4_compare_identical_and_altered_tracks() {
        let left = build_test_mp4(320, 240, 1000, vec![0u8; 8]);
        let identical_right = build_test_mp4(320, 240, 1000, vec![0u8; 8]);
        let identical = compare_mp4_containers(&left, &identical_right, &Mp4Budget::default())
            .expect("compare identical containers");
        assert!(identical.container_metadata_equal);
        assert!(identical.track_structure_equal);
        assert!(identical.differences.is_empty());
        assert_eq!(identical.left, identical.right);

        let altered = build_test_mp4(640, 360, 1000, vec![0u8; 8]);
        let changed = compare_mp4_containers(&left, &altered, &Mp4Budget::default())
            .expect("compare altered containers");
        assert!(changed.container_metadata_equal);
        assert!(!changed.track_structure_equal);
        assert!(!changed.differences.is_empty());
        assert!(changed
            .differences
            .iter()
            .any(|difference| difference.contains("dimensions differ")));
    }

    #[test]
    fn mp4_inspection_rejects_empty_corrupt_and_over_budget_inputs() {
        assert_eq!(inspect_mp4_bytes(&[]), Err(Mp4InspectionError::EmptyInput));

        let valid = build_test_mp4(320, 240, 1000, vec![0u8; 8]);
        assert_eq!(
            compare_mp4_containers(&[], &valid, &Mp4Budget::default()),
            Err(Mp4InspectionError::EmptyInput)
        );

        let garbage = b"this is definitely not an iso bmff container".to_vec();
        let error = inspect_mp4_bytes(&garbage).expect_err("garbage must be rejected");
        assert!(matches!(
            error,
            Mp4InspectionError::InvalidOrCorruptContainer(_)
        ));
        assert!(format!("{error}").contains("invalid or corrupt"));

        let truncated = &valid[..valid.len() / 2];
        let error = inspect_mp4_bytes(truncated).expect_err("truncated input must be rejected");
        assert!(matches!(
            error,
            Mp4InspectionError::InvalidOrCorruptContainer(_) | Mp4InspectionError::InternalPanic(_)
        ));

        let tight_budget = Mp4Budget {
            max_bytes: 16,
            ..Mp4Budget::default()
        };
        match inspect_mp4_bytes_with_budget(&valid, &tight_budget) {
            Err(Mp4InspectionError::BudgetExceeded {
                field,
                limit,
                actual,
            }) => {
                assert_eq!(field, "max_bytes");
                assert_eq!(limit, 16);
                assert_eq!(actual, valid.len() as u64);
            }
            other => panic!("expected max_bytes budget error, got {other:?}"),
        }

        let track_budget = Mp4Budget {
            max_tracks: 0,
            ..Mp4Budget::default()
        };
        match inspect_mp4_bytes_with_budget(&valid, &track_budget) {
            Err(Mp4InspectionError::BudgetExceeded {
                field,
                limit,
                actual,
            }) => {
                assert_eq!(field, "max_tracks");
                assert_eq!(limit, 0);
                assert_eq!(actual, 1);
            }
            other => panic!("expected max_tracks budget error, got {other:?}"),
        }

        let sample_budget = Mp4Budget {
            max_samples_per_track: 0,
            ..Mp4Budget::default()
        };
        match inspect_mp4_bytes_with_budget(&valid, &sample_budget) {
            Err(Mp4InspectionError::BudgetExceeded {
                field,
                limit,
                actual,
            }) => {
                assert_eq!(field, "max_samples_per_track");
                assert_eq!(limit, 0);
                assert_eq!(actual, 1);
            }
            other => panic!("expected max_samples_per_track budget error, got {other:?}"),
        }
    }
}
