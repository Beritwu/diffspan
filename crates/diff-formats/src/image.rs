//! Bounded read-only pixel comparison for PNG, JPEG, WebP, GIF, TIFF, BMP,
//! PPM, and QOI images.
//!
//! PNG, JPEG, WebP, GIF, TIFF, BMP, and PPM (`P6`) decoding is delegated to
//! the `image` crate (0.25) and converted to RGBA8; QOI (`qoif` magic header +
//! op chunks) uses a compact bounded helper. All decoding runs inside
//! `catch_unwind`, enforces an [`ImageBudget`] before allocating, and is
//! paired with a raw RGBA helper and a bounded region/tolerance pixel
//! comparison engine. All decoding is read-only.

use image::{
    DynamicImage, ImageDecoder, ImageError as CrateImageError, ImageFormat, ImageReader,
    Limits as ImageCrateLimits,
};
use serde::{Deserialize, Serialize};

/// Errors returned by the bounded image decoding and comparison entry points.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ImageError {
    /// Image dimensions or resulting decoded size exceed the configured
    /// [`ImageBudget`]. Raised before any large allocation is attempted.
    BudgetExceeded,
    /// The input bytes are not a valid image of any supported format, or a
    /// valid image whose pixel data is truncated.
    Malformed(String),
    /// A container was recognized but this decoder cannot handle it (for
    /// example compressed BMP, unknown compression, or bad header fields).
    Unsupported(String),
}

impl std::fmt::Display for ImageError {
    /// Formats the error for human-readable reporting.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ImageError::BudgetExceeded => write!(f, "image exceeds configured budget"),
            ImageError::Malformed(m) => write!(f, "malformed image data: {m}"),
            ImageError::Unsupported(m) => write!(f, "unsupported image: {m}"),
        }
    }
}

impl std::error::Error for ImageError {}

/// An axis-aligned rectangle in image coordinates (top-left origin).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageRegion {
    /// X coordinate of the top-left corner.
    pub x: u32,
    /// Y coordinate of the top-left corner.
    pub y: u32,
    /// Rectangle width in pixels.
    pub width: u32,
    /// Rectangle height in pixels.
    pub height: u32,
}

/// Resource limits applied before any image buffer is allocated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageBudget {
    /// Maximum number of pixels (`width * height`) a single image may declare.
    pub max_pixels: usize,
    /// Maximum number of decoded RGBA bytes a single image may produce.
    pub max_decoded_bytes: usize,
}

impl Default for ImageBudget {
    /// Defaults to 16M pixels and 64 MiB of decoded RGBA data.
    fn default() -> Self {
        Self {
            max_pixels: 16 * 1024 * 1024,
            max_decoded_bytes: 64 * 1024 * 1024,
        }
    }
}

/// Options controlling a bounded pixel comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageDiffOptions {
    /// Optional region of interest in absolute image coordinates. `None`
    /// compares the overlap of the two images.
    pub region: Option<ImageRegion>,
    /// Per-channel absolute difference that is still considered equivalent
    /// (channel tolerance).
    pub channel_tolerance: u8,
    /// When true, the alpha channel is excluded from comparison.
    pub ignore_alpha: bool,
    /// Decoding budget enforced on both inputs.
    pub budget: ImageBudget,
}

impl Default for ImageDiffOptions {
    /// Full-image comparison, zero tolerance, alpha included, default budget.
    fn default() -> Self {
        Self {
            region: None,
            channel_tolerance: 0,
            ignore_alpha: false,
            budget: ImageBudget::default(),
        }
    }
}

/// How significant a recorded pixel change is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PixelDiffImportance {
    /// Pixel matches on all compared channels but differs on an ignored one
    /// (e.g. alpha when [`ImageDiffOptions::ignore_alpha`] is set).
    EquivalentWithinTolerance,
    /// A real change whose maximum channel delta is within the tolerance.
    Minor,
    /// A change whose maximum channel delta exceeds the tolerance.
    Major,
    /// One side has no pixel here (size mismatch or region truncation).
    UncoveredTruncated,
    /// Pixel lies outside the compared image extent for a structural reason.
    UncoveredOutOfBounds,
}

/// A single recorded pixel difference, in absolute image coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PixelChange {
    /// Absolute X coordinate in the image.
    pub x: u32,
    /// Absolute Y coordinate in the image.
    pub y: u32,
    /// Left (reference) pixel as RGBA.
    pub left_rgba: [u8; 4],
    /// Right (candidate) pixel as RGBA.
    pub right_rgba: [u8; 4],
    /// Largest per-channel absolute delta over compared channels.
    pub max_channel_delta: u8,
    /// Significance classification of this change.
    pub importance: PixelDiffImportance,
}

/// Result of a bounded image comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageDiffReport {
    /// True when no major change and no uncovered pixel was found.
    pub equivalent: bool,
    /// Number of recorded changes classified as [`PixelDiffImportance::Minor`].
    pub minor_changes: usize,
    /// Number of recorded changes classified as [`PixelDiffImportance::Major`].
    pub major_changes: usize,
    /// Pixels that could not be compared (region out of bounds or size mismatch).
    pub uncovered_pixels: u64,
    /// Recorded pixel changes, in raster order.
    pub changes: Vec<PixelChange>,
    /// True when a region escaped an image extent or image sizes differed.
    pub truncated_or_exceeded: bool,
    /// Color space description of the decoded inputs (left side).
    pub color_space: String,
    /// Non-fatal observations, e.g. color space mismatch between inputs.
    pub warnings: Vec<String>,
}

/// A decoded image: width, height and tightly packed RGBA8 pixels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedImage {
    /// Image width in pixels.
    pub width: u32,
    /// Image height in pixels.
    pub height: u32,
    /// Tightly packed RGBA8 pixels; `data[(y * width + x) * 4 + c]`.
    pub data: Vec<u8>,
    /// Human-readable color space description.
    pub color_space: String,
}

fn budget_check(width: u32, height: u32, budget: &ImageBudget) -> Result<usize, ImageError> {
    let pixels = width as u64 * height as u64;
    if pixels == 0 {
        return Err(ImageError::Malformed("zero image dimensions".into()));
    }
    if pixels > budget.max_pixels as u64
        || pixels.saturating_mul(4) > budget.max_decoded_bytes as u64
    {
        return Err(ImageError::BudgetExceeded);
    }
    Ok(pixels as usize)
}

/// Decode `bytes` as PNG, JPEG, WebP, GIF, TIFF, BMP, PPM (`P6`), or QOI,
/// enforcing `budget` on declared dimensions and decoded size before allocating.
///
/// Supported:
/// * PNG, JPEG, WebP, GIF, TIFF, BMP, and PPM (`P6`) are detected by magic
///   bytes and decoded by the `image` crate, then converted to RGBA8; decoder
///   allocations are bounded by [`ImageBudget::max_decoded_bytes`].
/// * QOI: standard 14-byte `qoif` header, 3/4 channels, sRGB or linear color
///   space, all six standard op codes (run, index, diff, luma, rgb, rgba) and
///   the standard 8-byte end marker.
///
/// Decoding runs inside `catch_unwind`; a decoder panic is reported as
/// [`ImageError::Malformed`]. Inputs whose format cannot be recognized yield
/// [`ImageError::Unsupported`].
pub fn decode_image(bytes: &[u8], budget: &ImageBudget) -> Result<DecodedImage, ImageError> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        decode_image_impl(bytes, budget)
    }))
    .unwrap_or_else(|_| Err(ImageError::Malformed("image decoder panicked".into())))
}

fn decode_image_impl(bytes: &[u8], budget: &ImageBudget) -> Result<DecodedImage, ImageError> {
    if bytes.starts_with(b"qoif") {
        return decode_qoi(bytes, budget);
    }
    let mut reader = ImageReader::new(std::io::Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|e| ImageError::Malformed(e.to_string()))?;
    let Some(format) = reader.format() else {
        return Err(ImageError::Unsupported("unrecognized image format".into()));
    };
    let mut limits = ImageCrateLimits::default();
    limits.max_alloc = Some(u64::try_from(budget.max_decoded_bytes).unwrap_or(u64::MAX));
    reader.limits(limits);
    let decoder = reader.into_decoder().map_err(map_image_err)?;
    let (width, height) = decoder.dimensions();
    budget_check(width, height, budget)?;
    let dyn_img = DynamicImage::from_decoder(decoder).map_err(map_image_err)?;
    let rgba = dyn_img.into_rgba8();
    Ok(DecodedImage {
        width,
        height,
        data: rgba.into_raw(),
        color_space: image_format_color_space(format).into(),
    })
}

fn map_image_err(err: CrateImageError) -> ImageError {
    match &err {
        CrateImageError::Limits(_) => ImageError::BudgetExceeded,
        CrateImageError::Unsupported(_) => ImageError::Unsupported(err.to_string()),
        CrateImageError::Decoding(_)
        | CrateImageError::Parameter(_)
        | CrateImageError::IoError(_) => ImageError::Malformed(err.to_string()),
        _ => ImageError::Malformed(err.to_string()),
    }
}

fn image_format_color_space(format: ImageFormat) -> &'static str {
    match format {
        ImageFormat::Png => "RGBA8",
        ImageFormat::Jpeg => "YCbCr/RGBA8",
        ImageFormat::Pnm => "PPM/RGBA8",
        ImageFormat::Bmp => "BMP/RGBA8",
        ImageFormat::WebP => "WebP/RGBA8",
        ImageFormat::Gif => "GIF/RGBA8",
        ImageFormat::Tiff => "TIFF/RGBA8",
        _ => "RGBA8",
    }
}

/// Interpret `data` as tightly packed RGBA8 pixels of `width x height`,
/// enforcing `budget` before copying. Alpha is taken verbatim.
pub fn decode_raw_rgba(
    width: u32,
    height: u32,
    data: &[u8],
    budget: &ImageBudget,
) -> Result<DecodedImage, ImageError> {
    let pixels = budget_check(width, height, budget)?;
    if data.len() < pixels * 4 {
        return Err(ImageError::Malformed("truncated raw RGBA data".into()));
    }
    Ok(DecodedImage {
        width,
        height,
        data: data[..pixels * 4].to_vec(),
        color_space: "RGBA8".into(),
    })
}

fn qoi_hash(px: [u8; 4]) -> usize {
    let mut h = usize::from(px[0]).wrapping_mul(3);
    h = h.wrapping_add(usize::from(px[1]).wrapping_mul(5));
    h = h.wrapping_add(usize::from(px[2]).wrapping_mul(7));
    h = h.wrapping_add(usize::from(px[3]).wrapping_mul(11));
    h % 64
}

fn qoi_emit(out: &mut [u8], index: &mut [[u8; 4]; 64], px: [u8; 4], written: &mut usize) {
    let o = *written * 4;
    out[o..o + 4].copy_from_slice(&px);
    index[qoi_hash(px)] = px;
    *written += 1;
}

fn decode_qoi(bytes: &[u8], budget: &ImageBudget) -> Result<DecodedImage, ImageError> {
    if bytes.len() < 14 {
        return Err(ImageError::Malformed("truncated QOI header".into()));
    }
    if &bytes[..4] != b"qoif" {
        return Err(ImageError::Malformed("invalid QOI magic".into()));
    }
    let width = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let height = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let channels = bytes[12];
    if channels != 3 && channels != 4 {
        return Err(ImageError::Unsupported(format!(
            "QOI channel count {channels}"
        )));
    }
    let colorspace = bytes[13];
    if colorspace > 1 {
        return Err(ImageError::Unsupported(format!(
            "QOI color space {colorspace}"
        )));
    }
    let pixels = budget_check(width, height, budget)?;
    let decoded_len = pixels.checked_mul(4).ok_or(ImageError::BudgetExceeded)?;
    let mut out = vec![0u8; decoded_len];
    let mut index = [[0u8; 4]; 64];
    let mut px = [0u8, 0, 0, 255];
    let mut pos = 14usize;
    let mut written = 0usize;

    while written < pixels {
        let op = *bytes
            .get(pos)
            .ok_or_else(|| ImageError::Malformed("QOI data ended before image complete".into()))?;
        pos += 1;
        match op {
            0xFE => {
                let args = bytes
                    .get(pos..pos + 3)
                    .ok_or_else(|| ImageError::Malformed("truncated QOI_OP_RGB".into()))?;
                pos += 3;
                px = [args[0], args[1], args[2], px[3]];
                qoi_emit(&mut out, &mut index, px, &mut written);
            }
            0xFF => {
                let args = bytes
                    .get(pos..pos + 4)
                    .ok_or_else(|| ImageError::Malformed("truncated QOI_OP_RGBA".into()))?;
                pos += 4;
                px = [args[0], args[1], args[2], args[3]];
                qoi_emit(&mut out, &mut index, px, &mut written);
            }
            0x00..=0x3F => {
                let idx = usize::from(op & 0x3F);
                px = index[idx];
                qoi_emit(&mut out, &mut index, px, &mut written);
            }
            0x40..=0x7F => {
                let dr = ((op >> 4) & 0x03) as i8 - 2;
                let dg = ((op >> 2) & 0x03) as i8 - 2;
                let db = (op & 0x03) as i8 - 2;
                px = [
                    px[0].wrapping_add(dr as u8),
                    px[1].wrapping_add(dg as u8),
                    px[2].wrapping_add(db as u8),
                    px[3],
                ];
                qoi_emit(&mut out, &mut index, px, &mut written);
            }
            0x80..=0xBF => {
                let next = *bytes
                    .get(pos)
                    .ok_or_else(|| ImageError::Malformed("truncated QOI_OP_LUMA".into()))?;
                pos += 1;
                let dg = (op & 0x3F) as i8 - 32;
                let dr_dg = ((next >> 4) & 0x0F) as i8 - 8;
                let db_dg = (next & 0x0F) as i8 - 8;
                px = [
                    px[0].wrapping_add((dg + dr_dg) as u8),
                    px[1].wrapping_add(dg as u8),
                    px[2].wrapping_add((dg + db_dg) as u8),
                    px[3],
                ];
                qoi_emit(&mut out, &mut index, px, &mut written);
            }
            0xC0..=0xFD => {
                let run = usize::from(op & 0x3F) + 1;
                if written + run > pixels {
                    return Err(ImageError::Malformed(
                        "QOI_OP_RUN exceeds image pixel count".into(),
                    ));
                }
                for _ in 0..run {
                    qoi_emit(&mut out, &mut index, px, &mut written);
                }
            }
        }
    }
    let end = pos
        .checked_add(8)
        .and_then(|end| bytes.get(pos..end))
        .ok_or_else(|| ImageError::Malformed("QOI end marker missing or truncated".into()))?;
    if end != &[0u8, 0, 0, 0, 0, 0, 0, 1][..] {
        return Err(ImageError::Malformed("invalid QOI end marker".into()));
    }
    Ok(DecodedImage {
        width,
        height,
        data: out,
        color_space: if colorspace == 0 {
            "RGBA8 sRGB".into()
        } else {
            "RGBA8 linear".into()
        },
    })
}

/// Compare two encoded images read-only, producing a bounded diff report.
///
/// Semantics:
/// * Per-channel absolute deltas `<= channel_tolerance` are not major; a
///   nonzero within-tolerance delta is recorded as [`Minor`].
/// * Deltas `> channel_tolerance` are [`Major`] and break equivalence.
/// * Pixels outside both images' overlap (out-of-bounds region or size
///   mismatch) count toward `uncovered_pixels`, set
///   `truncated_or_exceeded = true` and break equivalence.
/// * `equivalent` holds iff `major_changes == 0 && uncovered_pixels == 0`.
pub fn compare_images(
    left: &[u8],
    right: &[u8],
    opts: &ImageDiffOptions,
) -> Result<ImageDiffReport, ImageError> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        compare_images_impl(left, right, opts)
    }))
    .unwrap_or_else(|_| Err(ImageError::Malformed("image decoder panicked".into())))
}

fn compare_images_impl(
    left: &[u8],
    right: &[u8],
    opts: &ImageDiffOptions,
) -> Result<ImageDiffReport, ImageError> {
    let l = decode_image(left, &opts.budget)?;
    let r = decode_image(right, &opts.budget)?;
    let mut warnings = Vec::new();
    if l.color_space != r.color_space {
        warnings.push(format!(
            "color space mismatch: left={} right={}",
            l.color_space, r.color_space
        ));
    }
    let w = l.width.min(r.width) as u64;
    let h = l.height.min(r.height) as u64;
    let (rx, ry, rw, rh) = match opts.region {
        Some(g) => (g.x as u64, g.y as u64, g.width as u64, g.height as u64),
        None => (0, 0, w, h),
    };
    let scope = rw.saturating_mul(rh);
    let x0 = rx.min(w);
    let x1 = rx.saturating_add(rw).min(w).max(x0);
    let y0 = ry.min(h);
    let y1 = ry.saturating_add(rh).min(h).max(y0);
    let covered = (x1 - x0).saturating_mul(y1 - y0);
    let uncovered = if opts.region.is_some() {
        scope.saturating_sub(covered)
    } else {
        let union_area =
            (l.width.max(r.width) as u64).saturating_mul(l.height.max(r.height) as u64);
        union_area.saturating_sub(w.saturating_mul(h))
    };
    let truncated_or_exceeded = uncovered > 0 || l.width != r.width || l.height != r.height;

    let tol = opts.channel_tolerance;
    let mut changes = Vec::new();
    for yy in y0..y1 {
        for xx in x0..x1 {
            let li = (yy * l.width as u64 + xx) as usize * 4;
            let ri = (yy * r.width as u64 + xx) as usize * 4;
            let mut max_delta = 0u8;
            for c in 0..4 {
                if opts.ignore_alpha && c == 3 {
                    continue;
                }
                let d = l.data[li + c].abs_diff(r.data[ri + c]);
                if d > max_delta {
                    max_delta = d;
                }
            }
            let left_rgba = [l.data[li], l.data[li + 1], l.data[li + 2], l.data[li + 3]];
            let right_rgba = [r.data[ri], r.data[ri + 1], r.data[ri + 2], r.data[ri + 3]];
            let importance = if max_delta > tol {
                PixelDiffImportance::Major
            } else if max_delta == 0 && opts.ignore_alpha && l.data[li + 3] != r.data[ri + 3] {
                changes.push(PixelChange {
                    x: xx as u32,
                    y: yy as u32,
                    left_rgba,
                    right_rgba,
                    max_channel_delta: l.data[li + 3].abs_diff(r.data[ri + 3]),
                    importance: PixelDiffImportance::EquivalentWithinTolerance,
                });
                continue;
            } else if max_delta == 0 {
                continue;
            } else {
                PixelDiffImportance::Minor
            };
            changes.push(PixelChange {
                x: xx as u32,
                y: yy as u32,
                left_rgba,
                right_rgba,
                max_channel_delta: max_delta,
                importance,
            });
        }
    }
    let major_changes = changes
        .iter()
        .filter(|c| c.importance == PixelDiffImportance::Major)
        .count();
    let minor_changes = changes
        .iter()
        .filter(|c| c.importance == PixelDiffImportance::Minor)
        .count();
    Ok(ImageDiffReport {
        equivalent: major_changes == 0 && uncovered == 0,
        minor_changes,
        major_changes,
        uncovered_pixels: uncovered,
        changes,
        truncated_or_exceeded,
        color_space: l.color_space.clone(),
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // ITU-T T.81 Annex K standard Huffman tables used by the test JPEG encoder.
    const STD_DC_LUM_BITS: [u8; 16] = [0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0];
    const STD_DC_LUM_VALS: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
    const STD_DC_CHR_BITS: [u8; 16] = [0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0];
    const STD_DC_CHR_VALS: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
    const STD_AC_LUM_BITS: [u8; 16] = [0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 125];
    const STD_AC_LUM_VALS: [u8; 162] = [
        0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61,
        0x07, 0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xa1, 0x08, 0x23, 0x42, 0xb1, 0xc1, 0x15, 0x52,
        0xd1, 0xf0, 0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0a, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x25,
        0x26, 0x27, 0x28, 0x29, 0x2a, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45,
        0x46, 0x47, 0x48, 0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64,
        0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x83,
        0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99,
        0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6,
        0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3,
        0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8,
        0xe9, 0xea, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa,
    ];
    const STD_AC_CHR_BITS: [u8; 16] = [0, 2, 1, 2, 4, 4, 3, 4, 7, 5, 4, 4, 0, 1, 2, 119];
    const STD_AC_CHR_VALS: [u8; 162] = [
        0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21, 0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61,
        0x71, 0x13, 0x22, 0x32, 0x81, 0x08, 0x14, 0x42, 0x91, 0xa1, 0xb1, 0xc1, 0x09, 0x23, 0x33,
        0x52, 0xf0, 0x15, 0x62, 0x72, 0xd1, 0x0a, 0x16, 0x24, 0x34, 0xe1, 0x25, 0xf1, 0x17, 0x18,
        0x19, 0x1a, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44,
        0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63,
        0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a,
        0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
        0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4,
        0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca,
        0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7,
        0xe8, 0xe9, 0xea, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa,
    ];

    fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
        let a = i32::from(a);
        let b = i32::from(b);
        let c = i32::from(c);
        let p = a + b - c;
        let pa = (p - a).abs();
        let pb = (p - b).abs();
        let pc = (p - c).abs();
        if pa <= pb && pa <= pc {
            a as u8
        } else if pb <= pc {
            b as u8
        } else {
            c as u8
        }
    }

    fn encode_ppm(width: u32, height: u32, rgba: &[[u8; 4]]) -> Vec<u8> {
        let mut v = format!("P6\n{} {}\n255\n", width, height).into_bytes();
        for p in rgba {
            v.extend_from_slice(&p[..3]);
        }
        v
    }

    fn encode_qoi(width: u32, height: u32, rgba: &[[u8; 4]]) -> Vec<u8> {
        let mut v = b"qoif".to_vec();
        v.extend_from_slice(&width.to_be_bytes());
        v.extend_from_slice(&height.to_be_bytes());
        v.push(4);
        v.push(0);
        for p in rgba {
            v.push(0xFF);
            v.extend_from_slice(p);
        }
        v.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
        v
    }

    fn opts(region: Option<ImageRegion>, tolerance: u8, ignore_alpha: bool) -> ImageDiffOptions {
        ImageDiffOptions {
            region,
            channel_tolerance: tolerance,
            ignore_alpha,
            budget: ImageBudget::default(),
        }
    }

    fn black(width: u32, height: u32) -> Vec<u8> {
        encode_ppm(
            width,
            height,
            &vec![[0u8, 0, 0, 255]; width as usize * height as usize],
        )
    }

    #[test]
    fn exact_match_is_equivalent() {
        let img = encode_ppm(
            2,
            2,
            &[
                [1, 2, 3, 255],
                [4, 5, 6, 255],
                [7, 8, 9, 255],
                [0, 0, 0, 255],
            ],
        );
        let report = compare_images(&img, &img, &opts(None, 0, false)).unwrap();
        assert!(report.equivalent);
        assert!(report.changes.is_empty());
        assert_eq!(report.uncovered_pixels, 0);
        assert!(!report.truncated_or_exceeded);
    }

    #[test]
    fn v31_tolerance_classifies_minor_and_major() {
        // 2x1 black; right pixel 0 red delta 2, pixel 1 red delta 3, tol 2.
        let left = black(2, 1);
        let right = encode_ppm(2, 1, &[[2, 0, 0, 255], [3, 0, 0, 255]]);
        let report = compare_images(&left, &right, &opts(None, 2, false)).unwrap();
        assert!(!report.equivalent);
        assert_eq!(report.minor_changes, 1);
        assert_eq!(report.major_changes, 1);
        assert_eq!(report.changes.len(), 2);
        assert_eq!(report.changes[0].x, 0);
        assert_eq!(report.changes[0].importance, PixelDiffImportance::Minor);
        assert_eq!(report.changes[0].max_channel_delta, 2);
        assert_eq!(report.changes[1].x, 1);
        assert_eq!(report.changes[1].importance, PixelDiffImportance::Major);
        assert_eq!(report.changes[1].max_channel_delta, 3);
    }

    #[test]
    fn region_maps_back_to_image_coordinates() {
        let n = 16;
        let left_px = vec![[0u8, 0, 0, 255]; n];
        let mut right_px = vec![[0u8, 0, 0, 255]; n];
        right_px[3 * 4 + 2] = [255, 255, 255, 255]; // image coord (2, 3)
        let left = encode_ppm(4, 4, &left_px);
        let right = encode_ppm(4, 4, &right_px);
        let region = ImageRegion {
            x: 1,
            y: 2,
            width: 2,
            height: 2,
        };
        let report = compare_images(&left, &right, &opts(Some(region), 0, false)).unwrap();
        assert_eq!(report.changes.len(), 1);
        assert_eq!(report.changes[0].x, 2);
        assert_eq!(report.changes[0].y, 3);
        assert_eq!(report.changes[0].left_rgba, [0, 0, 0, 255]);
        assert_eq!(report.changes[0].right_rgba, [255, 255, 255, 255]);
        assert_eq!(report.uncovered_pixels, 0);
        assert!(!report.equivalent);
    }

    #[test]
    fn out_of_bounds_region_marks_uncovered() {
        let left = black(4, 4);
        let region = ImageRegion {
            x: 3,
            y: 3,
            width: 2,
            height: 2,
        };
        let report = compare_images(&left, &left, &opts(Some(region), 0, false)).unwrap();
        assert_eq!(report.uncovered_pixels, 3);
        assert!(report.truncated_or_exceeded);
        assert!(!report.equivalent);
        assert!(report.changes.is_empty());
    }

    #[test]
    fn size_mismatch_marks_uncovered_and_truncated() {
        let small = black(2, 2);
        let big = black(2, 3);
        let report = compare_images(&small, &big, &opts(None, 0, false)).unwrap();
        assert_eq!(report.uncovered_pixels, 2);
        assert!(report.truncated_or_exceeded);
        assert!(!report.equivalent);
    }

    #[test]
    fn budget_rejects_oversized_dimensions_cleanly() {
        // Crafted QOI header claiming 5000x5000; must be rejected before
        // allocation, without panic or OOM.
        let mut v = b"qoif".to_vec();
        v.extend_from_slice(&5000u32.to_be_bytes());
        v.extend_from_slice(&5000u32.to_be_bytes());
        v.push(4);
        v.push(0);
        let budget = ImageBudget {
            max_pixels: 1000,
            max_decoded_bytes: 4000,
        };
        let err = decode_image(&v, &budget).unwrap_err();
        assert_eq!(err, ImageError::BudgetExceeded);
    }

    #[test]
    fn standard_qoi_ops_decode_cleanly() {
        // 7x1 RGBA stream exercising RGB, RGBA, DIFF, LUMA, RUN and INDEX.
        let mut v = b"qoif".to_vec();
        v.extend_from_slice(&7u32.to_be_bytes());
        v.extend_from_slice(&1u32.to_be_bytes());
        v.push(4);
        v.push(0);
        v.push(0xFE);
        v.extend_from_slice(&[10, 20, 30]); // [10,20,30,255], hash slot 9
        v.push(0xFF);
        v.extend_from_slice(&[1, 2, 3, 4]);
        v.push(0x7F); // diff +1,+1,+1 -> [2,3,4,4]
        v.push(0xA1); // luma dg=+1
        v.push(0x68); // dr_dg=-2, db_dg=0 -> [1,4,5,4]
        v.push(0xC1); // run length 2 -> two copies of [1,4,5,4]
        v.push(0x09); // index slot 9 -> [10,20,30,255]
        v.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
        let img = decode_image(&v, &ImageBudget::default()).unwrap();
        assert_eq!((img.width, img.height), (7, 1));
        assert_eq!(
            img.data,
            vec![
                10, 20, 30, 255, 1, 2, 3, 4, 2, 3, 4, 4, 1, 4, 5, 4, 1, 4, 5, 4, 1, 4, 5, 4, 10,
                20, 30, 255,
            ]
        );

        // 3-channel RGB stream with linear colorspace and [0;7],1 end marker.
        let mut rgb3 = b"qoif".to_vec();
        rgb3.extend_from_slice(&1u32.to_be_bytes());
        rgb3.extend_from_slice(&1u32.to_be_bytes());
        rgb3.push(3);
        rgb3.push(1);
        rgb3.push(0xFE);
        rgb3.extend_from_slice(&[5, 6, 7]);
        rgb3.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
        let img3 = decode_image(&rgb3, &ImageBudget::default()).unwrap();
        assert_eq!(img3.data, vec![5, 6, 7, 255]);
        assert_eq!(img3.color_space, "RGBA8 linear");
    }

    #[test]
    fn malformed_qoi_inputs_never_panic() {
        let header = |w: u32, h: u32, channels: u8, colorspace: u8| {
            let mut v = b"qoif".to_vec();
            v.extend_from_slice(&w.to_be_bytes());
            v.extend_from_slice(&h.to_be_bytes());
            v.push(channels);
            v.push(colorspace);
            v
        };
        let bad_channels = header(1, 1, 9, 0);
        assert!(matches!(
            decode_image(&bad_channels, &ImageBudget::default()).unwrap_err(),
            ImageError::Unsupported(_)
        ));
        let bad_colorspace = header(1, 1, 4, 7);
        assert!(matches!(
            decode_image(&bad_colorspace, &ImageBudget::default()).unwrap_err(),
            ImageError::Unsupported(_)
        ));
        assert!(matches!(
            decode_image(b"qoif", &ImageBudget::default()).unwrap_err(),
            ImageError::Malformed(_)
        ));
        let mut truncated_rgb = header(1, 1, 4, 0);
        truncated_rgb.extend_from_slice(&[0xFE, 1, 2]);
        assert!(matches!(
            decode_image(&truncated_rgb, &ImageBudget::default()).unwrap_err(),
            ImageError::Malformed(_)
        ));
        let mut truncated_luma = header(1, 1, 4, 0);
        truncated_luma.push(0x80);
        assert!(matches!(
            decode_image(&truncated_luma, &ImageBudget::default()).unwrap_err(),
            ImageError::Malformed(_)
        ));
        let mut bad_marker = header(1, 1, 4, 0);
        bad_marker.push(0xFF);
        bad_marker.extend_from_slice(&[1, 2, 3, 4]);
        bad_marker.extend_from_slice(&[0; 8]);
        assert!(matches!(
            decode_image(&bad_marker, &ImageBudget::default()).unwrap_err(),
            ImageError::Malformed(_)
        ));
        let mut excess_run = header(1, 1, 4, 0);
        excess_run.push(0xC1);
        excess_run.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
        assert!(matches!(
            decode_image(&excess_run, &ImageBudget::default()).unwrap_err(),
            ImageError::Malformed(_)
        ));
    }

    #[test]
    fn qoi_roundtrip_and_ppm_equivalence() {
        let px = [
            [10, 20, 30, 255],
            [40, 50, 60, 255],
            [70, 80, 90, 255],
            [255, 0, 0, 255],
        ];
        let q = decode_image(&encode_qoi(2, 2, &px), &ImageBudget::default()).unwrap();
        assert_eq!((q.width, q.height), (2, 2));
        assert_eq!(q.data, px.iter().flatten().copied().collect::<Vec<u8>>());
        let report = compare_images(
            &encode_ppm(2, 2, &px),
            &encode_qoi(2, 2, &px),
            &opts(None, 0, false),
        )
        .unwrap();
        assert!(report.equivalent);
        assert_eq!(report.warnings.len(), 1); // RGB8 vs RGBA8 color space
    }

    #[test]
    fn truncated_qoi_is_malformed() {
        let full = encode_qoi(4, 1, &[[1, 2, 3, 255]; 4]);
        let truncated = &full[..full.len() - 3];
        let err = decode_image(truncated, &ImageBudget::default()).unwrap_err();
        assert!(matches!(err, ImageError::Malformed(_)));
    }

    #[test]
    fn ignore_alpha_treats_alpha_only_difference_as_equivalent() {
        let left = encode_qoi(1, 1, &[[1, 2, 3, 10]]);
        let right = encode_qoi(1, 1, &[[1, 2, 3, 200]]);
        let strict = compare_images(&left, &right, &opts(None, 0, false)).unwrap();
        assert!(!strict.equivalent);
        assert_eq!(strict.major_changes, 1);
        let loose = compare_images(&left, &right, &opts(None, 0, true)).unwrap();
        assert!(loose.equivalent);
        assert_eq!(loose.changes.len(), 1);
        assert_eq!(
            loose.changes[0].importance,
            PixelDiffImportance::EquivalentWithinTolerance
        );
    }

    #[test]
    fn bmp24_bottom_up_decodes_to_expected_pixels() {
        // 1x2 24-bit bottom-up BMP: row order in file is bottom, then top (BGR + 1B row pad).
        let mut v: Vec<u8> = Vec::new();
        v.extend_from_slice(b"BM");
        v.extend_from_slice(&62u32.to_le_bytes()); // file size
        v.extend_from_slice(&[0; 4]); // reserved
        v.extend_from_slice(&54u32.to_le_bytes()); // pixel offset
        v.extend_from_slice(&40u32.to_le_bytes()); // DIB size
        v.extend_from_slice(&1i32.to_le_bytes()); // width
        v.extend_from_slice(&2i32.to_le_bytes()); // height (bottom-up)
        v.extend_from_slice(&[1, 0]); // planes
        v.extend_from_slice(&24u16.to_le_bytes()); // bpp
        v.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
        v.extend_from_slice(&8u32.to_le_bytes()); // image size
        v.extend_from_slice(&[0; 16]); // remaining BITMAPINFOHEADER fields
        v.extend_from_slice(&[28, 0, 200, 0]); // row 0 (bottom): BGR=(28,0,200) -> RGB=(200,0,28) + pad
        v.extend_from_slice(&[200, 100, 0, 0]); // row 1 (top): BGR=(200,100,0) -> RGB=(0,100,200) + pad
        let img = decode_image(&v, &ImageBudget::default()).unwrap();
        assert_eq!((img.width, img.height), (1, 2));
        assert_eq!(
            &img.data,
            &[0, 100, 200, 255, 200, 0, 28, 255] // top row first
        );
    }

    #[test]
    fn compressed_bmp_is_unsupported() {
        // 54-byte BI_BITFIELDS BMP with no mask/pixel bytes is rejected cleanly.
        let mut bitfields: Vec<u8> = Vec::new();
        bitfields.extend_from_slice(b"BM");
        bitfields.extend_from_slice(&[0; 8]);
        bitfields.extend_from_slice(&54u32.to_le_bytes());
        bitfields.extend_from_slice(&40u32.to_le_bytes());
        bitfields.extend_from_slice(&1i32.to_le_bytes());
        bitfields.extend_from_slice(&1i32.to_le_bytes());
        bitfields.extend_from_slice(&[1, 0]);
        bitfields.extend_from_slice(&24u16.to_le_bytes());
        bitfields.extend_from_slice(&3u32.to_le_bytes()); // BI_BITFIELDS
        bitfields.resize(54, 0);
        let err = decode_image(&bitfields, &ImageBudget::default()).unwrap_err();
        assert!(matches!(
            err,
            ImageError::Unsupported(_) | ImageError::Malformed(_)
        ));

        // BI_JPEG compression is not supported by the BMP decoder and must fail
        // cleanly without panicking.
        let mut bi_jpeg: Vec<u8> = Vec::new();
        bi_jpeg.extend_from_slice(b"BM");
        bi_jpeg.extend_from_slice(&[0; 8]);
        bi_jpeg.extend_from_slice(&54u32.to_le_bytes());
        bi_jpeg.extend_from_slice(&40u32.to_le_bytes());
        bi_jpeg.extend_from_slice(&1i32.to_le_bytes());
        bi_jpeg.extend_from_slice(&1i32.to_le_bytes());
        bi_jpeg.extend_from_slice(&[1, 0]);
        bi_jpeg.extend_from_slice(&24u16.to_le_bytes());
        bi_jpeg.extend_from_slice(&4u32.to_le_bytes()); // BI_JPEG
        bi_jpeg.resize(54, 0);
        let err = decode_image(&bi_jpeg, &ImageBudget::default()).unwrap_err();
        assert!(matches!(
            err,
            ImageError::Unsupported(_) | ImageError::Malformed(_)
        ));

        // Genuine unsupported container: unrecognized magic yields Unsupported.
        let err =
            decode_image(b"not-a-supported-image-container", &ImageBudget::default()).unwrap_err();
        assert!(matches!(err, ImageError::Unsupported(_)));
    }

    // -----------------------------------------------------------------------
    // PNG test helpers and unit tests
    // -----------------------------------------------------------------------

    fn png_chunk(chunk_type: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + data.len());
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(chunk_type);
        out.extend_from_slice(data);
        let crc = crc32fast::hash(&out[4..]);
        out.extend_from_slice(&crc.to_be_bytes());
        out
    }

    fn zlib_compress(raw: &[u8]) -> Vec<u8> {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;
        use std::io::Write;
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(raw).unwrap();
        enc.finish().unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    fn encode_png_custom(
        width: u32,
        height: u32,
        bit_depth: u8,
        color_type: u8,
        interlace: u8,
        plte: Option<&[[u8; 3]]>,
        trns: Option<&[u8]>,
        raw_idat: &[u8],
    ) -> Vec<u8> {
        let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend_from_slice(&width.to_be_bytes());
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.push(bit_depth);
        ihdr.push(color_type);
        ihdr.push(0);
        ihdr.push(0);
        ihdr.push(interlace);
        out.extend_from_slice(&png_chunk(b"IHDR", &ihdr));
        if let Some(pal) = plte {
            let mut pdata = Vec::with_capacity(pal.len() * 3);
            for rgb in pal {
                pdata.extend_from_slice(rgb);
            }
            out.extend_from_slice(&png_chunk(b"PLTE", &pdata));
        }
        if let Some(t) = trns {
            out.extend_from_slice(&png_chunk(b"tRNS", t));
        }
        let compressed = zlib_compress(raw_idat);
        out.extend_from_slice(&png_chunk(b"IDAT", &compressed));
        out.extend_from_slice(&png_chunk(b"IEND", &[]));
        out
    }

    fn encode_png_rgba(width: u32, height: u32, rgba: &[[u8; 4]], filter_type: u8) -> Vec<u8> {
        let w = width as usize;
        let h = height as usize;
        let bpp = 4usize;
        let stride = w * 4;
        let mut raw = Vec::with_capacity(h * (1 + stride));
        let mut prev = vec![0u8; stride];
        for y in 0..h {
            let mut cur = vec![0u8; stride];
            for x in 0..w {
                cur[x * 4..x * 4 + 4].copy_from_slice(&rgba[y * w + x]);
            }
            raw.push(filter_type);
            for i in 0..stride {
                let left = if i >= bpp { cur[i - bpp] } else { 0 };
                let up = prev[i];
                let up_left = if i >= bpp { prev[i - bpp] } else { 0 };
                let encoded = match filter_type {
                    0 => cur[i],
                    1 => cur[i].wrapping_sub(left),
                    2 => cur[i].wrapping_sub(up),
                    3 => cur[i].wrapping_sub(((u16::from(left) + u16::from(up)) / 2) as u8),
                    4 => cur[i].wrapping_sub(paeth_predictor(left, up, up_left)),
                    _ => unreachable!(),
                };
                raw.push(encoded);
            }
            prev = cur;
        }
        encode_png_custom(width, height, 8, 6, 0, None, None, &raw)
    }

    #[test]
    fn png_all_five_filters_decode_identically() {
        let px = [
            [10, 20, 30, 255],
            [40, 55, 70, 200],
            [90, 120, 150, 180],
            [200, 10, 5, 255],
            [15, 25, 35, 255],
            [60, 75, 90, 100],
            [110, 130, 160, 220],
            [250, 240, 230, 255],
        ];
        let baseline = encode_png_rgba(4, 2, &px, 0);
        for filter in 0..=4 {
            let candidate = encode_png_rgba(4, 2, &px, filter);
            let decoded = decode_image(&candidate, &ImageBudget::default()).unwrap();
            assert_eq!((decoded.width, decoded.height), (4, 2));
            assert_eq!(
                decoded.data,
                px.iter().flatten().copied().collect::<Vec<u8>>(),
                "filter {filter}"
            );
            let cmp = compare_images(&baseline, &candidate, &opts(None, 0, false)).unwrap();
            assert!(cmp.equivalent, "filter {filter} must be pixel-equivalent");
        }
    }

    #[test]
    fn png_color_types_bit_depths_and_trns_decode_cleanly() {
        // Color type 0, bit depth 1 (4x1: bits 1, 0, 1, 0 -> 255, 0, 255, 0).
        let gray1 = encode_png_custom(4, 1, 1, 0, 0, None, None, &[0, 0b1010_0000]);
        let g1 = decode_image(&gray1, &ImageBudget::default()).unwrap();
        assert_eq!(
            g1.data,
            vec![255, 255, 255, 255, 0, 0, 0, 255, 255, 255, 255, 255, 0, 0, 0, 255]
        );

        // Color type 3 indexed + PLTE + tRNS (2x1).
        let pal = [[255, 0, 0], [0, 255, 0]];
        let idx = encode_png_custom(2, 1, 4, 3, 0, Some(&pal), Some(&[128]), &[0, 0x01]);
        let idx_img = decode_image(&idx, &ImageBudget::default()).unwrap();
        assert_eq!(idx_img.data, vec![255, 0, 0, 128, 0, 255, 0, 255]);

        // Color type 4 gray+alpha 16-bit (1x1); samples are exact 8-bit
        // multiples (0xABAB, 0x4242) so any 16->8 scaling yields the high byte.
        let ga16 = encode_png_custom(1, 1, 16, 4, 0, None, None, &[0, 0xAB, 0xAB, 0x42, 0x42]);
        let ga_img = decode_image(&ga16, &ImageBudget::default()).unwrap();
        assert_eq!(ga_img.data, vec![0xAB, 0xAB, 0xAB, 0x42]);

        // Color type 2 RGB + tRNS transparent color key (2x1).
        let rgb_trns = encode_png_custom(
            2,
            1,
            8,
            2,
            0,
            None,
            Some(&[0, 1, 0, 2, 0, 3]),
            &[0, 1, 2, 3, 10, 20, 30],
        );
        let trns_img = decode_image(&rgb_trns, &ImageBudget::default()).unwrap();
        assert_eq!(trns_img.data, vec![1, 2, 3, 0, 10, 20, 30, 255]);
    }

    #[test]
    fn png_adam7_interlaced_matches_non_interlaced() {
        // 3x2 RGBA image: Adam7 has passes for (0,0), (4,0 skipped), (0,4 skipped),
        // (2,0), (0,2 skipped), (1,0), (0,1).
        let px = [
            [1, 2, 3, 255],
            [4, 5, 6, 255],
            [7, 8, 9, 255],
            [10, 11, 12, 255],
            [13, 14, 15, 255],
            [16, 17, 18, 255],
        ];
        let mut raw_a7 = Vec::new();
        // Pass 1 (x0=0,y0=0,dx=8,dy=8): (0,0)
        raw_a7.push(0);
        raw_a7.extend_from_slice(&px[0]);
        // Pass 4 (x0=2,y0=0,dx=4,dy=4): (2,0)
        raw_a7.push(0);
        raw_a7.extend_from_slice(&px[2]);
        // Pass 6 (x0=1,y0=0,dx=2,dy=2): (1,0)
        raw_a7.push(0);
        raw_a7.extend_from_slice(&px[1]);
        // Pass 7 (x0=0,y0=1,dx=1,dy=2): (0,1), (1,1), (2,1)
        raw_a7.push(0);
        raw_a7.extend_from_slice(&px[3]);
        raw_a7.extend_from_slice(&px[4]);
        raw_a7.extend_from_slice(&px[5]);

        let interlaced = encode_png_custom(3, 2, 8, 6, 1, None, None, &raw_a7);
        let non_interlaced = encode_png_rgba(3, 2, &px, 0);
        let report = compare_images(&non_interlaced, &interlaced, &opts(None, 0, false)).unwrap();
        assert!(report.equivalent);
    }

    #[test]
    fn png_tolerance_budget_and_corruption_checks() {
        let left = encode_png_rgba(2, 1, &[[10, 20, 30, 255], [40, 50, 60, 255]], 0);
        let right = encode_png_rgba(2, 1, &[[12, 20, 30, 255], [44, 50, 60, 255]], 0);
        let report = compare_images(&left, &right, &opts(None, 2, false)).unwrap();
        assert!(!report.equivalent);
        assert_eq!(report.minor_changes, 1);
        assert_eq!(report.major_changes, 1);

        // Oversized PNG header must fail budget before allocating. Include an
        // IDAT so header parsing succeeds and dimensions become available.
        let mut oversized = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&5000u32.to_be_bytes());
        ihdr.extend_from_slice(&5000u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        oversized.extend_from_slice(&png_chunk(b"IHDR", &ihdr));
        oversized.extend_from_slice(&png_chunk(b"IDAT", &zlib_compress(&[0u8; 8])));
        oversized.extend_from_slice(&png_chunk(b"IEND", &[]));
        let tight = ImageBudget {
            max_pixels: 1000,
            max_decoded_bytes: 4000,
        };
        assert_eq!(
            decode_image(&oversized, &tight).unwrap_err(),
            ImageError::BudgetExceeded
        );

        // Bad IHDR CRC and truncated PNG fail as Malformed.
        let mut bad_crc = left.clone();
        let ihdr_crc_offset = 8 + 4 + 4 + 13;
        bad_crc[ihdr_crc_offset] ^= 0xFF;
        assert!(matches!(
            decode_image(&bad_crc, &ImageBudget::default()).unwrap_err(),
            ImageError::Malformed(_)
        ));
        assert!(matches!(
            decode_image(&left[..left.len() / 2], &ImageBudget::default()).unwrap_err(),
            ImageError::Malformed(_)
        ));
    }

    // -----------------------------------------------------------------------
    // JPEG test helpers and unit tests
    // -----------------------------------------------------------------------

    fn huff_encode_table(bits: &[u8; 16], vals: &[u8]) -> [(u16, u8); 256] {
        let mut tbl = [(0u16, 0u8); 256];
        let mut code = 0u16;
        let mut vi = 0usize;
        for (len_idx, &count) in bits.iter().enumerate() {
            let len = (len_idx + 1) as u8;
            for _ in 0..count {
                tbl[vals[vi] as usize] = (code, len);
                code += 1;
                vi += 1;
            }
            code <<= 1;
        }
        tbl
    }

    struct JpegBitWriter {
        out: Vec<u8>,
        buf: u8,
        bits: u8,
    }

    impl JpegBitWriter {
        fn new() -> Self {
            Self {
                out: Vec::new(),
                buf: 0,
                bits: 0,
            }
        }

        fn write_bits(&mut self, val: u16, len: u8) {
            for i in (0..len).rev() {
                let bit = ((val >> i) & 1) as u8;
                self.buf = (self.buf << 1) | bit;
                self.bits += 1;
                if self.bits == 8 {
                    self.out.push(self.buf);
                    if self.buf == 0xFF {
                        self.out.push(0x00);
                    }
                    self.buf = 0;
                    self.bits = 0;
                }
            }
        }

        fn finish(mut self) -> Vec<u8> {
            if self.bits > 0 {
                let pad = 8 - self.bits;
                self.write_bits((1u16 << pad) - 1, pad);
            }
            self.out
        }
    }

    fn jpeg_category(v: i32) -> (u8, u16) {
        if v == 0 {
            return (0, 0);
        }
        let abs = v.unsigned_abs();
        let cat = (32 - abs.leading_zeros()) as u8;
        let bits = if v > 0 {
            v as u16
        } else {
            ((1i32 << cat) - 1 + v) as u16
        };
        (cat, bits)
    }

    fn write_dht_segment(out: &mut Vec<u8>, class_id: u8, bits: &[u8; 16], vals: &[u8]) {
        out.extend_from_slice(&[0xFF, 0xC4]);
        let len = (2 + 1 + 16 + vals.len()) as u16;
        out.extend_from_slice(&len.to_be_bytes());
        out.push(class_id);
        out.extend_from_slice(bits);
        out.extend_from_slice(vals);
    }

    fn encode_baseline_jpeg_solid(
        width: u16,
        height: u16,
        y_val: u8,
        cb_val: u8,
        cr_val: u8,
        subsampled_420: bool,
        include_dht: bool,
    ) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8];
        // DQT table 0: all 1s so DC coefficient encodes directly as 8*(val-128).
        out.extend_from_slice(&[0xFF, 0xDB]);
        out.extend_from_slice(&(2 + 1 + 64u16).to_be_bytes());
        out.push(0);
        out.extend_from_slice(&[1u8; 64]);

        if include_dht {
            write_dht_segment(&mut out, 0x00, &STD_DC_LUM_BITS, &STD_DC_LUM_VALS);
            write_dht_segment(&mut out, 0x10, &STD_AC_LUM_BITS, &STD_AC_LUM_VALS);
            write_dht_segment(&mut out, 0x01, &STD_DC_CHR_BITS, &STD_DC_CHR_VALS);
            write_dht_segment(&mut out, 0x11, &STD_AC_CHR_BITS, &STD_AC_CHR_VALS);
        }

        // SOF0
        out.extend_from_slice(&[0xFF, 0xC0]);
        out.extend_from_slice(&(8 + 3 * 3u16).to_be_bytes());
        out.push(8);
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&width.to_be_bytes());
        out.push(3);
        let y_hv = if subsampled_420 { 0x22 } else { 0x11 };
        out.extend_from_slice(&[1, y_hv, 0, 2, 0x11, 0, 3, 0x11, 0]);

        // SOS
        out.extend_from_slice(&[0xFF, 0xDA]);
        out.extend_from_slice(&(6 + 3 * 2u16).to_be_bytes());
        out.push(3);
        out.extend_from_slice(&[1, 0x00, 2, 0x11, 3, 0x11]);
        out.extend_from_slice(&[0, 63, 0]);

        let dc_lum = huff_encode_table(&STD_DC_LUM_BITS, &STD_DC_LUM_VALS);
        let ac_lum = huff_encode_table(&STD_AC_LUM_BITS, &STD_AC_LUM_VALS);
        let dc_chr = huff_encode_table(&STD_DC_CHR_BITS, &STD_DC_CHR_VALS);
        let ac_chr = huff_encode_table(&STD_AC_CHR_BITS, &STD_AC_CHR_VALS);

        let h_max = if subsampled_420 { 2usize } else { 1usize };
        let v_max = if subsampled_420 { 2usize } else { 1usize };
        let mcus_x = (width as usize).div_ceil(h_max * 8);
        let mcus_y = (height as usize).div_ceil(v_max * 8);
        let mut bw = JpegBitWriter::new();
        let mut prev_dc = [0i32; 3];
        let targets = [
            (i32::from(y_val) - 128) * 8,
            (i32::from(cb_val) - 128) * 8,
            (i32::from(cr_val) - 128) * 8,
        ];
        for _ in 0..mcus_y {
            for _ in 0..mcus_x {
                for (ci, &dc_target) in targets.iter().enumerate() {
                    let blocks = if ci == 0 && subsampled_420 { 4 } else { 1 };
                    let (dc_tbl, ac_tbl) = if ci == 0 {
                        (&dc_lum, &ac_lum)
                    } else {
                        (&dc_chr, &ac_chr)
                    };
                    for _ in 0..blocks {
                        let diff = dc_target - prev_dc[ci];
                        prev_dc[ci] = dc_target;
                        let (cat, bits) = jpeg_category(diff);
                        let (hc, hl) = dc_tbl[cat as usize];
                        bw.write_bits(hc, hl);
                        if cat > 0 {
                            bw.write_bits(bits, cat);
                        }
                        let (eob_c, eob_l) = ac_tbl[0x00];
                        bw.write_bits(eob_c, eob_l);
                    }
                }
            }
        }
        out.extend_from_slice(&bw.finish());
        out.extend_from_slice(&[0xFF, 0xD9]);
        out
    }

    #[test]
    fn jpeg_444_and_420_decode_cleanly() {
        let jpg_444 = encode_baseline_jpeg_solid(8, 8, 200, 128, 128, false, true);
        let jpg_420 = encode_baseline_jpeg_solid(8, 8, 200, 128, 128, true, true);
        let img1 = decode_image(&jpg_444, &ImageBudget::default()).unwrap();
        let img2 = decode_image(&jpg_420, &ImageBudget::default()).unwrap();
        assert_eq!((img1.width, img1.height), (8, 8));
        assert_eq!(img1.data[0..4], [200, 200, 200, 255]);
        assert_eq!(img1.data, img2.data);
        let cmp = compare_images(&jpg_444, &jpg_420, &opts(None, 0, false)).unwrap();
        assert!(cmp.equivalent);

        // Cross-format PNG vs JPEG comparison on identical solid pixels.
        let png = encode_png_rgba(8, 8, &[[200, 200, 200, 255]; 64], 0);
        let cross = compare_images(&png, &jpg_444, &opts(None, 0, false)).unwrap();
        assert!(cross.equivalent);
        assert_eq!(cross.warnings.len(), 1);
    }

    #[test]
    fn jpeg_grayscale_and_dri_restart_markers_decode_cleanly() {
        // 16x8 1-channel Grayscale JPEG with DRI=1 and RST0 between the two 8x8 MCUs.
        let mut out = vec![0xFF, 0xD8];
        out.extend_from_slice(&[0xFF, 0xDB, 0x00, 67, 0]);
        out.extend_from_slice(&[1u8; 64]);
        // DRI = 1 MCU per restart interval.
        out.extend_from_slice(&[0xFF, 0xDD, 0x00, 0x04, 0x00, 0x01]);
        // SOF0 16x8 1-channel.
        out.extend_from_slice(&[0xFF, 0xC0, 0x00, 11, 8, 0, 8, 0, 16, 1, 1, 0x11, 0]);
        // SOS 1 component.
        out.extend_from_slice(&[0xFF, 0xDA, 0x00, 8, 1, 1, 0x00, 0, 63, 0]);

        let dc_lum = huff_encode_table(&STD_DC_LUM_BITS, &STD_DC_LUM_VALS);
        let ac_lum = huff_encode_table(&STD_AC_LUM_BITS, &STD_AC_LUM_VALS);

        // MCU 0: luma 64 => DC = (64 - 128) * 8 = -512
        let mut bw0 = JpegBitWriter::new();
        let (c0, b0) = jpeg_category((64 - 128) * 8);
        bw0.write_bits(dc_lum[c0 as usize].0, dc_lum[c0 as usize].1);
        bw0.write_bits(b0, c0);
        bw0.write_bits(ac_lum[0].0, ac_lum[0].1);
        out.extend_from_slice(&bw0.finish());
        out.extend_from_slice(&[0xFF, 0xD0]); // RST0

        // MCU 1: luma 192 => DC reset to 0 after RST0, so diff = (192 - 128) * 8 = 512
        let mut bw1 = JpegBitWriter::new();
        let (c1, b1) = jpeg_category((192 - 128) * 8);
        bw1.write_bits(dc_lum[c1 as usize].0, dc_lum[c1 as usize].1);
        bw1.write_bits(b1, c1);
        bw1.write_bits(ac_lum[0].0, ac_lum[0].1);
        out.extend_from_slice(&bw1.finish());
        out.extend_from_slice(&[0xFF, 0xD9]);

        let decoded = decode_image(&out, &ImageBudget::default()).unwrap();
        assert_eq!((decoded.width, decoded.height), (16, 8));
        assert_eq!(decoded.data[0..4], [64, 64, 64, 255]);
        assert_eq!(decoded.data[8 * 4..8 * 4 + 4], [192, 192, 192, 255]);
    }

    #[test]
    fn jpeg_pixel_diff_budget_unsupported_sof2_and_truncation() {
        let jpg_a = encode_baseline_jpeg_solid(8, 8, 100, 128, 128, false, true);
        let jpg_b = encode_baseline_jpeg_solid(8, 8, 150, 128, 128, false, true);
        let diff = compare_images(&jpg_a, &jpg_b, &opts(None, 10, false)).unwrap();
        assert!(!diff.equivalent);
        assert_eq!(diff.major_changes, 64);

        // Oversized SOF0 must trigger BudgetExceeded before allocation. The
        // header is complete through SOS so the decoder can report dimensions.
        let mut big_sof = vec![0xFF, 0xD8];
        big_sof.extend_from_slice(&[0xFF, 0xDB]);
        big_sof.extend_from_slice(&(2 + 1 + 64u16).to_be_bytes());
        big_sof.push(0);
        big_sof.extend_from_slice(&[1u8; 64]);
        write_dht_segment(&mut big_sof, 0x00, &STD_DC_LUM_BITS, &STD_DC_LUM_VALS);
        write_dht_segment(&mut big_sof, 0x10, &STD_AC_LUM_BITS, &STD_AC_LUM_VALS);
        write_dht_segment(&mut big_sof, 0x01, &STD_DC_CHR_BITS, &STD_DC_CHR_VALS);
        write_dht_segment(&mut big_sof, 0x11, &STD_AC_CHR_BITS, &STD_AC_CHR_VALS);
        // SOF0: 8-bit precision, 5000x5000, 1 grayscale component.
        big_sof.extend_from_slice(&[0xFF, 0xC0]);
        big_sof.extend_from_slice(&11u16.to_be_bytes());
        big_sof.push(8);
        big_sof.extend_from_slice(&5000u16.to_be_bytes());
        big_sof.extend_from_slice(&5000u16.to_be_bytes());
        big_sof.push(1);
        big_sof.extend_from_slice(&[1, 0x11, 0]);
        // SOS: 1-component scan header (entropy data not reached before budget).
        big_sof.extend_from_slice(&[0xFF, 0xDA]);
        big_sof.extend_from_slice(&8u16.to_be_bytes());
        big_sof.push(1);
        big_sof.extend_from_slice(&[1, 0x00, 0, 63, 0]);
        big_sof.extend_from_slice(&[0xFF, 0xD9]);
        let tight = ImageBudget {
            max_pixels: 1000,
            max_decoded_bytes: 4000,
        };
        assert_eq!(
            decode_image(&big_sof, &tight).unwrap_err(),
            ImageError::BudgetExceeded
        );

        // Header-only SOF2 without scan data is rejected cleanly.
        let sof2 = [
            0xFF, 0xD8, 0xFF, 0xC2, 0x00, 0x0B, 8, 0, 8, 0, 8, 1, 1, 0x11, 0, 0xFF, 0xD9,
        ];
        assert!(matches!(
            decode_image(&sof2, &ImageBudget::default()).unwrap_err(),
            ImageError::Unsupported(_) | ImageError::Malformed(_)
        ));

        // Truncated JPEG fails as Malformed.
        assert!(matches!(
            decode_image(&jpg_a[..jpg_a.len() / 2], &ImageBudget::default()).unwrap_err(),
            ImageError::Malformed(_)
        ));
    }

    #[test]
    fn jpeg_extreme_quantization_decodes_cleanly() {
        // Grayscale 8x8 baseline JPEG with maximum 8-bit quantization (all 255)
        // exercises extreme dequantization through the public decode path.
        let mut out = vec![0xFF, 0xD8];
        out.extend_from_slice(&[0xFF, 0xDB]);
        out.extend_from_slice(&(2 + 1 + 64u16).to_be_bytes());
        out.push(0);
        out.extend_from_slice(&[255u8; 64]);
        write_dht_segment(&mut out, 0x00, &STD_DC_LUM_BITS, &STD_DC_LUM_VALS);
        write_dht_segment(&mut out, 0x10, &STD_AC_LUM_BITS, &STD_AC_LUM_VALS);
        // SOF0: 8x8 grayscale.
        out.extend_from_slice(&[0xFF, 0xC0, 0x00, 11, 8, 0, 8, 0, 8, 1, 1, 0x11, 0]);
        // SOS: 1 component.
        out.extend_from_slice(&[0xFF, 0xDA, 0x00, 8, 1, 1, 0x00, 0, 63, 0]);

        let dc_lum = huff_encode_table(&STD_DC_LUM_BITS, &STD_DC_LUM_VALS);
        let ac_lum = huff_encode_table(&STD_AC_LUM_BITS, &STD_AC_LUM_VALS);
        let mut bw = JpegBitWriter::new();
        let (cat, bits) = jpeg_category((200 - 128) * 8);
        bw.write_bits(dc_lum[cat as usize].0, dc_lum[cat as usize].1);
        bw.write_bits(bits, cat);
        bw.write_bits(ac_lum[0].0, ac_lum[0].1);
        out.extend_from_slice(&bw.finish());
        out.extend_from_slice(&[0xFF, 0xD9]);

        let img = decode_image(&out, &ImageBudget::default()).unwrap();
        assert_eq!((img.width, img.height), (8, 8));
        assert_eq!(img.data.len(), 8 * 8 * 4);
        assert_eq!(img.data[0..4], [255, 255, 255, 255]);
    }

    #[test]
    fn gif_decodes_via_image_reader() {
        // Minimal 1x1 GIF89a: global color table (red, blue), pixel index 0.
        let gif: Vec<u8> = vec![
            b'G', b'I', b'F', b'8', b'9', b'a', // header
            1, 0, 1, 0,    // logical screen 1x1
            0x80, // global color table, 2 entries
            0, 0, // background index, aspect ratio
            255, 0, 0, // entry 0: red
            0, 0, 255,  // entry 1: blue
            0x2C, // image descriptor
            0, 0, 0, 0, // left, top
            1, 0, 1, 0,    // width, height
            0x00, // no local color table, not interlaced
            0x02, // LZW minimum code size
            0x02, 0x44, 0x01, // sub-block: clear(4), pixel 0, EOI(5)
            0x00, // block terminator
            0x3B, // trailer
        ];
        let img = decode_image(&gif, &ImageBudget::default()).unwrap();
        assert_eq!((img.width, img.height), (1, 1));
        assert_eq!(img.data, vec![255, 0, 0, 255]);
        assert_eq!(img.color_space, "GIF/RGBA8");

        let png = encode_png_rgba(1, 1, &[[255, 0, 0, 255]], 0);
        let report = compare_images(&gif, &png, &opts(None, 0, false)).unwrap();
        assert!(report.equivalent);
        assert_eq!(report.warnings.len(), 1);
    }
}
