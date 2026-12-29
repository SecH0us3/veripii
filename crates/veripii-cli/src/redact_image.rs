//! Destructive visual redaction for raster images (PNG, JPEG, WebP).
//!
//! Original pixels beneath detected PII/PCI bounding boxes are irreversibly
//! overwritten with an opaque solid fill and an optional clipped bitmap label
//! (`REDACTED BY VERIPII` by default). The image is then re-encoded from scratch
//! with all metadata (EXIF, thumbnails, XMP, IPTC, JPEG COM, PNG text/eXIf,
//! WebP EXIF/XMP) stripped. No blur, pixelation, or reversible layers are used.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::path::Path;

use image::codecs::jpeg::JpegEncoder;
use image::codecs::png::PngEncoder;
use image::codecs::webp::WebPEncoder;
use image::{
    ColorType, ImageEncoder, ImageFormat, ImageReader, Limits, Rgb, RgbImage, Rgba, RgbaImage,
    imageops,
};
use veripii_sources::{OcrBoxesOutcome, OcrWordBox, extract_image_metadata_text, ocr_image_boxes};
use zeroize::{Zeroize, Zeroizing};

use crate::fs_atomic::{OverwritePolicy, write_bytes};
use crate::scanner::{Hit, Scanner};

/// Maximum accepted input image size (32 MiB).
pub(crate) const MAX_INPUT_BYTES: usize = 32 * 1024 * 1024;
/// Maximum allowed decoded image width (anti decompression-bomb).
pub(crate) const MAX_IMAGE_WIDTH: u32 = 16_384;
/// Maximum allowed decoded image height (anti decompression-bomb).
pub(crate) const MAX_IMAGE_HEIGHT: u32 = 16_384;
/// Maximum allowed decode allocation in bytes (256 MiB).
pub(crate) const MAX_DECODE_ALLOC: u64 = 256 * 1024 * 1024;

pub(crate) const DEFAULT_LABEL: &str = "REDACTED BY VERIPII";
pub(crate) const DEFAULT_FILL_HEX: &str = "#000000";

/// Options controlling destructive image redaction.
#[derive(Debug, Clone)]
pub(crate) struct ImageRedactOptions {
    pub(crate) label: String,
    pub(crate) fill: Rgba<u8>,
    pub(crate) block_only: bool,
}

impl Default for ImageRedactOptions {
    fn default() -> Self {
        Self {
            label: DEFAULT_LABEL.to_string(),
            fill: Rgba([0, 0, 0, 255]),
            block_only: false,
        }
    }
}

/// Drop guard that wipes decoded RGBA pixel memory when dropped.
struct ZeroizedImage(RgbaImage);

impl std::ops::Deref for ZeroizedImage {
    type Target = RgbaImage;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for ZeroizedImage {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for ZeroizedImage {
    fn drop(&mut self) {
        let raw: &mut [u8] = self.0.as_mut();
        raw.zeroize();
    }
}

/// Drop guard that wipes temporary RGB pixel memory when dropped.
struct ZeroizedRgbImage(RgbImage);

impl std::ops::Deref for ZeroizedRgbImage {
    type Target = RgbImage;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for ZeroizedRgbImage {
    fn drop(&mut self) {
        let raw: &mut [u8] = self.0.as_mut();
        raw.zeroize();
    }
}

/// Summary of a completed destructive image redaction (zero raw PII values).
pub(crate) struct ImageRedactReport {
    pub(crate) output_bytes: Zeroizing<Vec<u8>>,
    pub(crate) redacted_regions: usize,
    pub(crate) metadata_stripped: bool,
    pub(crate) inline_allowed_count: usize,
    #[allow(dead_code)]
    pub(crate) findings_before: usize,
    #[allow(dead_code)]
    pub(crate) output_format: ImageFormat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PixelRect {
    pub(crate) x: u32,
    pub(crate) y: u32,
    pub(crate) w: u32,
    pub(crate) h: u32,
}

/// Returns `true` when `bytes` start with PNG, JPEG, or WebP magic bytes.
pub(crate) fn is_supported_image_bytes(bytes: &[u8]) -> bool {
    matches!(
        image::guess_format(bytes),
        Ok(ImageFormat::Png | ImageFormat::Jpeg | ImageFormat::WebP)
    )
}

/// Metadata parsed from a supported image header without decoding full pixels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ImageHeaderInfo {
    #[allow(dead_code)]
    pub(crate) format: ImageFormat,
    pub(crate) format_label: &'static str,
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) animated: bool,
}

/// Inspects `bytes` for a supported PNG/JPEG/WebP header, dimensions, and animation flags.
pub(crate) fn inspect_image_header(bytes: &[u8]) -> Option<ImageHeaderInfo> {
    let format = image::guess_format(bytes).ok()?;
    let format_label = match format {
        ImageFormat::Png => "PNG",
        ImageFormat::Jpeg => "JPEG",
        ImageFormat::WebP => "WebP",
        _ => return None,
    };
    let animated = is_animated_image(bytes, format);
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_WIDTH);
    limits.max_image_height = Some(MAX_IMAGE_HEIGHT);
    limits.max_alloc = Some(MAX_DECODE_ALLOC);
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
    reader.limits(limits);
    let (width, height) = reader.into_dimensions().ok()?;
    Some(ImageHeaderInfo {
        format,
        format_label,
        width,
        height,
        animated,
    })
}

/// Parses a `#RRGGBB` hex color string into an opaque `Rgba<u8>`.
pub(crate) fn parse_hex_color(input: &str) -> Result<Rgba<u8>, String> {
    let hex = input
        .strip_prefix('#')
        .ok_or_else(|| format!("invalid fill color '{input}' (expected #RRGGBB)"))?;
    if hex.len() != 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid fill color '{input}' (expected #RRGGBB)"));
    }
    let r = u8::from_str_radix(&hex[0..2], 16).map_err(|_| "invalid red channel".to_string())?;
    let g = u8::from_str_radix(&hex[2..4], 16).map_err(|_| "invalid green channel".to_string())?;
    let b = u8::from_str_radix(&hex[4..6], 16).map_err(|_| "invalid blue channel".to_string())?;
    Ok(Rgba([r, g, b, 255]))
}

/// Resolves the desired output format from `dest` extension when recognized,
/// otherwise falling back to `input_format`.
fn resolve_output_format(input_format: ImageFormat, dest: &Path) -> ImageFormat {
    match dest
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .as_deref()
    {
        Some("png") => ImageFormat::Png,
        Some("jpg" | "jpeg") => ImageFormat::Jpeg,
        Some("webp") => ImageFormat::WebP,
        _ => input_format,
    }
}

/// Redacts `input_path` and writes the clean re-encoded image atomically to `dest_path`.
/// If `in_place` is `true`, `input_path` is overwritten atomically (refusing symlinks).
pub(crate) fn redact_image_file(
    scanner: &Scanner,
    input_path: &Path,
    output_path: Option<&Path>,
    in_place: bool,
    opts: &ImageRedactOptions,
) -> Result<(ImageRedactReport, std::path::PathBuf), String> {
    let dest = if in_place {
        input_path.to_path_buf()
    } else if let Some(out) = output_path {
        out.to_path_buf()
    } else {
        return Err("either --out or --in-place is required for image redaction".to_string());
    };

    let meta = std::fs::symlink_metadata(input_path)
        .map_err(|e| format!("cannot access '{}': {e}", input_path.display()))?;
    if in_place && meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to redact symlink '{}' in place",
            input_path.display()
        ));
    }
    if meta.is_dir() {
        return Err(format!("'{}' is a directory", input_path.display()));
    }
    if meta.len() > MAX_INPUT_BYTES as u64 {
        return Err(format!(
            "image '{}' exceeds maximum allowed size of {} MiB",
            input_path.display(),
            MAX_INPUT_BYTES / (1024 * 1024)
        ));
    }

    let input_bytes = Zeroizing::new(
        std::fs::read(input_path)
            .map_err(|e| format!("cannot read '{}': {e}", input_path.display()))?,
    );
    let target_format = if in_place {
        None
    } else {
        image::guess_format(&input_bytes)
            .ok()
            .map(|input_fmt| resolve_output_format(input_fmt, &dest))
    };
    let report =
        redact_image_bytes_with_format(scanner, &input_bytes, input_path, opts, target_format)?;

    write_bytes(&dest, &report.output_bytes, OverwritePolicy::Force)
        .map_err(|e| format!("cannot write '{}': {e}", dest.display()))?;
    Ok((report, dest))
}

/// Performs destructive visual redaction and metadata stripping on encoded PNG, JPEG, or WebP bytes.
///
/// Runs up to 2 fail-closed passes: if the post-redaction OCR rescan still detects PII,
/// a second pass expands padding by +50% on the already-redacted raster. If PII remains
/// or OCR fails/is unavailable, an error is returned.
#[allow(dead_code)]
pub(crate) fn redact_image_bytes(
    scanner: &Scanner,
    input_bytes: &[u8],
    path: &Path,
    opts: &ImageRedactOptions,
) -> Result<ImageRedactReport, String> {
    redact_image_bytes_with_format(scanner, input_bytes, path, opts, None)
}

fn redact_image_bytes_with_format(
    scanner: &Scanner,
    input_bytes: &[u8],
    path: &Path,
    opts: &ImageRedactOptions,
    target_format: Option<ImageFormat>,
) -> Result<ImageRedactReport, String> {
    if input_bytes.len() > MAX_INPUT_BYTES {
        return Err(format!(
            "image exceeds maximum allowed size of {} MiB",
            MAX_INPUT_BYTES / (1024 * 1024)
        ));
    }
    let input_format = image::guess_format(input_bytes).map_err(|_| {
        "unsupported or unrecognized image format (expected PNG, JPEG, or WebP)".to_string()
    })?;
    if !matches!(
        input_format,
        ImageFormat::Png | ImageFormat::Jpeg | ImageFormat::WebP
    ) {
        return Err(format!(
            "unsupported image format {input_format:?} (expected PNG, JPEG, or WebP)"
        ));
    }
    let output_format = target_format.unwrap_or(input_format);

    // Refuse animated images (APNG / animated WebP) so extra frames are never silently dropped.
    if is_animated_image(input_bytes, input_format) {
        return Err(
            "animated images (APNG / animated WebP) are not supported; refusing to silently drop frames (fail-closed)"
                .to_string(),
        );
    }

    // Read EXIF orientation before decoding so pixel coordinates match upright OCR boxes.
    let orientation = read_exif_orientation(input_bytes, input_format).unwrap_or(1);
    let had_metadata = has_metadata_chunks(input_bytes, input_format);

    // Check original image metadata (EXIF/XMP/IPTC/tEXt/COM) for PII findings.
    let (meta_findings, mut inline_allowed_count) =
        scan_image_metadata_findings(scanner, input_bytes, path, opts.block_only)?;

    // Decode with strict pre-decode dimension & RGBA allocation limits, then zero transparent RGB.
    let mut img = ZeroizedImage(decode_upright_rgba(input_bytes, input_format, orientation)?);

    let pseudo_text_path = pseudo_text_name(path);
    let (initial_rects, initial_ocr_hits, ocr_inline_allowed) = ocr_and_match(
        scanner,
        &img,
        &pseudo_text_path,
        opts.block_only,
        false,
        false,
    )?;
    inline_allowed_count = inline_allowed_count.saturating_add(ocr_inline_allowed);
    let findings_before = meta_findings + initial_ocr_hits;

    // Pass 1: overwrite pixels and draw clipped label, then re-encode cleanly without metadata.
    let mut total_regions = initial_rects.len();
    apply_redaction_rects(&mut img, &initial_rects, opts.fill, &opts.label)?;
    let mut output_bytes = encode_image(&img, output_format)?;

    // Fail-closed verification (up to 2 passes).
    for pass in 0..2u8 {
        let (meta_after, _) =
            scan_image_metadata_findings(scanner, &output_bytes, path, opts.block_only)?;
        let verify_img = ZeroizedImage(decode_upright_rgba(&output_bytes, output_format, 1)?);
        let (remaining_rects, remaining_ocr_hits, _) = ocr_and_match(
            scanner,
            &verify_img,
            &pseudo_text_path,
            opts.block_only,
            true,
            true,
        )?;

        if meta_after == 0 && remaining_ocr_hits == 0 {
            return Ok(ImageRedactReport {
                output_bytes,
                redacted_regions: total_regions,
                metadata_stripped: had_metadata || meta_findings > 0,
                inline_allowed_count,
                findings_before,
                output_format,
            });
        }

        if pass == 0 && remaining_ocr_hits > 0 && !remaining_rects.is_empty() {
            // Pass 2: redact remaining boxes with +50% padding on the already-redacted raster.
            total_regions += remaining_rects.len();
            apply_redaction_rects(&mut img, &remaining_rects, opts.fill, &opts.label)?;
            output_bytes = encode_image(&img, output_format)?;
            continue;
        }

        return Err(format!(
            "fail-closed verification failed: {} OCR finding(s) and {} metadata finding(s) remain after redaction",
            remaining_ocr_hits, meta_after
        ));
    }

    Err("fail-closed verification did not complete".to_string())
}

fn has_transparency(img: &RgbaImage) -> bool {
    img.pixels().any(|px| px[3] < 255)
}

fn encode_opaque_png(img: &RgbaImage, bg: [u8; 3]) -> Result<Zeroizing<Vec<u8>>, String> {
    let rgb = ZeroizedRgbImage(rgba_to_rgb_on_bg(img, bg));
    let mut out = Zeroizing::new(Vec::new());
    let encoder = PngEncoder::new(&mut *out);
    encoder
        .write_image(
            rgb.as_raw(),
            rgb.width(),
            rgb.height(),
            ColorType::Rgb8.into(),
        )
        .map_err(|e| format!("failed to encode opaque OCR PNG: {e}"))?;
    Ok(out)
}

/// Runs OCR on opaque PNG representation(s) of `img`.
///
/// When `img` contains any pixel with `alpha < 255`, two opaque composites are scanned
/// (white background for dark text, black background for light text) and their matched
/// rectangles are unioned and deduplicated. Fully opaque images run a single OCR pass.
fn ocr_and_match(
    scanner: &Scanner,
    img: &RgbaImage,
    pseudo_text_path: &Path,
    block_only: bool,
    extra_padding: bool,
    verify_stage: bool,
) -> Result<(Vec<PixelRect>, usize, usize), String> {
    let backgrounds: &[[u8; 3]] = if has_transparency(img) {
        &[[255, 255, 255], [0, 0, 0]]
    } else {
        &[[255, 255, 255]]
    };

    let mut all_rects = Vec::new();
    let mut total_hits = 0usize;
    let mut max_inline_allowed = 0usize;

    for &bg in backgrounds {
        let ocr_png = encode_opaque_png(img, bg)?;
        let boxes = match ocr_image_boxes(&ocr_png) {
            OcrBoxesOutcome::Boxes(b) => b,
            OcrBoxesOutcome::Empty => Vec::new(),
            OcrBoxesOutcome::Unavailable => {
                let msg = if verify_stage {
                    "post-redaction OCR verification is unavailable (fail-closed)"
                } else {
                    "offline OCR is unavailable; refusing to claim image is redacted (fail-closed)"
                };
                return Err(msg.to_string());
            }
            OcrBoxesOutcome::Failed(reason) => {
                let msg = if verify_stage {
                    format!("post-redaction OCR verification failed ({reason}) (fail-closed)")
                } else {
                    format!(
                        "offline OCR failed ({reason}); refusing to claim image is redacted (fail-closed)"
                    )
                };
                return Err(msg);
            }
        };

        let (rects, hits, inline_allowed) = match_boxes_for_pii(
            scanner,
            &boxes,
            pseudo_text_path,
            block_only,
            img.width(),
            img.height(),
            extra_padding,
        )?;
        all_rects.extend(rects);
        total_hits = total_hits.saturating_add(hits);
        max_inline_allowed = max_inline_allowed.max(inline_allowed);
    }

    Ok((dedup_rects(all_rects), total_hits, max_inline_allowed))
}

/// Removes exact duplicate rectangles and rectangles fully contained within another rectangle.
fn dedup_rects(rects: Vec<PixelRect>) -> Vec<PixelRect> {
    let mut sorted = rects;
    // Sort largest area first so enclosing boxes are kept before any smaller contained box.
    sorted.sort_by(|a, b| {
        let area_a = (a.w as u64).saturating_mul(a.h as u64);
        let area_b = (b.w as u64).saturating_mul(b.h as u64);
        area_b
            .cmp(&area_a)
            .then_with(|| a.y.cmp(&b.y))
            .then_with(|| a.x.cmp(&b.x))
    });
    let mut kept: Vec<PixelRect> = Vec::with_capacity(sorted.len());
    for r in sorted {
        let r_right = r.x.saturating_add(r.w);
        let r_bot = r.y.saturating_add(r.h);
        let contained = kept.iter().any(|k| {
            k.x <= r.x
                && k.y <= r.y
                && k.x.saturating_add(k.w) >= r_right
                && k.y.saturating_add(k.h) >= r_bot
        });
        if !contained {
            kept.push(r);
        }
    }
    kept
}

fn pseudo_text_name(path: &Path) -> std::path::PathBuf {
    let base = path.file_name().and_then(|n| n.to_str()).unwrap_or("image");
    std::path::PathBuf::from(format!("{base}.ocr.txt"))
}

/// Returns `true` for animated PNG (APNG `acTL` chunk) or animated WebP (`ANIM`/`ANMF` chunks).
pub(crate) fn is_animated_image(bytes: &[u8], format: ImageFormat) -> bool {
    match format {
        ImageFormat::Png => {
            if bytes.len() < 8 {
                return false;
            }
            let mut off = 8usize;
            while off + 8 <= bytes.len() {
                let len = u32::from_be_bytes([
                    bytes[off],
                    bytes[off + 1],
                    bytes[off + 2],
                    bytes[off + 3],
                ]) as usize;
                let typ = &bytes[off + 4..off + 8];
                if typ == b"acTL" {
                    return true;
                }
                if typ == b"IEND" {
                    break;
                }
                off = match off.checked_add(12).and_then(|v| v.checked_add(len)) {
                    Some(v) => v,
                    None => break,
                };
            }
            false
        }
        ImageFormat::WebP => {
            if bytes.len() < 12 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
                return false;
            }
            let mut off = 12usize;
            while off + 8 <= bytes.len() {
                let tag = &bytes[off..off + 4];
                let len = u32::from_le_bytes([
                    bytes[off + 4],
                    bytes[off + 5],
                    bytes[off + 6],
                    bytes[off + 7],
                ]) as usize;
                if matches!(tag, b"ANIM" | b"ANMF") {
                    return true;
                }
                let padded = len.saturating_add(len & 1);
                off = match off.checked_add(8).and_then(|v| v.checked_add(padded)) {
                    Some(v) => v,
                    None => break,
                };
            }
            false
        }
        _ => false,
    }
}

/// Checks header dimensions against width/height limits and computes the exact RGBA
/// decoded buffer size (doubled when EXIF orientation != 1 requires a rotated copy)
/// before decoding pixel data.
fn check_predecode_limits(
    bytes: &[u8],
    format: ImageFormat,
    orientation: u16,
) -> Result<(), String> {
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_WIDTH);
    limits.max_image_height = Some(MAX_IMAGE_HEIGHT);
    limits.max_alloc = Some(MAX_DECODE_ALLOC);

    let mut dim_reader = ImageReader::with_format(Cursor::new(bytes), format);
    dim_reader.limits(limits);
    let (w, h) = dim_reader
        .into_dimensions()
        .map_err(|e| format!("failed to read image dimensions: {e}"))?;
    if w == 0 || h == 0 || w > MAX_IMAGE_WIDTH || h > MAX_IMAGE_HEIGHT {
        return Err(format!(
            "image dimensions {w}x{h} exceed maximum allowed {MAX_IMAGE_WIDTH}x{MAX_IMAGE_HEIGHT}"
        ));
    }
    let rgba_bytes = (w as u64)
        .checked_mul(h as u64)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| "image dimensions overflow memory limit".to_string())?;
    let required = if orientation != 1 {
        rgba_bytes
            .checked_mul(2)
            .ok_or_else(|| "image rotation buffer overflows memory limit".to_string())?
    } else {
        rgba_bytes
    };
    if required > MAX_DECODE_ALLOC {
        return Err(format!(
            "decoded RGBA image ({w}x{h}, {required} bytes) exceeds memory limit of {MAX_DECODE_ALLOC} bytes"
        ));
    }
    Ok(())
}

/// Overwrites RGB channels of all fully transparent pixels (`alpha == 0`) with zero
/// so hidden data beneath transparency cannot survive in PNG or WebP output.
pub(crate) fn zero_transparent_rgb(img: &mut RgbaImage) {
    for px in img.pixels_mut() {
        if px[3] == 0 {
            *px = Rgba([0, 0, 0, 0]);
        }
    }
}

fn decode_upright_rgba(
    bytes: &[u8],
    format: ImageFormat,
    orientation: u16,
) -> Result<RgbaImage, String> {
    check_predecode_limits(bytes, format, orientation)?;

    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_WIDTH);
    limits.max_image_height = Some(MAX_IMAGE_HEIGHT);
    limits.max_alloc = Some(MAX_DECODE_ALLOC);

    let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
    reader.limits(limits);
    let decoded = reader
        .decode()
        .map_err(|e| format!("failed to decode image: {e}"))?;
    let mut raw_rgba = decoded.into_rgba8();
    zero_transparent_rgb(&mut raw_rgba);
    let mut upright = apply_exif_orientation(raw_rgba, orientation);
    zero_transparent_rgb(&mut upright);
    Ok(upright)
}

/// Applies EXIF Orientation tags 1..=8 to bring pixels into upright orientation.
pub(crate) fn apply_exif_orientation(img: RgbaImage, orientation: u16) -> RgbaImage {
    match orientation {
        2 => imageops::flip_horizontal(&img),
        3 => imageops::rotate180(&img),
        4 => imageops::flip_vertical(&img),
        5 => imageops::flip_horizontal(&imageops::rotate90(&img)),
        6 => imageops::rotate90(&img),
        7 => imageops::flip_horizontal(&imageops::rotate270(&img)),
        8 => imageops::rotate270(&img),
        _ => img,
    }
}

/// Re-encodes `img` from scratch without any metadata chunks.
pub(crate) fn encode_image(
    img: &RgbaImage,
    format: ImageFormat,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut out = Zeroizing::new(Vec::new());
    match format {
        ImageFormat::Png => {
            let encoder = PngEncoder::new(&mut *out);
            encoder
                .write_image(
                    img.as_raw(),
                    img.width(),
                    img.height(),
                    ColorType::Rgba8.into(),
                )
                .map_err(|e| format!("failed to encode PNG: {e}"))?;
        }
        ImageFormat::Jpeg => {
            let rgb = ZeroizedRgbImage(rgba_to_rgb_on_white(img));
            let encoder = JpegEncoder::new_with_quality(&mut *out, 90);
            encoder
                .write_image(
                    rgb.as_raw(),
                    rgb.width(),
                    rgb.height(),
                    ColorType::Rgb8.into(),
                )
                .map_err(|e| format!("failed to encode JPEG: {e}"))?;
        }
        ImageFormat::WebP => {
            let encoder = WebPEncoder::new_lossless(&mut *out);
            encoder
                .write_image(
                    img.as_raw(),
                    img.width(),
                    img.height(),
                    ColorType::Rgba8.into(),
                )
                .map_err(|e| format!("failed to encode WebP: {e}"))?;
        }
        other => return Err(format!("unsupported output format {other:?}")),
    }
    Ok(out)
}

fn rgba_to_rgb_on_white(img: &RgbaImage) -> RgbImage {
    rgba_to_rgb_on_bg(img, [255, 255, 255])
}

fn rgba_to_rgb_on_bg(img: &RgbaImage, bg: [u8; 3]) -> RgbImage {
    let (w, h) = img.dimensions();
    let mut rgb = RgbImage::new(w, h);
    for (x, y, px) in img.enumerate_pixels() {
        let a = px[3] as u16;
        let inv = 255 - a;
        let r = ((px[0] as u16 * a + bg[0] as u16 * inv) / 255) as u8;
        let g = ((px[1] as u16 * a + bg[1] as u16 * inv) / 255) as u8;
        let b = ((px[2] as u16 * a + bg[2] as u16 * inv) / 255) as u8;
        rgb.put_pixel(x, y, Rgb([r, g, b]));
    }
    rgb
}

fn scan_image_metadata_findings(
    scanner: &Scanner,
    bytes: &[u8],
    path: &Path,
    block_only: bool,
) -> Result<(usize, usize), String> {
    let Some(meta_text) = extract_image_metadata_text(bytes) else {
        return Ok((0, 0));
    };
    let base = path.file_name().and_then(|n| n.to_str()).unwrap_or("image");
    let meta_path = std::path::PathBuf::from(format!("{base}.metadata.txt"));
    let scan = scanner.scan(meta_text.as_bytes(), &meta_path)?;
    let count = scan
        .hits
        .iter()
        .filter(|h| !block_only || h.blocks())
        .count();
    Ok((count, scan.inline_allowed_count))
}

/// Groups OCR word boxes by original `line_id` (preserving exact OCR word order for
/// rotated/upside-down/vertical text) AND adds extra visual-line groups built by vertical
/// overlap (sorted by `x`) so multi-observation lines and far-apart columns are also scanned.
fn build_line_groups<'a>(boxes: &'a [OcrWordBox]) -> (Vec<Vec<&'a OcrWordBox>>, usize) {
    let mut grouped: BTreeMap<u32, Vec<&'a OcrWordBox>> = BTreeMap::new();
    for b in boxes {
        grouped.entry(b.line_id).or_default().push(b);
    }

    let mut lines: Vec<Vec<&'a OcrWordBox>> = Vec::with_capacity(grouped.len());
    let mut seen_sets: Vec<Vec<(u32, u32, u32, u32)>> = Vec::with_capacity(grouped.len());
    for words in grouped.into_values() {
        // Preserve exact OCR word order and order-sensitive signature.
        seen_sets.push(
            words
                .iter()
                .map(|w| (w.x, w.y, w.width, w.height))
                .collect(),
        );
        lines.push(words);
    }
    let orig_line_count = lines.len();

    // Build additional visual lines by vertical overlap sorted left-to-right.
    let mut by_y: Vec<&'a OcrWordBox> = boxes.iter().collect();
    by_y.sort_by_key(|w| w.y.saturating_add(w.height / 2));

    let mut visual_groups: Vec<(u32, u32, Vec<&'a OcrWordBox>)> = Vec::new();
    for w in by_y {
        let w_top = w.y;
        let w_bot = w.y.saturating_add(w.height);
        let mut placed = false;
        for (g_top, g_bot, g_words) in &mut visual_groups {
            let overlap = w_bot.min(*g_bot).saturating_sub(w_top.max(*g_top));
            let min_h = w.height.min(g_bot.saturating_sub(*g_top)).max(1);
            if overlap.saturating_mul(2) >= min_h {
                *g_top = (*g_top).min(w_top);
                *g_bot = (*g_bot).max(w_bot);
                g_words.push(w);
                placed = true;
                break;
            }
        }
        if !placed {
            visual_groups.push((w_top, w_bot, vec![w]));
        }
    }

    for (_, _, mut words) in visual_groups {
        words.sort_by_key(|w| w.x);
        let sig: Vec<(u32, u32, u32, u32)> = words
            .iter()
            .map(|w| (w.x, w.y, w.width, w.height))
            .collect();
        if !seen_sets.contains(&sig) {
            seen_sets.push(sig);
            lines.push(words);
        }
    }

    (lines, orig_line_count)
}

type LineMap<'a> = Vec<(usize, usize, &'a OcrWordBox)>;

fn assemble_line_maps<'a>(
    line_groups: &[Vec<&'a OcrWordBox>],
) -> (Zeroizing<String>, Vec<LineMap<'a>>) {
    let mut assembled = Zeroizing::new(String::new());
    let mut line_maps: Vec<LineMap<'a>> = Vec::with_capacity(line_groups.len());

    for (line_idx, words) in line_groups.iter().enumerate() {
        if line_idx > 0 {
            assembled.push('\n');
        }
        let mut line_offset = 0usize;
        let mut map = Vec::with_capacity(words.len());
        for (w_idx, w) in words.iter().enumerate() {
            if w_idx > 0 {
                assembled.push(' ');
                line_offset += 1;
            }
            let start = line_offset;
            let len = w.text.len();
            assembled.push_str(w.text.as_str());
            line_offset += len;
            map.push((start, start + len, *w));
        }
        line_maps.push(map);
    }

    (assembled, line_maps)
}

fn collect_rects_from_hits<'a>(
    hits: &[&Hit],
    line_maps: &[Vec<(usize, usize, &'a OcrWordBox)>],
    img_w: u32,
    img_h: u32,
    extra_padding: bool,
) -> Vec<PixelRect> {
    let mut matched_by_line: BTreeMap<usize, Vec<&'a OcrWordBox>> = BTreeMap::new();
    for hit in hits {
        if let Some(line_1) = hit.line {
            if let Some(line_idx) = (line_1 as usize).checked_sub(1)
                && let Some(words) = line_maps.get(line_idx)
            {
                if let Some(col_1) = hit.column
                    && hit.length > 0
                    && let Some(span_start) = (col_1 as usize).checked_sub(1)
                {
                    let span_end = span_start.saturating_add(hit.length);
                    let mut any = false;
                    for &(w_start, w_end, b) in words {
                        if w_start < span_end && w_end > span_start {
                            matched_by_line.entry(line_idx).or_default().push(b);
                            any = true;
                        }
                    }
                    if !any {
                        for &(_, _, b) in words {
                            matched_by_line.entry(line_idx).or_default().push(b);
                        }
                    }
                } else {
                    for &(_, _, b) in words {
                        matched_by_line.entry(line_idx).or_default().push(b);
                    }
                }
            }
        } else {
            for (line_idx, words) in line_maps.iter().enumerate() {
                for &(_, _, b) in words {
                    matched_by_line.entry(line_idx).or_default().push(b);
                }
            }
        }
    }

    let mut rects = Vec::new();
    for words in matched_by_line.into_values() {
        let mut merged = merge_line_boxes(words);
        for r in &mut merged {
            *r = pad_rect(*r, img_w, img_h, extra_padding);
        }
        rects.extend(merged);
    }
    rects
}

/// Groups OCR word boxes by `line_id` (original order) and vertical overlap (sorted by `x`),
/// scans assembled text, and maps hits back to deduplicated, merged & padded pixel rectangles.
fn match_boxes_for_pii(
    scanner: &Scanner,
    boxes: &[OcrWordBox],
    pseudo_path: &Path,
    block_only: bool,
    img_w: u32,
    img_h: u32,
    extra_padding: bool,
) -> Result<(Vec<PixelRect>, usize, usize), String> {
    if boxes.is_empty() {
        return Ok((Vec::new(), 0, 0));
    }

    let (line_groups, orig_count) = build_line_groups(boxes);
    let (orig_groups, extra_groups) = line_groups.split_at(orig_count);

    // Scan original OCR lines first so inline_allowed_count is never doubled by visual lines.
    let (orig_text, orig_maps) = assemble_line_maps(orig_groups);
    let orig_scan = scanner.scan(orig_text.as_bytes(), pseudo_path)?;
    let orig_hits: Vec<&Hit> = orig_scan
        .hits
        .iter()
        .filter(|h| !block_only || h.blocks())
        .collect();
    let mut rects = collect_rects_from_hits(&orig_hits, &orig_maps, img_w, img_h, extra_padding);
    let mut total_hits = orig_hits.len();
    let mut inline_allowed = orig_scan.inline_allowed_count;

    if !extra_groups.is_empty() {
        let (extra_text, extra_maps) = assemble_line_maps(extra_groups);
        let extra_scan = scanner.scan(extra_text.as_bytes(), pseudo_path)?;
        let extra_hits: Vec<&Hit> = extra_scan
            .hits
            .iter()
            .filter(|h| !block_only || h.blocks())
            .collect();
        rects.extend(collect_rects_from_hits(
            &extra_hits,
            &extra_maps,
            img_w,
            img_h,
            extra_padding,
        ));
        total_hits = total_hits.saturating_add(extra_hits.len());
        inline_allowed = inline_allowed.max(extra_scan.inline_allowed_count);
    }

    Ok((dedup_rects(rects), total_hits, inline_allowed))
}

fn merge_line_boxes(mut words: Vec<&OcrWordBox>) -> Vec<PixelRect> {
    if words.is_empty() {
        return Vec::new();
    }
    words.sort_by_key(|w| w.x);

    let mut merged: Vec<PixelRect> = Vec::new();
    for w in words {
        let cur = PixelRect {
            x: w.x,
            y: w.y,
            w: w.width,
            h: w.height,
        };
        if let Some(last) = merged.last_mut() {
            let last_right = last.x.saturating_add(last.w);
            let cur_right = cur.x.saturating_add(cur.w);
            let gap = cur.x.saturating_sub(last_right);
            let max_h = last.h.max(cur.h);
            if gap <= max_h {
                let new_x = last.x.min(cur.x);
                let new_y = last.y.min(cur.y);
                let new_right = last_right.max(cur_right);
                let new_bottom = last
                    .y
                    .saturating_add(last.h)
                    .max(cur.y.saturating_add(cur.h));
                *last = PixelRect {
                    x: new_x,
                    y: new_y,
                    w: new_right.saturating_sub(new_x),
                    h: new_bottom.saturating_sub(new_y),
                };
                continue;
            }
        }
        merged.push(cur);
    }
    merged
}

fn pad_rect(r: PixelRect, img_w: u32, img_h: u32, extra: bool) -> PixelRect {
    let mut pad_x = (r.h / 4).max(4);
    let mut pad_y = (r.h / 5).max(3);
    if extra {
        pad_x = pad_x.saturating_mul(3) / 2;
        pad_y = pad_y.saturating_mul(3) / 2;
    }
    let x0 = r.x.saturating_sub(pad_x).min(img_w);
    let y0 = r.y.saturating_sub(pad_y).min(img_h);
    let x1 = r.x.saturating_add(r.w).saturating_add(pad_x).min(img_w);
    let y1 = r.y.saturating_add(r.h).saturating_add(pad_y).min(img_h);
    PixelRect {
        x: x0,
        y: y0,
        w: x1.saturating_sub(x0),
        h: y1.saturating_sub(y0),
    }
}

/// Irreversibly overwrites pixels inside each rectangle with `fill` and draws
/// `label` strictly clipped to the rectangle boundaries.
/// Fails closed if any rectangle is empty after clipping to image bounds.
pub(crate) fn apply_redaction_rects(
    img: &mut RgbaImage,
    rects: &[PixelRect],
    fill: Rgba<u8>,
    label: &str,
) -> Result<(), String> {
    let opaque_fill = Rgba([fill[0], fill[1], fill[2], 255]);
    let fg = contrasting_text_color(opaque_fill);
    let img_w = img.width();
    let img_h = img.height();

    for rect in rects {
        let x0 = rect.x.min(img_w);
        let y0 = rect.y.min(img_h);
        let x1 = rect.x.saturating_add(rect.w).min(img_w);
        let y1 = rect.y.saturating_add(rect.h).min(img_h);
        if x1 <= x0 || y1 <= y0 {
            return Err(
                "redaction rectangle is empty after clipping to image bounds (fail-closed)"
                    .to_string(),
            );
        }
        for py in y0..y1 {
            for px in x0..x1 {
                img.put_pixel(px, py, opaque_fill);
            }
        }
        if !label.is_empty() {
            let clipped = PixelRect {
                x: x0,
                y: y0,
                w: x1 - x0,
                h: y1 - y0,
            };
            draw_clipped_label(img, clipped, label, fg);
        }
    }
    Ok(())
}

fn contrasting_text_color(bg: Rgba<u8>) -> Rgba<u8> {
    let lum = 299u32 * bg[0] as u32 + 587u32 * bg[1] as u32 + 114u32 * bg[2] as u32;
    if lum >= 128_000 {
        Rgba([0, 0, 0, 255])
    } else {
        Rgba([255, 255, 255, 255])
    }
}

fn draw_clipped_label(img: &mut RgbaImage, rect: PixelRect, label: &str, fg: Rgba<u8>) {
    let scale = rect
        .h
        .saturating_sub(4)
        .div_ceil(1)
        .saturating_div(9)
        .clamp(1, 4) as i64;
    let char_w = 5 * scale;
    let char_step = 6 * scale;
    let glyph_h = 7 * scale;

    let chars: Vec<char> = label.chars().collect();
    if chars.is_empty() {
        return;
    }
    let text_w = (chars.len() as i64 * char_step) - scale;
    let start_x = if text_w <= rect.w as i64 {
        rect.x as i64 + (rect.w as i64 - text_w) / 2
    } else {
        rect.x as i64 + 2
    };
    let start_y = rect.y as i64 + (rect.h as i64 - glyph_h) / 2;

    let min_x = rect.x as i64;
    let max_x = rect.x as i64 + rect.w as i64;
    let min_y = rect.y as i64;
    let max_y = rect.y as i64 + rect.h as i64;

    for (idx, ch) in chars.iter().enumerate() {
        let gx = start_x + idx as i64 * char_step;
        if gx >= max_x {
            break;
        }
        if gx + char_w <= min_x {
            continue;
        }
        let glyph = glyph_5x7(*ch);
        for (row, &bits) in glyph.iter().enumerate() {
            for col in 0..5i64 {
                if (bits & (1u8 << (4 - col))) == 0 {
                    continue;
                }
                for dy in 0..scale {
                    let py = start_y + row as i64 * scale + dy;
                    if py < min_y || py >= max_y {
                        continue;
                    }
                    for dx in 0..scale {
                        let px = gx + col * scale + dx;
                        if px >= min_x && px < max_x {
                            img.put_pixel(px as u32, py as u32, fg);
                        }
                    }
                }
            }
        }
    }
}

/// Pure-Rust 5×7 bitmap font (uppercase ASCII, digits, and basic punctuation).
fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch.to_ascii_uppercase() {
        'A' => [
            0b01110, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001,
        ],
        'B' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10001, 0b10001, 0b11110,
        ],
        'C' => [
            0b01110, 0b10001, 0b10000, 0b10000, 0b10000, 0b10001, 0b01110,
        ],
        'D' => [
            0b11100, 0b10010, 0b10001, 0b10001, 0b10001, 0b10010, 0b11100,
        ],
        'E' => [
            0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111,
        ],
        'F' => [
            0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b10000,
        ],
        'G' => [
            0b01110, 0b10001, 0b10000, 0b10111, 0b10001, 0b10001, 0b01110,
        ],
        'H' => [
            0b10001, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001,
        ],
        'I' => [
            0b01110, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        'J' => [
            0b00111, 0b00010, 0b00010, 0b00010, 0b10010, 0b10010, 0b01100,
        ],
        'K' => [
            0b10001, 0b10010, 0b10100, 0b11000, 0b10100, 0b10010, 0b10001,
        ],
        'L' => [
            0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b11111,
        ],
        'M' => [
            0b10001, 0b11011, 0b10101, 0b10101, 0b10001, 0b10001, 0b10001,
        ],
        'N' => [
            0b10001, 0b11001, 0b10101, 0b10011, 0b10001, 0b10001, 0b10001,
        ],
        'O' => [
            0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        'P' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10000, 0b10000, 0b10000,
        ],
        'Q' => [
            0b01110, 0b10001, 0b10001, 0b10001, 0b10101, 0b10010, 0b01101,
        ],
        'R' => [
            0b11110, 0b10001, 0b10001, 0b11110, 0b10100, 0b10010, 0b10001,
        ],
        'S' => [
            0b01111, 0b10000, 0b10000, 0b01110, 0b00001, 0b00001, 0b11110,
        ],
        'T' => [
            0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100,
        ],
        'U' => [
            0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        'V' => [
            0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100,
        ],
        'W' => [
            0b10001, 0b10001, 0b10001, 0b10101, 0b10101, 0b11011, 0b10001,
        ],
        'X' => [
            0b10001, 0b10001, 0b01010, 0b00100, 0b01010, 0b10001, 0b10001,
        ],
        'Y' => [
            0b10001, 0b10001, 0b01010, 0b00100, 0b00100, 0b00100, 0b00100,
        ],
        'Z' => [
            0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b10000, 0b11111,
        ],
        '0' => [
            0b01110, 0b10001, 0b10011, 0b10101, 0b11001, 0b10001, 0b01110,
        ],
        '1' => [
            0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        '2' => [
            0b01110, 0b10001, 0b00001, 0b00110, 0b01000, 0b10000, 0b11111,
        ],
        '3' => [
            0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110,
        ],
        '4' => [
            0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010,
        ],
        '5' => [
            0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110,
        ],
        '6' => [
            0b01110, 0b10000, 0b10000, 0b11110, 0b10001, 0b10001, 0b01110,
        ],
        '7' => [
            0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000,
        ],
        '8' => [
            0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110,
        ],
        '9' => [
            0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00001, 0b01110,
        ],
        '-' => [
            0b00000, 0b00000, 0b00000, 0b11111, 0b00000, 0b00000, 0b00000,
        ],
        '_' => [
            0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b11111,
        ],
        ':' => [
            0b00000, 0b00100, 0b00100, 0b00000, 0b00100, 0b00100, 0b00000,
        ],
        '.' => [
            0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b00100, 0b00100,
        ],
        '/' => [
            0b00001, 0b00010, 0b00010, 0b00100, 0b01000, 0b01000, 0b10000,
        ],
        '!' => [
            0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00000, 0b00100,
        ],
        _ => [0b00000; 7],
    }
}

fn has_metadata_chunks(bytes: &[u8], format: ImageFormat) -> bool {
    match format {
        ImageFormat::Png => {
            if bytes.len() < 8 {
                return false;
            }
            let mut off = 8usize;
            while off + 8 <= bytes.len() {
                let len = u32::from_be_bytes([
                    bytes[off],
                    bytes[off + 1],
                    bytes[off + 2],
                    bytes[off + 3],
                ]) as usize;
                let typ = &bytes[off + 4..off + 8];
                if matches!(typ, b"tEXt" | b"zTXt" | b"iTXt" | b"eXIf") {
                    return true;
                }
                if typ == b"IEND" {
                    break;
                }
                off = match off.checked_add(12).and_then(|v| v.checked_add(len)) {
                    Some(v) => v,
                    None => break,
                };
            }
            false
        }
        ImageFormat::Jpeg => {
            if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
                return false;
            }
            let mut off = 2usize;
            while off + 4 <= bytes.len() {
                if bytes[off] != 0xFF {
                    break;
                }
                let marker = bytes[off + 1];
                if marker == 0xDA || marker == 0xD9 {
                    break;
                }
                if marker == 0xFF {
                    off += 1;
                    continue;
                }
                let seg_len = u16::from_be_bytes([bytes[off + 2], bytes[off + 3]]) as usize;
                if seg_len < 2 {
                    break;
                }
                if matches!(marker, 0xE1 | 0xE2 | 0xED | 0xFE) {
                    return true;
                }
                off = match off.checked_add(2).and_then(|v| v.checked_add(seg_len)) {
                    Some(v) => v,
                    None => break,
                };
            }
            false
        }
        ImageFormat::WebP => {
            if bytes.len() < 12 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
                return false;
            }
            let mut off = 12usize;
            while off + 8 <= bytes.len() {
                let tag = &bytes[off..off + 4];
                let len = u32::from_le_bytes([
                    bytes[off + 4],
                    bytes[off + 5],
                    bytes[off + 6],
                    bytes[off + 7],
                ]) as usize;
                if matches!(tag, b"EXIF" | b"XMP ") {
                    return true;
                }
                let padded = len.saturating_add(len & 1);
                off = match off.checked_add(8).and_then(|v| v.checked_add(padded)) {
                    Some(v) => v,
                    None => break,
                };
            }
            false
        }
        _ => false,
    }
}

/// Reads the EXIF Orientation tag (0x0112) from JPEG APP1, PNG eXIf, or WebP EXIF chunks.
pub(crate) fn read_exif_orientation(bytes: &[u8], format: ImageFormat) -> Option<u16> {
    let tiff = match format {
        ImageFormat::Jpeg => find_jpeg_exif(bytes)?,
        ImageFormat::Png => find_png_exif(bytes)?,
        ImageFormat::WebP => find_webp_exif(bytes)?,
        _ => return None,
    };
    parse_tiff_orientation(tiff)
}

fn find_jpeg_exif(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return None;
    }
    let mut off = 2usize;
    while off + 4 <= bytes.len() {
        if bytes[off] != 0xFF {
            return None;
        }
        let marker = bytes[off + 1];
        if marker == 0xDA || marker == 0xD9 {
            return None;
        }
        if marker == 0xFF {
            off += 1;
            continue;
        }
        let seg_len = u16::from_be_bytes([bytes[off + 2], bytes[off + 3]]) as usize;
        if seg_len < 2 {
            return None;
        }
        let payload_start = off + 4;
        let payload_end = off.checked_add(2)?.checked_add(seg_len)?;
        let payload = bytes.get(payload_start..payload_end)?;
        if marker == 0xE1
            && let Some(rest) = payload.strip_prefix(b"Exif\0\0")
        {
            return Some(rest);
        }
        off = payload_end;
    }
    None
}

fn find_png_exif(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.len() < 8 {
        return None;
    }
    let mut off = 8usize;
    while off + 8 <= bytes.len() {
        let len = u32::from_be_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
            as usize;
        let typ = bytes.get(off + 4..off + 8)?;
        let data_start = off + 8;
        let data_end = data_start.checked_add(len)?;
        if typ == b"eXIf" {
            let data = bytes.get(data_start..data_end)?;
            return Some(data.strip_prefix(b"Exif\0\0").unwrap_or(data));
        }
        if typ == b"IEND" {
            return None;
        }
        off = data_end.checked_add(4)?;
    }
    None
}

fn find_webp_exif(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.len() < 12 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
        return None;
    }
    let mut off = 12usize;
    while off + 8 <= bytes.len() {
        let tag = bytes.get(off..off + 4)?;
        let len = u32::from_le_bytes([
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ]) as usize;
        let data_start = off + 8;
        let data_end = data_start.checked_add(len)?;
        if tag == b"EXIF" {
            let data = bytes.get(data_start..data_end)?;
            return Some(data.strip_prefix(b"Exif\0\0").unwrap_or(data));
        }
        off = data_end.checked_add(len & 1)?;
    }
    None
}

fn parse_tiff_orientation(tiff: &[u8]) -> Option<u16> {
    if tiff.len() < 8 {
        return None;
    }
    let le = match &tiff[0..2] {
        b"II" => true,
        b"MM" => false,
        _ => return None,
    };
    let magic = read_u16(tiff, 2, le)?;
    if magic != 42 {
        return None;
    }
    let ifd_off = read_u32(tiff, 4, le)? as usize;
    let count = read_u16(tiff, ifd_off, le)? as usize;
    let mut entry_off = ifd_off.checked_add(2)?;
    for _ in 0..count.min(256) {
        let tag = read_u16(tiff, entry_off, le)?;
        let typ = read_u16(tiff, entry_off + 2, le)?;
        if tag == 0x0112 && typ == 3 {
            // SHORT orientation value stored inline in the value/offset field.
            return read_u16(tiff, entry_off + 8, le).filter(|v| (1..=8).contains(v));
        }
        entry_off = entry_off.checked_add(12)?;
    }
    None
}

fn read_u16(data: &[u8], off: usize, le: bool) -> Option<u16> {
    let b: [u8; 2] = data.get(off..off + 2)?.try_into().ok()?;
    Some(if le {
        u16::from_le_bytes(b)
    } else {
        u16::from_be_bytes(b)
    })
}

fn read_u32(data: &[u8], off: usize, le: bool) -> Option<u32> {
    let b: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
    Some(if le {
        u32::from_le_bytes(b)
    } else {
        u32::from_be_bytes(b)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_pan() -> String {
        concat!("45320151", "12830366").to_string()
    }

    #[test]
    fn parse_hex_color_validates_strict_rrggbb() {
        assert_eq!(parse_hex_color("#000000").unwrap(), Rgba([0, 0, 0, 255]));
        assert_eq!(
            parse_hex_color("#ff10Aa").unwrap(),
            Rgba([255, 16, 170, 255])
        );
        assert!(parse_hex_color("000000").is_err());
        assert!(parse_hex_color("#fff").is_err());
        assert!(parse_hex_color("#gggggg").is_err());
    }

    #[test]
    fn apply_redaction_rects_overwrites_all_pixels_irreversibly() {
        let mut img = RgbaImage::from_pixel(120, 60, Rgba([255, 0, 128, 255]));
        let rect = PixelRect {
            x: 10,
            y: 10,
            w: 100,
            h: 30,
        };
        let fill = Rgba([0, 0, 0, 255]);
        let label = "REDACTED BY VERIPII";
        let fg = contrasting_text_color(fill);

        apply_redaction_rects(&mut img, &[rect], fill, label).unwrap();

        let mut saw_fg = false;
        for y in 0..60 {
            for x in 0..120 {
                let px = *img.get_pixel(x, y);
                let inside =
                    x >= rect.x && x < rect.x + rect.w && y >= rect.y && y < rect.y + rect.h;
                if inside {
                    assert!(
                        px == fill || px == fg,
                        "pixel ({x},{y}) inside redaction rect was not cleanly overwritten: {px:?}"
                    );
                    if px == fg {
                        saw_fg = true;
                    }
                } else {
                    assert_eq!(
                        px,
                        Rgba([255, 0, 128, 255]),
                        "pixel ({x},{y}) outside redaction rect was modified"
                    );
                }
            }
        }
        assert!(saw_fg, "expected label pixels to be drawn inside rect");
    }

    #[test]
    fn draw_clipped_label_never_exceeds_narrow_box() {
        let bg = Rgba([10, 200, 30, 255]);
        let mut img = RgbaImage::from_pixel(80, 40, bg);
        let rect = PixelRect {
            x: 20,
            y: 12,
            w: 20,
            h: 12,
        };
        let fill = Rgba([16, 16, 16, 255]);
        apply_redaction_rects(&mut img, &[rect], fill, "REDACTED BY VERIPII TOP SECRET").unwrap();

        for y in 0..40 {
            for x in 0..80 {
                let inside =
                    x >= rect.x && x < rect.x + rect.w && y >= rect.y && y < rect.y + rect.h;
                if !inside {
                    assert_eq!(*img.get_pixel(x, y), bg);
                }
            }
        }
    }

    #[test]
    fn encode_strips_png_text_and_jpeg_com_metadata() {
        let pan = synthetic_pan();

        // Build PNG with a tEXt chunk containing synthetic card number.
        let img = RgbaImage::from_pixel(32, 32, Rgba([200, 200, 200, 255]));
        let base_png = encode_image(&img, ImageFormat::Png).unwrap();
        let png_with_meta = inject_png_text_chunk(&base_png, "Comment", &pan);
        assert!(
            png_with_meta
                .windows(pan.len())
                .any(|w| w == pan.as_bytes())
        );
        assert!(has_metadata_chunks(&png_with_meta, ImageFormat::Png));

        let decoded = decode_upright_rgba(&png_with_meta, ImageFormat::Png, 1).unwrap();
        let clean_png = encode_image(&decoded, ImageFormat::Png).unwrap();
        assert!(!clean_png.windows(pan.len()).any(|w| w == pan.as_bytes()));
        assert!(!has_metadata_chunks(&clean_png, ImageFormat::Png));

        // Build JPEG with a COM segment containing an email address.
        let email = "alice@example.com";
        let base_jpeg = encode_image(&img, ImageFormat::Jpeg).unwrap();
        let jpeg_with_com = inject_jpeg_com_segment(&base_jpeg, email.as_bytes());
        assert!(
            jpeg_with_com
                .windows(email.len())
                .any(|w| w == email.as_bytes())
        );
        assert!(has_metadata_chunks(&jpeg_with_com, ImageFormat::Jpeg));

        let decoded_jpg = decode_upright_rgba(&jpeg_with_com, ImageFormat::Jpeg, 1).unwrap();
        let clean_jpg = encode_image(&decoded_jpg, ImageFormat::Jpeg).unwrap();
        assert!(
            !clean_jpg
                .windows(email.len())
                .any(|w| w == email.as_bytes())
        );
        assert!(!has_metadata_chunks(&clean_jpg, ImageFormat::Jpeg));
    }

    #[test]
    fn exif_orientation_is_parsed_and_applied_correctly() {
        // Minimal little-endian TIFF with Orientation = 6 (90° CW).
        let mut tiff = Vec::new();
        tiff.extend_from_slice(b"II");
        tiff.extend_from_slice(&42u16.to_le_bytes());
        tiff.extend_from_slice(&8u32.to_le_bytes());
        tiff.extend_from_slice(&1u16.to_le_bytes()); // 1 IFD entry
        tiff.extend_from_slice(&0x0112u16.to_le_bytes()); // Orientation
        tiff.extend_from_slice(&3u16.to_le_bytes()); // SHORT
        tiff.extend_from_slice(&1u32.to_le_bytes()); // count
        tiff.extend_from_slice(&6u16.to_le_bytes()); // value = 6
        tiff.extend_from_slice(&0u16.to_le_bytes());

        assert_eq!(parse_tiff_orientation(&tiff), Some(6));

        let mut img = RgbaImage::from_pixel(40, 20, Rgba([0, 0, 0, 255]));
        // Put a marker pixel at top-right (39, 0) -> after 90° CW it moves to (19, 39).
        img.put_pixel(39, 0, Rgba([255, 0, 0, 255]));
        let rotated = apply_exif_orientation(img, 6);
        assert_eq!(rotated.dimensions(), (20, 40));
        assert_eq!(*rotated.get_pixel(19, 39), Rgba([255, 0, 0, 255]));

        // 180° rotation: (39, 0) -> (0, 19).
        let mut img2 = RgbaImage::from_pixel(40, 20, Rgba([0, 0, 0, 255]));
        img2.put_pixel(39, 0, Rgba([0, 255, 0, 255]));
        let rot180 = apply_exif_orientation(img2, 3);
        assert_eq!(rot180.dimensions(), (40, 20));
        assert_eq!(*rot180.get_pixel(0, 19), Rgba([0, 255, 0, 255]));
    }

    #[test]
    fn bomb_guard_rejects_oversized_image_dimensions_without_oom() {
        // Craft a minimal valid PNG header claiming 30_000 x 30_000 dimensions.
        let mut png = Vec::new();
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&30_000u32.to_be_bytes());
        ihdr.extend_from_slice(&30_000u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        push_png_chunk(&mut png, b"IHDR", &ihdr);
        push_png_chunk(&mut png, b"IEND", &[]);

        let err = decode_upright_rgba(&png, ImageFormat::Png, 1).unwrap_err();
        assert!(
            err.to_lowercase().contains("limit") || err.to_lowercase().contains("width"),
            "unexpected error for oversized PNG: {err}"
        );
    }

    #[test]
    fn merge_line_boxes_joins_close_words_into_single_block() {
        let words = [
            OcrWordBox {
                text: Zeroizing::new("4111".to_string()),
                x: 10,
                y: 20,
                width: 40,
                height: 20,
                line_id: 0,
            },
            OcrWordBox {
                text: Zeroizing::new("1111".to_string()),
                x: 58,
                y: 20,
                width: 40,
                height: 20,
                line_id: 0,
            },
            OcrWordBox {
                text: Zeroizing::new("far".to_string()),
                x: 200,
                y: 20,
                width: 30,
                height: 20,
                line_id: 0,
            },
        ];
        let refs: Vec<&OcrWordBox> = words.iter().collect();
        let merged = merge_line_boxes(refs);
        assert_eq!(merged.len(), 2);
        assert_eq!(
            merged[0],
            PixelRect {
                x: 10,
                y: 20,
                w: 88,
                h: 20
            }
        );
        assert_eq!(
            merged[1],
            PixelRect {
                x: 200,
                y: 20,
                w: 30,
                h: 20
            }
        );
    }

    #[test]
    fn transparent_pixels_rgb_are_zeroed_in_png_and_webp() {
        let mut img = RgbaImage::from_pixel(16, 16, Rgba([123, 222, 45, 0]));
        img.put_pixel(0, 0, Rgba([200, 100, 50, 255]));

        for format in [ImageFormat::Png, ImageFormat::WebP] {
            let encoded = encode_image(&img, format).unwrap();
            let decoded = decode_upright_rgba(&encoded, format, 1).unwrap();
            let reencoded = encode_image(&decoded, format).unwrap();
            let check = ImageReader::with_format(Cursor::new(&reencoded), format)
                .decode()
                .unwrap()
                .into_rgba8();
            for (x, y, px) in check.enumerate_pixels() {
                if px[3] == 0 {
                    assert_eq!(
                        *px,
                        Rgba([0, 0, 0, 0]),
                        "transparent pixel ({x},{y}) retained non-zero RGB in {format:?}: {px:?}"
                    );
                }
            }
            assert_eq!(*check.get_pixel(0, 0), Rgba([200, 100, 50, 255]));
        }
    }

    #[test]
    fn predecode_limit_rejects_gray8_and_1bit_16384_png_without_oom() {
        // color_type = 0 (grayscale), bit_depth = 8 and bit_depth = 1.
        for bit_depth in [8u8, 1u8] {
            let mut png = Vec::new();
            png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
            let mut ihdr = Vec::new();
            ihdr.extend_from_slice(&16_384u32.to_be_bytes());
            ihdr.extend_from_slice(&16_384u32.to_be_bytes());
            ihdr.extend_from_slice(&[bit_depth, 0, 0, 0, 0]);
            push_png_chunk(&mut png, b"IHDR", &ihdr);
            push_png_chunk(
                &mut png,
                b"IDAT",
                &[0x78, 0x9C, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01],
            );
            push_png_chunk(&mut png, b"IEND", &[]);

            let err = decode_upright_rgba(&png, ImageFormat::Png, 1).unwrap_err();
            assert!(
                err.contains("memory limit"),
                "expected memory limit error for {bit_depth}-bit 16384x16384 PNG, got: {err}"
            );
        }
    }

    #[test]
    fn animated_apng_and_webp_are_rejected() {
        let img = RgbaImage::from_pixel(8, 8, Rgba([100, 100, 100, 255]));
        let base_png = encode_image(&img, ImageFormat::Png).unwrap();
        let iend_pos = base_png.len().saturating_sub(12);
        let mut apng = base_png[..iend_pos].to_vec();
        // acTL: 2 frames, 0 loops (infinite).
        push_png_chunk(&mut apng, b"acTL", &[0, 0, 0, 2, 0, 0, 0, 0]);
        apng.extend_from_slice(&base_png[iend_pos..]);
        assert!(is_animated_image(&apng, ImageFormat::Png));
        assert!(!is_animated_image(&base_png, ImageFormat::Png));

        let mut anim_webp = Vec::new();
        anim_webp.extend_from_slice(b"RIFF");
        anim_webp.extend_from_slice(&20u32.to_le_bytes());
        anim_webp.extend_from_slice(b"WEBP");
        anim_webp.extend_from_slice(b"ANIM");
        anim_webp.extend_from_slice(&6u32.to_le_bytes());
        anim_webp.extend_from_slice(&[0u8; 6]);
        assert!(is_animated_image(&anim_webp, ImageFormat::WebP));

        let mut anmf_webp = Vec::new();
        anmf_webp.extend_from_slice(b"RIFF");
        anmf_webp.extend_from_slice(&20u32.to_le_bytes());
        anmf_webp.extend_from_slice(b"WEBP");
        anmf_webp.extend_from_slice(b"ANMF");
        anmf_webp.extend_from_slice(&0u32.to_le_bytes());
        assert!(is_animated_image(&anmf_webp, ImageFormat::WebP));

        let base_webp = encode_image(&img, ImageFormat::WebP).unwrap();
        assert!(!is_animated_image(&base_webp, ImageFormat::WebP));
    }

    #[test]
    fn apply_redaction_rects_fails_closed_on_empty_clipped_rect() {
        let mut img = RgbaImage::from_pixel(40, 40, Rgba([255, 255, 255, 255]));
        let outside = PixelRect {
            x: 100,
            y: 100,
            w: 20,
            h: 10,
        };
        let err =
            apply_redaction_rects(&mut img, &[outside], Rgba([0, 0, 0, 255]), "X").unwrap_err();
        assert!(err.contains("fail-closed"), "{err}");
    }

    #[test]
    fn build_line_groups_merges_far_apart_columns_on_same_visual_line() {
        let boxes = vec![
            OcrWordBox {
                text: Zeroizing::new("SSN".to_string()),
                x: 10,
                y: 20,
                width: 40,
                height: 20,
                line_id: 0,
            },
            OcrWordBox {
                text: Zeroizing::new("123-45-6789".to_string()),
                x: 320,
                y: 22,
                width: 110,
                height: 18,
                line_id: 1,
            },
        ];
        let (groups, orig_count) = build_line_groups(&boxes);
        assert_eq!(orig_count, 2);
        assert!(
            groups.iter().any(|g| {
                g.len() == 2 && g[0].text.as_str() == "SSN" && g[1].text.as_str() == "123-45-6789"
            }),
            "expected vertically overlapping boxes with different line_id to form a visual line"
        );
        // Original line groups must also be preserved.
        assert!(
            groups
                .iter()
                .any(|g| g.len() == 1 && g[0].text.as_str() == "SSN")
        );
    }

    #[test]
    fn rotated_and_vertical_card_groups_preserve_ocr_word_order() {
        let dir = tempfile::tempdir().unwrap();
        let scanner = Scanner::new(dir.path(), None).unwrap();
        let pseudo = Path::new("rotated.png.ocr.txt");

        // 1) Upside-down text: single line_id with descending x coordinates.
        let g1 = concat!("4532", "");
        let g2 = concat!("0151", "");
        let g3 = concat!("1283", "");
        let g4 = concat!("0366", "");
        let upside_down = vec![
            OcrWordBox {
                text: Zeroizing::new(g1.to_string()),
                x: 300,
                y: 20,
                width: 40,
                height: 20,
                line_id: 0,
            },
            OcrWordBox {
                text: Zeroizing::new(g2.to_string()),
                x: 240,
                y: 20,
                width: 40,
                height: 20,
                line_id: 0,
            },
            OcrWordBox {
                text: Zeroizing::new(g3.to_string()),
                x: 180,
                y: 20,
                width: 40,
                height: 20,
                line_id: 0,
            },
            OcrWordBox {
                text: Zeroizing::new(g4.to_string()),
                x: 120,
                y: 20,
                width: 40,
                height: 20,
                line_id: 0,
            },
        ];
        let (rects_ud, hits_ud, _) =
            match_boxes_for_pii(&scanner, &upside_down, pseudo, false, 400, 100, false).unwrap();
        assert!(
            hits_ud >= 1,
            "expected upside-down card number to be detected"
        );
        assert!(
            !rects_ud.is_empty(),
            "expected redaction rect for upside-down card"
        );

        // 2) Vertical text: single line_id with nearly equal x coordinates and descending y.
        let vertical = vec![
            OcrWordBox {
                text: Zeroizing::new(g1.to_string()),
                x: 20,
                y: 10,
                width: 20,
                height: 40,
                line_id: 0,
            },
            OcrWordBox {
                text: Zeroizing::new(g2.to_string()),
                x: 21,
                y: 60,
                width: 20,
                height: 40,
                line_id: 0,
            },
            OcrWordBox {
                text: Zeroizing::new(g3.to_string()),
                x: 19,
                y: 110,
                width: 20,
                height: 40,
                line_id: 0,
            },
            OcrWordBox {
                text: Zeroizing::new(g4.to_string()),
                x: 20,
                y: 160,
                width: 20,
                height: 40,
                line_id: 0,
            },
        ];
        let (rects_v, hits_v, _) =
            match_boxes_for_pii(&scanner, &vertical, pseudo, false, 100, 220, false).unwrap();
        assert!(hits_v >= 1, "expected vertical card number to be detected");
        assert!(
            !rects_v.is_empty(),
            "expected redaction rect for vertical card"
        );
    }

    #[test]
    fn transparent_ocr_composites_are_opaque_and_preserve_black_and_white_text() {
        let mut img = RgbaImage::from_pixel(20, 20, Rgba([0, 0, 0, 0]));
        // Black text pixel (opaque) and white text pixel (opaque) on transparent background.
        img.put_pixel(2, 2, Rgba([0, 0, 0, 255]));
        img.put_pixel(8, 8, Rgba([255, 255, 255, 255]));
        assert!(has_transparency(&img));

        let on_white_png = encode_opaque_png(&img, [255, 255, 255]).unwrap();
        let on_white = ImageReader::with_format(Cursor::new(&on_white_png), ImageFormat::Png)
            .decode()
            .unwrap();
        assert_eq!(on_white.color(), ColorType::Rgb8);
        let on_white_rgb = on_white.into_rgb8();
        assert_eq!(*on_white_rgb.get_pixel(0, 0), Rgb([255, 255, 255]));
        assert_eq!(*on_white_rgb.get_pixel(2, 2), Rgb([0, 0, 0])); // black text visible!

        let on_black_png = encode_opaque_png(&img, [0, 0, 0]).unwrap();
        let on_black = ImageReader::with_format(Cursor::new(&on_black_png), ImageFormat::Png)
            .decode()
            .unwrap();
        assert_eq!(on_black.color(), ColorType::Rgb8);
        let on_black_rgb = on_black.into_rgb8();
        assert_eq!(*on_black_rgb.get_pixel(0, 0), Rgb([0, 0, 0]));
        assert_eq!(*on_black_rgb.get_pixel(8, 8), Rgb([255, 255, 255])); // white text visible!
    }

    #[test]
    fn dedup_rects_removes_duplicates_and_nested_rectangles() {
        let outer = PixelRect {
            x: 10,
            y: 10,
            w: 100,
            h: 40,
        };
        let nested = PixelRect {
            x: 20,
            y: 15,
            w: 30,
            h: 20,
        };
        let dup = outer;
        let disjoint = PixelRect {
            x: 200,
            y: 10,
            w: 40,
            h: 20,
        };
        let deduped = dedup_rects(vec![nested, outer, dup, disjoint]);
        assert_eq!(deduped.len(), 2);
        assert!(deduped.contains(&outer));
        assert!(deduped.contains(&disjoint));
    }

    #[test]
    fn resolve_output_format_respects_destination_extension() {
        assert_eq!(
            resolve_output_format(ImageFormat::Png, Path::new("out.jpg")),
            ImageFormat::Jpeg
        );
        assert_eq!(
            resolve_output_format(ImageFormat::Png, Path::new("out.webp")),
            ImageFormat::WebP
        );
        assert_eq!(
            resolve_output_format(ImageFormat::Jpeg, Path::new("out.png")),
            ImageFormat::Png
        );
        assert_eq!(
            resolve_output_format(ImageFormat::Png, Path::new("out.bin")),
            ImageFormat::Png
        );
    }

    fn inject_png_text_chunk(png: &[u8], key: &str, val: &str) -> Vec<u8> {
        let iend_pos = png.len().saturating_sub(12);
        let mut out = png[..iend_pos].to_vec();
        let mut data = Vec::new();
        data.extend_from_slice(key.as_bytes());
        data.push(0);
        data.extend_from_slice(val.as_bytes());
        push_png_chunk(&mut out, b"tEXt", &data);
        out.extend_from_slice(&png[iend_pos..]);
        out
    }

    fn push_png_chunk(out: &mut Vec<u8>, typ: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(typ);
        out.extend_from_slice(data);
        // Simple CRC32 not required for raw byte checks in unit test, use IEEE CRC32.
        let mut crc: u32 = 0xFFFF_FFFF;
        for &b in typ.iter().chain(data.iter()) {
            crc ^= b as u32;
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        out.extend_from_slice(&(!crc).to_be_bytes());
    }

    fn inject_jpeg_com_segment(jpeg: &[u8], comment: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(jpeg.len() + comment.len() + 4);
        out.extend_from_slice(&jpeg[..2]); // SOI
        out.extend_from_slice(&[0xFF, 0xFE]); // COM
        let seg_len = (comment.len() + 2) as u16;
        out.extend_from_slice(&seg_len.to_be_bytes());
        out.extend_from_slice(comment);
        out.extend_from_slice(&jpeg[2..]);
        out
    }
}
