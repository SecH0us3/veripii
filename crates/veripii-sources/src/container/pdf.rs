//! PDF text, read page by page in a separate process.
//!
//! A PDF page is a small program: forms that draw other forms, streams that
//! unpack to gigabytes. The library cannot be stopped from outside, so it runs
//! in a child process (the same binary, see [`PDF_WORKER_ARG`]) that is killed
//! when it takes too long. On Linux it also gets a memory limit. A crash or a
//! kill loses only that file, which is reported as skipped.
//!
//! The child writes [`MAGIC`] and then frames: a tag byte, a little-endian
//! `u32` length and the payload. Nothing it sends is trusted.

use std::collections::HashSet;
use std::ffi::OsString;
use std::hash::{BuildHasher, RandomState};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, OnceLock, mpsc};
use std::time::Duration;

use hayro_interpret::font::{Glyph, GlyphRun};
use hayro_interpret::hayro_cmap::{BfString, WritingMode};
use hayro_interpret::hayro_syntax::object::{
    Array as PdfArray, Dict as PdfDict, Name as PdfName, Object as PdfObject,
    ObjectIdentifier as PdfObjId, Stream as PdfStream, String as PdfString,
};
use hayro_interpret::hayro_syntax::{DecryptionError, LoadPdfError, Pdf};
use hayro_interpret::kurbo::{Affine, BezPath, Point, Rect, Shape, Vec2};
use hayro_interpret::{
    BlendMode, ClipPath, Context, Device, DrawMode, DrawProps, Image, ImageDrawProps,
    InterpreterCache, InterpreterSettings, Paint, SoftMask, interpret_page,
};
use zeroize::{Zeroize, Zeroizing};

use super::ocr::{self, OcrOutcome};
use super::{Reason, Walker, is_ignored_entry, join};

/// The first argument that turns the binary into a PDF reader.
pub const PDF_WORKER_ARG: &str = "__pdf-worker";
/// Written first, so anything a test harness prints before is skipped.
const MAGIC: &[u8] = b"veripii-pdf-1\n";
/// Output before `MAGIC` that is skipped.
const MAX_PREAMBLE: usize = 64 * 1024;
/// Time for one PDF, its pages together.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
/// Memory for the child on top of the file it reads (Linux only).
#[cfg(target_os = "linux")]
const WORKER_MEMORY: u64 = 2 * 1024 * 1024 * 1024;

const PAGE: u8 = b'P';
const METADATA: u8 = b'M';
const PAGE_SKIPPED: u8 = b'S';
/// Text of a page that something drawn later covers.
const PAGE_HIDDEN: u8 = b'H';
/// Lines of an earlier version of the file: page 0 is the metadata.
const OLD_VERSION: u8 = b'D';
/// Embedded file attachment (`/Names /EmbeddedFiles` or `/FileAttachment` annotation).
const ATTACHMENT: u8 = b'A';
/// Embedded file attachment that could not be decoded or exceeded a limit.
const ATTACHMENT_SKIPPED: u8 = b'a';
/// Rasterized PNG image of a scanned PDF page that had no text layer.
const PAGE_IMAGE: u8 = b'I';
/// The current version is done; earlier ones follow.
const VERSIONS: u8 = b'V';
const END: u8 = b'E';

const PDF_OCR_ENV: &str = "VERIPII_PDF_OCR";
const PDF_OCR_MAX_PAGES_ENV: &str = "VERIPII_PDF_OCR_MAX_PAGES";
const MAX_ATTACHMENTS: usize = 1_000;
const MAX_NAME_TREE_DEPTH: usize = 16;
const MAX_OCR_PDF_PAGES: usize = 20;

/// Earlier versions of the file could not all be read; the current one was.
const OLD_VERSIONS: Reason = "old_versions";

/// Earlier versions of a file read, the newest first.
const MAX_VERSIONS: usize = 16;

/// How to start the child that reads PDF files.
#[derive(Debug, Clone)]
pub struct PdfWorker {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub envs: Vec<(OsString, OsString)>,
    pub timeout: Duration,
}

impl PdfWorker {
    /// This binary started again with [`PDF_WORKER_ARG`].
    pub fn current_exe() -> Option<Self> {
        Some(Self {
            program: std::env::current_exe().ok()?,
            args: vec![PDF_WORKER_ARG.into()],
            envs: Vec::new(),
            timeout: DEFAULT_TIMEOUT,
        })
    }
}

static WORKER: OnceLock<PdfWorker> = OnceLock::new();

/// Sets how PDF files are read. Without it they are skipped as `unsupported`.
/// Only the first call counts.
pub fn set_pdf_worker(worker: PdfWorker) {
    let _ = WORKER.set(worker);
}

/// One frame from the child. Payloads hold text from the file and are wiped.
struct Frame {
    tag: u8,
    payload: Zeroizing<Vec<u8>>,
}

#[derive(Default)]
struct Received {
    frames: Vec<Frame>,
    /// The child said it finished, with an empty reason or why it stopped.
    end: Option<String>,
    over_budget: bool,
}

fn read_frames(output: impl Read, budget: u64) -> Received {
    let mut received = Received::default();
    let mut reader = BufReader::new(output);
    if !skip_to_magic(&mut reader) {
        return received;
    }
    let mut left = budget;
    loop {
        let mut head = [0u8; 5];
        if reader.read_exact(&mut head).is_err() {
            return received;
        }
        let length = u32::from_le_bytes([head[1], head[2], head[3], head[4]]);
        let cost = u64::from(length).max(head.len() as u64);
        if cost > left {
            received.over_budget = true;
            return received;
        }
        left -= cost;
        let mut payload = Zeroizing::new(vec![0u8; length as usize]);
        if reader.read_exact(&mut payload).is_err() {
            return received;
        }
        if head[0] == END {
            received.end = Some(String::from_utf8_lossy(&payload).into_owned());
            return received;
        }
        received.frames.push(Frame {
            tag: head[0],
            payload,
        });
    }
}

fn skip_to_magic(reader: &mut impl BufRead) -> bool {
    let mut seen = Vec::new();
    let mut byte = [0u8; 1];
    while seen.len() < MAX_PREAMBLE + MAGIC.len() {
        if reader.read_exact(&mut byte).is_err() {
            return false;
        }
        seen.push(byte[0]);
        if seen.ends_with(MAGIC) {
            return true;
        }
    }
    false
}

impl Walker {
    pub(super) fn pdf(&mut self, path: &Path, bytes: &[u8], depth: usize) -> Result<(), Reason> {
        let worker = WORKER.get().ok_or("unsupported")?;
        let ocr_deadline = std::time::Instant::now() + ocr::ocr_timeout();
        let max_ocr_pages = ocr::ocr_max_pdf_pages().to_string();
        let mut child = Command::new(&worker.program)
            .args(&worker.args)
            .env(PDF_OCR_ENV, if ocr::ocr_enabled() { "1" } else { "0" })
            .env(PDF_OCR_MAX_PAGES_ENV, &max_ocr_pages)
            .envs(worker.envs.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "unsupported")?;
        let (Some(mut input), Some(output)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err("unsupported");
        };
        let budget = self.bytes_left;

        let (received, timed_out) = std::thread::scope(|scope| {
            scope.spawn(move || {
                // Fails when the child is gone; the reader sees that.
                let _ = input.write_all(&budget.to_le_bytes());
                let _ = input.write_all(bytes);
            });
            let (done, wait) = mpsc::channel();
            let reader = scope.spawn(move || {
                let received = read_frames(output, budget);
                let _ = done.send(());
                received
            });
            let timed_out = wait.recv_timeout(worker.timeout).is_err();
            // Closes the pipes, so both threads end.
            let _ = child.kill();
            let _ = child.wait();
            (reader.join().unwrap_or_default(), timed_out)
        });

        let mut versions = false;
        let mut ocr_found_text = false;
        let mut ocr_skips: Vec<(PathBuf, Reason)> = Vec::new();
        for mut frame in received.frames {
            match frame.tag {
                PAGE | PAGE_SKIPPED | PAGE_HIDDEN | OLD_VERSION if frame.payload.len() >= 4 => {
                    let p = &frame.payload;
                    let page = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
                    let name = match page {
                        0 if frame.tag == OLD_VERSION => "metadata".to_string(),
                        page => format!("page-{page}"),
                    };
                    let address = match frame.tag {
                        PAGE_HIDDEN => join(path, &format!("{name} (hidden)")),
                        OLD_VERSION => join(path, &format!("{name} (deleted)")),
                        _ => join(path, &name),
                    };
                    if frame.tag == PAGE_SKIPPED {
                        self.note_skipped(&address, known_reason(&p[4..]));
                        continue;
                    }
                    frame.payload.drain(..4);
                    self.pdf_text(address, frame.payload)?;
                }
                PAGE_IMAGE if frame.payload.len() >= 4 => {
                    let page = u32::from_le_bytes([
                        frame.payload[0],
                        frame.payload[1],
                        frame.payload[2],
                        frame.payload[3],
                    ]);
                    let address = join(path, &format!("page-{page} (ocr)"));
                    let remaining =
                        ocr_deadline.saturating_duration_since(std::time::Instant::now());
                    if remaining.is_zero() {
                        ocr_skips.push((address, "limit_time"));
                        continue;
                    }
                    match ocr::recognize_image_with_timeout(
                        &frame.payload[4..],
                        self.bytes_left,
                        remaining,
                    ) {
                        OcrOutcome::Text(text) => {
                            ocr_found_text = true;
                            self.pdf_text(address, text)?;
                        }
                        OcrOutcome::Empty => ocr_skips.push((address, "no_text")),
                        OcrOutcome::Unavailable => ocr_skips.push((address, "ocr_unavailable")),
                        OcrOutcome::Failed(reason) => ocr_skips.push((address, reason)),
                    }
                }
                METADATA => self.pdf_text(join(path, "metadata"), frame.payload)?,
                ATTACHMENT if frame.payload.len() >= 4 => {
                    let name_len = u32::from_le_bytes([
                        frame.payload[0],
                        frame.payload[1],
                        frame.payload[2],
                        frame.payload[3],
                    ]) as usize;
                    if frame.payload.len() < 4 + name_len {
                        return Err("corrupt");
                    }
                    let raw_name =
                        String::from_utf8_lossy(&frame.payload[4..4 + name_len]).into_owned();
                    let name = if raw_name.trim().is_empty() {
                        "attachment".to_string()
                    } else {
                        raw_name
                    };
                    if is_ignored_entry(&name) {
                        continue;
                    }
                    if !self.take_entry(path) {
                        continue;
                    }
                    let data = Zeroizing::new(frame.payload[4 + name_len..].to_vec());
                    let inner = join(path, &name);
                    if let Err(reason) = self.charge(data.len()) {
                        self.skip(&inner, reason);
                    } else {
                        self.entry(inner, data, depth);
                    }
                }
                ATTACHMENT_SKIPPED if frame.payload.len() >= 4 => {
                    let name_len = u32::from_le_bytes([
                        frame.payload[0],
                        frame.payload[1],
                        frame.payload[2],
                        frame.payload[3],
                    ]) as usize;
                    if frame.payload.len() < 4 + name_len {
                        return Err("corrupt");
                    }
                    let raw_name =
                        String::from_utf8_lossy(&frame.payload[4..4 + name_len]).into_owned();
                    let name = if raw_name.trim().is_empty() {
                        "attachment".to_string()
                    } else {
                        raw_name
                    };
                    let reason = known_reason(&frame.payload[4 + name_len..]);
                    self.note_skipped(&join(path, &name), reason);
                }
                VERSIONS => versions = true,
                _ => return Err("corrupt"),
            }
        }
        let has_hard_ocr_error = ocr_skips.iter().any(|(_, r)| {
            matches!(
                *r,
                "ocr_failed" | "limit_time" | "limit_size" | "limit_entries"
            )
        });
        let will_return_no_text =
            received.end.as_deref() == Some("no_text") && !ocr_found_text && !has_hard_ocr_error;
        if !will_return_no_text {
            for (addr, reason) in ocr_skips {
                self.note_skipped(&addr, reason);
            }
        }
        let old_versions = |walker: &mut Self| {
            walker.skip(&join(path, "(old versions)"), OLD_VERSIONS);
            Ok(())
        };
        match received.end {
            Some(reason) if reason.is_empty() => Ok(()),
            Some(reason) if reason == "no_text" && (ocr_found_text || has_hard_ocr_error) => Ok(()),
            Some(reason) if versions && reason == OLD_VERSIONS => old_versions(self),
            Some(reason) => Err(known_reason(reason.as_bytes())),
            // The current version was read; only earlier ones were not.
            None if versions => old_versions(self),
            None if received.over_budget => Err("limit_size"),
            None if timed_out => Err("limit_time"),
            // Killed by the memory limit, a stack overflow or a crash.
            None => Err("parser_crash"),
        }
    }

    fn pdf_text(&mut self, address: PathBuf, mut text: Zeroizing<Vec<u8>>) -> Result<(), Reason> {
        self.charge(text.len())?;
        let location = self.location(&address, false);
        self.units.push(veripii_core::ScanUnit::Text {
            location,
            content: std::mem::take(&mut *text),
            added_lines: None,
            csv_header: None,
        });
        Ok(())
    }
}

/// Reasons the child may give; anything else is a damaged reply.
fn known_reason(reason: &[u8]) -> Reason {
    const KNOWN: &[Reason] = &[
        "encrypted",
        "corrupt",
        "no_text",
        "limit_size",
        "limit_entries",
        "limit_depth",
        "ocr_failed",
        "parser_panic",
        "unsupported",
    ];
    KNOWN
        .iter()
        .find(|known| known.as_bytes() == reason)
        .copied()
        .unwrap_or("corrupt")
}

/// The child: reads a budget and a PDF from stdin, writes frames to stdout.
/// Returns the exit code.
pub fn run_pdf_worker() -> i32 {
    run_pdf_worker_with(std::io::stdin().lock(), std::io::stdout().lock())
}

/// [`run_pdf_worker`] with other streams.
pub fn run_pdf_worker_with(mut input: impl Read, output: impl Write) -> i32 {
    let mut budget = [0u8; 8];
    if input.read_exact(&mut budget).is_err() {
        return 2;
    }
    let budget = u64::from_le_bytes(budget);
    let mut data = Vec::new();
    if input.read_to_end(&mut data).is_err() {
        return 2;
    }
    limit_memory(data.len() as u64);

    let mut out = BufWriter::new(output);
    if out.write_all(MAGIC).is_err() {
        return 2;
    }
    let mut writer = Writer {
        out: &mut out,
        left: budget,
    };
    let result = catch_unwind(AssertUnwindSafe(|| extract(data, &mut writer)))
        .unwrap_or(Err("parser_panic"));
    let end = match result {
        Ok(()) => "",
        Err(reason) => reason,
    };
    if writer.frame(END, &[end.as_bytes()]).is_err() || out.flush().is_err() {
        return 2;
    }
    0
}

#[cfg(target_os = "linux")]
fn limit_memory(input: u64) {
    let limit = WORKER_MEMORY.saturating_add(input);
    let _ = rlimit::setrlimit(rlimit::Resource::AS, limit, limit);
}

#[cfg(not(target_os = "linux"))]
fn limit_memory(_input: u64) {}

struct Writer<'a, W: Write> {
    out: &'a mut W,
    left: u64,
}

impl<W: Write> Writer<'_, W> {
    fn frame(&mut self, tag: u8, parts: &[&[u8]]) -> Result<(), Reason> {
        let length: usize = parts.iter().map(|p| p.len()).sum();
        if tag != END {
            self.left = self.left.checked_sub(length as u64).ok_or("limit_size")?;
        }
        let length = u32::try_from(length).map_err(|_| "limit_size")?;
        let mut write = || -> std::io::Result<()> {
            self.out.write_all(&[tag])?;
            self.out.write_all(&length.to_le_bytes())?;
            for part in parts {
                self.out.write_all(part)?;
            }
            Ok(())
        };
        // The parent is gone or stopped reading: nothing more to do.
        write().map_err(|_| "limit_size")
    }
}

/// The first `end` bytes of a file: an earlier version of it.
struct Prefix {
    data: Arc<Vec<u8>>,
    end: usize,
}

impl AsRef<[u8]> for Prefix {
    fn as_ref(&self) -> &[u8] {
        &self.data[..self.end]
    }
}

/// Where earlier versions of the file end, the newest first. Each update
/// appended to a PDF ends with its own `%%EOF`.
fn earlier_ends(data: &[u8]) -> Vec<usize> {
    let mut ends: Vec<usize> = data
        .windows(5)
        .enumerate()
        .filter(|(_, w)| *w == b"%%EOF")
        .map(|(at, _)| at + 5)
        .filter(|&end| !data[end..].iter().all(u8::is_ascii_whitespace))
        .collect();
    ends.reverse();
    ends.truncate(MAX_VERSIONS);
    ends
}

/// Rasterizes a PDF page without a text layer to a PNG for offline OCR.
fn rasterize_page_png<'a>(
    page: &'a hayro_interpret::hayro_syntax::page::Page<'a>,
    cache: &mut hayro::RenderCache<'a>,
) -> Option<Zeroizing<Vec<u8>>> {
    let (w, h) = page.render_dimensions();
    if !w.is_finite() || !h.is_finite() || w <= 0.0 || h <= 0.0 {
        return None;
    }
    let scale = 2.0f32.min(2400.0 / w.max(h).max(1.0));
    if scale <= 0.0 {
        return None;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let pixmap = hayro::render(
            page,
            cache,
            &InterpreterSettings::default(),
            &hayro::RenderSettings::default(),
            &hayro::PixmapSettings {
                x_scale: scale,
                y_scale: scale,
                bg_color: hayro::vello_cpu::color::palette::css::WHITE,
            },
        );
        pixmap.into_png().ok().map(Zeroizing::new)
    }))
    .ok()
    .flatten()
}

/// Visible and covered text of one page, or `None` when the reader panicked.
fn read_page<'a>(
    page: &hayro_interpret::hayro_syntax::page::Page<'a>,
    pdf: &'a Pdf,
    cache: &InterpreterCache<'a>,
) -> Option<(Zeroizing<String>, Zeroizing<String>)> {
    catch_unwind(AssertUnwindSafe(|| {
        let mut device = TextDevice::default();
        let mut context = Context::new(
            Affine::IDENTITY,
            Rect::new(-1e9, -1e9, 1e9, 1e9),
            cache,
            pdf.xref(),
            InterpreterSettings::default(),
        );
        interpret_page(page, &mut context, &mut device);
        device.split()
    }))
    .ok()
}

/// Lines of `text` not seen before, which are then remembered.
fn new_lines(text: &str, seen: &mut HashSet<u64>, state: &RandomState) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::new());
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if seen.insert(state.hash_one(line)) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn extract<W: Write>(data: Vec<u8>, writer: &mut Writer<'_, W>) -> Result<(), Reason> {
    let data = Arc::new(data);
    let pdf = Pdf::new(Arc::clone(&data)).map_err(|error| match error {
        LoadPdfError::Decryption(DecryptionError::UnsupportedAlgorithm) => "unsupported",
        LoadPdfError::Decryption(_) => "encrypted",
        LoadPdfError::Invalid => "corrupt",
    })?;

    let metadata = metadata_text(&pdf);
    if !metadata.is_empty() {
        writer.frame(METADATA, &[metadata.as_bytes()])?;
    }

    // Lines of the current version, so earlier versions report only what changed.
    let state = RandomState::new();
    let mut seen = HashSet::new();
    new_lines(&metadata, &mut seen, &state);

    let cache = InterpreterCache::new();
    let ocr_on = std::env::var(PDF_OCR_ENV).as_deref() != Ok("0");
    let max_ocr_pages: usize = std::env::var(PDF_OCR_MAX_PAGES_ENV)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(MAX_OCR_PDF_PAGES);
    let mut render_cache: Option<hayro::RenderCache<'_>> = None;
    let mut ocr_pages = 0usize;
    let mut ocr_limit_reported = false;
    let mut any_text = false;
    let pages = pdf.pages();
    for (index, page) in pages.iter().enumerate() {
        let number = u32::try_from(index + 1).unwrap_or(u32::MAX).to_le_bytes();
        let Some((visible, hidden)) = read_page(page, &pdf, &cache) else {
            writer.frame(PAGE_SKIPPED, &[&number, b"parser_panic"])?;
            continue;
        };
        let mut page_has_text = false;
        for (tag, mut text) in [(PAGE, visible), (PAGE_HIDDEN, hidden)] {
            if text.trim().is_empty() {
                continue;
            }
            page_has_text = true;
            any_text = true;
            new_lines(&text, &mut seen, &state);
            if !text.ends_with('\n') {
                text.push('\n');
            }
            writer.frame(tag, &[&number, text.as_bytes()])?;
        }
        if !page_has_text && ocr_on {
            if ocr_pages >= max_ocr_pages {
                if !ocr_limit_reported {
                    ocr_limit_reported = true;
                    writer.frame(PAGE_SKIPPED, &[&number, b"limit_entries"])?;
                }
            } else {
                match rasterize_page_png(
                    page,
                    render_cache.get_or_insert_with(hayro::RenderCache::new),
                ) {
                    Some(png_bytes) => {
                        ocr_pages += 1;
                        if u64::try_from(png_bytes.len() + 4).is_ok_and(|n| n <= writer.left) {
                            writer.frame(PAGE_IMAGE, &[&number, &png_bytes])?;
                        } else {
                            writer.frame(PAGE_SKIPPED, &[&number, b"limit_size"])?;
                        }
                    }
                    None => {
                        writer.frame(PAGE_SKIPPED, &[&number, b"no_text"])?;
                    }
                }
            }
        }
    }
    let no_text = !any_text && !pages.is_empty();
    extract_embedded_files(&pdf, pages, writer)?;
    drop(pdf);

    writer.frame(VERSIONS, &[])?;
    // What was read reaches the parent even if earlier versions run out of time.
    writer.out.flush().map_err(|_| "limit_size")?;
    // The current version is in: whatever goes wrong now loses only the
    // earlier versions. Always preserve `no_text` when the current version has
    // no text layer, even if earlier revisions contained text.
    match catch_unwind(AssertUnwindSafe(|| {
        earlier_versions(&data, writer, &mut seen, &state)
    })) {
        Ok(Ok(())) if no_text => Err("no_text"),
        Ok(Ok(())) => Ok(()),
        _ if no_text => Err("no_text"),
        _ => Err(OLD_VERSIONS),
    }
}

/// Lines of earlier versions that `seen` does not hold yet.
fn earlier_versions<W: Write>(
    data: &Arc<Vec<u8>>,
    writer: &mut Writer<'_, W>,
    seen: &mut HashSet<u64>,
    state: &RandomState,
) -> Result<(), Reason> {
    for end in earlier_ends(data) {
        let prefix = Arc::new(Prefix {
            data: Arc::clone(data),
            end,
        });
        let Ok(old) = Pdf::new(prefix) else {
            continue;
        };
        let metadata = new_lines(&metadata_text(&old), seen, state);
        if !metadata.is_empty() {
            writer.frame(OLD_VERSION, &[&0u32.to_le_bytes(), metadata.as_bytes()])?;
        }
        let cache = InterpreterCache::new();
        for (index, page) in old.pages().iter().enumerate() {
            let number = u32::try_from(index + 1).unwrap_or(u32::MAX).to_le_bytes();
            let Some((visible, hidden)) = read_page(page, &old, &cache) else {
                continue;
            };
            let mut lines = new_lines(&visible, seen, state);
            lines.push_str(&new_lines(&hidden, seen, state));
            if !lines.is_empty() {
                writer.frame(OLD_VERSION, &[&number, lines.as_bytes()])?;
            }
        }
    }
    Ok(())
}

fn emit_attachment_skipped<W: Write>(
    name: &[u8],
    reason: &[u8],
    writer: &mut Writer<'_, W>,
) -> Result<(), Reason> {
    let Ok(name_len) = u32::try_from(name.len()) else {
        return Ok(());
    };
    writer.frame(ATTACHMENT_SKIPPED, &[&name_len.to_le_bytes(), name, reason])
}

fn emit_filespec<W: Write>(
    fs: &PdfDict<'_>,
    seen_streams: &mut HashSet<PdfObjId>,
    count: &mut usize,
    limit_reported: &mut bool,
    writer: &mut Writer<'_, W>,
) -> Result<(), Reason> {
    if *count >= MAX_ATTACHMENTS {
        if !*limit_reported {
            *limit_reported = true;
            emit_attachment_skipped(b"(attachments)", b"limit_entries", writer)?;
        }
        return Ok(());
    }
    let Some(ef) = fs.get::<PdfDict<'_>>(b"EF") else {
        return Ok(());
    };
    let Some(stream) = ef
        .get::<PdfStream<'_>>(b"UF")
        .or_else(|| ef.get::<PdfStream<'_>>(b"F"))
    else {
        return Ok(());
    };
    if !seen_streams.insert(stream.obj_id()) {
        return Ok(());
    }
    let name = fs
        .get::<PdfString<'_>>(b"UF")
        .or_else(|| fs.get::<PdfString<'_>>(b"F"))
        .map(|s| decode_text_string(s.as_bytes()))
        .unwrap_or_else(|| Zeroizing::new("attachment".to_string()));
    let name_bytes = name.as_bytes();
    let Ok(name_len) = u32::try_from(name_bytes.len()) else {
        emit_attachment_skipped(b"attachment", b"limit_size", writer)?;
        return Ok(());
    };
    let Ok(decoded) = stream.decoded() else {
        emit_attachment_skipped(name_bytes, b"corrupt", writer)?;
        return Ok(());
    };
    *count += 1;
    writer.frame(
        ATTACHMENT,
        &[&name_len.to_le_bytes(), name_bytes, decoded.as_ref()],
    )
}

fn walk_embedded_name_tree<W: Write>(
    node: &PdfDict<'_>,
    depth: usize,
    seen_nodes: &mut HashSet<PdfObjId>,
    seen_streams: &mut HashSet<PdfObjId>,
    count: &mut usize,
    limit_reported: &mut bool,
    writer: &mut Writer<'_, W>,
) -> Result<(), Reason> {
    if *count >= MAX_ATTACHMENTS {
        if !*limit_reported {
            *limit_reported = true;
            emit_attachment_skipped(b"(attachments)", b"limit_entries", writer)?;
        }
        return Ok(());
    }
    if depth >= MAX_NAME_TREE_DEPTH {
        emit_attachment_skipped(b"(attachments)", b"limit_depth", writer)?;
        return Ok(());
    }
    if let Some(id) = node.obj_id()
        && !seen_nodes.insert(id)
    {
        return Ok(());
    }
    if let Some(names) = node.get::<PdfArray<'_>>(b"Names") {
        let mut iter = names.iter::<PdfObject<'_>>();
        while let Some(_key) = iter.next() {
            let Some(val) = iter.next() else {
                break;
            };
            if let Some(fs) = val.into_dict() {
                emit_filespec(&fs, seen_streams, count, limit_reported, writer)?;
            }
        }
    }
    if let Some(kids) = node.get::<PdfArray<'_>>(b"Kids") {
        for kid in kids.iter::<PdfDict<'_>>() {
            walk_embedded_name_tree(
                &kid,
                depth + 1,
                seen_nodes,
                seen_streams,
                count,
                limit_reported,
                writer,
            )?;
            if *count >= MAX_ATTACHMENTS {
                break;
            }
        }
    }
    Ok(())
}

fn extract_embedded_files<W: Write>(
    pdf: &Pdf,
    pages: &[hayro_interpret::hayro_syntax::page::Page<'_>],
    writer: &mut Writer<'_, W>,
) -> Result<(), Reason> {
    let mut seen_nodes = HashSet::new();
    let mut seen_streams = HashSet::new();
    let mut count = 0usize;
    let mut limit_reported = false;

    if let Some(catalog) = pdf.xref().get::<PdfDict<'_>>(pdf.xref().root_id())
        && let Some(names) = catalog.get::<PdfDict<'_>>(b"Names")
        && let Some(embedded) = names.get::<PdfDict<'_>>(b"EmbeddedFiles")
    {
        walk_embedded_name_tree(
            &embedded,
            0,
            &mut seen_nodes,
            &mut seen_streams,
            &mut count,
            &mut limit_reported,
            writer,
        )?;
    }

    for page in pages {
        if count >= MAX_ATTACHMENTS {
            if !limit_reported {
                emit_attachment_skipped(b"(attachments)", b"limit_entries", writer)?;
            }
            break;
        }
        if let Some(annots) = page.raw().get::<PdfArray<'_>>(b"Annots") {
            for annot in annots.iter::<PdfDict<'_>>() {
                if annot
                    .get::<PdfName<'_>>(b"Subtype")
                    .is_some_and(|n| n.as_ref() == b"FileAttachment")
                    && let Some(fs) = annot.get::<PdfDict<'_>>(b"FS")
                {
                    emit_filespec(
                        &fs,
                        &mut seen_streams,
                        &mut count,
                        &mut limit_reported,
                        writer,
                    )?;
                }
            }
        }
    }
    Ok(())
}

/// The document information dictionary, one field per line.
fn metadata_text(pdf: &Pdf) -> Zeroizing<String> {
    let info = pdf.metadata();
    let mut text = Zeroizing::new(String::new());
    for (name, value) in [
        ("title", &info.title),
        ("author", &info.author),
        ("subject", &info.subject),
        ("keywords", &info.keywords),
        ("creator", &info.creator),
    ] {
        if let Some(raw) = value {
            let value = decode_text_string(raw);
            if !value.trim().is_empty() {
                text.push_str(name);
                text.push_str(": ");
                super::push_line(&mut text, &value);
                text.push('\n');
            }
        }
    }
    text
}

/// A PDF text string: UTF-16 with a byte order mark, UTF-8 with one, or
/// PDFDocEncoding, which matches Latin-1 for letters.
fn decode_text_string(raw: &[u8]) -> Zeroizing<String> {
    let text = if let Some(rest) = raw.strip_prefix(&[0xfe, 0xff]) {
        utf16(rest, u16::from_be_bytes)
    } else if let Some(rest) = raw.strip_prefix(&[0xff, 0xfe]) {
        utf16(rest, u16::from_le_bytes)
    } else if let Some(rest) = raw.strip_prefix(&[0xef, 0xbb, 0xbf]) {
        String::from_utf8_lossy(rest).into_owned()
    } else {
        raw.iter().map(|&b| char::from(b)).collect()
    };
    Zeroizing::new(text)
}

fn utf16(raw: &[u8], unit: fn([u8; 2]) -> u16) -> String {
    let units = raw.as_chunks::<2>().0.iter().map(|pair| unit(*pair));
    char::decode_utf16(units)
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

/// Gap between letters, in parts of the font size, that is read as a space.
const WORD_GAP: f64 = 0.2;
/// Shift across the line, in parts of the font size, that starts a new line.
const LINE_GAP: f64 = 0.7;
/// Glyph units per font size.
const UNITS_PER_EM: f64 = 1000.0;

/// Collects the characters drawn on a page. Spaces and line breaks come from
/// where letters are placed: many PDFs have no space characters at all.
#[derive(Default)]
struct TextDevice {
    text: String,
    /// Where the previous glyph ended, the direction of writing and the font size.
    previous: Option<(Point, Vec2, f64)>,
    /// The previous run, to drop text drawn twice (filled, then stroked).
    last_run: Option<(usize, Point)>,
    /// Each character drawn: where it is in `text` and where on the page.
    boxes: Vec<(usize, usize, Rect)>,
    /// Opaque filled shapes: how many characters were drawn before, and the area.
    covers: Vec<(usize, Rect)>,
    /// Transparency groups drawn into now that are not fully opaque.
    see_through: usize,
    /// All transparency groups drawn into now.
    groups: Vec<bool>,
}

/// Filled shapes remembered per page; a page drawn as thousands of tiles
/// is not checked for covered text.
const MAX_COVERS: usize = 10_000;
/// Brightest colour of a fill that is taken for a black-out mark.
const DARK: u8 = 64;
/// Character and shape pairs compared per page.
const MAX_COVER_CHECKS: u64 = 50_000_000;

/// Whether `cover` hides most of `ink`: a small margin around the letter
/// may show without the text being readable.
fn covers(cover: Rect, ink: Rect) -> bool {
    let dx = ink.width() * 0.15;
    let dy = ink.height() * 0.15;
    cover.x0 <= ink.x0 + dx
        && cover.y0 <= ink.y0 + dy
        && cover.x1 >= ink.x1 - dx
        && cover.y1 >= ink.y1 - dy
}

impl Drop for TextDevice {
    fn drop(&mut self) {
        self.text.zeroize();
    }
}

impl TextDevice {
    /// The page text with covered characters blanked, and those characters.
    fn split(&mut self) -> (Zeroizing<String>, Zeroizing<String>) {
        let text = Zeroizing::new(std::mem::take(&mut self.text));
        let checks = (self.boxes.len() as u64).saturating_mul(self.covers.len() as u64);
        let mut covered = vec![false; text.len()];
        let mut any = false;
        if checks <= MAX_COVER_CHECKS {
            for &(drawn, cover) in &self.covers {
                for &(start, end, ink) in &self.boxes[..drawn.min(self.boxes.len())] {
                    if !covered[start] && covers(cover, ink) {
                        covered[start..end].fill(true);
                        any = true;
                    }
                }
            }
        }
        // A word partly in view stays whole in the visible text, so a value
        // is never split between the two.
        let mut word = 0;
        for (at, c) in text.char_indices().chain([(text.len(), ' ')]) {
            if c.is_whitespace() {
                if !covered[word..at].iter().all(|&c| c) {
                    covered[word..at].fill(false);
                }
                word = at + c.len_utf8();
                // Spaces and line breaks stay where they are.
                if let Some(space) = covered.get_mut(at..word) {
                    space.fill(false);
                }
            }
        }
        if !any || !covered.contains(&true) {
            return (text, Zeroizing::new(String::new()));
        }
        let mut visible = Zeroizing::new(String::with_capacity(text.len()));
        let mut hidden = Zeroizing::new(String::new());
        let mut gap = false;
        for (at, c) in text.char_indices() {
            if covered[at] {
                if gap && !hidden.is_empty() && !hidden.ends_with(['\n', ' ']) {
                    hidden.push(' ');
                }
                gap = false;
                hidden.push(c);
                visible.push(' ');
            } else {
                visible.push(c);
                if c == '\n' {
                    if !hidden.is_empty() && !hidden.ends_with('\n') {
                        hidden.push('\n');
                    }
                    gap = false;
                } else {
                    gap = true;
                }
            }
        }
        (visible, hidden)
    }

    fn glyph_run(&mut self, run: &GlyphRun<'_, '_>) {
        let glyphs = run.glyphs();
        let Some(first) = glyphs.first() else {
            return;
        };
        let signature = (glyphs.len(), first.transform() * Point::ORIGIN);
        if self.last_run == Some(signature) {
            return;
        }
        self.last_run = Some(signature);

        let vertical = matches!(run.writing_mode(), WritingMode::Vertical);
        for glyph in glyphs {
            let transform = glyph.transform();
            let origin = transform * Point::ORIGIN;
            let along = if vertical {
                transform * Point::new(0.0, -UNITS_PER_EM) - origin
            } else {
                transform * Point::new(UNITS_PER_EM, 0.0) - origin
            };
            let size = along.hypot();
            if !size.is_finite() || size < 1e-6 {
                continue;
            }
            let direction = along / size;
            if let Some((end, previous_direction, previous_size)) = self.previous {
                let gap = origin - end;
                let em = size.max(previous_size);
                let forward = gap.dot(previous_direction) / em;
                let across = gap.cross(previous_direction).abs() / em;
                if across > LINE_GAP {
                    self.separate('\n');
                } else if forward > WORD_GAP || forward < -1.0 {
                    self.separate(' ');
                }
            }
            let width = if vertical {
                UNITS_PER_EM
            } else {
                glyph_width(glyph)
            };
            let start = self.text.len();
            match glyph.as_unicode() {
                Some(BfString::Char(c)) => self.push(c),
                Some(BfString::String(s)) => s.chars().for_each(|c| self.push(c)),
                None => {}
            }
            if !vertical && self.text.len() > start {
                // The letter's box: from below the baseline to above most capitals.
                let ink = transform.transform_rect_bbox(Rect::new(
                    0.0,
                    -150.0,
                    width.max(UNITS_PER_EM / 4.0),
                    700.0,
                ));
                self.boxes.push((start, self.text.len(), ink));
            }
            let end = if vertical {
                origin + direction * size
            } else {
                transform * Point::new(width, 0.0)
            };
            self.previous = Some((end, direction, size));
        }
    }

    fn push(&mut self, c: char) {
        match c {
            '\n' | '\r' => self.separate('\n'),
            c if c.is_whitespace() => self.separate(' '),
            c if c.is_control() => {}
            c => self.text.push(c),
        }
    }

    /// Adds a space or a line break unless the text already ends with one.
    fn separate(&mut self, separator: char) {
        match self.text.chars().last() {
            None | Some('\n') => {}
            Some(' ') if separator == '\n' => {
                self.text.pop();
                self.text.push('\n');
            }
            Some(' ') => {}
            Some(_) => self.text.push(separator),
        }
    }
}

/// Where the ink of a glyph ends, in glyph units; half the font size when
/// the glyph has no outline to measure.
fn glyph_width(glyph: &Glyph<'_>) -> f64 {
    match glyph {
        Glyph::Outline(outline) => {
            let path: BezPath = outline.outline();
            if path.elements().is_empty() {
                // A space: its width is not known, the next glyph decides.
                0.0
            } else {
                path.bounding_box().x1
            }
        }
        Glyph::Type3(_) => UNITS_PER_EM / 2.0,
    }
}

impl<'a> Device<'a> for TextDevice {
    /// Remembers opaque filled rectangles, which may cover text drawn before.
    fn draw_path(&mut self, path: &BezPath, props: DrawProps<'a>, mode: &DrawMode) {
        if self.boxes.is_empty()
            || self.see_through > 0
            || self.covers.len() >= MAX_COVERS
            || !matches!(mode, DrawMode::Fill(_) | DrawMode::FillAndStroke(..))
            || props.soft_mask.is_some()
            || !matches!(props.blend_mode, BlendMode::Normal)
        {
            return;
        }
        let Paint::Color(color) = &props.paint else {
            return;
        };
        // Black-out marks are dark and opaque; shaded note boxes and
        // highlights are light or see-through and hide nothing.
        let [r, g, b, a] = color.to_rgba().to_rgba8();
        if a != u8::MAX || r.max(g).max(b) > DARK {
            return;
        }
        // A box, not a letter or a curve: the shape fills its bounds.
        let bounds = path.bounding_box();
        if path.area().abs() < bounds.area() * 0.9 {
            return;
        }
        let area = props.transform.transform_rect_bbox(bounds);
        self.covers.push((self.boxes.len(), area));
    }
    fn push_clip_path(&mut self, _: &ClipPath) {}
    fn push_transparency_group(
        &mut self,
        opacity: f32,
        mask: Option<SoftMask<'a>>,
        blend: BlendMode,
    ) {
        let clear = opacity < 1.0 || mask.is_some() || !matches!(blend, BlendMode::Normal);
        self.see_through += usize::from(clear);
        self.groups.push(clear);
    }
    fn draw_glyph_run(&mut self, run: &GlyphRun<'_, 'a>, _: DrawProps<'a>, _: &DrawMode) {
        self.glyph_run(run);
    }
    fn draw_image(&mut self, _: Image<'a, '_>, _: ImageDrawProps<'a>) {}
    fn pop_clip(&mut self) {}
    fn pop_transparency_group(&mut self) {
        if self.groups.pop() == Some(true) {
            self.see_through -= 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_strings_are_decoded() {
        assert_eq!(&*decode_text_string(b"\xfe\xff\x00J\x00\xf6"), "Jö");
        assert_eq!(&*decode_text_string(b"\xff\xfeJ\x00"), "J");
        assert_eq!(&*decode_text_string(b"M\xfcller"), "Müller");
    }

    #[test]
    fn frames_after_noise_are_read_and_limited() {
        let mut out = b"running 1 test\n".to_vec();
        out.extend(MAGIC);
        for (tag, payload) in [(METADATA, b"author: x\n".as_slice()), (END, b"")] {
            out.push(tag);
            out.extend((payload.len() as u32).to_le_bytes());
            out.extend(payload);
        }
        let received = read_frames(out.as_slice(), 100);
        assert_eq!(received.frames.len(), 1);
        assert_eq!(received.end.as_deref(), Some(""));

        let received = read_frames(out.as_slice(), 5);
        assert!(received.over_budget);
        assert!(received.frames.is_empty());

        assert!(read_frames(b"no magic here".as_slice(), 100).end.is_none());
    }

    #[test]
    fn zero_length_frames_still_consume_budget() {
        let mut out = MAGIC.to_vec();
        for _ in 0..10 {
            out.push(VERSIONS);
            out.extend(0u32.to_le_bytes());
        }
        let received = read_frames(out.as_slice(), 12);
        assert!(received.over_budget);
        assert_eq!(received.frames.len(), 2);
    }
}
