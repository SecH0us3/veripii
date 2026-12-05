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

use std::ffi::OsString;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{OnceLock, mpsc};
use std::time::Duration;

use hayro_interpret::font::{Glyph, GlyphRun};
use hayro_interpret::hayro_cmap::{BfString, WritingMode};
use hayro_interpret::hayro_syntax::{DecryptionError, LoadPdfError, Pdf};
use hayro_interpret::kurbo::{Affine, BezPath, Point, Rect, Shape, Vec2};
use hayro_interpret::{
    BlendMode, ClipPath, Context, Device, DrawMode, DrawProps, Image, ImageDrawProps,
    InterpreterCache, InterpreterSettings, SoftMask, interpret_page,
};
use zeroize::{Zeroize, Zeroizing};

use super::{Reason, Walker, join};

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
const END: u8 = b'E';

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
        if u64::from(length) > left {
            received.over_budget = true;
            return received;
        }
        left -= u64::from(length);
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
    pub(super) fn pdf(&mut self, path: &Path, bytes: &[u8]) -> Result<(), Reason> {
        let worker = WORKER.get().ok_or("unsupported")?;
        let mut child = Command::new(&worker.program)
            .args(&worker.args)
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

        for mut frame in received.frames {
            match frame.tag {
                PAGE | PAGE_SKIPPED if frame.payload.len() >= 4 => {
                    let p = &frame.payload;
                    let page = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
                    let address = join(path, &format!("page-{page}"));
                    if frame.tag == PAGE_SKIPPED {
                        self.skip(&address, known_reason(&p[4..]));
                        continue;
                    }
                    frame.payload.drain(..4);
                    self.pdf_text(address, frame.payload)?;
                }
                METADATA => self.pdf_text(join(path, "metadata"), frame.payload)?,
                _ => return Err("corrupt"),
            }
        }
        match received.end {
            Some(reason) if reason.is_empty() => Ok(()),
            Some(reason) => Err(known_reason(reason.as_bytes())),
            None if timed_out => Err("limit_time"),
            None if received.over_budget => Err("limit_size"),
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
    let mut data = Vec::new();
    if input.read_to_end(&mut data).is_err() || data.len() < 8 {
        return 2;
    }
    let mut budget = [0u8; 8];
    budget.copy_from_slice(&data[..8]);
    let budget = u64::from_le_bytes(budget);
    data.drain(..8);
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

fn extract<W: Write>(data: Vec<u8>, writer: &mut Writer<'_, W>) -> Result<(), Reason> {
    let pdf = Pdf::new(data).map_err(|error| match error {
        LoadPdfError::Decryption(DecryptionError::UnsupportedAlgorithm) => "unsupported",
        LoadPdfError::Decryption(_) => "encrypted",
        LoadPdfError::Invalid => "corrupt",
    })?;

    let metadata = metadata_text(&pdf);
    if !metadata.is_empty() {
        writer.frame(METADATA, &[metadata.as_bytes()])?;
    }

    let cache = InterpreterCache::new();
    let mut any_text = false;
    let pages = pdf.pages();
    for (index, page) in pages.iter().enumerate() {
        let number = u32::try_from(index + 1).unwrap_or(u32::MAX).to_le_bytes();
        let read = catch_unwind(AssertUnwindSafe(|| {
            let mut device = TextDevice::default();
            let mut context = Context::new(
                Affine::IDENTITY,
                Rect::new(-1e9, -1e9, 1e9, 1e9),
                &cache,
                pdf.xref(),
                InterpreterSettings::default(),
            );
            interpret_page(page, &mut context, &mut device);
            Zeroizing::new(std::mem::take(&mut device.text))
        }));
        match read {
            Ok(mut text) => {
                if !text.trim().is_empty() {
                    any_text = true;
                    if !text.ends_with('\n') {
                        text.push('\n');
                    }
                    writer.frame(PAGE, &[&number, text.as_bytes()])?;
                }
            }
            Err(_) => writer.frame(PAGE_SKIPPED, &[&number, b"parser_panic"])?,
        }
    }
    if !any_text && !pages.is_empty() {
        // Pictures only, such as a scan without a text layer.
        return Err("no_text");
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
}

impl Drop for TextDevice {
    fn drop(&mut self) {
        self.text.zeroize();
    }
}

impl TextDevice {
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
            match glyph.as_unicode() {
                Some(BfString::Char(c)) => self.push(c),
                Some(BfString::String(s)) => s.chars().for_each(|c| self.push(c)),
                None => {}
            }
            let width = if vertical {
                UNITS_PER_EM
            } else {
                glyph_width(glyph)
            };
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
    fn draw_path(&mut self, _: &BezPath, _: DrawProps<'a>, _: &DrawMode) {}
    fn push_clip_path(&mut self, _: &ClipPath) {}
    fn push_transparency_group(&mut self, _: f32, _: Option<SoftMask<'a>>, _: BlendMode) {}
    fn draw_glyph_run(&mut self, run: &GlyphRun<'_, 'a>, _: DrawProps<'a>, _: &DrawMode) {
        self.glyph_run(run);
    }
    fn draw_image(&mut self, _: Image<'a, '_>, _: ImageDrawProps<'a>) {}
    fn pop_clip(&mut self) {}
    fn pop_transparency_group(&mut self) {}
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
}
