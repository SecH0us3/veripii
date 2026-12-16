//! Offline OCR for images and rasterized PDF pages.
//!
//! Runs locally with zero network access:
//! 1. `tesseract` CLI (`VERIPII_TESSERACT_BIN` or `tesseract` on `PATH`), piping
//!    image bytes via stdin to stdout (`--psm 6`).
//! 2. On macOS, falls back to Apple's built-in `Vision` framework compiled once
//!    via `swiftc` into a private `0700` helper in `$TMPDIR`, also reading image
//!    bytes exclusively from stdin (no scanned image bytes ever touch disk).

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
#[cfg(target_os = "macos")]
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock, mpsc};
use std::time::Duration;

use zeroize::Zeroizing;

use super::Reason;

static OCR_ENABLED: AtomicBool = AtomicBool::new(true);
static OCR_TIMEOUT_MS: AtomicU64 = AtomicU64::new(30_000);
static OCR_TOTAL_BUDGET_MS: AtomicU64 = AtomicU64::new(0);
static OCR_MAX_PDF_PAGES: AtomicUsize = AtomicUsize::new(20);
static OCR_ALLOW_JIT_COMPILE: AtomicBool = AtomicBool::new(true);

/// Enables or disables offline OCR globally for this process (enabled by default).
pub fn set_ocr_enabled(enabled: bool) {
    OCR_ENABLED.store(enabled, Ordering::Relaxed);
}

/// Returns whether offline OCR is currently enabled.
pub fn ocr_enabled() -> bool {
    OCR_ENABLED.load(Ordering::Relaxed)
}

/// Sets the per-image / per-page offline OCR timeout for this process.
pub fn set_ocr_timeout(timeout: Duration) {
    let ms = u64::try_from(timeout.as_millis())
        .unwrap_or(u64::MAX)
        .max(1);
    OCR_TIMEOUT_MS.store(ms, Ordering::Relaxed);
}

pub(crate) fn ocr_timeout() -> Duration {
    Duration::from_millis(OCR_TIMEOUT_MS.load(Ordering::Relaxed))
}

/// Sets an optional shared OCR wall-clock budget per top-level container (`Duration::ZERO` = unlimited).
pub fn set_ocr_total_budget(budget: Duration) {
    let ms = u64::try_from(budget.as_millis()).unwrap_or(u64::MAX);
    OCR_TOTAL_BUDGET_MS.store(ms, Ordering::Relaxed);
}

pub(crate) fn ocr_total_budget() -> Option<Duration> {
    let ms = OCR_TOTAL_BUDGET_MS.load(Ordering::Relaxed);
    (ms > 0).then(|| Duration::from_millis(ms))
}

/// Controls whether macOS may compile the Vision Swift helper on demand (`true` by default).
pub fn set_ocr_allow_jit_compile(allow: bool) {
    OCR_ALLOW_JIT_COMPILE.store(allow, Ordering::Relaxed);
}

/// Pre-warms the offline OCR helper (e.g., compiles the macOS Apple Vision helper into `$TMPDIR`).
pub fn prewarm_ocr_backend() {
    #[cfg(target_os = "macos")]
    {
        let _ = APPLE_VISION_FALLBACK.get_or_init(ensure_apple_vision_helper);
    }
}

/// Sets the maximum number of scanned PDF pages to OCR per document.
pub fn set_ocr_max_pdf_pages(max: usize) {
    OCR_MAX_PDF_PAGES.store(max, Ordering::Relaxed);
}

#[cfg_attr(not(feature = "pdf"), allow(dead_code))]
pub(crate) fn ocr_max_pdf_pages() -> usize {
    OCR_MAX_PDF_PAGES.load(Ordering::Relaxed)
}

/// Minimum bytes before attempting OCR (skips tiny 1x1 pixels and broken stubs).
const MIN_OCR_IMAGE_BYTES: usize = 64;
/// Maximum image bytes passed to an OCR child process.
const MAX_OCR_IMAGE_BYTES: usize = 32 * 1024 * 1024;
/// Maximum OCR text output accepted per image.
const MAX_OCR_OUTPUT_BYTES: u64 = 4 * 1024 * 1024;
/// Timeout for probing an OCR binary (`--version`, `--list-langs`).
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PROBE_OUTPUT_BYTES: u64 = 64 * 1024;

/// Availability of local offline OCR backends without running OCR on any file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OcrBackendStatus {
    /// `tesseract` CLI is available (with detected language pack(s), e.g. `eng` or `eng+rus`).
    Tesseract { langs: Option<String> },
    /// macOS Apple Vision framework is available (cached helper or `swiftc` ready).
    AppleVision,
    /// No local OCR backend is available.
    None,
}

/// Probes local offline OCR backend availability without running OCR or compiling helpers.
pub fn ocr_backend_status() -> OcrBackendStatus {
    if let Some(bin) = std::env::var_os("VERIPII_TESSERACT_BIN") {
        if bin.is_empty() {
            return OcrBackendStatus::None;
        }
        return match probe_tesseract_cached(&bin) {
            Some(langs) => OcrBackendStatus::Tesseract { langs },
            None => OcrBackendStatus::None,
        };
    }

    if let Some(langs) = probe_tesseract_cached(OsStr::new("tesseract")) {
        return OcrBackendStatus::Tesseract { langs };
    }

    #[cfg(target_os = "macos")]
    if apple_vision_available_readonly() {
        return OcrBackendStatus::AppleVision;
    }

    OcrBackendStatus::None
}

pub(crate) enum OcrOutcome {
    Text(Zeroizing<Vec<u8>>),
    Empty,
    Unavailable,
    Failed(Reason),
}

enum Backend {
    Tesseract {
        bin: OsString,
        langs: Option<String>,
    },
    #[cfg(target_os = "macos")]
    AppleVision {
        bin: PathBuf,
    },
    Unavailable,
}

static SYSTEM_BACKEND: OnceLock<Backend> = OnceLock::new();
static ENV_TESSERACT_CACHE: OnceLock<Mutex<HashMap<OsString, Option<Option<String>>>>> =
    OnceLock::new();
#[cfg(target_os = "macos")]
static APPLE_VISION_FALLBACK: OnceLock<Option<PathBuf>> = OnceLock::new();

fn detect_system_backend() -> Backend {
    if let Some(langs) = probe_tesseract(OsStr::new("tesseract")) {
        return Backend::Tesseract {
            bin: OsString::from("tesseract"),
            langs,
        };
    }
    #[cfg(target_os = "macos")]
    if let Some(bin) = ensure_apple_vision_helper() {
        return Backend::AppleVision { bin };
    }
    Backend::Unavailable
}

fn run_probe_cmd(mut cmd: Command, timeout: Duration) -> Option<(bool, Vec<u8>)> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let Some(mut output) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    };
    let (tx, rx) = mpsc::channel();
    // Detach rather than `thread::scope` so a grandchild holding stdout open past
    // `child.kill()` cannot block return beyond `timeout`.
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let read_ok = (&mut output)
            .take(MAX_PROBE_OUTPUT_BYTES)
            .read_to_end(&mut out)
            .is_ok();
        let _ = tx.send((out, read_ok));
    });
    match rx.recv_timeout(timeout) {
        Ok((buf, read_ok)) => {
            let status = child.wait();
            let ok = read_ok && status.is_ok_and(|s| s.success());
            Some((ok, buf))
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            None
        }
    }
}

fn probe_tesseract_cached(bin: &OsStr) -> Option<Option<String>> {
    let cache = ENV_TESSERACT_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(cached) = guard.get(bin)
    {
        return cached.clone();
    }
    let probed = probe_tesseract(bin);
    if let Ok(mut guard) = cache.lock() {
        guard.insert(bin.to_os_string(), probed.clone());
    }
    probed
}

fn probe_tesseract(bin: &OsStr) -> Option<Option<String>> {
    let mut ver_cmd = Command::new(bin);
    ver_cmd.arg("--version");
    let (ver_ok, _) = run_probe_cmd(ver_cmd, PROBE_TIMEOUT)?;
    if !ver_ok {
        return None;
    }
    let mut langs_cmd = Command::new(bin);
    langs_cmd.arg("--list-langs");
    let (langs_ok, stdout_bytes) = run_probe_cmd(langs_cmd, PROBE_TIMEOUT)?;
    if !langs_ok {
        return Some(None);
    }
    let stdout = String::from_utf8_lossy(&stdout_bytes);
    let has_eng = stdout.lines().any(|l| l.trim() == "eng");
    let has_rus = stdout.lines().any(|l| l.trim() == "rus");
    let langs = match (has_eng, has_rus) {
        (true, true) => Some("eng+rus".to_string()),
        (true, false) => Some("eng".to_string()),
        _ => None,
    };
    Some(langs)
}

#[cfg(target_os = "macos")]
const VISION_SWIFT_SRC: &str = r#"import Foundation
import Vision
import ImageIO

let data = FileHandle.standardInput.readDataToEndOfFile()
guard !data.isEmpty else { exit(0) }
guard let src = CGImageSourceCreateWithData(data as CFData, nil),
      let cgImage = CGImageSourceCreateImageAtIndex(src, 0, nil) else {
    exit(1)
}

let request = VNRecognizeTextRequest()
request.recognitionLevel = .accurate
request.usesLanguageCorrection = true
if #available(macOS 13.0, *) {
    request.automaticallyDetectsLanguage = true
}

let handler = VNImageRequestHandler(cgImage: cgImage, options: [:])
try handler.perform([request])
if let results = request.results {
    for obs in results {
        if let top = obs.topCandidates(1).first {
            let s = top.string.trimmingCharacters(in: .whitespacesAndNewlines)
            if !s.isEmpty {
                print(s)
            }
        }
    }
}
"#;

#[cfg(target_os = "macos")]
fn apple_vision_paths() -> (PathBuf, PathBuf) {
    use sha2::{Digest, Sha256};

    let hash = hex::encode(&Sha256::digest(VISION_SWIFT_SRC.as_bytes())[..8]);
    let dir = std::env::temp_dir().join(format!("veripii-ocr-{hash}"));
    let cached_bin = dir.join("vision-ocr");
    (dir, cached_bin)
}

#[cfg(target_os = "macos")]
fn cached_apple_vision_helper() -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;

    let (dir, cached_bin) = apple_vision_paths();
    let dir_meta = std::fs::symlink_metadata(&dir).ok()?;
    if !dir_meta.is_dir() || (dir_meta.permissions().mode() & 0o077) != 0 {
        return None;
    }
    let meta = std::fs::symlink_metadata(&cached_bin).ok()?;
    if meta.is_file()
        && (meta.permissions().mode() & 0o100) != 0
        && (meta.permissions().mode() & 0o077) == 0
    {
        Some(cached_bin)
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
fn swiftc_available() -> bool {
    let mut cmd = Command::new("swiftc");
    cmd.arg("--version");
    run_probe_cmd(cmd, PROBE_TIMEOUT).is_some_and(|(ok, _)| ok)
}

#[cfg(target_os = "macos")]
fn apple_vision_available_readonly() -> bool {
    if APPLE_VISION_FALLBACK.get().is_some_and(Option::is_some)
        || cached_apple_vision_helper().is_some()
    {
        return true;
    }
    OCR_ALLOW_JIT_COMPILE.load(Ordering::Relaxed) && swiftc_available()
}

#[cfg(target_os = "macos")]
fn ensure_apple_vision_helper() -> Option<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

    if let Some(cached_bin) = cached_apple_vision_helper() {
        return Some(cached_bin);
    }

    if !OCR_ALLOW_JIT_COMPILE.load(Ordering::Relaxed) {
        return None;
    }

    if !swiftc_available() {
        return None;
    }

    let (dir, cached_bin) = apple_vision_paths();

    let mut builder = std::fs::DirBuilder::new();
    builder.mode(0o700);
    match builder.create(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return None,
    }
    let dir_meta = std::fs::symlink_metadata(&dir).ok()?;
    if !dir_meta.is_dir() || (dir_meta.permissions().mode() & 0o077) != 0 {
        return None;
    }

    let pid = std::process::id();
    let src_path = dir.join(format!("vision-{pid}.swift"));
    let tmp_bin = dir.join(format!("vision-ocr-{pid}.tmp"));

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&src_path)
        .ok()?;
    file.write_all(VISION_SWIFT_SRC.as_bytes()).ok()?;
    drop(file);

    let status = Command::new("swiftc")
        .arg("-O")
        .arg(&src_path)
        .arg("-o")
        .arg(&tmp_bin)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok();
    let _ = std::fs::remove_file(&src_path);

    if !status.is_some_and(|s| s.success()) {
        let _ = std::fs::remove_file(&tmp_bin);
        return None;
    }
    let _ = std::fs::set_permissions(&tmp_bin, std::fs::Permissions::from_mode(0o700));
    if std::fs::rename(&tmp_bin, &cached_bin).is_err() {
        let _ = std::fs::remove_file(&tmp_bin);
        if cached_bin.is_file() {
            return Some(cached_bin);
        }
        return None;
    }
    Some(cached_bin)
}

fn run_tesseract(
    bin: &OsStr,
    langs: Option<&str>,
    bytes: &[u8],
    max_out: u64,
    timeout: Duration,
) -> OcrOutcome {
    let mut cmd = Command::new(bin);
    cmd.args(["stdin", "stdout", "--psm", "6"]);
    if let Some(l) = langs {
        cmd.args(["-l", l]);
    }
    run_ocr_child(cmd, bytes, max_out, timeout)
}

#[cfg(target_os = "macos")]
fn fallback_apple_vision_within_deadline(
    bytes: &[u8],
    max_out: u64,
    deadline: std::time::Instant,
) -> OcrOutcome {
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    if remaining.is_zero() {
        return OcrOutcome::Failed("limit_time");
    }
    let Some(bin) = APPLE_VISION_FALLBACK
        .get_or_init(ensure_apple_vision_helper)
        .as_ref()
    else {
        return OcrOutcome::Failed("ocr_failed");
    };
    match run_ocr_child(Command::new(bin), bytes, max_out, remaining) {
        OcrOutcome::Unavailable => OcrOutcome::Failed("ocr_failed"),
        other => other,
    }
}

fn run_ocr_child(mut cmd: Command, bytes: &[u8], max_out: u64, timeout: Duration) -> OcrOutcome {
    if timeout.is_zero() {
        return OcrOutcome::Failed("limit_time");
    }
    let cap = max_out.min(MAX_OCR_OUTPUT_BYTES);
    if cap == 0 {
        return OcrOutcome::Failed("limit_size");
    }

    let Ok(mut child) = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return OcrOutcome::Unavailable;
    };

    let (Some(mut input), Some(mut output)) = (child.stdin.take(), child.stdout.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return OcrOutcome::Unavailable;
    };

    let stdin_bytes = Zeroizing::new(bytes.to_vec());
    std::thread::spawn(move || {
        let _ = input.write_all(&stdin_bytes);
    });
    let (tx, rx) = mpsc::channel();
    // Detach reader/writer so a descendant process keeping pipes open after
    // `child.kill()` does not hold back timeout enforcement.
    std::thread::spawn(move || {
        let mut out = Zeroizing::new(Vec::new());
        let ok = (&mut output).take(cap + 1).read_to_end(&mut out).is_ok();
        let _ = tx.send((out, ok));
    });
    let (buf, exit_ok) = match rx.recv_timeout(timeout) {
        Ok((buf, read_ok)) => {
            let status = child.wait();
            (buf, read_ok && status.is_ok_and(|s| s.success()))
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return OcrOutcome::Failed("limit_time");
        }
    };

    if buf.len() as u64 > cap {
        return OcrOutcome::Failed("limit_size");
    }
    if !exit_ok {
        return OcrOutcome::Failed("ocr_failed");
    }
    if String::from_utf8_lossy(&buf).trim().is_empty() {
        OcrOutcome::Empty
    } else {
        OcrOutcome::Text(buf)
    }
}

/// Runs offline OCR over an encoded image bounded by an explicit `timeout`.
pub(crate) fn recognize_image_with_timeout(
    bytes: &[u8],
    budget_left: u64,
    timeout: Duration,
) -> OcrOutcome {
    if !ocr_enabled() {
        return OcrOutcome::Unavailable;
    }
    if bytes.len() < MIN_OCR_IMAGE_BYTES {
        return OcrOutcome::Empty;
    }
    if bytes.len() > MAX_OCR_IMAGE_BYTES {
        return OcrOutcome::Failed("limit_size");
    }
    if timeout.is_zero() {
        return OcrOutcome::Failed("limit_time");
    }

    #[cfg(target_os = "macos")]
    let deadline = std::time::Instant::now() + timeout;

    if let Some(bin) = std::env::var_os("VERIPII_TESSERACT_BIN") {
        if bin.is_empty() {
            return OcrOutcome::Unavailable;
        }
        let Some(langs) = probe_tesseract_cached(&bin) else {
            return OcrOutcome::Unavailable;
        };
        let outcome = run_tesseract(&bin, langs.as_deref(), bytes, budget_left, timeout);
        #[cfg(target_os = "macos")]
        if matches!(outcome, OcrOutcome::Failed("ocr_failed")) {
            return fallback_apple_vision_within_deadline(bytes, budget_left, deadline);
        }
        return outcome;
    }

    match SYSTEM_BACKEND.get_or_init(detect_system_backend) {
        Backend::Tesseract { bin, langs } => {
            let outcome = run_tesseract(bin, langs.as_deref(), bytes, budget_left, timeout);
            #[cfg(target_os = "macos")]
            if matches!(outcome, OcrOutcome::Failed("ocr_failed")) {
                return fallback_apple_vision_within_deadline(bytes, budget_left, deadline);
            }
            outcome
        }
        #[cfg(target_os = "macos")]
        Backend::AppleVision { bin } => {
            run_ocr_child(Command::new(bin), bytes, budget_left, timeout)
        }
        Backend::Unavailable => OcrOutcome::Unavailable,
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn ocr_child_extracts_stdout_and_enforces_size_and_timeout() {
        let pan = concat!("45320151", "12830366");
        let script = format!("cat >/dev/null; printf '{pan}\\n'");
        let mut ok_cmd = Command::new("sh");
        ok_cmd.args(["-c", &script]);
        match run_ocr_child(ok_cmd, b"imgbytes", 1024, Duration::from_secs(5)) {
            OcrOutcome::Text(t) => {
                assert!(String::from_utf8_lossy(&t).contains(pan));
            }
            _ => panic!("expected OCR text"),
        }

        let mut big_cmd = Command::new("sh");
        big_cmd.args(["-c", "cat >/dev/null; printf '1234567890'"]);
        assert!(matches!(
            run_ocr_child(big_cmd, b"imgbytes", 4, Duration::from_secs(5)),
            OcrOutcome::Failed("limit_size")
        ));

        let mut fail_cmd = Command::new("sh");
        fail_cmd.args(["-c", "cat >/dev/null; exit 1"]);
        assert!(matches!(
            run_ocr_child(fail_cmd, b"imgbytes", 1024, Duration::from_secs(5)),
            OcrOutcome::Failed("ocr_failed")
        ));

        let mut hung_cmd = Command::new("sh");
        hung_cmd.args(["-c", "sleep 10; true"]);
        let started = std::time::Instant::now();
        assert!(matches!(
            run_ocr_child(hung_cmd, b"imgbytes", 1024, Duration::from_millis(100)),
            OcrOutcome::Failed("limit_time")
        ));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn ocr_total_budget_defaults_to_none_and_can_be_configured() {
        assert_eq!(ocr_total_budget(), None);
        set_ocr_total_budget(Duration::from_secs(5));
        assert_eq!(ocr_total_budget(), Some(Duration::from_secs(5)));
        set_ocr_total_budget(Duration::ZERO);
        assert_eq!(ocr_total_budget(), None);

        set_ocr_allow_jit_compile(false);
        assert!(!OCR_ALLOW_JIT_COMPILE.load(Ordering::Relaxed));
        set_ocr_allow_jit_compile(true);
        assert!(OCR_ALLOW_JIT_COMPILE.load(Ordering::Relaxed));
    }

    #[test]
    fn probe_command_times_out_hung_binary() {
        let mut hung = Command::new("sh");
        hung.args(["-c", "sleep 10; true"]);
        let started = std::time::Instant::now();
        assert!(run_probe_cmd(hung, Duration::from_millis(100)).is_none());
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
