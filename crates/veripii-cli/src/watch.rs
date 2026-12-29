//! `veripii watch`: read-only polling folder watcher with two-tick stabilization
//! and injection-safe, zero-leak desktop notifications.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use serde_json::json;
use veripii_core::Verdict;

use crate::scanner::{Scanner, ScannerOverrides};
use crate::triage::sanitize_terminal;

/// Maximum number of tracked files kept in memory at once.
pub(crate) const MAX_TRACKED_FILES: usize = 100_000;

/// Timeout for desktop notification subprocesses.
const NOTIFY_TIMEOUT: Duration = Duration::from_secs(3);

/// Poll interval while waiting for a notification subprocess.
const NOTIFY_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Maximum sanitized filename length in notifications.
const MAX_NOTIFY_NAME_CHARS: usize = 80;

/// Temporary download / editor extensions ignored until finalized.
const TEMP_EXTENSIONS: &[&str] = &[
    "crdownload",
    "part",
    "download",
    "tmp",
    "partial",
    "swp",
    "swx",
];

/// Configuration for `veripii watch`.
#[derive(Debug, Clone)]
pub(crate) struct WatchOptions {
    pub(crate) paths: Vec<PathBuf>,
    pub(crate) interval_secs: u64,
    pub(crate) scan_existing: bool,
    pub(crate) no_recursive: bool,
    pub(crate) max_depth: Option<usize>,
    pub(crate) notify: bool,
    pub(crate) jsonl: bool,
    pub(crate) max_events: Option<usize>,
    pub(crate) duration_secs: Option<u64>,
}

/// File metadata stamp used for change detection and two-tick stabilization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileStamp {
    len: u64,
    mtime: Option<SystemTime>,
}

/// Summary counters returned at the end of a watch session.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WatchSummary {
    pub(crate) events_scanned: usize,
    pub(crate) alerts: usize,
}

/// Abstraction over desktop notifications for unit testing.
pub(crate) trait Notifier {
    fn send(&self, title: &str, body: &str) -> Result<(), String>;
}

/// System desktop notifier using safe `argv`-only subprocess invocations.
pub(crate) struct SystemNotifier;

impl Notifier for SystemNotifier {
    fn send(&self, title: &str, body: &str) -> Result<(), String> {
        let Some((prog, args)) = build_notify_command(title, body) else {
            eprintln!("veripii watch notification: {title}: {body}");
            return Ok(());
        };
        let mut child = Command::new(prog)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("failed to launch '{prog}': {e}"))?;
        wait_with_timeout(&mut child, NOTIFY_TIMEOUT)
    }
}

/// Builds the platform-specific notification command and arguments.
///
/// All dynamic values are passed exclusively via `argv` — never interpolated
/// into AppleScript or shell strings.
pub(crate) fn build_notify_command(title: &str, body: &str) -> Option<(&'static str, Vec<String>)> {
    #[cfg(target_os = "macos")]
    {
        Some((
            "osascript",
            vec![
                "-e".to_string(),
                "on run argv".to_string(),
                "-e".to_string(),
                "display notification (item 2 of argv) with title (item 1 of argv)".to_string(),
                "-e".to_string(),
                "end run".to_string(),
                "--".to_string(),
                title.to_string(),
                body.to_string(),
            ],
        ))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Some((
            "notify-send",
            vec![
                "--".to_string(),
                title.to_string(),
                escape_pango_markup(body),
            ],
        ))
    }
    #[cfg(not(unix))]
    {
        let _ = (title, body);
        None
    }
}

fn wait_with_timeout(child: &mut Child, timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    return Ok(());
                }
                return Err(format!("notification command exited with status {status}"));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("notification command timed out".to_string());
                }
                thread::sleep(NOTIFY_POLL_INTERVAL);
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed waiting for notification command: {e}"));
            }
        }
    }
}

/// Escapes Pango/HTML markup characters for `notify-send` bodies.
#[cfg_attr(not(all(unix, not(target_os = "macos"))), allow(dead_code))]
pub(crate) fn escape_pango_markup(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Removes all control characters (`< 0x20` and `0x7f`), Unicode bidi
/// overrides/isolates (`U+202A..=U+202E`, `U+2066..=U+2069`), and truncates to `max_chars`.
pub(crate) fn sanitize_filename_for_notify(path: &Path, max_chars: usize) -> String {
    let raw = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string_lossy().into_owned());
    let cleaned: String = raw
        .chars()
        .filter(|&c| {
            let code = c as u32;
            code >= 0x20
                && code != 0x7f
                && !c.is_control()
                && !matches!(code, 0x202A..=0x202E | 0x2066..=0x2069)
        })
        .take(max_chars)
        .collect();
    if cleaned.is_empty() {
        "file".to_string()
    } else {
        cleaned
    }
}

/// Strips control characters and Unicode bidi overrides/isolates and truncates
/// a pre-masked display path for safe terminal/JSONL/notification output.
fn sanitize_display_text(text: &str, max_chars: Option<usize>) -> String {
    let cleaned: String = sanitize_terminal(text)
        .chars()
        .filter(|&c| !matches!(c as u32, 0x202A..=0x202E | 0x2066..=0x2069))
        .collect();
    match max_chars {
        Some(limit) => cleaned.chars().take(limit).collect(),
        None => cleaned,
    }
}

/// Formats a masked, sanitized relative path against the matching watch root.
fn safe_display_path(scanner: &Scanner, path: &Path, roots: &[PathBuf]) -> String {
    let display = roots
        .iter()
        .find_map(|root| {
            if root.is_dir() {
                path.strip_prefix(root)
                    .ok()
                    .filter(|r| !r.as_os_str().is_empty())
            } else {
                None
            }
        })
        .unwrap_or(path);
    sanitize_display_text(&scanner.mask_path(display), None)
}

/// Builds a strictly zero-leak notification body containing only the sanitized
/// filename, verdict, findings count, and up to 3 rule IDs.
pub(crate) fn format_notification_body(
    path: &Path,
    verdict: &str,
    findings_count: usize,
    rules: &[String],
) -> String {
    let name = sanitize_filename_for_notify(path, MAX_NOTIFY_NAME_CHARS);
    let shown_rules: Vec<&str> = rules.iter().take(3).map(String::as_str).collect();
    let rules_suffix = if shown_rules.is_empty() {
        String::new()
    } else {
        format!(": {}", shown_rules.join(", "))
    };
    format!("{name} — {verdict} ({findings_count} finding(s){rules_suffix})")
}

/// Returns true for temporary download/editor files that should be ignored
/// until renamed to their final path.
pub(crate) fn is_temp_download_file(path: &Path) -> bool {
    if let Some(name) = path.file_name().and_then(|n| n.to_str())
        && name.ends_with('~')
    {
        return true;
    }
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            let lower = ext.to_ascii_lowercase();
            TEMP_EXTENSIONS.contains(&lower.as_str())
        })
}

/// State machine tracking known and pending (stabilizing) files.
pub(crate) struct WatchState {
    known: HashMap<PathBuf, FileStamp>,
    pending: HashMap<PathBuf, FileStamp>,
}

impl WatchState {
    pub(crate) fn new() -> Self {
        Self {
            known: HashMap::new(),
            pending: HashMap::new(),
        }
    }

    /// Snapshots existing files into `known` so they do not trigger alerts.
    pub(crate) fn snapshot(&mut self, observed: HashMap<PathBuf, FileStamp>) {
        self.known = observed;
        self.pending.clear();
    }

    /// Advances the two-tick stabilization state machine and returns paths
    /// that remained unchanged since the previous tick and should be scanned.
    pub(crate) fn tick(&mut self, observed: &HashMap<PathBuf, FileStamp>) -> Vec<PathBuf> {
        self.known.retain(|p, _| observed.contains_key(p));
        self.pending.retain(|p, _| observed.contains_key(p));

        let mut ready = Vec::new();
        for (path, &stamp) in observed {
            if self.known.get(path) == Some(&stamp) {
                self.pending.remove(path);
                continue;
            }
            if self.pending.get(path) == Some(&stamp) {
                self.pending.remove(path);
                if self.known.len() < MAX_TRACKED_FILES || self.known.contains_key(path) {
                    self.known.insert(path.clone(), stamp);
                }
                ready.push(path.clone());
            } else if self.pending.len() < MAX_TRACKED_FILES || self.pending.contains_key(path) {
                self.pending.insert(path.clone(), stamp);
            }
        }
        ready.sort();
        ready
    }
}

/// Entry point for `veripii watch`.
pub(crate) fn run(
    opts: WatchOptions,
    explicit_config: Option<&Path>,
    overrides: ScannerOverrides,
) -> i32 {
    if opts.paths.is_empty() {
        eprintln!("error: at least one path is required");
        return 2;
    }
    for p in &opts.paths {
        if !p.exists() {
            eprintln!(
                "error: watch path does not exist: {}",
                sanitize_terminal(&p.to_string_lossy())
            );
            return 2;
        }
    }
    let cwd = match std::env::current_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: cannot determine current directory: {e}");
            return 2;
        }
    };
    let scanner = match Scanner::new_with_overrides(&cwd, explicit_config, overrides) {
        Ok(s) => s,
        Err(msg) => {
            eprintln!("error: {msg}");
            return 2;
        }
    };
    let notifier = SystemNotifier;
    let mut out = std::io::stdout();
    let mut err = std::io::stderr();
    match run_with_notifier(&scanner, &opts, &notifier, &mut out, &mut err) {
        Ok(summary) => {
            let _ = writeln!(
                err,
                "veripii watch stopped: {} event(s) scanned, {} alert(s).",
                summary.events_scanned, summary.alerts
            );
            0
        }
        Err(msg) => {
            let _ = writeln!(err, "error: {msg}");
            2
        }
    }
}

pub(crate) fn run_with_notifier<N, WOut, WErr>(
    scanner: &Scanner,
    opts: &WatchOptions,
    notifier: &N,
    out: &mut WOut,
    err: &mut WErr,
) -> Result<WatchSummary, String>
where
    N: Notifier,
    WOut: Write,
    WErr: Write,
{
    let interval = Duration::from_secs(opts.interval_secs.clamp(1, 3600));
    let deadline = opts
        .duration_secs
        .and_then(|s| Instant::now().checked_add(Duration::from_secs(s)));
    // Canonicalize watch roots so symlinked roots (e.g. /tmp -> /private/tmp on macOS) work
    // while symlinks inside watched directories remain strictly ignored.
    let roots: Vec<PathBuf> = opts
        .paths
        .iter()
        .map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
        .collect();
    let mut state = WatchState::new();
    let mut summary = WatchSummary::default();
    let mut warned_dirs: HashSet<PathBuf> = HashSet::new();
    let mut warned_max_tracked = false;

    let initial = collect_files(
        &roots,
        scanner,
        opts.no_recursive,
        opts.max_depth,
        &mut warned_dirs,
        &mut warned_max_tracked,
        err,
    );
    if opts.scan_existing {
        let mut initial_paths: Vec<PathBuf> = initial.keys().cloned().collect();
        initial_paths.sort();
        state.snapshot(initial);
        for path in initial_paths {
            if process_file(
                scanner,
                &path,
                &roots,
                opts,
                notifier,
                out,
                err,
                &mut summary,
            ) {
                return Ok(summary);
            }
        }
    } else {
        state.snapshot(initial);
    }

    loop {
        if let Some(limit) = opts.max_events
            && summary.events_scanned >= limit
        {
            break;
        }
        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            break;
        }

        let sleep_dur = match deadline {
            Some(dl) => {
                let rem = dl.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break;
                }
                interval.min(rem)
            }
            None => interval,
        };
        thread::sleep(sleep_dur);

        let observed = collect_files(
            &roots,
            scanner,
            opts.no_recursive,
            opts.max_depth,
            &mut warned_dirs,
            &mut warned_max_tracked,
            err,
        );
        let ready = state.tick(&observed);
        for path in ready {
            if process_file(
                scanner,
                &path,
                &roots,
                opts,
                notifier,
                out,
                err,
                &mut summary,
            ) {
                return Ok(summary);
            }
        }
    }

    Ok(summary)
}

/// Scans a single stabilized file in read-only mode. Returns `true` when
/// `--max-events` has been reached and the watcher should stop.
#[allow(clippy::too_many_arguments)]
fn process_file<N, WOut, WErr>(
    scanner: &Scanner,
    path: &Path,
    roots: &[PathBuf],
    opts: &WatchOptions,
    notifier: &N,
    out: &mut WOut,
    err: &mut WErr,
    summary: &mut WatchSummary,
) -> bool
where
    N: Notifier,
    WOut: Write,
    WErr: Write,
{
    let safe_path = safe_display_path(scanner, path, roots);

    // Re-check metadata immediately before reading to guard against symlink swaps.
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return false,
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return false;
    }

    summary.events_scanned = summary.events_scanned.saturating_add(1);

    // Delegate file reading, chunking, container limits (512 MiB), and dangerous
    // binary detection directly to `FsSource` so watch matches `scan fs`.
    let scan = match scanner.scan_file(path) {
        Ok(s) => s,
        Err(msg) => {
            let _ = writeln!(err, "warning: scan failed for {safe_path}: {msg}");
            return opts
                .max_events
                .is_some_and(|limit| summary.events_scanned >= limit);
        }
    };

    // Suppress `skipped: binary` when actual file/container content was read
    // (e.g. a clean archive or database with an inner binary entry). Always report
    // truly unverified files (.iso, .mp4, corrupt archive, size limit, etc.).
    if let Some((_, raw_reason)) = scan
        .skipped
        .iter()
        .find(|(_, reason)| !(reason == "binary" && scan.saw_content))
    {
        let reason = sanitize_display_text(raw_reason, Some(120));
        emit_skipped(opts, out, err, &safe_path, &reason);
    }

    if !scan.hits.is_empty() {
        summary.alerts = summary.alerts.saturating_add(1);
        let verdict = if scan.hits.iter().any(|h| h.verdict == Verdict::HardBlock) {
            "HARD_BLOCK"
        } else if scan.hits.iter().any(|h| h.verdict == Verdict::Block) {
            "BLOCK"
        } else {
            "WARN"
        };
        let rules: Vec<String> = scan
            .hits
            .iter()
            .map(|h| h.rule_id.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let count = scan.hits.len();

        if opts.jsonl {
            let event = json!({
                "event": "finding",
                "path": safe_path,
                "verdict": verdict,
                "findings_count": count,
                "rules": rules,
            });
            let _ = writeln!(out, "{event}");
        } else {
            let _ = writeln!(
                out,
                "[veripii watch] {verdict} {safe_path} ({count} finding(s): {})",
                rules.join(", ")
            );
        }
        let _ = out.flush();

        if opts.notify {
            let masked_name = sanitize_display_text(
                &scanner.mask_path(Path::new(path.file_name().unwrap_or(path.as_os_str()))),
                Some(MAX_NOTIFY_NAME_CHARS),
            );
            let body = format_notification_body(Path::new(&masked_name), verdict, count, &rules);
            if let Err(e) = notifier.send("veripii watch", &body) {
                let _ = writeln!(err, "warning: notification failed: {e}");
            }
        }
    }

    opts.max_events
        .is_some_and(|limit| summary.events_scanned >= limit)
}

fn emit_skipped<WOut: Write, WErr: Write>(
    opts: &WatchOptions,
    out: &mut WOut,
    err: &mut WErr,
    safe_path: &str,
    reason: &str,
) {
    let safe_reason = sanitize_display_text(reason, Some(120));
    if opts.jsonl {
        let event = json!({
            "event": "skipped",
            "path": safe_path,
            "reason": safe_reason,
        });
        let _ = writeln!(out, "{event}");
        let _ = out.flush();
    } else {
        let _ = writeln!(err, "warning: skipped {safe_path}: {safe_reason}");
    }
}

/// Walks the watched roots without following symlinks, skipping `.git/`,
/// special files, temporary download files, and `exclude_paths`.
fn collect_files<WErr: Write>(
    roots: &[PathBuf],
    scanner: &Scanner,
    no_recursive: bool,
    max_depth: Option<usize>,
    warned_dirs: &mut HashSet<PathBuf>,
    warned_max_tracked: &mut bool,
    err: &mut WErr,
) -> HashMap<PathBuf, FileStamp> {
    let mut found = HashMap::new();
    let effective_max_depth = if no_recursive { Some(1) } else { max_depth };

    for root in roots {
        if found.len() >= MAX_TRACKED_FILES {
            if !*warned_max_tracked {
                *warned_max_tracked = true;
                let _ = writeln!(
                    err,
                    "warning: reached MAX_TRACKED_FILES ({MAX_TRACKED_FILES}); additional files are not tracked"
                );
            }
            break;
        }
        let Ok(meta) = fs::symlink_metadata(root) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.file_type().is_file() {
            if !is_temp_download_file(root) && !scanner.is_excluded(root) {
                found.insert(
                    root.clone(),
                    FileStamp {
                        len: meta.len(),
                        mtime: meta.modified().ok(),
                    },
                );
            }
            continue;
        }
        if !meta.file_type().is_dir() {
            continue;
        }

        let mut stack: Vec<(PathBuf, usize)> = vec![(root.clone(), 0)];
        let mut visited_dirs: HashSet<PathBuf> = HashSet::new();
        while let Some((dir, depth)) = stack.pop() {
            if found.len() >= MAX_TRACKED_FILES {
                if !*warned_max_tracked {
                    *warned_max_tracked = true;
                    let _ = writeln!(
                        err,
                        "warning: reached MAX_TRACKED_FILES ({MAX_TRACKED_FILES}); additional files are not tracked"
                    );
                }
                break;
            }
            if !visited_dirs.insert(dir.clone()) {
                continue;
            }
            let entries = match fs::read_dir(&dir) {
                Ok(e) => e,
                Err(e) => {
                    if warned_dirs.insert(dir.clone()) {
                        let safe_dir = safe_display_path(scanner, &dir, roots);
                        let _ = writeln!(err, "warning: could not read directory {safe_dir}: {e}");
                    }
                    continue;
                }
            };
            for entry in entries.flatten() {
                if found.len() >= MAX_TRACKED_FILES {
                    if !*warned_max_tracked {
                        *warned_max_tracked = true;
                        let _ = writeln!(
                            err,
                            "warning: reached MAX_TRACKED_FILES ({MAX_TRACKED_FILES}); additional files are not tracked"
                        );
                    }
                    break;
                }
                let path = entry.path();
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                if ft.is_dir() {
                    if path.file_name().and_then(|n| n.to_str()) == Some(".git") {
                        continue;
                    }
                    let next_depth = depth + 1;
                    if effective_max_depth.is_none_or(|max| next_depth < max) {
                        stack.push((path, next_depth));
                    }
                    continue;
                }
                if !ft.is_file() {
                    continue;
                }
                if is_temp_download_file(&path) {
                    continue;
                }
                let rel_excluded = path
                    .strip_prefix(root)
                    .ok()
                    .is_some_and(|rel| scanner.is_excluded(rel));
                if rel_excluded || scanner.is_excluded(&path) {
                    continue;
                }
                if let Ok(m) = fs::symlink_metadata(&path)
                    && !m.file_type().is_symlink()
                    && m.file_type().is_file()
                {
                    found.insert(
                        path,
                        FileStamp {
                            len: m.len(),
                            mtime: m.modified().ok(),
                        },
                    );
                }
            }
        }
    }

    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const TEST_PAN: &str = concat!("4532", "0151", "1283", "0366");

    #[derive(Default)]
    struct MockNotifier {
        messages: RefCell<Vec<(String, String)>>,
    }

    impl Notifier for MockNotifier {
        fn send(&self, title: &str, body: &str) -> Result<(), String> {
            self.messages
                .borrow_mut()
                .push((title.to_string(), body.to_string()));
            Ok(())
        }
    }

    fn test_scanner(dir: &Path) -> Scanner {
        Scanner::new_with_overrides(dir, None, ScannerOverrides::default()).unwrap()
    }

    #[test]
    fn temp_download_extensions_are_ignored() {
        assert!(is_temp_download_file(Path::new("dump.csv.crdownload")));
        assert!(is_temp_download_file(Path::new("dump.part")));
        assert!(is_temp_download_file(Path::new("dump.download")));
        assert!(is_temp_download_file(Path::new("dump.tmp")));
        assert!(is_temp_download_file(Path::new("dump.partial")));
        assert!(is_temp_download_file(Path::new("file.swp")));
        assert!(is_temp_download_file(Path::new("file.swx")));
        assert!(is_temp_download_file(Path::new("notes.txt~")));
        assert!(!is_temp_download_file(Path::new("dump.csv")));
        assert!(!is_temp_download_file(Path::new("report.pdf")));
    }

    #[test]
    fn two_tick_stabilization_fires_once_per_stable_file() {
        let mut state = WatchState::new();
        let p = PathBuf::from("new.csv");
        let s1 = FileStamp {
            len: 10,
            mtime: Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1)),
        };
        let s2 = FileStamp {
            len: 20,
            mtime: Some(SystemTime::UNIX_EPOCH + Duration::from_secs(2)),
        };

        state.snapshot(HashMap::new());

        // First sighting -> pending, not ready.
        let mut obs = HashMap::new();
        obs.insert(p.clone(), s1);
        assert!(state.tick(&obs).is_empty());

        // Changed on next tick -> still pending with new stamp.
        obs.insert(p.clone(), s2);
        assert!(state.tick(&obs).is_empty());

        // Unchanged -> ready!
        assert_eq!(state.tick(&obs), vec![p.clone()]);

        // Already scanned -> does not re-fire.
        assert!(state.tick(&obs).is_empty());
    }

    #[test]
    fn existing_file_skipped_without_scan_existing_and_scanned_with_flag() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("existing.txt");
        fs::write(&file, format!("card={TEST_PAN}\n")).unwrap();
        let scanner = test_scanner(dir.path());
        let notifier = MockNotifier::default();

        // Without --scan-existing: duration stops without scanning existing file.
        let opts_skip = WatchOptions {
            paths: vec![dir.path().to_path_buf()],
            interval_secs: 1,
            scan_existing: false,
            no_recursive: false,
            max_depth: None,
            notify: true,
            jsonl: true,
            max_events: None,
            duration_secs: Some(1),
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let summary =
            run_with_notifier(&scanner, &opts_skip, &notifier, &mut out, &mut err).unwrap();
        assert_eq!(summary.events_scanned, 0);
        assert_eq!(summary.alerts, 0);
        assert!(out.is_empty());
        assert!(notifier.messages.borrow().is_empty());

        // With --scan-existing: immediately scans and emits zero-leak JSONL + notification.
        let opts_scan = WatchOptions {
            scan_existing: true,
            max_events: Some(1),
            ..opts_skip
        };
        let mut out2 = Vec::new();
        let mut err2 = Vec::new();
        let summary2 =
            run_with_notifier(&scanner, &opts_scan, &notifier, &mut out2, &mut err2).unwrap();
        assert_eq!(summary2.events_scanned, 1);
        assert_eq!(summary2.alerts, 1);
        let stdout = String::from_utf8_lossy(&out2);
        assert!(!stdout.contains(TEST_PAN), "raw PAN leaked in JSONL");
        let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
        assert_eq!(parsed["event"], "finding");
        assert_eq!(parsed["findings_count"], 1);
        assert_eq!(notifier.messages.borrow().len(), 1);
        assert!(!notifier.messages.borrow()[0].1.contains(TEST_PAN));
    }

    #[test]
    fn exclude_paths_and_symlinks_are_skipped() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("veripii.toml"),
            "[scan]\nexclude_paths = [\"ignored/**\"]\n",
        )
        .unwrap();
        let ignored_dir = dir.path().join("ignored");
        fs::create_dir_all(&ignored_dir).unwrap();
        fs::write(ignored_dir.join("secret.txt"), format!("card={TEST_PAN}\n")).unwrap();
        let real = dir.path().join("real.txt");
        fs::write(&real, "safe text").unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, dir.path().join("link.txt")).unwrap();

        let scanner = test_scanner(dir.path());
        let mut warned_dirs = HashSet::new();
        let mut warned_max = false;
        let mut err = Vec::new();
        let found = collect_files(
            &[dir.path().to_path_buf()],
            &scanner,
            false,
            None,
            &mut warned_dirs,
            &mut warned_max,
            &mut err,
        );
        assert!(found.contains_key(&real));
        assert!(!found.contains_key(&ignored_dir.join("secret.txt")));
        #[cfg(unix)]
        assert!(!found.contains_key(&dir.path().join("link.txt")));
    }

    #[test]
    fn hostile_filenames_cannot_inject_into_notify_commands() {
        let hostile_applescript = Path::new("evil\" & do shell script \"id.txt");
        let hostile_flag = Path::new("-u critical.txt");

        let body1 = format_notification_body(hostile_applescript, "BLOCK", 1, &["pci.pan".into()]);
        let body2 = format_notification_body(hostile_flag, "BLOCK", 1, &["pci.pan".into()]);

        #[cfg(unix)]
        {
            let (_, args1) = build_notify_command("veripii watch", &body1).unwrap();
            let (_, args2) = build_notify_command("veripii watch", &body2).unwrap();

            // Both Unix platforms must include `--` before untrusted title/body arguments.
            let sep1 = args1.iter().position(|a| a == "--").unwrap();
            let sep2 = args2.iter().position(|a| a == "--").unwrap();
            assert_eq!(args1[sep1 + 1], "veripii watch");
            assert!(args1[sep1 + 2].contains("evil"));
            assert_eq!(args2[sep2 + 1], "veripii watch");
            assert!(args2[sep2 + 2].contains("critical.txt"));
        }
        #[cfg(not(unix))]
        {
            // Non-Unix platforms fall back to stderr with no shell/script invocation.
            assert!(build_notify_command("veripii watch", &body1).is_none());
            assert!(build_notify_command("veripii watch", &body2).is_none());
        }

        // Control chars and Unicode bidi overrides/isolates are stripped.
        let ctrl_name = Path::new("bad\n\r\t\x1b\u{202E}\u{2066}name.txt");
        let cleaned = sanitize_filename_for_notify(ctrl_name, MAX_NOTIFY_NAME_CHARS);
        assert!(!cleaned.chars().any(char::is_control));
        assert!(!cleaned.contains('\u{202E}'));
        assert!(!cleaned.contains('\u{2066}'));

        // Pango/HTML escaping for notify-send bodies.
        assert_eq!(
            escape_pango_markup("a & <b> > c"),
            "a &amp; &lt;b&gt; &gt; c"
        );
    }

    #[test]
    fn pii_in_filename_and_parent_dir_is_masked_everywhere() {
        let dir = tempfile::tempdir().unwrap();
        let email = concat!("alice", "@example-corp", ".org");
        let parent = dir.path().join(format!("dir_{email}"));
        fs::create_dir_all(&parent).unwrap();
        let file = parent.join(format!("client_{TEST_PAN}.txt"));
        fs::write(&file, format!("card={TEST_PAN}\n")).unwrap();

        let scanner = test_scanner(dir.path());
        let notifier = MockNotifier::default();
        let opts = WatchOptions {
            paths: vec![dir.path().to_path_buf()],
            interval_secs: 1,
            scan_existing: true,
            no_recursive: false,
            max_depth: None,
            notify: true,
            jsonl: true,
            max_events: Some(1),
            duration_secs: Some(u64::MAX),
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let summary = run_with_notifier(&scanner, &opts, &notifier, &mut out, &mut err).unwrap();
        assert_eq!(summary.events_scanned, 1);
        assert_eq!(summary.alerts, 1);

        let stdout = String::from_utf8_lossy(&out);
        let stderr = String::from_utf8_lossy(&err);
        assert!(
            !stdout.contains(TEST_PAN),
            "raw PAN leaked in JSONL:\n{stdout}"
        );
        assert!(
            !stdout.contains(email),
            "raw email leaked in JSONL:\n{stdout}"
        );
        assert!(
            !stderr.contains(TEST_PAN),
            "raw PAN leaked in stderr:\n{stderr}"
        );
        assert!(
            !stderr.contains(email),
            "raw email leaked in stderr:\n{stderr}"
        );
        assert!(
            stdout.contains("[REDACTED]"),
            "expected masked path:\n{stdout}"
        );

        let msgs = notifier.messages.borrow();
        assert_eq!(msgs.len(), 1);
        assert!(!msgs[0].1.contains(TEST_PAN), "raw PAN leaked to notify");
        assert!(!msgs[0].1.contains(email), "raw email leaked to notify");
    }

    #[test]
    fn oversized_iso_is_skipped_without_reading_full_contents() {
        let dir = tempfile::tempdir().unwrap();
        let big = dir.path().join("huge.iso");
        let f = fs::File::create(&big).unwrap();
        // Sparse 3 GiB ISO image (uses almost no disk space).
        f.set_len(3 * 1024 * 1024 * 1024).unwrap();

        let scanner = test_scanner(dir.path());
        let notifier = MockNotifier::default();
        let opts = WatchOptions {
            paths: vec![dir.path().to_path_buf()],
            interval_secs: 1,
            scan_existing: true,
            no_recursive: false,
            max_depth: None,
            notify: false,
            jsonl: true,
            max_events: Some(1),
            duration_secs: None,
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let summary = run_with_notifier(&scanner, &opts, &notifier, &mut out, &mut err).unwrap();
        assert_eq!(summary.events_scanned, 1);
        assert_eq!(summary.alerts, 0);
        let stdout = String::from_utf8_lossy(&out);
        let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
        assert_eq!(parsed["event"], "skipped");
    }

    #[test]
    fn exclude_paths_does_not_disable_filename_masking() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("veripii.toml"),
            "[scan]\nexclude_paths = [\"**/*.txt\"]\n",
        )
        .unwrap();
        let file = dir.path().join(format!("client_{TEST_PAN}.csv"));
        fs::write(&file, format!("card\n{TEST_PAN}\n")).unwrap();

        let scanner = test_scanner(dir.path());
        let notifier = MockNotifier::default();
        let opts = WatchOptions {
            paths: vec![dir.path().to_path_buf()],
            interval_secs: 1,
            scan_existing: true,
            no_recursive: false,
            max_depth: None,
            notify: true,
            jsonl: true,
            max_events: Some(1),
            duration_secs: None,
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let summary = run_with_notifier(&scanner, &opts, &notifier, &mut out, &mut err).unwrap();
        assert_eq!(summary.events_scanned, 1);
        assert_eq!(summary.alerts, 1);

        let stdout = String::from_utf8_lossy(&out);
        assert!(
            !stdout.contains(TEST_PAN),
            "raw PAN leaked in JSONL:\n{stdout}"
        );
        assert!(
            stdout.contains("[REDACTED]"),
            "expected masked path:\n{stdout}"
        );
        let msgs = notifier.messages.borrow();
        assert_eq!(msgs.len(), 1);
        assert!(!msgs[0].1.contains(TEST_PAN), "raw PAN leaked to notify");
    }

    #[test]
    fn zip_over_10mib_container_is_scanned_and_alerts() {
        let dir = tempfile::tempdir().unwrap();
        let zip_path = dir.path().join("big_export.zip");
        let file = fs::File::create(&zip_path).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        let opts_stored = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        zip.start_file("pad.bin", opts_stored).unwrap();
        // Store 12 MiB of harmless padding so the zip file itself is > 10 MiB.
        let chunk = vec![b'A'; 1024 * 1024];
        for _ in 0..12 {
            std::io::Write::write_all(&mut zip, &chunk).unwrap();
        }
        zip.start_file("cards.txt", opts_stored).unwrap();
        std::io::Write::write_all(&mut zip, format!("card={TEST_PAN}\n").as_bytes()).unwrap();
        zip.finish().unwrap();

        assert!(fs::metadata(&zip_path).unwrap().len() > 10 * 1024 * 1024);

        let scanner = test_scanner(dir.path());
        let notifier = MockNotifier::default();
        let opts = WatchOptions {
            paths: vec![dir.path().to_path_buf()],
            interval_secs: 1,
            scan_existing: true,
            no_recursive: false,
            max_depth: None,
            notify: false,
            jsonl: true,
            max_events: Some(1),
            duration_secs: None,
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let summary = run_with_notifier(&scanner, &opts, &notifier, &mut out, &mut err).unwrap();
        assert_eq!(summary.events_scanned, 1);
        assert_eq!(
            summary.alerts, 1,
            "expected alert for >10 MiB zip container"
        );
        let stdout = String::from_utf8_lossy(&out);
        assert!(!stdout.contains(TEST_PAN));
        assert!(stdout.contains("pci.pan"));
    }

    #[test]
    fn nul_byte_file_emits_skipped_event() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("blob.dat");
        fs::write(&bin, [0u8, 1, 2, 3, 4]).unwrap();

        let scanner = test_scanner(dir.path());
        let notifier = MockNotifier::default();
        let opts = WatchOptions {
            paths: vec![dir.path().to_path_buf()],
            interval_secs: 1,
            scan_existing: true,
            no_recursive: false,
            max_depth: None,
            notify: false,
            jsonl: true,
            max_events: Some(1),
            duration_secs: None,
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let _ = run_with_notifier(&scanner, &opts, &notifier, &mut out, &mut err).unwrap();
        let stdout = String::from_utf8_lossy(&out);
        assert!(
            stdout.contains("\"event\":\"skipped\""),
            "expected skipped event in JSONL:\n{stdout}"
        );
    }

    #[test]
    fn clean_zip_emits_no_skipped_binary_while_corrupt_zip_and_iso_emit_skipped() {
        let dir = tempfile::tempdir().unwrap();

        // 1. Clean ZIP containing readable text + an inner binary blob -> no `skipped: binary`.
        let clean_zip = dir.path().join("clean.zip");
        {
            let file = fs::File::create(&clean_zip).unwrap();
            let mut zip = zip::ZipWriter::new(file);
            let opts = zip::write::SimpleFileOptions::default();
            zip.start_file("readme.txt", opts).unwrap();
            std::io::Write::write_all(&mut zip, b"hello clean archive\n").unwrap();
            zip.start_file("icon.bin", opts).unwrap();
            std::io::Write::write_all(&mut zip, &[0u8, 1, 2, 3, 4, 255]).unwrap();
            zip.finish().unwrap();
        }

        // 2. Corrupt ZIP -> must emit `"event":"skipped"`.
        let corrupt_zip = dir.path().join("broken.zip");
        fs::write(&corrupt_zip, b"PK\x03\x04not a real zip archive").unwrap();

        // 3. Unreadable `.iso` -> must emit `"event":"skipped"`.
        let iso = dir.path().join("disk.iso");
        fs::write(&iso, [0u8, 1, 2, 3, 4]).unwrap();

        let scanner = test_scanner(dir.path());
        let notifier = MockNotifier::default();
        let opts = WatchOptions {
            paths: vec![dir.path().to_path_buf()],
            interval_secs: 1,
            scan_existing: true,
            no_recursive: false,
            max_depth: None,
            notify: false,
            jsonl: true,
            max_events: Some(3),
            duration_secs: None,
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let summary = run_with_notifier(&scanner, &opts, &notifier, &mut out, &mut err).unwrap();
        assert_eq!(summary.events_scanned, 3);
        assert_eq!(summary.alerts, 0);

        let stdout = String::from_utf8_lossy(&out);
        let stderr = String::from_utf8_lossy(&err);
        let lines: Vec<serde_json::Value> = stdout
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();

        assert!(
            !lines
                .iter()
                .any(|v| v["path"] == "clean.zip" && v["event"] == "skipped"),
            "clean.zip must not emit skipped: binary:\n{stdout}"
        );
        assert!(
            !stderr.contains("clean.zip"),
            "clean.zip must not warn:\n{stderr}"
        );
        assert!(
            lines
                .iter()
                .any(|v| v["path"] == "broken.zip" && v["event"] == "skipped"),
            "broken.zip must emit skipped:\n{stdout}"
        );
        assert!(
            lines
                .iter()
                .any(|v| v["path"] == "disk.iso" && v["event"] == "skipped"),
            "disk.iso must emit skipped:\n{stdout}"
        );
    }
}
