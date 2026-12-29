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
use zeroize::Zeroizing;

use crate::scanner::{Scanner, ScannerOverrides};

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
            vec!["--".to_string(), title.to_string(), body.to_string()],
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

/// Removes all control characters (`< 0x20` and `0x7f`) and truncates to `max_chars`.
pub(crate) fn sanitize_filename_for_notify(path: &Path, max_chars: usize) -> String {
    let raw = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string_lossy().into_owned());
    let cleaned: String = raw
        .chars()
        .filter(|&c| {
            let code = c as u32;
            code >= 0x20 && code != 0x7f && !c.is_control()
        })
        .take(max_chars)
        .collect();
    if cleaned.is_empty() {
        "file".to_string()
    } else {
        cleaned
    }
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
            eprintln!("error: watch path does not exist: {}", p.display());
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
        .map(|s| Instant::now() + Duration::from_secs(s));
    let mut state = WatchState::new();
    let mut summary = WatchSummary::default();

    let initial = collect_files(&opts.paths, scanner, opts.no_recursive, opts.max_depth);
    if opts.scan_existing {
        let mut initial_paths: Vec<PathBuf> = initial.keys().cloned().collect();
        initial_paths.sort();
        state.snapshot(initial);
        for path in initial_paths {
            if process_file(scanner, &path, opts, notifier, out, err, &mut summary) {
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

        let observed = collect_files(&opts.paths, scanner, opts.no_recursive, opts.max_depth);
        let ready = state.tick(&observed);
        for path in ready {
            if process_file(scanner, &path, opts, notifier, out, err, &mut summary) {
                return Ok(summary);
            }
        }
    }

    Ok(summary)
}

/// Scans a single stabilized file in read-only mode. Returns `true` when
/// `--max-events` has been reached and the watcher should stop.
fn process_file<N, WOut, WErr>(
    scanner: &Scanner,
    path: &Path,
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
    // Re-check metadata immediately before reading to guard against symlink swaps.
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return false,
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return false;
    }

    let bytes = match fs::read(path) {
        Ok(b) => Zeroizing::new(b),
        Err(e) => {
            let _ = writeln!(err, "warning: could not read {}: {e}", path.display());
            return false;
        }
    };

    summary.events_scanned = summary.events_scanned.saturating_add(1);

    let scan = match scanner.scan(&bytes, path) {
        Ok(s) => s,
        Err(msg) => {
            let _ = writeln!(err, "warning: scan failed for {}: {msg}", path.display());
            return opts
                .max_events
                .is_some_and(|limit| summary.events_scanned >= limit);
        }
    };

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
        let safe_name = sanitize_filename_for_notify(path, MAX_NOTIFY_NAME_CHARS);

        if opts.jsonl {
            let event = json!({
                "event": "finding",
                "path": path.display().to_string(),
                "verdict": verdict,
                "findings_count": count,
                "rules": rules,
            });
            let _ = writeln!(out, "{event}");
        } else {
            let _ = writeln!(
                out,
                "[veripii watch] {verdict} {safe_name} ({count} finding(s): {})",
                rules.join(", ")
            );
        }
        let _ = out.flush();

        if opts.notify {
            let body = format_notification_body(path, verdict, count, &rules);
            if let Err(e) = notifier.send("veripii watch", &body) {
                let _ = writeln!(err, "warning: notification failed: {e}");
            }
        }
    }

    opts.max_events
        .is_some_and(|limit| summary.events_scanned >= limit)
}

/// Walks the watched roots without following symlinks, skipping `.git/`,
/// special files, temporary download files, and `exclude_paths`.
fn collect_files(
    roots: &[PathBuf],
    scanner: &Scanner,
    no_recursive: bool,
    max_depth: Option<usize>,
) -> HashMap<PathBuf, FileStamp> {
    let mut found = HashMap::new();
    let effective_max_depth = if no_recursive { Some(1) } else { max_depth };

    for root in roots {
        if found.len() >= MAX_TRACKED_FILES {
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
                break;
            }
            if !visited_dirs.insert(dir.clone()) {
                continue;
            }
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                if found.len() >= MAX_TRACKED_FILES {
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
        let found = collect_files(&[dir.path().to_path_buf()], &scanner, false, None);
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

        let (_, args1) = build_notify_command("veripii watch", &body1).unwrap();
        let (_, args2) = build_notify_command("veripii watch", &body2).unwrap();

        // Both platforms must include `--` before untrusted title/body arguments.
        let sep1 = args1.iter().position(|a| a == "--").unwrap();
        let sep2 = args2.iter().position(|a| a == "--").unwrap();
        assert_eq!(args1[sep1 + 1], "veripii watch");
        assert_eq!(args1[sep1 + 2], body1);
        assert_eq!(args2[sep2 + 1], "veripii watch");
        assert_eq!(args2[sep2 + 2], body2);

        // Control chars are stripped and long names are truncated.
        let ctrl_name = Path::new("bad\n\r\t\x1bname.txt");
        let cleaned = sanitize_filename_for_notify(ctrl_name, MAX_NOTIFY_NAME_CHARS);
        assert!(!cleaned.chars().any(char::is_control));
    }
}
