//! Two-level interactive post-scan explorer (`Screen 1`: file list, `Screen 2`:
//! file details grouped by category) with Zero-Leak defaults, global config
//! exclusions, safe file deletion, in-place redaction, and baseline updates.

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use console::{Color, Key, Style, Term, measure_text_width};
use veripii_core::{
    BaselineEntry, BaselineFile, BaselineFingerprintTracker, CategoryRegistry, Finding,
    RedactedMatch, ReportError, Reporter, ScanSummary, SensitiveText, Verdict,
};
use veripii_reporters::{should_display_finding, should_use_color};
use zeroize::Zeroizing;

use crate::baseline_key;
use crate::cli::{Commands, GlobalOpts, OutputFormat, ScanTarget};
use crate::fs_atomic::{self, OverwritePolicy};
use crate::global_config;
use crate::redact::{self, RedactMode, RedactOptions};
use crate::redact_image::{self, ImageRedactOptions};
use crate::scanner::{Scanner, ScannerOverrides};
use crate::triage::sanitize_terminal;

/// Maximum text file size loaded into memory for live diff & context previews (2 MiB).
const MAX_PREVIEW_BYTES: usize = 2 * 1024 * 1024;
/// Maximum number of changed lines shown inside the inline diff confirmation panel.
const MAX_DIFF_LINES: usize = 6;

const CI_ENV_VARS: &[&str] = &[
    "CI",
    "GITHUB_ACTIONS",
    "GITLAB_CI",
    "TF_BUILD",
    "JENKINS_URL",
    "BUILDKITE",
    "CIRCLECI",
    "TRAVIS",
    "BITBUCKET_BUILD_NUMBER",
    "TEAMCITY_VERSION",
    "CODEBUILD_BUILD_ID",
    "DRONE",
    "WOODPECKER_CI",
    "AZURE_PIPELINES",
];

pub(crate) fn is_ci_value(val: &str) -> bool {
    let trimmed = val.trim();
    !trimmed.is_empty() && trimmed != "0" && !trimmed.eq_ignore_ascii_case("false")
}

pub(crate) fn is_ci_env() -> bool {
    CI_ENV_VARS.iter().any(|name| {
        std::env::var(name)
            .ok()
            .is_some_and(|val| is_ci_value(&val))
    })
}

pub(crate) fn is_interactive_eligible_command(command: &Option<Commands>) -> bool {
    match command {
        None => true,
        Some(Commands::Scan {
            target: None,
            raw_target,
        }) => raw_target.as_deref() != Some("-"),
        Some(Commands::Scan {
            target: Some(ScanTarget::Fs { .. } | ScanTarget::Git { .. } | ScanTarget::Image { .. }),
            ..
        }) => true,
        _ => false,
    }
}

pub(crate) fn might_run_interactive(
    global: &GlobalOpts,
    command: &Option<Commands>,
    effective_interactive: bool,
) -> bool {
    if global.no_interactive
        || global.format != OutputFormat::Human
        || global.write_baseline.is_some()
        || !is_interactive_eligible_command(command)
    {
        return false;
    }
    if global.interactive {
        return true;
    }
    effective_interactive
        && !is_ci_env()
        && std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal()
        && std::io::stderr().is_terminal()
}

pub(crate) fn should_run_interactive(
    global: &GlobalOpts,
    command: &Option<Commands>,
    effective_interactive: bool,
    displayed_active_findings: usize,
) -> bool {
    displayed_active_findings > 0 && might_run_interactive(global, command, effective_interactive)
}

/// Wraps a `Reporter` and records displayed active findings for the
/// post-scan interactive explorer without altering the primary report output.
pub(crate) struct InteractiveCollectorReporter<'a> {
    inner: Box<dyn Reporter + 'a>,
    collected: Arc<Mutex<Vec<Finding>>>,
    ai_enabled: bool,
    show_ai_unconfirmed: bool,
}

impl<'a> InteractiveCollectorReporter<'a> {
    pub(crate) fn new(
        inner: Box<dyn Reporter + 'a>,
        collected: Arc<Mutex<Vec<Finding>>>,
        ai_enabled: bool,
        show_ai_unconfirmed: bool,
    ) -> Self {
        Self {
            inner,
            collected,
            ai_enabled,
            show_ai_unconfirmed,
        }
    }
}

impl Reporter for InteractiveCollectorReporter<'_> {
    fn write_finding(&mut self, finding: &Finding) -> Result<(), ReportError> {
        if finding.inline_allowed != Some(true)
            && matches!(
                finding.verdict,
                Verdict::HardBlock | Verdict::Block | Verdict::Warn
            )
            && should_display_finding(finding.verdict, self.ai_enabled, self.show_ai_unconfirmed)
            && let Ok(mut guard) = self.collected.lock()
        {
            guard.push(finding.clone());
        }
        self.inner.write_finding(finding)
    }

    fn finish(&mut self, summary: &ScanSummary) -> Result<(), ReportError> {
        self.inner.finish(summary)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FileStatus {
    Active,
    Excluded { pattern: String },
    Deleted,
    Redacted,
    Baselined,
}

impl FileStatus {
    fn tag(&self) -> &'static str {
        match self {
            FileStatus::Active => "",
            FileStatus::Excluded { .. } => "[EXCLUDED]",
            FileStatus::Deleted => "[DELETED]",
            FileStatus::Redacted => "[REDACTED]",
            FileStatus::Baselined => "[BASELINED]",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SortMode {
    Severity,
    Count,
    Path,
}

impl SortMode {
    fn next(self) -> Self {
        match self {
            Self::Severity => Self::Count,
            Self::Count => Self::Path,
            Self::Path => Self::Severity,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Severity => "severity",
            Self::Count => "count",
            Self::Path => "path",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Screen {
    FileList,
    FileDetails,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FindingStatus {
    Active,
    Baselined,
    Allowed,
    Redacted,
}

impl FindingStatus {
    fn tag(self) -> &'static str {
        match self {
            Self::Active => "",
            Self::Baselined => "[BASELINED]",
            Self::Allowed => "[ALLOWED]",
            Self::Redacted => "[REDACTED]",
        }
    }
}

struct DetailFinding {
    finding: Finding,
    status: FindingStatus,
    allowed_hash: Option<String>,
}

struct DiffLine {
    line_no: usize,
    /// Original line with ALL detected PII/PCI spans masked (`<{rule_id}:{len}>`), or `<redacted line>`.
    before_masked: Zeroizing<String>,
    /// Original line unmasked (sanitized for terminal); rendered ONLY when `show_values == true`.
    before_raw: Option<Zeroizing<String>>,
    /// Resulting line with any remaining PII/PCI spans (e.g. `veripii:allow`/baseline) masked.
    after_masked: Zeroizing<String>,
    /// Resulting line unmasked (sanitized for terminal); rendered ONLY when `show_values == true`.
    after_raw: Option<Zeroizing<String>>,
    /// Approximate byte offset of the first difference/marker for windowing long lines.
    focus_col: Option<usize>,
}

struct DiffPreview {
    lines: Vec<DiffLine>,
    total_changed_lines: usize,
    total_findings: usize,
    oversized: bool,
    file_len: u64,
    file_modified: Option<SystemTime>,
    /// BLAKE3 hex digest of the exact file contents when the preview was generated (None if > 2 MiB).
    file_hash: Option<String>,
}

#[derive(Default)]
struct FileMaskInfo {
    /// Set when the entire file must be masked (e.g., `composite.pii_table_dump` or unlocated hit).
    mask_all_lines: bool,
    /// 1-based line numbers whose entire content must be masked as `<redacted line>`.
    masked_lines: HashSet<usize>,
    /// Per-line `(start, end, rule_id)` byte spans for ALL hits on that line (any status).
    line_spans: BTreeMap<usize, Vec<(usize, usize, String)>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ImageInfo {
    path: PathBuf,
    format_label: &'static str,
    width: u32,
    height: u32,
    animated: bool,
    file_len: u64,
    file_modified: Option<SystemTime>,
    file_hash: Option<String>,
}

struct ContextCache {
    path: PathBuf,
    lines: Zeroizing<Vec<String>>,
    mask_info: FileMaskInfo,
    image_info: Option<ImageInfo>,
    unavailable_reason: Option<&'static str>,
}

enum ConfirmAction {
    Delete,
    RedactFile {
        preview: Box<DiffPreview>,
    },
    PseudonymizeFile {
        preview: Box<DiffPreview>,
    },
    RedactItem {
        finding_idx: usize,
        rule_id: String,
        line: u32,
        column: u32,
        preview: Box<DiffPreview>,
    },
    RedactImage {
        image_path: PathBuf,
        format_label: &'static str,
        width: u32,
        height: u32,
        finding_count: usize,
        file_len: u64,
        file_modified: Option<SystemTime>,
        file_hash: Option<String>,
    },
    AllowValue {
        rule_id: String,
        len: usize,
        fp_short: String,
        raw_value: Zeroizing<String>,
        cfg_path: PathBuf,
    },
}

struct FileGroup {
    filesystem_source: bool,
    path: PathBuf,
    display_path: String,
    container: Option<PathBuf>,
    commit_oid: Option<String>,
    findings: Vec<DetailFinding>,
    status: FileStatus,
}

impl FileGroup {
    fn protected_source(&self) -> bool {
        !self.filesystem_source
            || self.container.is_some()
            || self.commit_oid.is_some()
            || self
                .findings
                .iter()
                .any(|f| f.finding.rule_id == "binary.archive")
    }

    fn active_counts(&self) -> (usize, usize, usize) {
        if self.status != FileStatus::Active {
            return (0, 0, 0);
        }
        let mut hb = 0usize;
        let mut b = 0usize;
        let mut w = 0usize;
        for df in &self.findings {
            if df.status == FindingStatus::Active {
                match df.finding.verdict {
                    Verdict::HardBlock => hb += 1,
                    Verdict::Block => b += 1,
                    Verdict::Warn => w += 1,
                    Verdict::SuppressedByAi | Verdict::Ignored => {}
                }
            }
        }
        (hb, b, w)
    }

    fn total_active_findings(&self) -> usize {
        let (hb, b, w) = self.active_counts();
        hb + b + w
    }

    fn max_severity(&self) -> u8 {
        let (hb, b, _) = self.active_counts();
        if hb > 0 {
            0
        } else if b > 0 {
            1
        } else {
            2
        }
    }
}

pub(crate) struct InteractiveContext<'a> {
    pub(crate) findings: Vec<Finding>,
    pub(crate) summary: &'a ScanSummary,
    pub(crate) categories: &'a dyn CategoryRegistry,
    pub(crate) global_opts: &'a GlobalOpts,
    pub(crate) config_path: Option<&'a Path>,
    pub(crate) baseline_target: PathBuf,
    pub(crate) baseline_configured: bool,
    pub(crate) filesystem_source: bool,
    pub(crate) scan_root: Option<PathBuf>,
    pub(crate) scanner_overrides: ScannerOverrides,
    pub(crate) theme: Option<&'a str>,
    pub(crate) warn_exit_code: bool,
    pub(crate) fail_on_inline_allow: bool,
    pub(crate) fail_on_skipped: bool,
}

struct AltScreenGuard {
    active: bool,
    #[cfg(unix)]
    saved_mode: Option<rustix::termios::Termios>,
}

impl AltScreenGuard {
    fn enter(is_tty: bool) -> Self {
        if is_tty {
            let mut err = std::io::stderr();
            // A shell or an earlier program can leave application cursor and keypad
            // modes on. Then arrows arrive as `ESC O A`, so switch both modes off.
            let _ = err.write_all(b"\x1b[?1049h\x1b[?25l\x1b[?1l\x1b>");
            let _ = err.flush();
        }
        Self {
            active: is_tty,
            #[cfg(unix)]
            saved_mode: if is_tty { enter_raw_mode() } else { None },
        }
    }
}

impl Drop for AltScreenGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(saved) = &self.saved_mode {
            let _ = rustix::termios::tcsetattr(
                std::io::stdin(),
                rustix::termios::OptionalActions::Drain,
                saved,
            );
        }
        if self.active {
            let mut err = std::io::stderr();
            let _ = err.write_all(b"\x1b[?25h\x1b[?1049l");
            let _ = err.flush();
        }
    }
}

/// Keeps the terminal in raw mode for the whole session and returns the mode to restore.
///
/// `Term::read_key` switches to raw mode and back for every key. Between two keys the
/// terminal echoes input and buffers lines, so the rest of a key sequence can get lost.
#[cfg(unix)]
fn enter_raw_mode() -> Option<rustix::termios::Termios> {
    use rustix::termios::{OptionalActions, tcgetattr, tcsetattr};
    let stdin = std::io::stdin();
    let saved = tcgetattr(&stdin).ok()?;
    let mut raw = saved.clone();
    raw.make_raw();
    // Keep output processing, so that `\n` still returns to column 1.
    raw.output_modes = saved.output_modes;
    tcsetattr(&stdin, OptionalActions::Drain, &raw).ok()?;
    Some(saved)
}

/// Reads one key and joins the sequences that `console` returns in pieces.
///
/// `console` knows `ESC [ A` but splits `ESC O A` and `ESC [ 1 ; 5 A`. The last letter
/// would then act as a hotkey: `B` baselines a file, `R` redacts it.
fn read_full_key(mut read: impl FnMut() -> std::io::Result<Key>) -> std::io::Result<Key> {
    const MAX_SEQUENCE_CHARS: usize = 32;
    let key = read()?;
    let Key::UnknownEscSeq(mut seq) = key else {
        return Ok(key);
    };
    loop {
        let complete = match seq.as_slice() {
            ['O'] | ['['] => false,
            ['[', rest @ ..] => rest.iter().any(|c| matches!(c, '\x40'..='\x7e')),
            _ => true,
        };
        if complete || seq.len() >= MAX_SEQUENCE_CHARS {
            break;
        }
        match read()? {
            Key::Char(c) => seq.push(c),
            // Not part of the sequence: drop the sequence, keep the key.
            other => return Ok(other),
        }
    }
    Ok(decode_escape_sequence(&seq).unwrap_or(Key::UnknownEscSeq(seq)))
}

fn decode_escape_sequence(seq: &[char]) -> Option<Key> {
    let (last, params) = match seq {
        ['O', last] => (*last, String::new()),
        ['[', params @ .., last] => (*last, params.iter().collect::<String>()),
        _ => return None,
    };
    match last {
        'A' => Some(Key::ArrowUp),
        'B' => Some(Key::ArrowDown),
        'C' => Some(Key::ArrowRight),
        'D' => Some(Key::ArrowLeft),
        'H' => Some(Key::Home),
        'F' => Some(Key::End),
        'M' if seq[0] == 'O' => Some(Key::Enter),
        '~' => match params.split(';').next()? {
            "1" | "7" => Some(Key::Home),
            "4" | "8" => Some(Key::End),
            "5" => Some(Key::PageUp),
            "6" => Some(Key::PageDown),
            _ => None,
        },
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum InputEvent {
    Up,
    Down,
    PageUp,
    PageDown,
    Home,
    End,
    Enter,
    Back,
    Open,
    Exclude,
    UndoExclude,
    Delete,
    Redact,
    RedactFile,
    Pseudonymize,
    Baseline,
    BaselineFile,
    AllowValue,
    ToggleValue,
    ToggleTheme,
    Sort,
    StartFilter,
    SetFilter(String),
    FilterChar(char),
    FilterBackspace,
    Help,
    Yes,
    No,
    Quit,
    Interrupt,
}

enum InputSource {
    Tty(Term),
    Scripted(Vec<String>, usize),
}

impl InputSource {
    fn new(is_tty: bool) -> Self {
        if is_tty {
            Self::Tty(Term::stderr())
        } else {
            let mut buf = String::new();
            let _ = std::io::stdin().read_to_string(&mut buf);
            let tokens = buf.split_whitespace().map(str::to_string).collect();
            Self::Scripted(tokens, 0)
        }
    }

    fn next_event(&mut self, in_filter_mode: bool, in_confirm_mode: bool) -> Option<InputEvent> {
        match self {
            Self::Tty(term) => loop {
                let Ok(key) = read_full_key(|| term.read_key_raw()) else {
                    return None;
                };
                if key == Key::CtrlC {
                    return Some(InputEvent::Interrupt);
                }
                if in_filter_mode {
                    return match key {
                        Key::Enter | Key::Escape => Some(InputEvent::Enter),
                        Key::Backspace => Some(InputEvent::FilterBackspace),
                        Key::Char(c) if !c.is_control() => Some(InputEvent::FilterChar(c)),
                        _ => continue,
                    };
                }
                if in_confirm_mode {
                    return match key {
                        Key::Char('y' | 'Y') => Some(InputEvent::Yes),
                        Key::Char('n' | 'N') | Key::Escape | Key::Enter => Some(InputEvent::No),
                        _ => continue,
                    };
                }
                return match key {
                    Key::ArrowUp | Key::Char('k') => Some(InputEvent::Up),
                    Key::ArrowDown | Key::Char('j') => Some(InputEvent::Down),
                    Key::PageUp => Some(InputEvent::PageUp),
                    Key::PageDown => Some(InputEvent::PageDown),
                    Key::Home => Some(InputEvent::Home),
                    Key::End => Some(InputEvent::End),
                    Key::Enter | Key::ArrowRight => Some(InputEvent::Enter),
                    Key::Escape | Key::ArrowLeft | Key::Backspace => Some(InputEvent::Back),
                    Key::Char('o' | 'O') => Some(InputEvent::Open),
                    Key::Char('-') => Some(InputEvent::Exclude),
                    Key::Char('u' | 'U') => Some(InputEvent::UndoExclude),
                    Key::Char('d' | 'D') => Some(InputEvent::Delete),
                    Key::Char('r') => Some(InputEvent::Redact),
                    Key::Char('R') => Some(InputEvent::RedactFile),
                    Key::Char('p' | 'P') => Some(InputEvent::Pseudonymize),
                    Key::Char('b') => Some(InputEvent::Baseline),
                    Key::Char('B') => Some(InputEvent::BaselineFile),
                    Key::Char('a' | 'A') => Some(InputEvent::AllowValue),
                    Key::Char('v' | 'V') => Some(InputEvent::ToggleValue),
                    Key::Char('t' | 'T') => Some(InputEvent::ToggleTheme),
                    Key::Char('s' | 'S') => Some(InputEvent::Sort),
                    Key::Char('/') => Some(InputEvent::StartFilter),
                    Key::Char('?') => Some(InputEvent::Help),
                    Key::Char('q' | 'Q') => Some(InputEvent::Quit),
                    _ => continue,
                };
            },
            Self::Scripted(tokens, idx) => {
                if *idx >= tokens.len() {
                    return None;
                }
                let tok = tokens[*idx].clone();
                *idx += 1;
                if let Some(query) = tok.strip_prefix('/') {
                    return Some(InputEvent::SetFilter(query.to_string()));
                }
                if tok == "B" {
                    return Some(InputEvent::BaselineFile);
                }
                if tok == "R" {
                    return Some(InputEvent::RedactFile);
                }
                match tok.to_ascii_lowercase().as_str() {
                    "up" | "k" => Some(InputEvent::Up),
                    "down" | "j" => Some(InputEvent::Down),
                    "pgup" | "pageup" => Some(InputEvent::PageUp),
                    "pgdn" | "pagedown" => Some(InputEvent::PageDown),
                    "home" => Some(InputEvent::Home),
                    "end" => Some(InputEvent::End),
                    "enter" | "right" => Some(InputEvent::Enter),
                    "back" | "esc" | "left" | "backspace" => Some(InputEvent::Back),
                    "o" | "open" => Some(InputEvent::Open),
                    "-" => Some(InputEvent::Exclude),
                    "u" => Some(InputEvent::UndoExclude),
                    "d" => Some(InputEvent::Delete),
                    "r" => Some(InputEvent::Redact),
                    "p" | "pseudonymize" => Some(InputEvent::Pseudonymize),
                    "b" => Some(InputEvent::Baseline),
                    "a" => Some(InputEvent::AllowValue),
                    "v" => Some(InputEvent::ToggleValue),
                    "t" | "theme" => Some(InputEvent::ToggleTheme),
                    "s" => Some(InputEvent::Sort),
                    "?" => Some(InputEvent::Help),
                    "y" => Some(InputEvent::Yes),
                    "n" => Some(InputEvent::No),
                    "q" | "quit" => Some(InputEvent::Quit),
                    _ => self.next_event(in_filter_mode, in_confirm_mode),
                }
            }
        }
    }
}

pub(crate) fn glob_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '*' | '?' | '[' | ']' | '{' | '}' => {
                out.push('[');
                out.push(ch);
                out.push(']');
            }
            #[cfg(unix)]
            '\\' => {
                out.push_str("\\\\");
            }
            #[cfg(not(unix))]
            '\\' => {
                out.push('/');
            }
            _ => out.push(ch),
        }
    }
    out
}

fn absolute_path_string(path: &Path) -> String {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    abs.to_string_lossy().into_owned()
}

pub(crate) fn build_exclude_pattern(path: &Path, container: Option<&Path>) -> String {
    if let Some(cont) = container {
        let abs_cont = absolute_path_string(cont);
        let raw_path = path.to_string_lossy();
        let inner = raw_path
            .split_once("!/")
            .map(|(_, rest)| rest)
            .unwrap_or(&raw_path);
        return format!("{}!/{}", glob_escape(&abs_cont), glob_escape(inner));
    }
    let abs = absolute_path_string(path);
    glob_escape(&abs)
}

fn group_findings(
    findings: &[Finding],
    filesystem_source: bool,
    scan_root: Option<&Path>,
) -> Vec<FileGroup> {
    let mut map: BTreeMap<String, FileGroup> = BTreeMap::new();
    for f in findings {
        let key = f.location.path.display().to_string();
        let rel = veripii_reporters::display_relative_path(&f.location.path, scan_root);
        let entry = map.entry(key.clone()).or_insert_with(|| FileGroup {
            filesystem_source,
            path: f.location.path.clone(),
            display_path: sanitize_terminal(&rel),
            container: f.location.container.clone(),
            commit_oid: f.location.commit_oid.clone(),
            findings: Vec::new(),
            status: FileStatus::Active,
        });
        entry.findings.push(DetailFinding {
            finding: f.clone(),
            status: FindingStatus::Active,
            allowed_hash: None,
        });
    }
    map.into_values().collect()
}

fn sort_indices(groups: &[FileGroup], filter: &str, sort: SortMode) -> Vec<usize> {
    let q = filter.trim().to_ascii_lowercase();
    let mut indices: Vec<usize> = (0..groups.len())
        .filter(|&i| q.is_empty() || groups[i].display_path.to_ascii_lowercase().contains(&q))
        .collect();
    indices.sort_by(|&a, &b| {
        let ga = &groups[a];
        let gb = &groups[b];
        match sort {
            SortMode::Severity => (
                ga.max_severity(),
                std::cmp::Reverse(ga.total_active_findings()),
                &ga.display_path,
            )
                .cmp(&(
                    gb.max_severity(),
                    std::cmp::Reverse(gb.total_active_findings()),
                    &gb.display_path,
                )),
            SortMode::Count => (
                std::cmp::Reverse(ga.total_active_findings()),
                ga.max_severity(),
                &ga.display_path,
            )
                .cmp(&(
                    std::cmp::Reverse(gb.total_active_findings()),
                    gb.max_severity(),
                    &gb.display_path,
                )),
            SortMode::Path => ga.display_path.cmp(&gb.display_path),
        }
    });
    indices
}

fn extract_raw_value_from_file(finding: &Finding) -> Option<Zeroizing<String>> {
    if let Some(ref preview) = finding.redacted.preview {
        return Some(Zeroizing::new(preview.clone()));
    }
    if finding.location.container.is_some()
        || finding.location.commit_oid.is_some()
        || finding.location.is_binary
    {
        return None;
    }
    let line_no = finding.location.line? as usize;
    let col_no = finding.location.column? as usize;
    let len = finding.redacted.length;
    if line_no == 0 || col_no == 0 || len == 0 {
        return None;
    }
    let raw = Zeroizing::new(std::fs::read(&finding.location.path).ok()?);
    if raw.contains(&0) {
        return None;
    }
    let text = std::str::from_utf8(&raw).ok()?;
    let line = text.lines().nth(line_no - 1)?;
    let start = col_no - 1;
    let end = start.saturating_add(len).min(line.len());
    let slice = line.get(start..end)?;
    Some(Zeroizing::new(slice.to_string()))
}

fn delete_regular_file(path: &Path) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("cannot inspect '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "'{}' is a symlink; refusing to delete",
            path.display()
        ));
    }
    if meta.is_dir() || !meta.file_type().is_file() {
        return Err(format!("'{}' is not a regular file", path.display()));
    }
    std::fs::remove_file(path).map_err(|e| format!("cannot delete '{}': {e}", path.display()))
}

fn is_image_place_suffix(suffix: &str) -> bool {
    !suffix.contains("!/")
        && !suffix.contains("::")
        && matches!(
            suffix,
            "ocr" | "metadata" | "exif" | "xmp" | "iptc" | "text_chunk" | "comment"
        )
}

/// Resolves the backing disk path when `group` represents a standalone image file
/// directly on disk (PNG, JPEG, WebP), NOT inside an archive/container or Git source.
fn redactable_image_disk_path(group: &FileGroup) -> Option<PathBuf> {
    if !group.filesystem_source || group.commit_oid.is_some() {
        return None;
    }
    if group
        .findings
        .iter()
        .any(|f| f.finding.rule_id == "binary.archive")
    {
        return None;
    }
    let disk_path = if let Some(ref cont) = group.container {
        let cont_str = cont.to_string_lossy();
        if cont_str.contains("!/") || cont_str.contains("::") {
            return None;
        }
        let path_str = group.path.to_string_lossy();
        let prefix = format!("{cont_str}!/");
        let suffix = path_str.strip_prefix(&prefix)?;
        if !is_image_place_suffix(suffix) {
            return None;
        }
        cont.clone()
    } else {
        let path_str = group.path.to_string_lossy();
        if path_str.contains("!/") || path_str.contains("::") {
            return None;
        }
        group.path.clone()
    };
    let meta = std::fs::symlink_metadata(&disk_path).ok()?;
    if meta.file_type().is_symlink() || meta.is_dir() || !meta.file_type().is_file() {
        return None;
    }
    if meta.len() > redact_image::MAX_INPUT_BYTES as u64 {
        return None;
    }
    Some(disk_path)
}

fn inspect_redactable_image(group: &FileGroup) -> Option<ImageInfo> {
    let disk_path = redactable_image_disk_path(group)?;
    let meta = std::fs::symlink_metadata(&disk_path).ok()?;
    let file_len = meta.len();
    let file_modified = meta.modified().ok();
    let bytes = Zeroizing::new(std::fs::read(&disk_path).ok()?);
    if !redact_image::is_supported_image_bytes(&bytes) {
        return None;
    }
    let hdr = redact_image::inspect_image_header(&bytes)?;
    let file_hash =
        (bytes.len() <= MAX_PREVIEW_BYTES).then(|| veripii_core::hash_bytes_hex(&bytes));
    Some(ImageInfo {
        path: disk_path,
        format_label: hdr.format_label,
        width: hdr.width,
        height: hdr.height,
        animated: hdr.animated,
        file_len,
        file_modified,
        file_hash,
    })
}

#[cfg(test)]
fn is_redactable_image_file(group: &FileGroup) -> bool {
    inspect_redactable_image(group).is_some_and(|info| !info.animated)
}

fn is_metadata_image_group(group: &FileGroup) -> bool {
    if let Some(ref cont) = group.container {
        let cont_str = cont.to_string_lossy();
        let path_str = group.path.to_string_lossy();
        let prefix = format!("{cont_str}!/");
        if let Some(suffix) = path_str.strip_prefix(&prefix) {
            return matches!(
                suffix,
                "metadata" | "exif" | "xmp" | "iptc" | "text_chunk" | "comment"
            );
        }
    }
    false
}

fn ensure_scanner<'a>(
    cache: &'a mut Option<Scanner>,
    config_path: Option<&Path>,
    overrides: &ScannerOverrides,
) -> Result<&'a Scanner, String> {
    if cache.is_none() {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let scanner = Scanner::new_with_overrides(&cwd, config_path, overrides.clone())?;
        *cache = Some(scanner);
    }
    Ok(cache.as_ref().expect("scanner just initialized"))
}

fn build_image_confirm(group: &FileGroup, info: ImageInfo) -> Result<ConfirmAction, String> {
    if info.animated {
        return Err(
            "animated images (APNG / animated WebP) are not supported; refusing to silently drop frames (fail-closed)"
                .to_string(),
        );
    }
    Ok(ConfirmAction::RedactImage {
        image_path: info.path,
        format_label: info.format_label,
        width: info.width,
        height: info.height,
        finding_count: group.total_active_findings(),
        file_len: info.file_len,
        file_modified: info.file_modified,
        file_hash: info.file_hash,
    })
}

fn verify_image_preview_fresh(
    path: &Path,
    file_len: u64,
    file_modified: Option<SystemTime>,
    file_hash: Option<&str>,
) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("cannot inspect '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "'{}' is a symlink; refusing to overwrite",
            path.display()
        ));
    }
    if meta.is_dir() || !meta.file_type().is_file() {
        return Err(format!("'{}' is not a regular file", path.display()));
    }
    if meta.len() != file_len || meta.modified().ok() != file_modified {
        return Err("file changed since preview; refusing to write stale edit".to_string());
    }
    if let Some(expected_hash) = file_hash {
        let bytes = Zeroizing::new(
            std::fs::read(path).map_err(|e| format!("cannot read '{}': {e}", path.display()))?,
        );
        if veripii_core::hash_bytes_hex(&bytes) != expected_hash {
            return Err("file changed since preview; refusing to write stale edit".to_string());
        }
    }
    Ok(())
}

/// Replaces byte ranges `(start, end, rule_id)` in `line` with `<rule_id:len>` so raw
/// PII/PCI never reaches the terminal when `show_values == false`.
/// Overlapping or touching ranges are merged so no tail bytes from a second span can leak.
fn mask_line_with_spans(line: &str, spans: &[(usize, usize, &str)]) -> String {
    if spans.is_empty() {
        return sanitize_terminal(line);
    }
    let mut sorted: Vec<(usize, usize, &str)> = spans.to_vec();
    sorted.sort_by_key(|s| (s.0, s.1));
    let mut merged: Vec<(usize, usize, String)> = Vec::with_capacity(sorted.len());
    for (start, end, rule_id) in sorted {
        if start > line.len()
            || end > line.len()
            || start >= end
            || !line.is_char_boundary(start)
            || !line.is_char_boundary(end)
        {
            return "<redacted line>".to_string();
        }
        if let Some(last) = merged.last_mut()
            && start <= last.1
        {
            if end > last.1 {
                last.1 = end;
            }
            continue;
        }
        merged.push((start, end, sanitize_terminal(rule_id)));
    }
    let mut out = String::with_capacity(line.len());
    let mut at = 0usize;
    for (start, end, rule) in merged {
        out.push_str(&sanitize_terminal(&line[at..start]));
        out.push_str(&format!("<{rule}:{}>", end - start));
        at = end;
    }
    out.push_str(&sanitize_terminal(&line[at..]));
    out
}

fn build_file_mask_info(
    scanner: &Scanner,
    text: &str,
    path: &Path,
) -> Result<FileMaskInfo, String> {
    let hits = scanner.scan_all_spans_for_masking(text.as_bytes(), path)?;
    let mut info = FileMaskInfo::default();
    for hit in hits {
        if hit.rule_id == "composite.pii_table_dump" {
            info.mask_all_lines = true;
            continue;
        }
        if hit.rule_id.starts_with("composite.") {
            if let Some(line) = hit.line {
                info.masked_lines.insert(line as usize);
            } else {
                info.mask_all_lines = true;
            }
            continue;
        }
        if let (Some(line), Some(col)) = (hit.line, hit.column)
            && hit.length > 0
            && let Some(start) = (col as usize).checked_sub(1)
        {
            info.line_spans.entry(line as usize).or_default().push((
                start,
                start.saturating_add(hit.length),
                hit.rule_id,
            ));
        } else if let Some(line) = hit.line {
            info.masked_lines.insert(line as usize);
        } else {
            info.mask_all_lines = true;
        }
    }
    Ok(info)
}

fn build_file_mask_info_excluding_pseudonyms(
    scanner: &Scanner,
    text: &str,
    path: &Path,
) -> Result<FileMaskInfo, String> {
    let hits = scanner.scan_all_spans_for_masking(text.as_bytes(), path)?;
    let lines: Vec<&str> = text.split('\n').collect();
    let mut info = FileMaskInfo::default();
    for hit in hits {
        if hit.rule_id == "composite.pii_table_dump" {
            info.mask_all_lines = true;
            continue;
        }
        if hit.rule_id.starts_with("composite.") {
            if let Some(line) = hit.line {
                info.masked_lines.insert(line as usize);
            } else {
                info.mask_all_lines = true;
            }
            continue;
        }
        if let (Some(line), Some(col)) = (hit.line, hit.column)
            && hit.length > 0
            && let Some(start) = (col as usize).checked_sub(1)
        {
            let end = start.saturating_add(hit.length);
            if hit.rule_id == "contact.email"
                && let Some(line_str) = lines.get((line as usize).saturating_sub(1))
                && let Some(raw_match) = line_str.get(start..end)
                && raw_match.starts_with("user_")
                && raw_match.ends_with("@example.invalid")
            {
                // Generated pseudonym token: safe to display in the `+` diff line.
                continue;
            }
            info.line_spans
                .entry(line as usize)
                .or_default()
                .push((start, end, hit.rule_id));
        } else if let Some(line) = hit.line {
            info.masked_lines.insert(line as usize);
        } else {
            info.mask_all_lines = true;
        }
    }
    Ok(info)
}

fn mask_single_line_with_focus(
    mask_info: &FileMaskInfo,
    line_no: usize,
    line: &str,
    target_orig_byte: Option<usize>,
) -> (String, usize) {
    if mask_info.mask_all_lines || mask_info.masked_lines.contains(&line_no) {
        return ("<redacted line>".to_string(), 0);
    }
    let Some(spans) = mask_info.line_spans.get(&line_no) else {
        let sanitized = sanitize_terminal(line);
        let focus = target_orig_byte
            .filter(|&b| b <= line.len())
            .map(|b| {
                let mut end = b;
                while end > 0 && !line.is_char_boundary(end) {
                    end -= 1;
                }
                sanitize_terminal(&line[..end]).len()
            })
            .unwrap_or(0);
        return (sanitized, focus);
    };
    if spans.is_empty() {
        return (sanitize_terminal(line), 0);
    }

    let mut sorted: Vec<(usize, usize, &str)> =
        spans.iter().map(|(s, e, r)| (*s, *e, r.as_str())).collect();
    sorted.sort_by_key(|s| (s.0, s.1));
    let mut merged: Vec<(usize, usize, String)> = Vec::with_capacity(sorted.len());
    for (start, end, rule_id) in sorted {
        if start > line.len()
            || end > line.len()
            || start >= end
            || !line.is_char_boundary(start)
            || !line.is_char_boundary(end)
        {
            return ("<redacted line>".to_string(), 0);
        }
        if let Some(last) = merged.last_mut()
            && start <= last.1
        {
            if end > last.1 {
                last.1 = end;
            }
            continue;
        }
        merged.push((start, end, sanitize_terminal(rule_id)));
    }

    let mut out = String::with_capacity(line.len());
    let mut at = 0usize;
    let mut focus_out: Option<usize> = None;
    for (start, end, rule) in merged {
        out.push_str(&sanitize_terminal(&line[at..start]));
        if let Some(target) = target_orig_byte
            && focus_out.is_none()
        {
            if target < start {
                let mut t = target;
                while t > at && !line.is_char_boundary(t) {
                    t -= 1;
                }
                focus_out = Some(sanitize_terminal(&line[..t]).len());
            } else if target >= start && target < end {
                focus_out = Some(out.len());
            }
        }
        out.push_str(&format!("<{rule}:{}>", end - start));
        at = end;
    }
    let tail_start = out.len();
    out.push_str(&sanitize_terminal(&line[at..]));
    let focus = focus_out.unwrap_or_else(|| {
        if let Some(target) = target_orig_byte
            && target >= at
            && target <= line.len()
        {
            let mut t = target;
            while t > at && !line.is_char_boundary(t) {
                t -= 1;
            }
            tail_start + sanitize_terminal(&line[at..t]).len()
        } else {
            out.find('<').unwrap_or(0)
        }
    });
    (out, focus)
}

fn mask_single_line(mask_info: &FileMaskInfo, line_no: usize, line: &str) -> String {
    mask_single_line_with_focus(mask_info, line_no, line, None).0
}

fn first_diff_byte(a: &str, b: &str) -> Option<usize> {
    let mut idx = 0usize;
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let limit = ab.len().min(bb.len());
    while idx < limit && ab[idx] == bb[idx] {
        idx += 1;
    }
    if idx < ab.len() || idx < bb.len() {
        while idx > 0 && !a.is_char_boundary(idx) {
            idx -= 1;
        }
        Some(idx)
    } else {
        None
    }
}

fn build_file_diff_preview(
    scanner: &Scanner,
    group: &FileGroup,
    mode: RedactMode,
    pseudonym_key: Option<&[u8; 32]>,
) -> Result<DiffPreview, String> {
    let meta = std::fs::symlink_metadata(&group.path)
        .map_err(|e| format!("cannot inspect '{}': {e}", group.path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "'{}' is a symlink; refusing to overwrite",
            group.path.display()
        ));
    }
    if meta.is_dir() || !meta.file_type().is_file() {
        return Err(format!("'{}' is not a regular file", group.path.display()));
    }
    let file_len = meta.len();
    let file_modified = meta.modified().ok();
    if file_len > MAX_PREVIEW_BYTES as u64 {
        return Ok(DiffPreview {
            lines: Vec::new(),
            total_changed_lines: 0,
            total_findings: group.total_active_findings(),
            oversized: true,
            file_len,
            file_modified,
            file_hash: None,
        });
    }

    let raw = Zeroizing::new(
        std::fs::read(&group.path)
            .map_err(|e| format!("cannot read '{}': {e}", group.path.display()))?,
    );
    if raw.contains(&0) {
        return Err("skipped non-text file during redact".to_string());
    }
    let text =
        std::str::from_utf8(&raw).map_err(|_| "skipped non-text file during redact".to_string())?;
    let file_hash = Some(veripii_core::hash_redacted_line(text));

    let scan = scanner.scan(text.as_bytes(), &group.path)?;
    if !scan.skipped.is_empty() {
        return Err("skipped non-text file during redact".to_string());
    }
    let orig_mask = build_file_mask_info(scanner, text, &group.path)?;

    let opts = RedactOptions {
        mode,
        pseudonym_key,
        ..RedactOptions::default()
    };
    let result = redact::redact_with_options(scanner, text, &group.path, &scan, &opts);
    let after_text = Zeroizing::new(result.text);
    let after_mask = if mode == RedactMode::Pseudonymize {
        build_file_mask_info_excluding_pseudonyms(scanner, &after_text, &group.path)?
    } else {
        build_file_mask_info(scanner, &after_text, &group.path)?
    };

    let orig_lines: Vec<&str> = text.split('\n').collect();
    let new_lines: Vec<&str> = after_text.split('\n').collect();
    let max_lines = orig_lines.len().max(new_lines.len());

    let mut lines = Vec::new();
    let mut total_changed_lines = 0usize;
    for i in 0..max_lines {
        let orig = orig_lines.get(i).copied().unwrap_or("");
        let next = new_lines.get(i).copied().unwrap_or("");
        if orig != next {
            total_changed_lines += 1;
            if lines.len() < MAX_DIFF_LINES {
                let line_no = i + 1;
                let orig_trim = orig.trim_end_matches('\r');
                let next_trim = next.trim_end_matches('\r');
                let before_masked = mask_single_line(&orig_mask, line_no, orig_trim);
                let after_masked = if orig_mask.mask_all_lines {
                    "<redacted line>".to_string()
                } else {
                    mask_single_line(&after_mask, line_no, next_trim)
                };
                let focus_col = first_diff_byte(&before_masked, &after_masked);
                lines.push(DiffLine {
                    line_no,
                    before_masked: Zeroizing::new(before_masked),
                    before_raw: Some(Zeroizing::new(sanitize_terminal(orig_trim))),
                    after_masked: Zeroizing::new(after_masked),
                    after_raw: Some(Zeroizing::new(sanitize_terminal(next_trim))),
                    focus_col,
                });
            }
        }
    }

    Ok(DiffPreview {
        lines,
        total_changed_lines,
        total_findings: result.redacted_count,
        oversized: false,
        file_len,
        file_modified,
        file_hash,
    })
}

fn build_item_diff_preview(
    scanner: &Scanner,
    group: &FileGroup,
    finding_idx: usize,
) -> Result<DiffPreview, String> {
    let meta = std::fs::symlink_metadata(&group.path)
        .map_err(|e| format!("cannot inspect '{}': {e}", group.path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "'{}' is a symlink; refusing to overwrite",
            group.path.display()
        ));
    }
    if meta.is_dir() || !meta.file_type().is_file() {
        return Err(format!("'{}' is not a regular file", group.path.display()));
    }
    let file_len = meta.len();
    let file_modified = meta.modified().ok();
    let f = &group.findings[finding_idx].finding;
    let line_no = f
        .location
        .line
        .ok_or_else(|| "missing line number".to_string())?;
    let col_no = f
        .location
        .column
        .ok_or_else(|| "missing column number".to_string())?;
    let len = f.redacted.length;
    if line_no == 0 || col_no == 0 || len == 0 {
        return Err("invalid finding span".to_string());
    }
    if file_len > MAX_PREVIEW_BYTES as u64 {
        return Ok(DiffPreview {
            lines: Vec::new(),
            total_changed_lines: 1,
            total_findings: 1,
            oversized: true,
            file_len,
            file_modified,
            file_hash: None,
        });
    }

    let raw = Zeroizing::new(
        std::fs::read(&group.path)
            .map_err(|e| format!("cannot read '{}': {e}", group.path.display()))?,
    );
    if raw.contains(&0) {
        return Err("cannot redact binary file in place".to_string());
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| "cannot redact non-UTF-8 file in place".to_string())?;
    let file_hash = Some(veripii_core::hash_redacted_line(text));

    let (line_start, line_end) = find_line_byte_range(text, line_no as usize)
        .ok_or_else(|| format!("line {line_no} no longer exists in file"))?;
    let line_slice = &text[line_start..line_end];
    let start_in_line = (col_no as usize) - 1;
    let end_in_line = start_in_line.saturating_add(len);
    if end_in_line > line_slice.len()
        || !line_slice.is_char_boundary(start_in_line)
        || !line_slice.is_char_boundary(end_in_line)
    {
        return Err("finding byte range does not align with UTF-8 boundaries".to_string());
    }

    let orig_mask = build_file_mask_info(scanner, text, &group.path)?;
    let before_masked =
        if orig_mask.mask_all_lines || orig_mask.masked_lines.contains(&(line_no as usize)) {
            "<redacted line>".to_string()
        } else {
            let mut combined: Vec<(usize, usize, &str)> = orig_mask
                .line_spans
                .get(&(line_no as usize))
                .map(|v| v.iter().map(|(s, e, r)| (*s, *e, r.as_str())).collect())
                .unwrap_or_default();
            combined.push((start_in_line, end_in_line, f.rule_id.as_str()));
            mask_line_with_spans(line_slice, &combined)
        };

    let replacement = format!("[veripii:{}]", f.rule_id);
    let mut after_raw_str = Zeroizing::new(String::with_capacity(
        line_slice.len() + replacement.len().saturating_sub(len),
    ));
    after_raw_str.push_str(&line_slice[..start_in_line]);
    after_raw_str.push_str(&replacement);
    after_raw_str.push_str(&line_slice[end_in_line..]);

    let after_masked =
        if orig_mask.mask_all_lines || orig_mask.masked_lines.contains(&(line_no as usize)) {
            "<redacted line>".to_string()
        } else {
            // Adjust every OTHER span on the line by `delta` and mask them so no sibling PII
            // (including `baseline`, `ignored`, or `veripii:allow`) leaks in the `+` line.
            let delta = replacement.len() as isize - len as isize;
            let mut other_spans: Vec<(usize, usize, &str)> = Vec::new();
            if let Some(spans) = orig_mask.line_spans.get(&(line_no as usize)) {
                for (s, e, r) in spans {
                    if *s < end_in_line && *e > start_in_line {
                        // Mask any remainder of an overlapping span left outside the replaced
                        // target range `[start_in_line, end_in_line)` so zero head/tail bytes leak.
                        if *s < start_in_line {
                            other_spans.push((*s, start_in_line, r.as_str()));
                        }
                        if *e > end_in_line {
                            let ns = (end_in_line as isize + delta).max(0) as usize;
                            let ne = (*e as isize + delta).max(0) as usize;
                            if ne > ns {
                                other_spans.push((ns, ne, r.as_str()));
                            }
                        }
                        continue;
                    }
                    if *e <= start_in_line {
                        other_spans.push((*s, *e, r.as_str()));
                    } else if *s >= end_in_line {
                        let ns = (*s as isize + delta).max(0) as usize;
                        let ne = (*e as isize + delta).max(0) as usize;
                        other_spans.push((ns, ne, r.as_str()));
                    }
                }
            }
            mask_line_with_spans(&after_raw_str, &other_spans)
        };
    let after_raw = Zeroizing::new(sanitize_terminal(&after_raw_str));
    let focus_col = first_diff_byte(&before_masked, &after_masked);

    Ok(DiffPreview {
        lines: vec![DiffLine {
            line_no: line_no as usize,
            before_masked: Zeroizing::new(before_masked),
            before_raw: Some(Zeroizing::new(sanitize_terminal(line_slice))),
            after_masked: Zeroizing::new(after_masked),
            after_raw: Some(after_raw),
            focus_col,
        }],
        total_changed_lines: 1,
        total_findings: 1,
        oversized: false,
        file_len,
        file_modified,
        file_hash,
    })
}

fn verify_preview_fresh(
    path: &Path,
    preview: &DiffPreview,
) -> Result<std::fs::Permissions, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("cannot inspect '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "'{}' is a symlink; refusing to overwrite",
            path.display()
        ));
    }
    if meta.is_dir() || !meta.file_type().is_file() {
        return Err(format!("'{}' is not a regular file", path.display()));
    }
    if meta.len() != preview.file_len || meta.modified().ok() != preview.file_modified {
        return Err("file changed since preview; refusing to write stale edit".to_string());
    }
    Ok(meta.permissions())
}

fn apply_file_edit_with_preview(
    scanner: &Scanner,
    path: &Path,
    preview: &DiffPreview,
    mode: RedactMode,
    pseudonym_key: Option<&[u8; 32]>,
) -> Result<bool, String> {
    let perms = verify_preview_fresh(path, preview)?;
    let raw = Zeroizing::new(
        std::fs::read(path).map_err(|e| format!("cannot read '{}': {e}", path.display()))?,
    );
    if raw.contains(&0) {
        return Ok(false);
    }
    let Ok(text) = std::str::from_utf8(&raw) else {
        return Ok(false);
    };
    if let Some(ref expected_hash) = preview.file_hash {
        let current_hash = veripii_core::hash_redacted_line(text);
        if &current_hash != expected_hash {
            return Err("file changed since preview; refusing to write stale edit".to_string());
        }
    }
    let scan = scanner.scan(text.as_bytes(), path)?;
    if !scan.skipped.is_empty() {
        return Ok(false);
    }
    let opts = RedactOptions {
        mode,
        pseudonym_key,
        ..RedactOptions::default()
    };
    let result = redact::redact_with_options(scanner, text, path, &scan, &opts);
    let out = Zeroizing::new(result.text);
    fs_atomic::write_bytes(path, out.as_bytes(), OverwritePolicy::Force)
        .map_err(|e| e.to_string())?;
    std::fs::set_permissions(path, perms)
        .map_err(|e| format!("cannot restore permissions on '{}': {e}", path.display()))?;
    Ok(true)
}

fn build_context_cache(group: &FileGroup, scanner: Option<&Scanner>) -> ContextCache {
    if let Some(info) = inspect_redactable_image(group) {
        return ContextCache {
            path: group.path.clone(),
            lines: Zeroizing::new(Vec::new()),
            mask_info: FileMaskInfo::default(),
            image_info: Some(info),
            unavailable_reason: None,
        };
    }
    if group.protected_source() {
        return ContextCache {
            path: group.path.clone(),
            lines: Zeroizing::new(Vec::new()),
            mask_info: FileMaskInfo::default(),
            image_info: None,
            unavailable_reason: Some("Preview unavailable for container/Git entry"),
        };
    }
    let meta = match std::fs::symlink_metadata(&group.path) {
        Ok(m) if !m.file_type().is_symlink() && m.file_type().is_file() => m,
        _ => {
            return ContextCache {
                path: group.path.clone(),
                lines: Zeroizing::new(Vec::new()),
                mask_info: FileMaskInfo::default(),
                image_info: None,
                unavailable_reason: Some("Preview unavailable for non-regular file"),
            };
        }
    };
    if meta.len() > MAX_PREVIEW_BYTES as u64 {
        return ContextCache {
            path: group.path.clone(),
            lines: Zeroizing::new(Vec::new()),
            mask_info: FileMaskInfo::default(),
            image_info: None,
            unavailable_reason: Some("Preview unavailable for large file (> 2 MiB)"),
        };
    }
    let Ok(raw) = std::fs::read(&group.path).map(Zeroizing::new) else {
        return ContextCache {
            path: group.path.clone(),
            lines: Zeroizing::new(Vec::new()),
            mask_info: FileMaskInfo::default(),
            image_info: None,
            unavailable_reason: Some("Preview unavailable (cannot read file)"),
        };
    };
    if raw.contains(&0) {
        return ContextCache {
            path: group.path.clone(),
            lines: Zeroizing::new(Vec::new()),
            mask_info: FileMaskInfo::default(),
            image_info: None,
            unavailable_reason: Some("Preview unavailable for binary file"),
        };
    }
    let Ok(text) = std::str::from_utf8(&raw) else {
        return ContextCache {
            path: group.path.clone(),
            lines: Zeroizing::new(Vec::new()),
            mask_info: FileMaskInfo::default(),
            image_info: None,
            unavailable_reason: Some("Preview unavailable for non-UTF-8 file"),
        };
    };
    let Some(scanner) = scanner else {
        return ContextCache {
            path: group.path.clone(),
            lines: Zeroizing::new(Vec::new()),
            mask_info: FileMaskInfo::default(),
            image_info: None,
            unavailable_reason: Some("Preview unavailable (scanner unavailable)"),
        };
    };
    let Ok(mask_info) = build_file_mask_info(scanner, text, &group.path) else {
        return ContextCache {
            path: group.path.clone(),
            lines: Zeroizing::new(Vec::new()),
            mask_info: FileMaskInfo::default(),
            image_info: None,
            unavailable_reason: Some("Preview unavailable (full scan failed)"),
        };
    };

    let lines = Zeroizing::new(
        text.split('\n')
            .map(|l| l.trim_end_matches('\r').to_string())
            .collect(),
    );
    ContextCache {
        path: group.path.clone(),
        lines,
        mask_info,
        image_info: None,
        unavailable_reason: None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResolvedTheme {
    Dark,
    Light,
}

impl ResolvedTheme {
    fn toggle(self) -> Self {
        match self {
            Self::Dark => Self::Light,
            Self::Light => Self::Dark,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Dark => "dark",
            Self::Light => "light",
        }
    }
}

pub(crate) fn resolve_theme(cfg_theme: Option<&str>) -> ResolvedTheme {
    let env_theme = std::env::var("VERIPII_THEME").ok();
    let colorfgbg = std::env::var("COLORFGBG").ok();
    resolve_theme_from(cfg_theme, env_theme.as_deref(), colorfgbg.as_deref())
}

pub(crate) fn resolve_theme_from(
    cfg_theme: Option<&str>,
    env_theme: Option<&str>,
    colorfgbg: Option<&str>,
) -> ResolvedTheme {
    let selected = if let Some(raw) = env_theme.map(str::trim).filter(|s| !s.is_empty()) {
        match raw.to_ascii_lowercase().as_str() {
            "light" => return ResolvedTheme::Light,
            "dark" => return ResolvedTheme::Dark,
            _ => "auto",
        }
    } else if let Some(raw) = cfg_theme.map(str::trim).filter(|s| !s.is_empty()) {
        match raw.to_ascii_lowercase().as_str() {
            "light" => return ResolvedTheme::Light,
            "dark" => return ResolvedTheme::Dark,
            _ => "auto",
        }
    } else {
        "auto"
    };

    debug_assert_eq!(selected, "auto");
    if let Some(raw_fgbg) = colorfgbg
        && let Some(bg) = raw_fgbg
            .rsplit(';')
            .next()
            .and_then(|seg| seg.trim().parse::<u16>().ok())
        && (bg == 7 || bg == 15)
    {
        return ResolvedTheme::Light;
    }
    ResolvedTheme::Dark
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StatusKind {
    Info,
    Success,
    Error,
}

#[derive(Clone)]
struct UiPalette {
    title: Style,
    separator: Style,
    hard_block: Style,
    block: Style,
    warn: Style,
    zero_count: Style,
    category: Style,
    rule_id: Style,
    line_num: Style,
    dir_path: Style,
    file_name: Style,
    status_excluded: Style,
    status_deleted: Style,
    status_redacted: Style,
    status_baselined: Style,
    masked_value: Style,
    revealed_value: Style,
    keycap: Style,
    keycap_action: Style,
    keycap_danger: Style,
    confirm_banner: Style,
    status_success: Style,
    status_info: Style,
    status_error: Style,
    muted: Style,
    selected_bg: Option<u8>,
}

impl UiPalette {
    fn plain() -> Self {
        let plain = Style::new().force_styling(false);
        Self {
            title: plain.clone(),
            separator: plain.clone(),
            hard_block: plain.clone(),
            block: plain.clone(),
            warn: plain.clone(),
            zero_count: plain.clone(),
            category: plain.clone(),
            rule_id: plain.clone(),
            line_num: plain.clone(),
            dir_path: plain.clone(),
            file_name: plain.clone(),
            status_excluded: plain.clone(),
            status_deleted: plain.clone(),
            status_redacted: plain.clone(),
            status_baselined: plain.clone(),
            masked_value: plain.clone(),
            revealed_value: plain.clone(),
            keycap: plain.clone(),
            keycap_action: plain.clone(),
            keycap_danger: plain.clone(),
            confirm_banner: plain.clone(),
            status_success: plain.clone(),
            status_info: plain.clone(),
            status_error: plain.clone(),
            muted: plain,
            selected_bg: None,
        }
    }

    fn dark() -> Self {
        let c = |code: u8| Style::new().fg(Color::Color256(code)).force_styling(true);
        let cb = |code: u8| {
            Style::new()
                .fg(Color::Color256(code))
                .bold()
                .force_styling(true)
        };
        let key = |fg: u8| {
            Style::new()
                .bg(Color::Color256(237))
                .fg(Color::Color256(fg))
                .bold()
                .force_styling(true)
        };
        Self {
            title: cb(81),
            separator: c(240),
            hard_block: cb(203),
            block: cb(208),
            warn: cb(220),
            zero_count: c(242),
            category: cb(177),
            rule_id: cb(81),
            line_num: c(111),
            dir_path: c(246),
            file_name: Style::new().bold().force_styling(true),
            status_excluded: cb(75),
            status_deleted: cb(203),
            status_redacted: cb(114),
            status_baselined: cb(177),
            masked_value: c(244),
            revealed_value: cb(213),
            keycap: key(81),
            keycap_action: key(214),
            keycap_danger: key(203),
            confirm_banner: Style::new()
                .bg(Color::Color256(160))
                .fg(Color::Color256(231))
                .bold()
                .force_styling(true),
            status_success: cb(114),
            status_info: cb(81),
            status_error: cb(203),
            muted: c(246),
            selected_bg: Some(236),
        }
    }

    fn light() -> Self {
        let c = |code: u8| Style::new().fg(Color::Color256(code)).force_styling(true);
        let cb = |code: u8| {
            Style::new()
                .fg(Color::Color256(code))
                .bold()
                .force_styling(true)
        };
        let key = |fg: u8| {
            Style::new()
                .bg(Color::Color256(254))
                .fg(Color::Color256(fg))
                .bold()
                .force_styling(true)
        };
        Self {
            title: cb(25),
            separator: c(248),
            hard_block: cb(160),
            block: cb(166),
            warn: cb(136),
            zero_count: c(245),
            category: cb(127),
            rule_id: cb(30),
            line_num: c(25),
            dir_path: c(242),
            file_name: Style::new().bold().force_styling(true),
            status_excluded: cb(26),
            status_deleted: cb(160),
            status_redacted: cb(28),
            status_baselined: cb(90),
            masked_value: c(244),
            revealed_value: cb(125),
            keycap: key(25),
            keycap_action: key(166),
            keycap_danger: key(160),
            confirm_banner: Style::new()
                .bg(Color::Color256(160))
                .fg(Color::Color256(231))
                .bold()
                .force_styling(true),
            status_success: cb(28),
            status_info: cb(25),
            status_error: cb(160),
            muted: c(242),
            selected_bg: Some(254),
        }
    }

    fn for_theme(theme: ResolvedTheme, use_color: bool) -> Self {
        if !use_color {
            Self::plain()
        } else {
            match theme {
                ResolvedTheme::Dark => Self::dark(),
                ResolvedTheme::Light => Self::light(),
            }
        }
    }
}

fn style_with_bg(style: &Style, bg: Option<u8>, text: &str) -> String {
    match bg {
        Some(code) => style
            .clone()
            .bg(Color::Color256(code))
            .apply_to(text)
            .to_string(),
        None => style.apply_to(text).to_string(),
    }
}

fn split_dir_and_basename(path: &str) -> (&str, &str) {
    if let Some(pos) = path.rfind(['/', '\\']) {
        (&path[..=pos], &path[pos + 1..])
    } else {
        ("", path)
    }
}

fn format_styled_path(path: &str, palette: &UiPalette, bg: Option<u8>) -> String {
    let (dir, base) = split_dir_and_basename(path);
    let mut out = String::new();
    if !dir.is_empty() {
        out.push_str(&style_with_bg(&palette.dir_path, bg, dir));
    }
    if !base.is_empty() {
        out.push_str(&style_with_bg(&palette.file_name, bg, base));
    }
    out
}

fn char_display_width(ch: char) -> usize {
    let mut buf = [0u8; 4];
    measure_text_width(ch.encode_utf8(&mut buf))
}

fn truncate_path_start(path: &str, max_width: usize) -> String {
    if measure_text_width(path) <= max_width {
        return path.to_string();
    }
    if max_width == 0 {
        return String::new();
    }
    if max_width == 1 {
        return "…".to_string();
    }
    let budget = max_width - 1;
    let mut used = 0usize;
    let mut start_byte = path.len();
    for (idx, ch) in path.char_indices().rev() {
        let cw = char_display_width(ch);
        if used + cw > budget {
            break;
        }
        used += cw;
        start_byte = idx;
    }
    format!("…{}", &path[start_byte..])
}

fn wrap_text(text: &str, width: usize) -> Vec<String> {
    let w = width.max(1);
    let mut lines = Vec::new();
    let mut cur = String::new();
    let mut cur_w = 0usize;

    let push_chars = |word: &str, lines: &mut Vec<String>, cur: &mut String, cur_w: &mut usize| {
        for ch in word.chars() {
            let cw = char_display_width(ch);
            if *cur_w + cw > w && !cur.is_empty() {
                lines.push(std::mem::take(cur));
                *cur_w = 0;
            }
            cur.push(ch);
            *cur_w += cw;
        }
    };

    for token in text.split_inclusive(' ') {
        let token_w = measure_text_width(token);
        if cur_w + token_w <= w {
            cur.push_str(token);
            cur_w += token_w;
            continue;
        }
        let trimmed = token.trim_end_matches(' ');
        let trimmed_w = measure_text_width(trimmed);
        if cur_w + trimmed_w <= w {
            cur.push_str(trimmed);
            lines.push(std::mem::take(&mut cur));
            cur_w = 0;
            continue;
        }
        if !cur.is_empty() {
            lines.push(cur.trim_end_matches(' ').to_string());
            cur.clear();
            cur_w = 0;
        }
        if token_w <= w {
            cur.push_str(token);
            cur_w = token_w;
        } else {
            push_chars(token, &mut lines, &mut cur, &mut cur_w);
        }
    }

    if !cur.is_empty() || lines.is_empty() {
        lines.push(cur);
    }
    lines
}

fn pack_segments(segments: &[String], sep: &str, max_width: usize) -> Vec<String> {
    let sep_w = measure_text_width(sep);
    let mut lines = Vec::new();
    let mut cur = String::new();
    let mut cur_w = 0usize;
    for seg in segments {
        let seg_w = measure_text_width(seg);
        if cur.is_empty() {
            cur.push_str(seg);
            cur_w = seg_w;
        } else if cur_w + sep_w + seg_w <= max_width {
            cur.push_str(sep);
            cur.push_str(seg);
            cur_w += sep_w + seg_w;
        } else {
            lines.push(std::mem::take(&mut cur));
            cur.push_str(seg);
            cur_w = seg_w;
        }
    }
    if !cur.is_empty() || lines.is_empty() {
        lines.push(cur);
    }
    lines
}

fn format_count_badge(
    prefix: &str,
    count: usize,
    active_style: &Style,
    palette: &UiPalette,
    bg: Option<u8>,
    padded: bool,
) -> String {
    let text = if padded {
        format!("{prefix}:{count:<3}")
    } else {
        format!("{prefix}:{count}")
    };
    let style = if count > 0 {
        active_style
    } else {
        &palette.zero_count
    };
    style_with_bg(style, bg, &text)
}

fn format_status_tag(status: &FileStatus, palette: &UiPalette, bg: Option<u8>) -> String {
    let tag = status.tag();
    if tag.is_empty() {
        return String::new();
    }
    let style = match status {
        FileStatus::Active => return String::new(),
        FileStatus::Excluded { .. } => &palette.status_excluded,
        FileStatus::Deleted => &palette.status_deleted,
        FileStatus::Redacted => &palette.status_redacted,
        FileStatus::Baselined => &palette.status_baselined,
    };
    style_with_bg(style, bg, tag)
}

fn format_finding_status_tag(status: FindingStatus, palette: &UiPalette, bg: Option<u8>) -> String {
    let tag = status.tag();
    if tag.is_empty() {
        return String::new();
    }
    let style = match status {
        FindingStatus::Active => return String::new(),
        FindingStatus::Baselined => &palette.status_baselined,
        FindingStatus::Allowed => &palette.status_excluded,
        FindingStatus::Redacted => &palette.status_redacted,
    };
    style_with_bg(style, bg, tag)
}

fn format_keycap(key: &str, label: &str, style: &Style) -> String {
    let cap = style.apply_to(format!("[{key}]"));
    if label.is_empty() {
        cap.to_string()
    } else {
        format!("{cap} {label}")
    }
}

struct ViewState<'a> {
    in_filter: bool,
    is_tty: bool,
    rows: usize,
    cols: usize,
    theme: ResolvedTheme,
    palette: &'a UiPalette,
    confirm: Option<&'a ConfirmAction>,
    show_help: bool,
    show_values: bool,
    status_msg: Option<(StatusKind, &'a str)>,
}

fn render_too_small_if_needed(out: &mut impl Write, view: &ViewState) -> std::io::Result<bool> {
    if view.rows >= 10 && view.cols >= 40 {
        return Ok(false);
    }
    let cols = view.cols.max(1);
    let rows = view.rows.max(1);
    let msg = "Terminal too small (need >= 40x10); resize or press [q]";
    let mut lines: Vec<String> = wrap_text(msg, cols)
        .into_iter()
        .take(rows)
        .map(|l| view.palette.status_error.apply_to(l).to_string())
        .collect();
    while lines.len() < rows {
        lines.push(String::new());
    }
    write_frame(out, view.is_tty, &lines)?;
    Ok(true)
}

fn write_frame(out: &mut impl Write, is_tty: bool, lines: &[String]) -> std::io::Result<()> {
    if is_tty {
        write!(out, "\x1b[2J\x1b[H")?;
        for (i, line) in lines.iter().enumerate() {
            if i + 1 < lines.len() {
                writeln!(out, "{line}")?;
            } else {
                write!(out, "{line}")?;
            }
        }
    } else {
        for line in lines {
            writeln!(out, "{line}")?;
        }
    }
    out.flush()
}

fn truncate_to_width(text: &str, max_width: usize) -> String {
    if measure_text_width(text) <= max_width {
        return text.to_string();
    }
    if max_width == 0 {
        return String::new();
    }
    if max_width == 1 {
        return "…".to_string();
    }
    let budget = max_width - 1;
    let mut out = String::new();
    let mut used = 0usize;
    for ch in text.chars() {
        let cw = char_display_width(ch);
        if used + cw > budget {
            break;
        }
        out.push(ch);
        used += cw;
    }
    out.push('…');
    out
}

/// Shows a display-width-bounded window of `text` centered around `focus_byte`,
/// placing `…` on either side that was trimmed.
fn window_around_focus(text: &str, focus_byte: usize, max_width: usize) -> String {
    if measure_text_width(text) <= max_width {
        return text.to_string();
    }
    if max_width == 0 {
        return String::new();
    }
    if max_width == 1 {
        return "…".to_string();
    }
    let mut focus = focus_byte.min(text.len());
    while focus > 0 && !text.is_char_boundary(focus) {
        focus -= 1;
    }
    let prefix_w = measure_text_width(&text[..focus]);
    if prefix_w + 4 < max_width {
        return truncate_to_width(text, max_width);
    }

    let chars: Vec<(usize, char, usize)> = text
        .char_indices()
        .map(|(i, c)| (i, c, char_display_width(c)))
        .collect();
    let focus_idx = chars
        .iter()
        .position(|(i, _, _)| *i >= focus)
        .unwrap_or(chars.len().saturating_sub(1));

    let inner_budget = max_width.saturating_sub(2);
    let left_target = inner_budget / 2;
    let mut left_idx = focus_idx;
    let mut used = 0usize;
    while left_idx > 0 {
        let cw = chars[left_idx - 1].2;
        if used + cw > left_target {
            break;
        }
        left_idx -= 1;
        used += cw;
    }

    let mut right_idx = left_idx;
    let mut total_w = 0usize;
    while right_idx < chars.len() {
        let cw = chars[right_idx].2;
        if total_w + cw > inner_budget {
            break;
        }
        total_w += cw;
        right_idx += 1;
    }
    let rem = inner_budget.saturating_sub(total_w);
    let mut extra = 0usize;
    while left_idx > 0 {
        let cw = chars[left_idx - 1].2;
        if extra + cw > rem {
            break;
        }
        left_idx -= 1;
        extra += cw;
    }

    let left_ellipsis = left_idx > 0;
    let right_ellipsis = right_idx < chars.len();
    let mut out = String::new();
    if left_ellipsis {
        out.push('…');
    }
    for &(_, ch, _) in &chars[left_idx..right_idx] {
        out.push(ch);
    }
    if right_ellipsis {
        out.push('…');
    }
    out
}

fn push_diff_preview_lines(
    view: &ViewState,
    preview: &DiffPreview,
    cols: usize,
    max_diff_rows: usize,
    footer: &mut Vec<String>,
) {
    if max_diff_rows == 0 {
        return;
    }
    let p = view.palette;
    if preview.oversized {
        let msg = format!(
            "  ({} finding(s) will be updated; file > 2 MiB, inline diff skipped)",
            preview.total_findings
        );
        footer.push(p.muted.apply_to(truncate_to_width(&msg, cols)).to_string());
        return;
    }
    if preview.lines.is_empty() {
        footer.push(
            p.muted
                .apply_to(truncate_to_width("  (no changes detected)", cols))
                .to_string(),
        );
        return;
    }
    let cap_rows = max_diff_rows.min(MAX_DIFF_LINES * 2);
    let mut used_rows = 0usize;
    for dl in &preview.lines {
        if used_rows + 2 > cap_rows {
            break;
        }
        let before = if view.show_values {
            dl.before_raw.as_deref().unwrap_or(&dl.before_masked)
        } else {
            &dl.before_masked
        };
        let after = if view.show_values {
            dl.after_raw.as_deref().unwrap_or(&dl.after_masked)
        } else {
            &dl.after_masked
        };
        let prefix_m = format!("- L{}: ", dl.line_no);
        let prefix_p = format!("+ L{}: ", dl.line_no);
        let avail_m = cols.saturating_sub(measure_text_width(&prefix_m));
        let avail_p = cols.saturating_sub(measure_text_width(&prefix_p));
        let focus = if view.show_values {
            first_diff_byte(before, after).unwrap_or(0)
        } else {
            first_diff_byte(before, after).or(dl.focus_col).unwrap_or(0)
        };
        let minus = format!("{prefix_m}{}", window_around_focus(before, focus, avail_m));
        let plus = format!("{prefix_p}{}", window_around_focus(after, focus, avail_p));
        footer.push(p.hard_block.apply_to(minus).to_string());
        footer.push(p.status_redacted.apply_to(plus).to_string());
        used_rows += 2;
    }
    let shown_lines = used_rows / 2;
    if preview.total_changed_lines > shown_lines && used_rows < cap_rows {
        let more = format!(
            "  ... and {} more changed line(s)",
            preview.total_changed_lines - shown_lines
        );
        footer.push(p.muted.apply_to(truncate_to_width(&more, cols)).to_string());
    }
}

fn build_footer_confirm_or_status(
    view: &ViewState,
    selected_path: &str,
    cols: usize,
    max_diff_rows: usize,
    footer: &mut Vec<String>,
) {
    if let Some(action) = view.confirm {
        let msg = match action {
            ConfirmAction::Delete => {
                format!("CONFIRM: Delete file '{selected_path}'? [y/N]")
            }
            ConfirmAction::RedactFile { .. } => {
                format!("CONFIRM: Redact file in place '{selected_path}'? [y/N]")
            }
            ConfirmAction::PseudonymizeFile { .. } => {
                format!("CONFIRM: Pseudonymize file in place '{selected_path}'? [y/N]")
            }
            ConfirmAction::RedactItem {
                rule_id,
                line,
                column,
                ..
            } => format!(
                "CONFIRM: Redact {rule_id} at line {line}:{column} in '{selected_path}'? [y/N]"
            ),
            ConfirmAction::RedactImage {
                format_label,
                width,
                height,
                finding_count,
                ..
            } => format!(
                "CONFIRM: {format_label} {width}x{height} ({finding_count} finding(s)): Overwrite detected PII pixels irreversibly with \"REDACTED BY VERIPII\" and strip all metadata (EXIF/XMP/IPTC). Apply? [y/N]"
            ),
            ConfirmAction::AllowValue {
                rule_id,
                len,
                fp_short,
                cfg_path,
                ..
            } => format!(
                "CONFIRM: Allow this {rule_id} value (len={len}, fp={fp_short}) in ALL files via zero-leak hash in {}? [y/N]",
                sanitize_terminal(&cfg_path.display().to_string())
            ),
        };
        for line in wrap_text(&msg, cols) {
            footer.push(view.palette.confirm_banner.apply_to(line).to_string());
        }
        match action {
            ConfirmAction::RedactFile { preview }
            | ConfirmAction::PseudonymizeFile { preview }
            | ConfirmAction::RedactItem { preview, .. } => {
                push_diff_preview_lines(view, preview, cols, max_diff_rows, footer);
            }
            ConfirmAction::Delete
            | ConfirmAction::RedactImage { .. }
            | ConfirmAction::AllowValue { .. } => {}
        }
    } else if let Some((kind, msg)) = view.status_msg {
        let style = match kind {
            StatusKind::Success => &view.palette.status_success,
            StatusKind::Info => &view.palette.status_info,
            StatusKind::Error => &view.palette.status_error,
        };
        for (i, part) in msg.split('\n').enumerate() {
            let text = if i == 0 {
                format!("Status: {}", sanitize_terminal(part))
            } else {
                sanitize_terminal(part)
            };
            for line in wrap_text(&text, cols) {
                footer.push(style.apply_to(line).to_string());
            }
        }
    }
}

#[cfg(test)]
fn build_screen_1_footer(view: &ViewState, selected_path: Option<&str>) -> Vec<String> {
    build_screen_1_footer_with_budget(view, selected_path, MAX_DIFF_LINES * 2)
}

fn build_screen_1_footer_with_budget(
    view: &ViewState,
    selected_path: Option<&str>,
    max_diff_rows: usize,
) -> Vec<String> {
    let cols = view.cols.max(40);
    let p = view.palette;
    let mut footer = Vec::new();
    footer.push(p.separator.apply_to("─".repeat(cols)).to_string());

    if view.confirm.is_none()
        && let Some(path) = selected_path
    {
        let wrapped = wrap_text(path, cols.saturating_sub(6));
        let (dir, base) = split_dir_and_basename(path);
        let dir_chars = dir.chars().count();
        let mut offset = 0usize;
        for (i, chunk) in wrapped.iter().enumerate() {
            let chunk_chars = chunk.chars().count();
            let prefix = if i == 0 {
                p.muted.apply_to("Path: ").to_string()
            } else {
                "      ".to_string()
            };
            let chunk_end = offset + chunk_chars;
            let styled_chunk = if chunk_end <= dir_chars {
                p.dir_path.apply_to(chunk).to_string()
            } else if offset >= dir_chars {
                p.file_name.apply_to(chunk).to_string()
            } else {
                let split_at = dir_chars - offset;
                let part_dir: String = chunk.chars().take(split_at).collect();
                let part_base: String = chunk.chars().skip(split_at).collect();
                format!(
                    "{}{}",
                    p.dir_path.apply_to(part_dir),
                    p.file_name.apply_to(part_base)
                )
            };
            let _ = base;
            offset = chunk_end;
            footer.push(format!("{prefix}{styled_chunk}"));
        }
    }

    build_footer_confirm_or_status(
        view,
        selected_path.unwrap_or(""),
        cols,
        max_diff_rows,
        &mut footer,
    );

    if view.confirm.is_some() {
        let confirm_keys = vec![
            format_keycap("y", "apply", &p.keycap_action),
            format_keycap("n/Esc/Enter", "cancel", &p.keycap),
        ];
        footer.extend(pack_segments(&confirm_keys, "  ", cols));
    } else if view.show_help {
        let help_items = vec![
            format_keycap("↑/↓", "move", &p.keycap),
            format_keycap("PgUp/PgDn", "page", &p.keycap),
            format_keycap("Home/End", "jump", &p.keycap),
            format_keycap("Enter/→", "details", &p.keycap),
            format_keycap("o", "open file", &p.keycap),
            format_keycap("r", "redact file/image", &p.keycap_action),
            format_keycap("p", "pseudonymize", &p.keycap_action),
            format_keycap("-", "exclude", &p.keycap_action),
            format_keycap("u", "undo", &p.keycap),
            format_keycap("d", "delete", &p.keycap_danger),
            format_keycap("/", "filter", &p.keycap),
            format_keycap("s", "sort", &p.keycap),
            format_keycap("t", "theme", &p.keycap),
            format_keycap("q/Esc", "quit", &p.keycap),
        ];
        footer.extend(pack_segments(&help_items, "  ", cols));
    } else {
        let sep = if cols <= 50 { " " } else { "  " };
        let key_items = if cols <= 50 {
            vec![
                format_keycap("↑/↓", "mv", &p.keycap),
                format_keycap("Enter", "info", &p.keycap),
                format_keycap("o", "open", &p.keycap),
                format_keycap("r", "red", &p.keycap_action),
                format_keycap("p", "psd", &p.keycap_action),
                format_keycap("-", "ex", &p.keycap_action),
                format_keycap("u", "undo", &p.keycap),
                format_keycap("d", "del", &p.keycap_danger),
                format_keycap("/", "flt", &p.keycap),
                format_keycap("s", "srt", &p.keycap),
                format_keycap("t", "thm", &p.keycap),
                format_keycap("?", "", &p.keycap),
                format_keycap("q", "quit", &p.keycap),
            ]
        } else {
            vec![
                format_keycap("↑/↓", "move", &p.keycap),
                format_keycap("Enter", "details", &p.keycap),
                format_keycap("o", "open", &p.keycap),
                format_keycap("r", "redact", &p.keycap_action),
                format_keycap("p", "pseudo", &p.keycap_action),
                format_keycap("-", "excl", &p.keycap_action),
                format_keycap("u", "undo", &p.keycap),
                format_keycap("d", "del", &p.keycap_danger),
                format_keycap("/", "filter", &p.keycap),
                format_keycap("s", "sort", &p.keycap),
                format_keycap("t", "theme", &p.keycap),
                format_keycap("?", "help", &p.keycap),
                format_keycap("q", "quit", &p.keycap),
            ]
        };
        footer.extend(pack_segments(&key_items, sep, cols));
    }

    footer
}

#[allow(clippy::too_many_arguments)]
fn render_screen_1(
    out: &mut impl Write,
    view: &ViewState,
    groups: &[FileGroup],
    visible: &[usize],
    cursor: usize,
    list_scroll: &mut usize,
    sort: SortMode,
    filter: &str,
    scan_root: Option<&Path>,
) -> std::io::Result<usize> {
    if render_too_small_if_needed(out, view)? {
        return Ok(1);
    }
    let rows = view.rows;
    let cols = view.cols;
    let p = view.palette;

    let selected_path = visible
        .get(cursor)
        .map(|&i| groups[i].display_path.as_str());
    let base_footer_len = build_screen_1_footer_with_budget(view, selected_path, 0).len();

    let mut total_hb = 0usize;
    let mut total_b = 0usize;
    let mut total_w = 0usize;
    for &idx in visible {
        let (hb, b, w) = groups[idx].active_counts();
        total_hb += hb;
        total_b += b;
        total_w += w;
    }

    let filter_disp = if view.in_filter {
        format!("/{filter}_")
    } else if filter.is_empty() {
        "(none)".to_string()
    } else {
        format!("/{filter}")
    };

    // Estimate header lines (with scroll indicator computed after body_height).
    let make_header = |scroll_text: String| -> Vec<String> {
        let segments = vec![
            p.title.apply_to("veripii").to_string(),
            p.muted
                .apply_to(format!("files: {}/{}", visible.len(), groups.len()))
                .to_string(),
            format!(
                "{} {} {}",
                format_count_badge("HB", total_hb, &p.hard_block, p, None, false),
                format_count_badge("B", total_b, &p.block, p, None, false),
                format_count_badge("W", total_w, &p.warn, p, None, false),
            ),
            p.muted
                .apply_to(format!("sort: {}", sort.label()))
                .to_string(),
            p.muted
                .apply_to(format!("filter: {filter_disp}"))
                .to_string(),
            p.muted
                .apply_to(format!("theme: {}", view.theme.label()))
                .to_string(),
            p.muted.apply_to(scroll_text).to_string(),
        ];
        let mut h = pack_segments(&segments, "  ", cols);
        if let Some(root) = scan_root {
            let root_str = sanitize_terminal(&root.display().to_string());
            h.push(format!(
                "{}{}",
                p.muted.apply_to("Root: "),
                p.dir_path
                    .apply_to(truncate_path_start(&root_str, cols.saturating_sub(6)))
            ));
        }
        h.push(p.separator.apply_to("━".repeat(cols)).to_string());
        h
    };

    // Initial pass to determine header line count and body_height.
    let placeholder_scroll = if visible.is_empty() {
        "0/0".to_string()
    } else {
        format!("1–{} / {}", visible.len(), visible.len())
    };
    let est_header_len = make_header(placeholder_scroll).len();
    let max_diff_rows = rows.saturating_sub(est_header_len + base_footer_len + 1);
    let footer = build_screen_1_footer_with_budget(view, selected_path, max_diff_rows);
    let body_height = rows.saturating_sub(est_header_len + footer.len()).max(1);

    if visible.is_empty() {
        *list_scroll = 0;
    } else {
        if cursor < *list_scroll {
            *list_scroll = cursor;
        } else if cursor >= *list_scroll + body_height {
            *list_scroll = cursor + 1 - body_height;
        }
        let max_scroll = visible.len().saturating_sub(body_height);
        *list_scroll = (*list_scroll).min(max_scroll);
    }

    let scroll_text = if visible.is_empty() {
        "0/0".to_string()
    } else {
        let start = *list_scroll + 1;
        let end = (*list_scroll + body_height).min(visible.len());
        format!("{start}–{end} / {}", visible.len())
    };
    let header = make_header(scroll_text);
    let body_height = rows.saturating_sub(header.len() + footer.len()).max(1);

    let mut frame = Vec::with_capacity(header.len() + body_height + footer.len());
    frame.extend(header);

    let mut rendered_body = 0usize;
    if visible.is_empty() {
        frame.push(p.muted.apply_to("  (no files match filter)").to_string());
        rendered_body += 1;
    } else {
        let end = (*list_scroll + body_height).min(visible.len());
        for (pos, &idx) in visible[*list_scroll..end].iter().enumerate() {
            let actual_pos = *list_scroll + pos;
            let selected = actual_pos == cursor;
            let bg = if selected { p.selected_bg } else { None };
            let g = &groups[idx];
            let (hb, b, w) = g.active_counts();
            let marker = if selected { "▸" } else { " " };
            let mut line = String::new();
            let marker_style = if selected { &p.title } else { &p.muted };
            line.push_str(&style_with_bg(marker_style, bg, marker));
            line.push_str(&style_with_bg(&p.muted, bg, " "));
            line.push_str(&format_count_badge("HB", hb, &p.hard_block, p, bg, true));
            line.push_str(&style_with_bg(&p.muted, bg, " "));
            line.push_str(&format_count_badge("B", b, &p.block, p, bg, true));
            line.push_str(&style_with_bg(&p.muted, bg, " "));
            line.push_str(&format_count_badge("W", w, &p.warn, p, bg, true));
            let tag_str = format_status_tag(&g.status, p, bg);
            if !tag_str.is_empty() {
                line.push_str(&style_with_bg(&p.muted, bg, " "));
                line.push_str(&tag_str);
            }
            line.push_str(&style_with_bg(&p.muted, bg, " "));
            let prefix_w = measure_text_width(&line);
            let rem_w = cols.saturating_sub(prefix_w);
            let disp_path = truncate_path_start(&g.display_path, rem_w);
            line.push_str(&format_styled_path(&disp_path, p, bg));
            if let Some(bg_code) = bg {
                let vis_w = measure_text_width(&line);
                if vis_w < cols {
                    let pad = " ".repeat(cols - vis_w);
                    line.push_str(
                        &Style::new()
                            .bg(Color::Color256(bg_code))
                            .force_styling(true)
                            .apply_to(&pad)
                            .to_string(),
                    );
                }
            }
            frame.push(line);
            rendered_body += 1;
        }
    }

    while rendered_body < body_height {
        frame.push(String::new());
        rendered_body += 1;
    }

    frame.extend(footer);
    write_frame(out, view.is_tty, &frame)?;
    Ok(body_height)
}

#[cfg(test)]
fn build_screen_2_footer(view: &ViewState, group: &FileGroup) -> Vec<String> {
    build_screen_2_footer_with_budget(view, group, MAX_DIFF_LINES * 2)
}

fn build_screen_2_footer_with_budget(
    view: &ViewState,
    group: &FileGroup,
    max_diff_rows: usize,
) -> Vec<String> {
    let cols = view.cols.max(40);
    let p = view.palette;
    let mut footer = Vec::new();
    footer.push(p.separator.apply_to("─".repeat(cols)).to_string());
    build_footer_confirm_or_status(view, &group.display_path, cols, max_diff_rows, &mut footer);

    if view.confirm.is_some() {
        let confirm_keys = vec![
            format_keycap("y", "apply", &p.keycap_action),
            format_keycap("n/Esc/Enter", "cancel", &p.keycap),
        ];
        footer.extend(pack_segments(&confirm_keys, "  ", cols));
    } else if view.show_help {
        let help_items = vec![
            format_keycap("↑/↓", "select item", &p.keycap),
            format_keycap("PgUp/PgDn", "page", &p.keycap),
            format_keycap("Home/End", "jump", &p.keycap),
            format_keycap("v", "values", &p.keycap),
            format_keycap("b", "ignore in file (baseline)", &p.keycap),
            format_keycap(
                "a",
                "allow everywhere (all & future files)",
                &p.keycap_action,
            ),
            format_keycap("r", "redact item/image", &p.keycap_action),
            format_keycap("R", "redact file", &p.keycap_action),
            format_keycap("p", "pseudonymize", &p.keycap_action),
            format_keycap("u", "undo allow/excl", &p.keycap),
            format_keycap("o", "open file", &p.keycap),
            format_keycap("-", "exclude file", &p.keycap_action),
            format_keycap("d", "delete file", &p.keycap_danger),
            format_keycap("B", "ignore all in file", &p.keycap),
            format_keycap("Esc/←", "back", &p.keycap),
            format_keycap("t", "theme", &p.keycap),
            format_keycap("q", "quit", &p.keycap),
        ];
        footer.extend(pack_segments(&help_items, "  ", cols));
    } else {
        let key_items = vec![
            format_keycap("↑/↓", "select", &p.keycap),
            format_keycap("v", "values", &p.keycap),
            format_keycap("b", "ignore", &p.keycap),
            format_keycap("a", "allow", &p.keycap_action),
            format_keycap("r", "redact", &p.keycap_action),
            format_keycap("R", "redact file", &p.keycap_action),
            format_keycap("p", "pseudo", &p.keycap_action),
            p.separator.apply_to("|").to_string(),
            format_keycap("o", "open", &p.keycap),
            format_keycap("-", "excl", &p.keycap_action),
            format_keycap("d", "del", &p.keycap_danger),
            format_keycap("B", "ign all", &p.keycap_action),
            format_keycap("Esc", "back", &p.keycap),
            format_keycap("t", "theme", &p.keycap),
            format_keycap("?", "help", &p.keycap),
        ];
        footer.extend(pack_segments(&key_items, "  ", cols));
    }

    footer
}

fn ordered_detail_categories(
    group: &FileGroup,
    categories: &dyn CategoryRegistry,
) -> (Vec<(String, Vec<usize>)>, Vec<usize>) {
    let mut by_cat: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, df) in group.findings.iter().enumerate() {
        let cat_name = categories
            .get(&df.finding.category)
            .map(|m| m.display_name.clone())
            .unwrap_or_else(|| df.finding.category.as_str().to_string());
        by_cat.entry(cat_name).or_default().push(idx);
    }

    let mut sorted: Vec<(u8, usize, String, Vec<usize>)> = by_cat
        .into_iter()
        .map(|(cat_name, indices)| {
            let max_sev = indices
                .iter()
                .map(|&i| match group.findings[i].finding.verdict {
                    Verdict::HardBlock => 0,
                    Verdict::Block => 1,
                    _ => 2,
                })
                .min()
                .unwrap_or(2);
            (max_sev, indices.len(), cat_name, indices)
        })
        .collect();
    sorted.sort_by(|a, b| {
        (a.0, std::cmp::Reverse(a.1), &a.2).cmp(&(b.0, std::cmp::Reverse(b.1), &b.2))
    });

    let mut ordered_items = Vec::with_capacity(group.findings.len());
    let mut cats = Vec::with_capacity(sorted.len());
    for (_, _, name, indices) in sorted {
        ordered_items.extend_from_slice(&indices);
        cats.push((name, indices));
    }
    (cats, ordered_items)
}

fn build_context_preview_lines(
    view: &ViewState,
    group: &FileGroup,
    selected_finding: Option<&Finding>,
    context_cache: Option<&ContextCache>,
    show_values: bool,
) -> Vec<String> {
    if view.rows < 18 {
        return Vec::new();
    }
    let cols = view.cols.max(40);
    let p = view.palette;
    let label = "─ Context Preview ";
    let dash_count = cols.saturating_sub(measure_text_width(label));
    let mut lines = Vec::with_capacity(4);
    lines.push(
        p.separator
            .apply_to(format!("{label}{}", "─".repeat(dash_count)))
            .to_string(),
    );

    let Some(cache) = context_cache.filter(|c| c.path == group.path) else {
        lines.push(
            p.muted
                .apply_to(truncate_to_width("  Preview unavailable", cols))
                .to_string(),
        );
        lines.push(String::new());
        lines.push(String::new());
        return lines;
    };

    if let Some(ref img) = cache.image_info {
        let info = format!(
            "  Format: {}  Size: {}x{}  Findings: {}",
            img.format_label,
            img.width,
            img.height,
            group.total_active_findings()
        );
        let hint = if img.animated {
            "  Animated image (APNG/WebP): destructive redaction refused (fail-closed)"
        } else {
            "  Press [r] to destructively redact pixels & strip metadata"
        };
        lines.push(
            p.status_info
                .apply_to(truncate_to_width(&info, cols))
                .to_string(),
        );
        lines.push(p.muted.apply_to(truncate_to_width(hint, cols)).to_string());
        lines.push(String::new());
        return lines;
    }

    if let Some(reason) = cache.unavailable_reason {
        lines.push(
            p.muted
                .apply_to(truncate_to_width(&format!("  {reason}"), cols))
                .to_string(),
        );
        lines.push(String::new());
        lines.push(String::new());
        return lines;
    }

    let Some(line_no) = selected_finding
        .and_then(|f| f.location.line)
        .map(|l| l as usize)
    else {
        lines.push(
            p.muted
                .apply_to(truncate_to_width(
                    "  No line context for selected finding",
                    cols,
                ))
                .to_string(),
        );
        lines.push(String::new());
        lines.push(String::new());
        return lines;
    };

    let format_ctx_line = |ln: usize, is_current: bool| -> String {
        if ln == 0 || ln > cache.lines.len() {
            return String::new();
        }
        let raw_line = &cache.lines[ln - 1];
        let target_orig_col = selected_finding
            .filter(|f| f.location.line == Some(ln as u32))
            .and_then(|f| f.location.column)
            .and_then(|c| (c as usize).checked_sub(1));
        let (content, focus) = if show_values {
            let sanitized = sanitize_terminal(raw_line);
            let f = target_orig_col
                .filter(|&b| b <= raw_line.len())
                .map(|b| {
                    let mut end = b;
                    while end > 0 && !raw_line.is_char_boundary(end) {
                        end -= 1;
                    }
                    sanitize_terminal(&raw_line[..end]).len()
                })
                .unwrap_or(0);
            (sanitized, f)
        } else {
            mask_single_line_with_focus(&cache.mask_info, ln, raw_line, target_orig_col)
        };
        let marker = if is_current { "▸" } else { " " };
        let prefix = format!("{marker} {ln:>4} │ ");
        let avail = cols.saturating_sub(measure_text_width(&prefix));
        let windowed = window_around_focus(&content, focus, avail);
        let truncated = format!("{prefix}{windowed}");
        if is_current {
            if show_values {
                p.revealed_value.apply_to(truncated).to_string()
            } else {
                p.file_name.apply_to(truncated).to_string()
            }
        } else {
            p.muted.apply_to(truncated).to_string()
        }
    };

    lines.push(format_ctx_line(line_no.saturating_sub(1), false));
    lines.push(format_ctx_line(line_no, true));
    lines.push(format_ctx_line(line_no + 1, false));
    lines
}

#[allow(clippy::too_many_arguments)]
fn render_screen_2(
    out: &mut impl Write,
    view: &ViewState,
    group: &FileGroup,
    categories: &dyn CategoryRegistry,
    detail_cursor: usize,
    detail_scroll: &mut usize,
    show_values: bool,
    scan_root: Option<&Path>,
    context_cache: Option<&ContextCache>,
) -> std::io::Result<usize> {
    if render_too_small_if_needed(out, view)? {
        return Ok(1);
    }
    let rows = view.rows;
    let cols = view.cols;
    let p = view.palette;

    let (sorted_cats, ordered_items) = ordered_detail_categories(group, categories);
    let clamped_cursor = if ordered_items.is_empty() {
        0
    } else {
        detail_cursor.min(ordered_items.len() - 1)
    };
    let selected_finding = ordered_items
        .get(clamped_cursor)
        .and_then(|&fi| group.findings.get(fi))
        .map(|df| &df.finding);
    let mut context_lines =
        build_context_preview_lines(view, group, selected_finding, context_cache, show_values);
    let base_footer_len = build_screen_2_footer_with_budget(view, group, 0).len();

    let mut body_lines = Vec::new();
    let mut focus_range: Option<(usize, usize)> = None;
    let mut item_pos = 0usize;

    for (cat_name, indices) in sorted_cats {
        let cat_header_line = body_lines.len();
        let cat_header = format!(
            "{} {}",
            p.category
                .apply_to(format!("[{}]", sanitize_terminal(&cat_name))),
            p.muted.apply_to(format!("({})", indices.len()))
        );
        body_lines.push(cat_header);
        for (pos_in_cat, &fi) in indices.iter().enumerate() {
            let df = &group.findings[fi];
            let f = &df.finding;
            let selected = item_pos == clamped_cursor;
            let bg = if selected { p.selected_bg } else { None };
            let marker = if selected { "▸" } else { " " };
            let marker_style = if selected { &p.title } else { &p.muted };

            let (verdict_label, verdict_style) = match f.verdict {
                Verdict::HardBlock => ("HARD_BLOCK", &p.hard_block),
                Verdict::Block => ("BLOCK", &p.block),
                Verdict::Warn => ("WARN", &p.warn),
                Verdict::SuppressedByAi => ("SUPPRESSED_BY_AI", &p.muted),
                Verdict::Ignored => ("IGNORED", &p.muted),
            };
            let line_str = f
                .location
                .line
                .map(|l| style_with_bg(&p.line_num, bg, &format!(":{l}")))
                .unwrap_or_default();
            let rule_id = sanitize_terminal(&f.rule_id);
            let styled_rule = style_with_bg(&p.rule_id, bg, &rule_id);
            let status_tag = format_finding_status_tag(df.status, p, bg);
            let status_part = if status_tag.is_empty() {
                String::new()
            } else {
                format!("{}{status_tag}", style_with_bg(&p.muted, bg, " "))
            };
            let (val_display, val_style) = if show_values {
                match extract_raw_value_from_file(f) {
                    Some(raw) => (format!("{:?}", sanitize_terminal(&raw)), &p.revealed_value),
                    None => (
                        format!(
                            "[REDACTED:{rule_id} fp={} len={}]",
                            f.redacted.fingerprint, f.redacted.length
                        ),
                        &p.masked_value,
                    ),
                }
            } else {
                (format!("[REDACTED:{rule_id}]"), &p.masked_value)
            };

            let prefix = format!(
                "{}{}{} {}{}{} {} ",
                style_with_bg(marker_style, bg, marker),
                style_with_bg(&p.muted, bg, " "),
                style_with_bg(verdict_style, bg, &format!("[{verdict_label}]")),
                styled_rule,
                line_str,
                status_part,
                style_with_bg(&p.muted, bg, "->"),
            );
            let prefix_w = measure_text_width(&prefix);
            let avail_w = cols.saturating_sub(prefix_w);
            let item_start_line = body_lines.len();
            if avail_w >= 12 && measure_text_width(&val_display) > avail_w {
                let chunks = wrap_text(&val_display, avail_w);
                for (ci, chunk) in chunks.into_iter().enumerate() {
                    let mut row = if ci == 0 {
                        format!("{prefix}{}", style_with_bg(val_style, bg, &chunk))
                    } else {
                        format!(
                            "{}{}",
                            style_with_bg(&p.muted, bg, &" ".repeat(prefix_w)),
                            style_with_bg(val_style, bg, &chunk)
                        )
                    };
                    if let Some(bg_code) = bg {
                        let vis_w = measure_text_width(&row);
                        if vis_w < cols {
                            row.push_str(
                                &Style::new()
                                    .bg(Color::Color256(bg_code))
                                    .force_styling(true)
                                    .apply_to(&" ".repeat(cols - vis_w))
                                    .to_string(),
                            );
                        }
                    }
                    body_lines.push(row);
                }
            } else {
                let mut row = format!("{prefix}{}", style_with_bg(val_style, bg, &val_display));
                if let Some(bg_code) = bg {
                    let vis_w = measure_text_width(&row);
                    if vis_w < cols {
                        row.push_str(
                            &Style::new()
                                .bg(Color::Color256(bg_code))
                                .force_styling(true)
                                .apply_to(&" ".repeat(cols - vis_w))
                                .to_string(),
                        );
                    }
                }
                body_lines.push(row);
            }
            let item_end_line = body_lines.len().saturating_sub(1);
            if selected {
                let top = if pos_in_cat == 0 {
                    cat_header_line
                } else {
                    item_start_line
                };
                focus_range = Some((top, item_end_line));
            }
            item_pos += 1;
        }
    }

    let (hb, b, w) = group.active_counts();
    let item_label = if ordered_items.is_empty() {
        "item 0/0".to_string()
    } else {
        format!("item {}/{}", clamped_cursor + 1, ordered_items.len())
    };

    let build_header = |scroll_text: String| -> Vec<String> {
        let mut header = Vec::new();
        let wrapped = wrap_text(&group.display_path, cols.saturating_sub(6));
        let (dir, _) = split_dir_and_basename(&group.display_path);
        let dir_chars = dir.chars().count();
        let mut offset = 0usize;
        for (i, chunk) in wrapped.iter().enumerate() {
            let chunk_chars = chunk.chars().count();
            let prefix = if i == 0 {
                p.title.apply_to("File: ").to_string()
            } else {
                "      ".to_string()
            };
            let chunk_end = offset + chunk_chars;
            let styled_chunk = if chunk_end <= dir_chars {
                p.dir_path.apply_to(chunk).to_string()
            } else if offset >= dir_chars {
                p.file_name.apply_to(chunk).to_string()
            } else {
                let split_at = dir_chars - offset;
                let part_dir: String = chunk.chars().take(split_at).collect();
                let part_base: String = chunk.chars().skip(split_at).collect();
                format!(
                    "{}{}",
                    p.dir_path.apply_to(part_dir),
                    p.file_name.apply_to(part_base)
                )
            };
            offset = chunk_end;
            header.push(format!("{prefix}{styled_chunk}"));
        }

        let mut summary_segs = vec![
            format!(
                "{} {} {}",
                format_count_badge("HB", hb, &p.hard_block, p, None, false),
                format_count_badge("B", b, &p.block, p, None, false),
                format_count_badge("W", w, &p.warn, p, None, false),
            ),
            if show_values {
                format!(
                    "{}{}",
                    p.muted.apply_to("values: "),
                    p.revealed_value.apply_to("VISIBLE (raw PII)")
                )
            } else {
                format!(
                    "{}{}",
                    p.muted.apply_to("values: "),
                    p.masked_value.apply_to("MASKED")
                )
            },
        ];
        let tag_str = format_status_tag(&group.status, p, None);
        if !tag_str.is_empty() {
            summary_segs.push(format!("{}{tag_str}", p.muted.apply_to("status: ")));
        }
        summary_segs.push(
            p.muted
                .apply_to(format!("theme: {}", view.theme.label()))
                .to_string(),
        );
        if let Some(root) = scan_root {
            let root_str = sanitize_terminal(&root.display().to_string());
            summary_segs.push(p.muted.apply_to(format!("root: {root_str}")).to_string());
        }
        summary_segs.push(p.muted.apply_to(&item_label).to_string());
        summary_segs.push(p.muted.apply_to(scroll_text).to_string());
        header.extend(pack_segments(&summary_segs, "  ", cols));
        header.push(p.separator.apply_to("━".repeat(cols)).to_string());
        header
    };

    let placeholder_scroll = if body_lines.is_empty() {
        "lines 0/0".to_string()
    } else {
        format!("lines 1–{} / {}", body_lines.len(), body_lines.len())
    };
    let est_header_len = build_header(placeholder_scroll).len();
    let min_body = 1usize;
    if view.confirm.is_some()
        && est_header_len + min_body + context_lines.len() + base_footer_len > rows
    {
        context_lines.clear();
    }
    let max_diff_rows = if view.confirm.is_some() {
        rows.saturating_sub(est_header_len + min_body + context_lines.len() + base_footer_len)
    } else {
        0
    };
    let footer = build_screen_2_footer_with_budget(view, group, max_diff_rows);
    let chrome_len = est_header_len + context_lines.len() + footer.len();
    let body_height = rows.saturating_sub(chrome_len).max(1);

    if let Some((top_line, bottom_line)) = focus_range {
        if top_line < *detail_scroll {
            *detail_scroll = top_line;
        } else if bottom_line >= *detail_scroll + body_height {
            *detail_scroll = bottom_line + 1 - body_height;
        }
    }
    let max_scroll = body_lines.len().saturating_sub(body_height);
    *detail_scroll = (*detail_scroll).min(max_scroll);

    let scroll_text = if body_lines.is_empty() {
        "lines 0/0".to_string()
    } else {
        let start = *detail_scroll + 1;
        let end = (*detail_scroll + body_height).min(body_lines.len());
        format!("lines {start}–{end} / {}", body_lines.len())
    };
    let header = build_header(scroll_text);
    let body_height = rows
        .saturating_sub(header.len() + context_lines.len() + footer.len())
        .max(1);

    let mut frame =
        Vec::with_capacity(header.len() + body_height + context_lines.len() + footer.len());
    frame.extend(header);

    let end = (*detail_scroll + body_height).min(body_lines.len());
    let mut rendered = 0usize;
    for line in &body_lines[*detail_scroll..end] {
        frame.push(line.clone());
        rendered += 1;
    }
    while rendered < body_height {
        frame.push(String::new());
        rendered += 1;
    }
    frame.extend(context_lines);
    frame.extend(footer);
    write_frame(out, view.is_tty, &frame)?;
    Ok(body_height)
}

fn terminal_dimensions(is_tty: bool) -> (usize, usize) {
    if is_tty {
        let (r, c) = Term::stderr().size();
        (usize::from(r).max(1), usize::from(c).max(1))
    } else {
        (24, 100)
    }
}

fn selected_detail_finding_idx(
    group: &FileGroup,
    categories: &dyn CategoryRegistry,
    detail_cursor: usize,
) -> Option<usize> {
    let (_, ordered_items) = ordered_detail_categories(group, categories);
    ordered_items
        .get(detail_cursor.min(ordered_items.len().saturating_sub(1)))
        .copied()
}

pub(crate) fn run(ctx: InteractiveContext<'_>) -> i32 {
    let is_tty = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    let use_color = should_use_color(ctx.global_opts.color.into(), is_tty);
    let mut theme = resolve_theme(ctx.theme);

    let baseline_path = sanitize_terminal(&ctx.baseline_target.display().to_string());
    let baseline_hint = (!ctx.baseline_configured).then(|| format!(
        r#"Use --baseline {baseline_path} or set baseline = {baseline_path:?} under [scan] in veripii.toml"#
    ));
    let mut wrote_baseline = false;
    let mut groups = group_findings(
        &ctx.findings,
        ctx.filesystem_source,
        ctx.scan_root.as_deref(),
    );
    let mut sort = SortMode::Severity;
    let mut filter = String::new();
    let mut visible = sort_indices(&groups, &filter, sort);
    let mut cursor = 0usize;
    let mut list_scroll = 0usize;
    let mut detail_cursor = 0usize;
    let mut detail_scroll = 0usize;
    let mut last_body_height: usize;
    let mut screen = Screen::FileList;
    let mut show_values = ctx.global_opts.unsafe_unredacted;
    let mut in_filter = false;
    let mut confirm: Option<ConfirmAction> = None;
    let mut show_help = false;
    let mut status_msg: Option<(StatusKind, String)> = None;

    let mut scanner_cache: Option<Scanner> = None;
    let mut img_scanner_cache: Option<Scanner> = None;
    let mut session_pseudonym_key: Option<Zeroizing<[u8; 32]>> = None;
    let mut context_cache: Option<ContextCache> = None;
    let mut input = InputSource::new(is_tty);
    let alt_guard = AltScreenGuard::enter(is_tty);
    let mut err = std::io::stderr();
    let mut interrupted = false;

    loop {
        if cursor >= visible.len() && !visible.is_empty() {
            cursor = visible.len() - 1;
        }
        let (rows, cols) = terminal_dimensions(is_tty);
        let palette = UiPalette::for_theme(theme, use_color);
        let view = ViewState {
            in_filter,
            is_tty,
            rows,
            cols,
            theme,
            palette: &palette,
            confirm: confirm.as_ref(),
            show_help,
            show_values,
            status_msg: status_msg.as_ref().map(|(k, s)| (*k, s.as_str())),
        };
        let render_res = match screen {
            Screen::FileList => render_screen_1(
                &mut err,
                &view,
                &groups,
                &visible,
                cursor,
                &mut list_scroll,
                sort,
                &filter,
                ctx.scan_root.as_deref(),
            ),
            Screen::FileDetails => {
                if let Some(&idx) = visible.get(cursor) {
                    let count = groups[idx].findings.len();
                    if count > 0 && detail_cursor >= count {
                        detail_cursor = count - 1;
                    }
                    if context_cache
                        .as_ref()
                        .is_none_or(|c| c.path != groups[idx].path)
                    {
                        let scanner_ref = ensure_scanner(
                            &mut scanner_cache,
                            ctx.config_path,
                            &ctx.scanner_overrides,
                        )
                        .ok();
                        context_cache = Some(build_context_cache(&groups[idx], scanner_ref));
                    }
                    render_screen_2(
                        &mut err,
                        &view,
                        &groups[idx],
                        ctx.categories,
                        detail_cursor,
                        &mut detail_scroll,
                        show_values,
                        ctx.scan_root.as_deref(),
                        context_cache.as_ref(),
                    )
                } else {
                    context_cache = None;
                    screen = Screen::FileList;
                    continue;
                }
            }
        };
        match render_res {
            Ok(bh) => last_body_height = bh.max(1),
            Err(_) => break,
        }

        let Some(event) = input.next_event(in_filter, confirm.is_some()) else {
            break;
        };
        if event == InputEvent::Interrupt {
            interrupted = true;
            break;
        }
        status_msg = None;

        if in_filter {
            match event {
                InputEvent::Enter => {
                    in_filter = false;
                }
                InputEvent::FilterChar(c) => {
                    filter.push(c);
                    visible = sort_indices(&groups, &filter, sort);
                    cursor = 0;
                    list_scroll = 0;
                }
                InputEvent::FilterBackspace => {
                    filter.pop();
                    visible = sort_indices(&groups, &filter, sort);
                    cursor = 0;
                    list_scroll = 0;
                }
                _ => {}
            }
            continue;
        }

        if let Some(pending) = confirm.take() {
            match event {
                InputEvent::Yes => {
                    if let Some(&idx) = visible.get(cursor) {
                        match pending {
                            ConfirmAction::Delete => {
                                let g = &mut groups[idx];
                                if g.protected_source() {
                                    status_msg = Some((
                                        StatusKind::Error,
                                        "cannot delete container entries or Git sources (including staged files)"
                                            .to_string(),
                                    ));
                                } else {
                                    match delete_regular_file(&g.path) {
                                        Ok(()) => {
                                            g.status = FileStatus::Deleted;
                                            status_msg = Some((
                                                StatusKind::Success,
                                                format!("deleted {}", g.display_path),
                                            ));
                                        }
                                        Err(msg) => status_msg = Some((StatusKind::Error, msg)),
                                    }
                                }
                            }
                            ConfirmAction::RedactFile { preview } => {
                                let g = &mut groups[idx];
                                if g.protected_source() {
                                    status_msg = Some((
                                        StatusKind::Error,
                                        "cannot redact container entries or Git sources (including staged files)"
                                            .to_string(),
                                    ));
                                } else {
                                    let scanner = match ensure_scanner(
                                        &mut scanner_cache,
                                        ctx.config_path,
                                        &ctx.scanner_overrides,
                                    ) {
                                        Ok(s) => s,
                                        Err(msg) => {
                                            status_msg = Some((StatusKind::Error, msg));
                                            continue;
                                        }
                                    };
                                    match apply_file_edit_with_preview(
                                        scanner,
                                        &g.path,
                                        &preview,
                                        RedactMode::Marker,
                                        None,
                                    ) {
                                        Ok(true) => {
                                            g.status = FileStatus::Redacted;
                                            for df in &mut g.findings {
                                                if df.status == FindingStatus::Active {
                                                    df.status = FindingStatus::Redacted;
                                                }
                                            }
                                            if screen == Screen::FileDetails {
                                                context_cache =
                                                    Some(build_context_cache(g, Some(scanner)));
                                            }
                                            status_msg = Some((
                                                StatusKind::Success,
                                                format!("redacted {}", g.display_path),
                                            ));
                                        }
                                        Ok(false) => {
                                            status_msg = Some((
                                                StatusKind::Info,
                                                "skipped non-text file during redact".to_string(),
                                            ));
                                        }
                                        Err(msg) => status_msg = Some((StatusKind::Error, msg)),
                                    }
                                }
                            }
                            ConfirmAction::PseudonymizeFile { preview } => {
                                let g = &mut groups[idx];
                                if g.protected_source() {
                                    status_msg = Some((
                                        StatusKind::Error,
                                        "cannot pseudonymize container entries or Git sources (including staged files)"
                                            .to_string(),
                                    ));
                                } else {
                                    let scanner = match ensure_scanner(
                                        &mut scanner_cache,
                                        ctx.config_path,
                                        &ctx.scanner_overrides,
                                    ) {
                                        Ok(s) => s,
                                        Err(msg) => {
                                            status_msg = Some((StatusKind::Error, msg));
                                            continue;
                                        }
                                    };
                                    let pkey = session_pseudonym_key
                                        .get_or_insert_with(veripii_core::pseudonym_key);
                                    match apply_file_edit_with_preview(
                                        scanner,
                                        &g.path,
                                        &preview,
                                        RedactMode::Pseudonymize,
                                        Some(pkey),
                                    ) {
                                        Ok(true) => {
                                            g.status = FileStatus::Redacted;
                                            for df in &mut g.findings {
                                                if df.status == FindingStatus::Active {
                                                    df.status = FindingStatus::Redacted;
                                                }
                                            }
                                            if screen == Screen::FileDetails {
                                                context_cache =
                                                    Some(build_context_cache(g, Some(scanner)));
                                            }
                                            status_msg = Some((
                                                StatusKind::Success,
                                                format!("pseudonymized {}", g.display_path),
                                            ));
                                        }
                                        Ok(false) => {
                                            status_msg = Some((
                                                StatusKind::Info,
                                                "skipped non-text file during pseudonymize"
                                                    .to_string(),
                                            ));
                                        }
                                        Err(msg) => status_msg = Some((StatusKind::Error, msg)),
                                    }
                                }
                            }
                            ConfirmAction::RedactImage {
                                image_path,
                                format_label,
                                file_len,
                                file_modified,
                                file_hash,
                                ..
                            } => {
                                if let Err(msg) = verify_image_preview_fresh(
                                    &image_path,
                                    file_len,
                                    file_modified,
                                    file_hash.as_deref(),
                                ) {
                                    status_msg = Some((StatusKind::Error, msg));
                                    continue;
                                }
                                let mut img_overrides = ctx.scanner_overrides.clone();
                                img_overrides.no_extract_containers = false;
                                let scanner = match ensure_scanner(
                                    &mut img_scanner_cache,
                                    ctx.config_path,
                                    &img_overrides,
                                ) {
                                    Ok(s) => s,
                                    Err(msg) => {
                                        status_msg = Some((StatusKind::Error, msg));
                                        continue;
                                    }
                                };
                                match redact_image::redact_image_file(
                                    scanner,
                                    &image_path,
                                    None,
                                    true,
                                    &ImageRedactOptions::default(),
                                ) {
                                    Ok((report, _)) => {
                                        let display_path = groups[idx].display_path.clone();
                                        let inline_note = if report.inline_allowed_count > 0 {
                                            format!(
                                                "; {} finding(s) suppressed by inline veripii:allow",
                                                report.inline_allowed_count
                                            )
                                        } else {
                                            String::new()
                                        };
                                        if report.redacted_regions > 0 {
                                            for grp in &mut groups {
                                                if redactable_image_disk_path(grp).as_deref()
                                                    == Some(image_path.as_path())
                                                {
                                                    grp.status = FileStatus::Redacted;
                                                    for df in &mut grp.findings {
                                                        if df.status == FindingStatus::Active {
                                                            df.status = FindingStatus::Redacted;
                                                        }
                                                    }
                                                }
                                            }
                                            if screen == Screen::FileDetails {
                                                context_cache = Some(build_context_cache(
                                                    &groups[idx],
                                                    scanner_cache.as_ref(),
                                                ));
                                            }
                                            let meta_note = if report.metadata_stripped {
                                                ", metadata stripped"
                                            } else {
                                                ""
                                            };
                                            status_msg = Some((
                                                StatusKind::Success,
                                                format!(
                                                    "redacted {format_label} image {display_path}: {} region(s){meta_note}{inline_note}",
                                                    report.redacted_regions
                                                ),
                                            ));
                                        } else {
                                            if report.metadata_stripped {
                                                for grp in &mut groups {
                                                    if redactable_image_disk_path(grp).as_deref()
                                                        == Some(image_path.as_path())
                                                        && is_metadata_image_group(grp)
                                                    {
                                                        grp.status = FileStatus::Redacted;
                                                        for df in &mut grp.findings {
                                                            if df.status == FindingStatus::Active {
                                                                df.status = FindingStatus::Redacted;
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            if screen == Screen::FileDetails {
                                                context_cache = Some(build_context_cache(
                                                    &groups[idx],
                                                    scanner_cache.as_ref(),
                                                ));
                                            }
                                            let meta_note = if report.metadata_stripped {
                                                " (metadata stripped)"
                                            } else {
                                                ""
                                            };
                                            status_msg = Some((
                                                StatusKind::Info,
                                                format!(
                                                    "warning: OCR found no PII/PCI regions to redact in {display_path}{meta_note}; visually inspect it to confirm nothing sensitive remains{inline_note}"
                                                ),
                                            ));
                                        }
                                    }
                                    Err(msg) => status_msg = Some((StatusKind::Error, msg)),
                                }
                            }
                            ConfirmAction::RedactItem {
                                finding_idx,
                                rule_id,
                                line,
                                column,
                                preview,
                            } => {
                                let g = &mut groups[idx];
                                match verify_preview_fresh(&g.path, &preview).and_then(|_| {
                                    redact_single_finding_in_place_checked(
                                        g,
                                        finding_idx,
                                        preview.file_hash.as_deref(),
                                    )
                                }) {
                                    Ok(()) => {
                                        if screen == Screen::FileDetails {
                                            let scanner_ref = ensure_scanner(
                                                &mut scanner_cache,
                                                ctx.config_path,
                                                &ctx.scanner_overrides,
                                            )
                                            .ok();
                                            context_cache =
                                                Some(build_context_cache(g, scanner_ref));
                                        }
                                        status_msg = Some((
                                            StatusKind::Success,
                                            format!(
                                                "redacted {rule_id} at {line}:{column} in {}",
                                                g.display_path
                                            ),
                                        ));
                                    }
                                    Err(msg) => status_msg = Some((StatusKind::Error, msg)),
                                }
                            }
                            ConfirmAction::AllowValue {
                                rule_id,
                                fp_short,
                                raw_value,
                                cfg_path,
                                ..
                            } => {
                                let res = (|| -> Result<usize, String> {
                                    let existing_kid =
                                        global_config::read_allowlist_key_id(&cfg_path)?;
                                    let write_key =
                                        baseline_key::allowlist_write_key(existing_kid.as_deref())?;
                                    let _ = baseline_key::store_new_key(&write_key)?;
                                    let key = write_key.key;
                                    let hash = key.allowlist_value_hash(&raw_value);
                                    global_config::append_allowlist_hash(
                                        &cfg_path,
                                        &key.key_id(),
                                        &hash,
                                    )?;
                                    let mut count = 0usize;
                                    for grp in &mut groups {
                                        for df in &mut grp.findings {
                                            if df.status == FindingStatus::Active
                                                && extract_raw_value_from_file(&df.finding)
                                                    .is_some_and(|v| {
                                                        key.allowlist_value_hash(&v) == hash
                                                    })
                                            {
                                                df.status = FindingStatus::Allowed;
                                                df.allowed_hash = Some(hash.clone());
                                                count += 1;
                                            }
                                        }
                                    }
                                    Ok(count)
                                })();
                                match res {
                                    Ok(count) => {
                                        status_msg = Some((
                                            StatusKind::Success,
                                            format!(
                                                "allowed {rule_id} (fp={fp_short}) via zero-leak hash in {} ({count} finding(s) marked [ALLOWED])",
                                                cfg_path.display()
                                            ),
                                        ));
                                    }
                                    Err(msg) => status_msg = Some((StatusKind::Error, msg)),
                                }
                            }
                        }
                    }
                }
                _ => {
                    status_msg = Some((StatusKind::Info, "cancelled".to_string()));
                }
            }
            continue;
        }

        match event {
            InputEvent::Quit | InputEvent::Interrupt => break,
            InputEvent::Back => {
                if screen == Screen::FileDetails {
                    screen = Screen::FileList;
                    context_cache = None;
                    show_values = ctx.global_opts.unsafe_unredacted;
                    show_help = false;
                } else {
                    break;
                }
            }
            InputEvent::Up => match screen {
                Screen::FileList => {
                    cursor = cursor.saturating_sub(1);
                }
                Screen::FileDetails => {
                    detail_cursor = detail_cursor.saturating_sub(1);
                }
            },
            InputEvent::Down => match screen {
                Screen::FileList => {
                    if cursor + 1 < visible.len() {
                        cursor += 1;
                    }
                }
                Screen::FileDetails => {
                    if let Some(&idx) = visible.get(cursor) {
                        let total = groups[idx].findings.len();
                        if detail_cursor + 1 < total {
                            detail_cursor += 1;
                        }
                    }
                }
            },
            InputEvent::PageUp => match screen {
                Screen::FileList => {
                    cursor = cursor.saturating_sub(last_body_height);
                }
                Screen::FileDetails => {
                    detail_cursor = detail_cursor.saturating_sub(last_body_height);
                }
            },
            InputEvent::PageDown => match screen {
                Screen::FileList => {
                    if !visible.is_empty() {
                        cursor = (cursor + last_body_height).min(visible.len() - 1);
                    }
                }
                Screen::FileDetails => {
                    if let Some(&idx) = visible.get(cursor) {
                        let total = groups[idx].findings.len();
                        if total > 0 {
                            detail_cursor = (detail_cursor + last_body_height).min(total - 1);
                        }
                    }
                }
            },
            InputEvent::Home => match screen {
                Screen::FileList => {
                    cursor = 0;
                    list_scroll = 0;
                }
                Screen::FileDetails => {
                    detail_cursor = 0;
                    detail_scroll = 0;
                }
            },
            InputEvent::End => match screen {
                Screen::FileList => {
                    if !visible.is_empty() {
                        cursor = visible.len() - 1;
                    }
                }
                Screen::FileDetails => {
                    if let Some(&idx) = visible.get(cursor) {
                        let total = groups[idx].findings.len();
                        if total > 0 {
                            detail_cursor = total - 1;
                        }
                    }
                }
            },
            InputEvent::Enter => {
                if screen == Screen::FileList && !visible.is_empty() {
                    screen = Screen::FileDetails;
                    detail_cursor = 0;
                    detail_scroll = 0;
                    show_help = false;
                    if let Some(&idx) = visible.get(cursor) {
                        let scanner_ref = ensure_scanner(
                            &mut scanner_cache,
                            ctx.config_path,
                            &ctx.scanner_overrides,
                        )
                        .ok();
                        context_cache = Some(build_context_cache(&groups[idx], scanner_ref));
                    }
                }
            }
            InputEvent::Sort => {
                if screen == Screen::FileList {
                    sort = sort.next();
                    visible = sort_indices(&groups, &filter, sort);
                    cursor = 0;
                    list_scroll = 0;
                }
            }
            InputEvent::StartFilter => {
                if screen == Screen::FileList {
                    in_filter = true;
                }
            }
            InputEvent::SetFilter(q) => {
                if screen == Screen::FileList {
                    filter = q;
                    visible = sort_indices(&groups, &filter, sort);
                    cursor = 0;
                    list_scroll = 0;
                }
            }
            InputEvent::Help => {
                show_help = !show_help;
            }
            InputEvent::ToggleValue => {
                if screen == Screen::FileDetails {
                    show_values = !show_values;
                    status_msg = Some((
                        StatusKind::Info,
                        if show_values {
                            "raw PII values VISIBLE in local terminal (press v to mask)".to_string()
                        } else {
                            "raw PII values MASKED".to_string()
                        },
                    ));
                }
            }
            InputEvent::ToggleTheme => {
                theme = theme.toggle();
                status_msg = Some((StatusKind::Info, format!("theme: {}", theme.label())));
            }
            InputEvent::Open => {
                if let Some(&idx) = visible.get(cursor) {
                    let g = &groups[idx];
                    status_msg = Some(match open_file_in_os(g, is_tty) {
                        Ok(action) => (
                            StatusKind::Info,
                            format!("{} {}", action.status_verb(), open_display_path(g)),
                        ),
                        Err(msg) => (StatusKind::Error, msg),
                    });
                }
            }
            InputEvent::Exclude => {
                if let Some(&idx) = visible.get(cursor) {
                    if let Some(cfg_path) = global_config::writable_path() {
                        let g = &mut groups[idx];
                        let pattern = build_exclude_pattern(&g.path, g.container.as_deref());
                        match global_config::append_exclude_path(&cfg_path, &pattern) {
                            Ok(_) => {
                                g.status = FileStatus::Excluded {
                                    pattern: pattern.clone(),
                                };
                                status_msg = Some((
                                    StatusKind::Success,
                                    format!("excluded in {}", cfg_path.display()),
                                ));
                            }
                            Err(msg) => status_msg = Some((StatusKind::Error, msg)),
                        }
                    } else {
                        status_msg = Some((
                            StatusKind::Error,
                            "cannot exclude: global configuration is disabled or was not loaded for this scan"
                                .to_string(),
                        ));
                    }
                }
            }
            InputEvent::UndoExclude => {
                if let Some(&idx) = visible.get(cursor) {
                    let undone_allow = if screen == Screen::FileDetails
                        && let Some(fi) =
                            selected_detail_finding_idx(&groups[idx], ctx.categories, detail_cursor)
                        && groups[idx].findings[fi].status == FindingStatus::Allowed
                        && let Some(hash) = groups[idx].findings[fi].allowed_hash.clone()
                    {
                        if let Some(cfg_path) = global_config::writable_path() {
                            match global_config::remove_allowlist_hash(&cfg_path, &hash) {
                                Ok(_) => {
                                    for grp in &mut groups {
                                        for df in &mut grp.findings {
                                            if df.status == FindingStatus::Allowed
                                                && df.allowed_hash.as_deref() == Some(hash.as_str())
                                            {
                                                df.status = FindingStatus::Active;
                                                df.allowed_hash = None;
                                            }
                                        }
                                    }
                                    status_msg = Some((
                                        StatusKind::Success,
                                        "removed value hash from allowlist".to_string(),
                                    ));
                                }
                                Err(msg) => status_msg = Some((StatusKind::Error, msg)),
                            }
                        } else {
                            status_msg = Some((
                                StatusKind::Error,
                                "cannot undo allow: global configuration is disabled or was not loaded"
                                    .to_string(),
                            ));
                        }
                        true
                    } else {
                        false
                    };

                    if !undone_allow {
                        let g = &mut groups[idx];
                        if let FileStatus::Excluded { ref pattern } = g.status {
                            if let Some(cfg_path) = global_config::writable_path() {
                                match global_config::remove_exclude_path(&cfg_path, pattern) {
                                    Ok(_) => {
                                        g.status = FileStatus::Active;
                                        status_msg = Some((
                                            StatusKind::Success,
                                            "removed exclusion".to_string(),
                                        ));
                                    }
                                    Err(msg) => status_msg = Some((StatusKind::Error, msg)),
                                }
                            }
                        } else {
                            status_msg = Some((
                                StatusKind::Info,
                                "nothing to undo on this item or file".to_string(),
                            ));
                        }
                    }
                }
            }
            InputEvent::Delete => {
                if let Some(&idx) = visible.get(cursor) {
                    let g = &groups[idx];
                    if g.protected_source() {
                        status_msg = Some((
                            StatusKind::Error,
                            "cannot delete container entries or Git sources (including staged files)"
                                .to_string(),
                        ));
                    } else if let Err(msg) = std::fs::symlink_metadata(&g.path).and_then(|m| {
                        if m.file_type().is_symlink() || m.is_dir() || !m.file_type().is_file() {
                            Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                "not a regular file",
                            ))
                        } else {
                            Ok(())
                        }
                    }) {
                        status_msg = Some((
                            StatusKind::Error,
                            format!("cannot delete '{}': {msg}", g.display_path),
                        ));
                    } else {
                        confirm = Some(ConfirmAction::Delete);
                    }
                }
            }
            InputEvent::Redact => {
                if let Some(&idx) = visible.get(cursor) {
                    let g = &groups[idx];
                    if let Some(info) = inspect_redactable_image(g) {
                        match build_image_confirm(g, info) {
                            Ok(action) => confirm = Some(action),
                            Err(msg) => status_msg = Some((StatusKind::Error, msg)),
                        }
                    } else if g.protected_source() {
                        status_msg = Some((
                            StatusKind::Error,
                            "cannot redact container entries or Git sources (including staged files)"
                                .to_string(),
                        ));
                    } else if screen == Screen::FileList {
                        let scanner = match ensure_scanner(
                            &mut scanner_cache,
                            ctx.config_path,
                            &ctx.scanner_overrides,
                        ) {
                            Ok(s) => s,
                            Err(msg) => {
                                status_msg = Some((StatusKind::Error, msg));
                                continue;
                            }
                        };
                        match build_file_diff_preview(scanner, g, RedactMode::Marker, None) {
                            Ok(preview) => {
                                confirm = Some(ConfirmAction::RedactFile {
                                    preview: Box::new(preview),
                                });
                            }
                            Err(msg) => status_msg = Some((StatusKind::Error, msg)),
                        }
                    } else if let Some(fi) =
                        selected_detail_finding_idx(g, ctx.categories, detail_cursor)
                    {
                        let df = &g.findings[fi];
                        if df.status != FindingStatus::Active {
                            status_msg = Some((
                                StatusKind::Info,
                                "selected finding is already resolved".to_string(),
                            ));
                        } else if let (Some(line), Some(column)) =
                            (df.finding.location.line, df.finding.location.column)
                            && df.finding.redacted.length > 0
                        {
                            let scanner = match ensure_scanner(
                                &mut scanner_cache,
                                ctx.config_path,
                                &ctx.scanner_overrides,
                            ) {
                                Ok(s) => s,
                                Err(msg) => {
                                    status_msg = Some((StatusKind::Error, msg));
                                    continue;
                                }
                            };
                            match build_item_diff_preview(scanner, g, fi) {
                                Ok(preview) => {
                                    confirm = Some(ConfirmAction::RedactItem {
                                        finding_idx: fi,
                                        rule_id: sanitize_terminal(&df.finding.rule_id),
                                        line,
                                        column,
                                        preview: Box::new(preview),
                                    });
                                }
                                Err(msg) => status_msg = Some((StatusKind::Error, msg)),
                            }
                        } else {
                            status_msg = Some((
                                StatusKind::Error,
                                "cannot redact item without line/column span".to_string(),
                            ));
                        }
                    }
                }
            }
            InputEvent::RedactFile => {
                if screen == Screen::FileDetails
                    && let Some(&idx) = visible.get(cursor)
                {
                    let g = &groups[idx];
                    if let Some(info) = inspect_redactable_image(g) {
                        match build_image_confirm(g, info) {
                            Ok(action) => confirm = Some(action),
                            Err(msg) => status_msg = Some((StatusKind::Error, msg)),
                        }
                    } else if g.protected_source() {
                        status_msg = Some((
                            StatusKind::Error,
                            "cannot redact container entries or Git sources (including staged files)"
                                .to_string(),
                        ));
                    } else {
                        let scanner = match ensure_scanner(
                            &mut scanner_cache,
                            ctx.config_path,
                            &ctx.scanner_overrides,
                        ) {
                            Ok(s) => s,
                            Err(msg) => {
                                status_msg = Some((StatusKind::Error, msg));
                                continue;
                            }
                        };
                        match build_file_diff_preview(scanner, g, RedactMode::Marker, None) {
                            Ok(preview) => {
                                confirm = Some(ConfirmAction::RedactFile {
                                    preview: Box::new(preview),
                                });
                            }
                            Err(msg) => status_msg = Some((StatusKind::Error, msg)),
                        }
                    }
                }
            }
            InputEvent::Pseudonymize => {
                if let Some(&idx) = visible.get(cursor) {
                    let g = &groups[idx];
                    if inspect_redactable_image(g).is_some() {
                        status_msg = Some((
                            StatusKind::Info,
                            "pseudonymize is only supported for text files; press r to destructively redact images"
                                .to_string(),
                        ));
                    } else if g.protected_source() {
                        status_msg = Some((
                            StatusKind::Error,
                            "cannot pseudonymize container entries or Git sources (including staged files)"
                                .to_string(),
                        ));
                    } else {
                        let scanner = match ensure_scanner(
                            &mut scanner_cache,
                            ctx.config_path,
                            &ctx.scanner_overrides,
                        ) {
                            Ok(s) => s,
                            Err(msg) => {
                                status_msg = Some((StatusKind::Error, msg));
                                continue;
                            }
                        };
                        let pkey =
                            session_pseudonym_key.get_or_insert_with(veripii_core::pseudonym_key);
                        match build_file_diff_preview(
                            scanner,
                            g,
                            RedactMode::Pseudonymize,
                            Some(pkey),
                        ) {
                            Ok(preview) => {
                                confirm = Some(ConfirmAction::PseudonymizeFile {
                                    preview: Box::new(preview),
                                });
                            }
                            Err(msg) => status_msg = Some((StatusKind::Error, msg)),
                        }
                    }
                }
            }
            InputEvent::Baseline => {
                if screen == Screen::FileDetails
                    && let Some(&idx) = visible.get(cursor)
                    && let Some(fi) =
                        selected_detail_finding_idx(&groups[idx], ctx.categories, detail_cursor)
                {
                    if groups[idx].findings[fi].status != FindingStatus::Active {
                        status_msg = Some((
                            StatusKind::Info,
                            "selected finding is already resolved".to_string(),
                        ));
                    } else {
                        match apply_single_baseline(&ctx.baseline_target, &mut groups[idx], fi) {
                            Ok(_added) => {
                                wrote_baseline = true;
                                let mut message = format!(
                                    "Ignored in this file only (baselined in {baseline_path})."
                                );
                                if let Some(hint) = &baseline_hint {
                                    message.push('\n');
                                    message.push_str(hint);
                                }
                                status_msg = Some((StatusKind::Success, message));
                            }
                            Err(msg) => status_msg = Some((StatusKind::Error, msg)),
                        }
                    }
                }
            }
            InputEvent::BaselineFile => {
                if screen == Screen::FileDetails
                    && let Some(&idx) = visible.get(cursor)
                {
                    match apply_file_baseline(&ctx.baseline_target, &mut groups[idx]) {
                        Ok(_added) => {
                            wrote_baseline = true;
                            let mut message = format!(
                                "Ignored in this file only (baselined in {baseline_path})."
                            );
                            if let Some(hint) = &baseline_hint {
                                message.push('\n');
                                message.push_str(hint);
                            }
                            status_msg = Some((StatusKind::Success, message));
                        }
                        Err(msg) => status_msg = Some((StatusKind::Error, msg)),
                    }
                }
            }
            InputEvent::AllowValue => {
                if screen == Screen::FileDetails
                    && let Some(&idx) = visible.get(cursor)
                    && let Some(fi) =
                        selected_detail_finding_idx(&groups[idx], ctx.categories, detail_cursor)
                {
                    let Some(cfg_path) = global_config::writable_path() else {
                        status_msg = Some((
                            StatusKind::Error,
                            "cannot allow value: global configuration is disabled or was not loaded for this scan"
                                .to_string(),
                        ));
                        continue;
                    };
                    let df = &groups[idx].findings[fi];
                    if df.status != FindingStatus::Active {
                        status_msg = Some((
                            StatusKind::Info,
                            "selected finding is already resolved".to_string(),
                        ));
                    } else if let Some(raw_value) = extract_raw_value_from_file(&df.finding) {
                        let fp = &df.finding.redacted.fingerprint;
                        let fp_short = fp[..fp.len().min(8)].to_string();
                        confirm = Some(ConfirmAction::AllowValue {
                            rule_id: sanitize_terminal(&df.finding.rule_id),
                            len: df.finding.redacted.length,
                            fp_short,
                            raw_value,
                            cfg_path,
                        });
                    } else {
                        status_msg = Some((
                            StatusKind::Error,
                            "cannot allow value: raw value is unavailable for this finding"
                                .to_string(),
                        ));
                    }
                }
            }
            InputEvent::FilterChar(_)
            | InputEvent::FilterBackspace
            | InputEvent::Yes
            | InputEvent::No => {}
        }
    }

    drop(context_cache);
    drop(alt_guard);

    let mut excluded = 0usize;
    let mut deleted = 0usize;
    let mut redacted = 0usize;
    let mut baselined = 0usize;
    let mut remaining = 0usize;
    let mut has_remaining_block = false;
    let mut has_remaining_warn = false;

    for g in &groups {
        match g.status {
            FileStatus::Excluded { .. } => excluded += 1,
            FileStatus::Deleted => deleted += 1,
            FileStatus::Redacted => redacted += 1,
            FileStatus::Baselined => baselined += 1,
            FileStatus::Active => {
                let (hb, b, w) = g.active_counts();
                let active = hb + b + w;
                remaining += active;
                if hb > 0 || b > 0 {
                    has_remaining_block = true;
                }
                if w > 0 {
                    has_remaining_warn = true;
                }
                baselined += g
                    .findings
                    .iter()
                    .filter(|df| df.status == FindingStatus::Baselined)
                    .count();
                redacted += g
                    .findings
                    .iter()
                    .filter(|df| df.status == FindingStatus::Redacted)
                    .count();
            }
        }
    }

    eprintln!(
        "Interactive session: excluded={excluded} deleted={deleted} redacted={redacted} baselined={baselined} remaining={remaining}"
    );

    if wrote_baseline && let Some(baseline_hint) = baseline_hint {
        eprintln!("{baseline_hint}");
    }

    if interrupted {
        // The usual exit code after Ctrl+C.
        130
    } else if ctx.summary.scan_errors > 0 || (ctx.fail_on_skipped && ctx.summary.skipped > 0) {
        2
    } else if has_remaining_block
        || (ctx.fail_on_inline_allow && ctx.summary.inline_allow_count > 0)
    {
        1
    } else if has_remaining_warn && ctx.warn_exit_code {
        3
    } else {
        0
    }
}

#[cfg(test)]
fn redact_single_finding_in_place(group: &mut FileGroup, finding_idx: usize) -> Result<(), String> {
    redact_single_finding_in_place_checked(group, finding_idx, None)
}

fn redact_single_finding_in_place_checked(
    group: &mut FileGroup,
    finding_idx: usize,
    expected_file_hash: Option<&str>,
) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(&group.path)
        .map_err(|e| format!("cannot inspect '{}': {e}", group.path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "'{}' is a symlink; refusing to overwrite",
            group.path.display()
        ));
    }
    if meta.is_dir() || !meta.file_type().is_file() {
        return Err(format!("'{}' is not a regular file", group.path.display()));
    }

    let (line_no, col_no, len, rule_id, expected_fp) = {
        let f = &group.findings[finding_idx].finding;
        let line_no = f
            .location
            .line
            .ok_or_else(|| "missing line number".to_string())?;
        let col_no = f
            .location
            .column
            .ok_or_else(|| "missing column number".to_string())?;
        if line_no == 0 || col_no == 0 || f.redacted.length == 0 {
            return Err("invalid finding span".to_string());
        }
        (
            line_no,
            col_no,
            f.redacted.length,
            f.rule_id.clone(),
            f.redacted.fingerprint.clone(),
        )
    };

    let raw = Zeroizing::new(
        std::fs::read(&group.path)
            .map_err(|e| format!("cannot read '{}': {e}", group.path.display()))?,
    );
    if raw.contains(&0) {
        return Err("cannot redact binary file in place".to_string());
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| "cannot redact non-UTF-8 file in place".to_string())?;
    if let Some(expected_hash) = expected_file_hash {
        let current_hash = veripii_core::hash_redacted_line(text);
        if current_hash != expected_hash {
            return Err("file changed since preview; refusing to write stale edit".to_string());
        }
    }

    let (line_start, line_end) = find_line_byte_range(text, line_no as usize)
        .ok_or_else(|| format!("line {line_no} no longer exists in file"))?;
    let line_slice = &text[line_start..line_end];
    let start_in_line = (col_no as usize) - 1;
    let end_in_line = start_in_line.saturating_add(len);
    if end_in_line > line_slice.len()
        || !line_slice.is_char_boundary(start_in_line)
        || !line_slice.is_char_boundary(end_in_line)
    {
        return Err("finding byte range does not align with UTF-8 boundaries".to_string());
    }

    let current_match = &line_slice[start_in_line..end_in_line];
    let current_fp =
        RedactedMatch::from_raw(&rule_id, &SensitiveText::new(current_match), false).fingerprint;
    if current_fp != expected_fp {
        return Err("file changed since scan; refusing to redact stale span".to_string());
    }

    let replacement = format!("[veripii:{rule_id}]");
    let mut new_text = Zeroizing::new(String::with_capacity(
        text.len() + replacement.len().saturating_sub(len),
    ));
    new_text.push_str(&text[..line_start + start_in_line]);
    new_text.push_str(&replacement);
    new_text.push_str(&text[line_start + end_in_line..]);

    fs_atomic::write_bytes(&group.path, new_text.as_bytes(), OverwritePolicy::Force)
        .map_err(|e| e.to_string())?;

    let delta = replacement.len() as isize - len as isize;
    let old_start_col = col_no as usize;
    let old_end_col = old_start_col + len;
    group.findings[finding_idx].status = FindingStatus::Redacted;
    for (idx, df) in group.findings.iter_mut().enumerate() {
        if idx == finding_idx {
            continue;
        }
        if df.finding.location.line == Some(line_no)
            && let Some(c) = df.finding.location.column
        {
            let other_start = c as usize;
            let other_end = other_start + df.finding.redacted.length;
            if other_start < old_end_col && other_end > old_start_col {
                df.status = FindingStatus::Redacted;
            } else if other_start >= old_end_col {
                df.finding.location.column = Some((c as isize + delta).max(1) as u32);
            }
        }
    }
    Ok(())
}

fn find_line_byte_range(text: &str, line_no: usize) -> Option<(usize, usize)> {
    if line_no == 0 {
        return None;
    }
    let bytes = text.as_bytes();
    let mut cur_line = 1usize;
    let mut line_start = 0usize;
    let mut i = 0usize;
    while i <= bytes.len() {
        if i == bytes.len() || bytes[i] == b'\n' {
            let line_end = if i > line_start && bytes[i - 1] == b'\r' {
                i - 1
            } else {
                i
            };
            if cur_line == line_no {
                return Some((line_start, line_end));
            }
            cur_line += 1;
            line_start = i + 1;
        }
        i += 1;
    }
    None
}

fn apply_single_baseline(
    baseline_target: &Path,
    group: &mut FileGroup,
    finding_idx: usize,
) -> Result<usize, String> {
    let write_key = baseline_key::key_for_writing(baseline_target)?;
    // Store the key before writing the baseline file.
    let _ = baseline_key::store_new_key(&write_key)?;

    let mut existing_entries =
        if std::fs::metadata(baseline_target).is_ok_and(|m| m.is_file() && m.len() > 0) {
            BaselineFile::load(baseline_target)
                .map_err(|e| e.to_string())?
                .entries
        } else {
            Vec::new()
        };

    let mut seen: HashSet<(String, String, String)> = existing_entries
        .iter()
        .map(|e| (e.fingerprint.clone(), e.rule_id.clone(), e.path.clone()))
        .collect();

    let mut tracker = BaselineFingerprintTracker::new(write_key.key.clone());
    let f = &group.findings[finding_idx].finding;
    let (fp, norm_path) = tracker.fingerprint_for(f);
    let key = (fp.clone(), f.rule_id.clone(), norm_path.clone());
    let mut added = 0usize;
    if seen.insert(key) {
        existing_entries.push(BaselineEntry {
            fingerprint: fp,
            rule_id: f.rule_id.clone(),
            path: norm_path,
        });
        added = 1;
    }

    let baseline_file = BaselineFile::new(write_key.key.key_id(), existing_entries);
    baseline_file
        .save(baseline_target)
        .map_err(|e| format!("baseline error ({}): {e}", baseline_target.display()))?;
    group.findings[finding_idx].status = FindingStatus::Baselined;
    Ok(added)
}

fn apply_file_baseline(baseline_target: &Path, group: &mut FileGroup) -> Result<usize, String> {
    let write_key = baseline_key::key_for_writing(baseline_target)?;
    // Store the key before writing the baseline file.
    let _ = baseline_key::store_new_key(&write_key)?;

    let mut existing_entries =
        if std::fs::metadata(baseline_target).is_ok_and(|m| m.is_file() && m.len() > 0) {
            BaselineFile::load(baseline_target)
                .map_err(|e| e.to_string())?
                .entries
        } else {
            Vec::new()
        };

    let mut seen: HashSet<(String, String, String)> = existing_entries
        .iter()
        .map(|e| (e.fingerprint.clone(), e.rule_id.clone(), e.path.clone()))
        .collect();

    let mut tracker = BaselineFingerprintTracker::new(write_key.key.clone());
    let mut added = 0usize;
    for df in &mut group.findings {
        if df.status != FindingStatus::Active {
            continue;
        }
        let f = &df.finding;
        let (fp, norm_path) = tracker.fingerprint_for(f);
        let key = (fp.clone(), f.rule_id.clone(), norm_path.clone());
        if seen.insert(key) {
            existing_entries.push(BaselineEntry {
                fingerprint: fp,
                rule_id: f.rule_id.clone(),
                path: norm_path,
            });
            added += 1;
        }
        df.status = FindingStatus::Baselined;
    }

    let baseline_file = BaselineFile::new(write_key.key.key_id(), existing_entries);
    baseline_file
        .save(baseline_target)
        .map_err(|e| format!("baseline error ({}): {e}", baseline_target.display()))?;
    group.status = FileStatus::Baselined;
    Ok(added)
}

#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenPlatform {
    Macos,
    UnixOther,
    Windows,
}

impl OpenPlatform {
    fn current() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::Macos
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            Self::UnixOther
        }
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OpenTarget {
    abs_path: PathBuf,
    has_exec_bit: bool,
    is_binary: bool,
    has_shebang: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenAction {
    Launched,
    Revealed,
}

impl OpenAction {
    fn status_verb(self) -> &'static str {
        match self {
            Self::Launched => "launched",
            Self::Revealed => "revealed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OpenCommandSpec {
    program: &'static str,
    args: Vec<OsString>,
    current_dir: Option<PathBuf>,
    action: OpenAction,
}

fn is_macos_safe_binary_ext(ext: &str) -> bool {
    matches!(
        ext,
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "tiff" | "tif" | "heic" | "pdf"
    ) || is_macro_free_office_ext(ext)
}

/// Office Open XML files with these extensions cannot hold macros.
fn is_macro_free_office_ext(ext: &str) -> bool {
    matches!(ext, "docx" | "xlsx" | "pptx")
}

fn is_linux_safe_open_ext(ext: &str) -> bool {
    matches!(
        ext,
        "txt"
            | "md"
            | "rst"
            | "rs"
            | "cs"
            | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "json"
            | "toml"
            | "yaml"
            | "yml"
            | "csv"
            | "tsv"
            | "ini"
            | "cfg"
            | "conf"
            | "env"
            | "log"
            | "sql"
            | "go"
            | "java"
            | "c"
            | "h"
            | "cpp"
            | "hpp"
            | "rb"
            | "php"
            | "kt"
            | "swift"
            | "css"
            | "scss"
            | "less"
            | "props"
            | "csproj"
            | "sln"
            | "cshtml"
            | "razor"
            | "gitignore"
            | "editorconfig"
            | "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "webp"
            | "bmp"
            | "tiff"
            | "tif"
            | "pdf"
            | "zip"
            | "tar"
            | "gz"
            | "tgz"
            | "bz2"
            | "xz"
            | "7z"
            | "rar"
    ) || is_macro_free_office_ext(ext)
}

fn is_windows_blocked_ext(ext: &str) -> bool {
    matches!(
        ext,
        "exe"
            | "dll"
            | "com"
            | "msi"
            | "msp"
            | "scr"
            | "pif"
            | "lnk"
            | "url"
            | "hta"
            | "jar"
            | "fileloc"
            | "terminal"
            | "jnlp"
            | "appref-ms"
    )
}

fn strip_windows_verbatim_prefix(raw: &str) -> String {
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.to_string()
    }
}

fn has_linux_display_env() -> bool {
    std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
        || std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
}

fn has_nul_byte(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes().contains(&0)
    }
    #[cfg(not(unix))]
    {
        path.to_string_lossy().contains('\0')
    }
}

fn is_binary_prefix(buf: &[u8]) -> bool {
    if buf.contains(&0) {
        return true;
    }
    if buf.starts_with(b"\x7fELF") {
        return true;
    }
    const MACHO_MAGICS: [[u8; 4]; 6] = [
        [0xfe, 0xed, 0xfa, 0xce],
        [0xfe, 0xed, 0xfa, 0xcf],
        [0xce, 0xfa, 0xed, 0xfe],
        [0xcf, 0xfa, 0xed, 0xfe],
        [0xca, 0xfe, 0xba, 0xbe],
        [0xbe, 0xba, 0xfe, 0xca],
    ];
    MACHO_MAGICS.iter().any(|magic| buf.starts_with(magic))
}

fn inspect_open_file_content(path: &Path) -> Result<(bool, bool), String> {
    let mut f = std::fs::File::open(path).map_err(|e| {
        format!(
            "cannot read {}: {}",
            sanitize_terminal(&path.display().to_string()),
            sanitize_terminal(&e.to_string())
        )
    })?;
    let mut buf = [0u8; 8192];
    let n = f.read(&mut buf).map_err(|e| {
        format!(
            "cannot read {}: {}",
            sanitize_terminal(&path.display().to_string()),
            sanitize_terminal(&e.to_string())
        )
    })?;
    let slice = &buf[..n];
    let is_binary = is_binary_prefix(slice);
    let has_shebang = slice
        .strip_prefix(b"\xef\xbb\xbf")
        .unwrap_or(slice)
        .starts_with(b"#!");
    Ok((is_binary, has_shebang))
}

/// Path of the file that `o` opens, as shown to the user.
fn open_display_path(group: &FileGroup) -> &str {
    if group.container.is_none() {
        return &group.display_path;
    }
    group
        .display_path
        .split_once("!/")
        .map_or(group.display_path.as_str(), |(outer, _)| outer)
}

fn resolve_open_target(group: &FileGroup) -> Result<OpenTarget, String> {
    if !group.filesystem_source || group.commit_oid.is_some() {
        return Err("cannot open Git or non-filesystem sources".to_string());
    }
    if group.status == FileStatus::Deleted {
        return Err("cannot open deleted file".to_string());
    }
    // A page of a PDF or an entry of an archive is not a file: open the file that holds it.
    let disk_path = group.container.as_deref().unwrap_or(&group.path);
    let shown = open_display_path(group);
    let meta = std::fs::symlink_metadata(disk_path).map_err(|e| {
        format!(
            "cannot stat {}: {}",
            sanitize_terminal(shown),
            sanitize_terminal(&e.to_string())
        )
    })?;
    if meta.file_type().is_symlink() || meta.is_dir() || !meta.is_file() {
        return Err("refusing to open symlink or non-regular file".to_string());
    }

    let abs_path = std::fs::canonicalize(disk_path).map_err(|e| {
        format!(
            "cannot resolve {}: {}",
            sanitize_terminal(shown),
            sanitize_terminal(&e.to_string())
        )
    })?;
    if !abs_path.is_absolute() || has_nul_byte(&abs_path) {
        return Err("refusing to open invalid file path".to_string());
    }
    let abs_meta = std::fs::symlink_metadata(&abs_path).map_err(|e| {
        format!(
            "cannot stat {}: {}",
            sanitize_terminal(shown),
            sanitize_terminal(&e.to_string())
        )
    })?;
    if abs_meta.file_type().is_symlink() || abs_meta.is_dir() || !abs_meta.is_file() {
        return Err("refusing to open symlink or non-regular file".to_string());
    }

    #[cfg(unix)]
    let has_exec_bit = {
        use std::os::unix::fs::PermissionsExt;
        (abs_meta.permissions().mode() & 0o111) != 0
    };
    #[cfg(not(unix))]
    let has_exec_bit = false;

    let (is_binary, has_shebang) = inspect_open_file_content(&abs_path)?;
    Ok(OpenTarget {
        abs_path,
        has_exec_bit,
        is_binary,
        has_shebang,
    })
}

fn windows_parent_dir(stripped: &str) -> Option<PathBuf> {
    let (dir, _) = stripped.rsplit_once(['\\', '/'])?;
    if dir.is_empty() {
        return None;
    }
    if dir.ends_with(':') {
        Some(PathBuf::from(format!(r"{dir}\")))
    } else {
        Some(PathBuf::from(dir))
    }
}

fn build_windows_open_command(
    raw_path: &str,
    ext_str: &str,
    is_binary: bool,
) -> Result<OpenCommandSpec, String> {
    if raw_path.contains('\0') {
        return Err("refusing to open invalid file path".to_string());
    }
    if is_windows_blocked_ext(ext_str) {
        return Err("refusing to open executable or shortcut file".to_string());
    }
    let stripped = strip_windows_verbatim_prefix(raw_path);
    if !is_binary {
        return Ok(OpenCommandSpec {
            program: "notepad.exe",
            args: vec![OsString::from(stripped)],
            current_dir: None,
            action: OpenAction::Launched,
        });
    }
    if stripped.contains([',', '"']) {
        return Err("cannot reveal path containing a comma or quote".to_string());
    }
    Ok(OpenCommandSpec {
        program: "explorer.exe",
        args: vec![OsString::from(format!("/select,{stripped}"))],
        current_dir: windows_parent_dir(&stripped),
        action: OpenAction::Revealed,
    })
}

fn build_open_command_with_env(
    abs_path: &Path,
    has_exec_bit: bool,
    is_binary: bool,
    _has_shebang: bool,
    has_linux_display: bool,
    platform: OpenPlatform,
) -> Result<OpenCommandSpec, String> {
    if !abs_path.is_absolute() || has_nul_byte(abs_path) {
        return Err("refusing to open invalid file path".to_string());
    }
    let ext = abs_path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let ext_str = ext.as_deref().unwrap_or("");

    match platform {
        OpenPlatform::Macos => {
            if !is_binary {
                Ok(OpenCommandSpec {
                    program: "open",
                    args: vec![OsString::from("-t"), abs_path.as_os_str().to_os_string()],
                    current_dir: None,
                    action: OpenAction::Launched,
                })
            } else if !has_exec_bit && is_macos_safe_binary_ext(ext_str) {
                Ok(OpenCommandSpec {
                    program: "open",
                    args: vec![abs_path.as_os_str().to_os_string()],
                    current_dir: None,
                    action: OpenAction::Launched,
                })
            } else {
                Ok(OpenCommandSpec {
                    program: "open",
                    args: vec![OsString::from("-R"), abs_path.as_os_str().to_os_string()],
                    current_dir: None,
                    action: OpenAction::Revealed,
                })
            }
        }
        OpenPlatform::UnixOther => {
            if !has_linux_display {
                return Err(
                    "cannot open file: no DISPLAY or WAYLAND_DISPLAY session found".to_string(),
                );
            }
            if has_exec_bit {
                return Err("refusing to open executable file".to_string());
            }
            if ext_str.is_empty() || !is_linux_safe_open_ext(ext_str) {
                return Err(
                    "refusing to open unsupported or potentially unsafe file type".to_string(),
                );
            }
            Ok(OpenCommandSpec {
                program: "xdg-open",
                args: vec![abs_path.as_os_str().to_os_string()],
                current_dir: None,
                action: OpenAction::Launched,
            })
        }
        OpenPlatform::Windows => {
            build_windows_open_command(&abs_path.to_string_lossy(), ext_str, is_binary)
        }
    }
}

fn spawn_open_command(spec: &OpenCommandSpec) -> Result<(), String> {
    let mut cmd = Command::new(spec.program);
    cmd.args(&spec.args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(dir) = &spec.current_dir {
        cmd.current_dir(dir);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to open file: {}", sanitize_terminal(&e.to_string())))?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

fn open_file_in_os(group: &FileGroup, is_tty: bool) -> Result<OpenAction, String> {
    if !is_tty {
        return Err("open requires an interactive terminal".to_string());
    }
    let target = resolve_open_target(group)?;
    let spec = build_open_command_with_env(
        &target.abs_path,
        target.has_exec_bit,
        target.is_binary,
        target.has_shebang,
        has_linux_display_env(),
        OpenPlatform::current(),
    )?;
    spawn_open_command(&spec)?;
    Ok(spec.action)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_escape_escapes_special_chars() {
        let escaped = glob_escape("/tmp/a*b?[c]{d}.txt");
        assert_eq!(escaped, "/tmp/a[*]b[?][[]c[]][{]d[}].txt");
        #[cfg(unix)]
        assert_eq!(glob_escape("/tmp/a\\b"), "/tmp/a\\\\b");
    }

    #[test]
    fn is_ci_env_respects_false_and_zero() {
        assert!(!is_ci_value(""));
        assert!(!is_ci_value("   "));
        assert!(!is_ci_value("0"));
        assert!(!is_ci_value("false"));
        assert!(!is_ci_value("FALSE"));
        assert!(is_ci_value("true"));
        assert!(is_ci_value("1"));
        assert!(is_ci_value("github"));
    }

    #[test]
    fn build_exclude_pattern_handles_containers() {
        let pat = build_exclude_pattern(
            Path::new("sub/archive.zip!/inner[1].txt"),
            Some(Path::new("sub/archive.zip")),
        );
        assert!(pat.ends_with("!/inner[[]1[]].txt"), "{pat}");
    }

    #[test]
    fn eligible_commands_exclude_ci_hooks_and_stdin() {
        assert!(is_interactive_eligible_command(&None));
        assert!(is_interactive_eligible_command(&Some(Commands::Scan {
            target: None,
            raw_target: Some("./src".to_string()),
        })));
        assert!(!is_interactive_eligible_command(&Some(Commands::Scan {
            target: None,
            raw_target: Some("-".to_string()),
        })));
        assert!(!is_interactive_eligible_command(&Some(Commands::Scan {
            target: Some(ScanTarget::Ci {
                repo: PathBuf::from("."),
            }),
            raw_target: None,
        })));
    }

    #[test]
    fn resolve_theme_respects_priority_and_colorfgbg() {
        assert_eq!(resolve_theme_from(None, None, None), ResolvedTheme::Dark);
        assert_eq!(
            resolve_theme_from(Some("light"), None, None),
            ResolvedTheme::Light
        );
        assert_eq!(
            resolve_theme_from(Some("light"), Some("DARK"), None),
            ResolvedTheme::Dark
        );
        assert_eq!(
            resolve_theme_from(Some("dark"), Some("Light"), None),
            ResolvedTheme::Light
        );
        // Invalid VERIPII_THEME falls back to auto (COLORFGBG) without panic.
        assert_eq!(
            resolve_theme_from(Some("dark"), Some("neon"), Some("0;15")),
            ResolvedTheme::Light
        );
        assert_eq!(
            resolve_theme_from(Some("auto"), None, Some("15;7")),
            ResolvedTheme::Light
        );
        assert_eq!(
            resolve_theme_from(Some("auto"), None, Some("0;default;11")),
            ResolvedTheme::Dark
        );
        assert_eq!(
            resolve_theme_from(Some("auto"), None, Some("15;11")),
            ResolvedTheme::Dark
        );
        assert_eq!(
            resolve_theme_from(Some("auto"), None, Some("15;0")),
            ResolvedTheme::Dark
        );
        assert_eq!(
            resolve_theme_from(Some("auto"), None, Some("15;8")),
            ResolvedTheme::Dark
        );
        assert_eq!(
            resolve_theme_from(Some("auto"), None, Some("invalid")),
            ResolvedTheme::Dark
        );
    }

    fn make_test_finding(
        path: &str,
        rule_id: &str,
        verdict: Verdict,
        line: Option<u32>,
        raw_val: &str,
    ) -> Finding {
        use veripii_core::{CategoryId, Location, RedactedMatch, SensitiveText};
        Finding {
            rule_id: rule_id.to_string(),
            category: CategoryId::new("pci"),
            verdict,
            location: Location {
                path: PathBuf::from(path),
                line,
                column: Some(1),
                container: None,
                commit_oid: None,
                is_binary: false,
            },
            redacted: RedactedMatch::from_raw(rule_id, &SensitiveText::new(raw_val), true),
            ai_decision: None,
            suppression_reason: None,
            inline_allowed: None,
            git_attribution: None,
            redacted_line_hash: None,
            rule_description: None,
            rule_base_verdict: None,
        }
    }

    #[test]
    fn render_screen_1_and_2_plain_vs_colored_and_exact_height() {
        let cats = veripii_core::DefaultCategoryRegistry::new();
        let groups: Vec<FileGroup> = (0..55)
            .map(|i| {
                let path = format!("dir/sub/file_{i:02}.txt");
                let findings = (0..3)
                    .map(|j| DetailFinding {
                        finding: make_test_finding(
                            &path,
                            "pci.pan",
                            if i % 3 == 0 {
                                Verdict::HardBlock
                            } else if i % 3 == 1 {
                                Verdict::Block
                            } else {
                                Verdict::Warn
                            },
                            Some((j + 1) as u32),
                            "synthetic-test-value",
                        ),
                        status: FindingStatus::Active,
                        allowed_hash: None,
                    })
                    .collect();
                FileGroup {
                    filesystem_source: true,
                    path: PathBuf::from(&path),
                    display_path: path,
                    container: None,
                    commit_oid: None,
                    findings,
                    status: FileStatus::Active,
                }
            })
            .collect();
        let visible: Vec<usize> = (0..groups.len()).collect();

        // Plain mode: no ANSI escapes.
        let plain = UiPalette::for_theme(ResolvedTheme::Dark, false);
        let mut buf_plain = Vec::new();
        let mut list_scroll = 0usize;
        let view_plain = ViewState {
            in_filter: false,
            is_tty: false,
            rows: 12,
            cols: 80,
            theme: ResolvedTheme::Dark,
            palette: &plain,
            confirm: None,
            show_help: false,
            show_values: false,
            status_msg: None,
        };
        render_screen_1(
            &mut buf_plain,
            &view_plain,
            &groups,
            &visible,
            25,
            &mut list_scroll,
            SortMode::Severity,
            "",
            None,
        )
        .unwrap();
        let out_plain = String::from_utf8(buf_plain).unwrap();
        assert!(!out_plain.contains("\x1b["), "{out_plain}");
        assert_eq!(out_plain.lines().count(), 12);
        assert!(list_scroll > 0);

        // Exact height for 30 rows and 10x40.
        for (r, c) in [(30, 100), (10, 40)] {
            let dark = UiPalette::for_theme(ResolvedTheme::Dark, true);
            let mut buf = Vec::new();
            let mut scroll = 0usize;
            let v = ViewState {
                in_filter: false,
                is_tty: false,
                rows: r,
                cols: c,
                theme: ResolvedTheme::Dark,
                palette: &dark,
                confirm: None,
                show_help: false,
                show_values: false,
                status_msg: None,
            };
            render_screen_1(
                &mut buf,
                &v,
                &groups,
                &visible,
                0,
                &mut scroll,
                SortMode::Severity,
                "",
                None,
            )
            .unwrap();
            let s = String::from_utf8(buf).unwrap();
            assert_eq!(s.lines().count(), r, "rows={r} cols={c}\n{s}");
            assert!(s.contains("\x1b["));
        }

        // Dark vs Light differ in ANSI codes.
        let light = UiPalette::for_theme(ResolvedTheme::Light, true);
        let mut buf_light = Vec::new();
        let mut scroll_light = 0usize;
        let view_light = ViewState {
            in_filter: false,
            is_tty: false,
            rows: 12,
            cols: 80,
            theme: ResolvedTheme::Light,
            palette: &light,
            confirm: None,
            show_help: false,
            show_values: false,
            status_msg: None,
        };
        render_screen_1(
            &mut buf_light,
            &view_light,
            &groups,
            &visible,
            0,
            &mut scroll_light,
            SortMode::Severity,
            "",
            None,
        )
        .unwrap();
        let out_light = String::from_utf8(buf_light).unwrap();
        assert!(out_light.contains("\x1b[38;5;25m"), "{out_light}");

        // Screen 2 with 55 findings + detail_scroll + ANSI sanitization.
        let many_findings: Vec<DetailFinding> = (0..55)
            .map(|i| DetailFinding {
                finding: make_test_finding(
                    "dir/evil\x1b[31mfile.txt",
                    "pci.pan",
                    Verdict::HardBlock,
                    Some((i + 1) as u32),
                    &format!("val_\x1b[31m_{i}"),
                ),
                status: FindingStatus::Active,
                allowed_hash: None,
            })
            .collect();
        let group2 = FileGroup {
            filesystem_source: true,
            path: PathBuf::from("dir/evilfile.txt"),
            display_path: sanitize_terminal("dir/evil\x1b[31mfile.txt"),
            container: None,
            commit_oid: None,
            findings: many_findings,
            status: FileStatus::Active,
        };
        let mut buf2 = Vec::new();
        let mut detail_scroll = 0usize;
        render_screen_2(
            &mut buf2,
            &view_plain,
            &group2,
            &cats,
            25,
            &mut detail_scroll,
            true,
            None,
            None,
        )
        .unwrap();
        let out2 = String::from_utf8(buf2).unwrap();
        assert!(!out2.contains("\x1b["), "{out2}");
        assert_eq!(out2.lines().count(), 12);
        assert!(detail_scroll > 0);
        assert!(out2.contains("item 26/55"), "{out2}");
        assert!(out2.contains("▸ [HARD_BLOCK]"), "{out2}");
    }

    #[test]
    fn cjk_path_truncation_and_wrap_respect_display_width() {
        let cjk_path = "目录/子目录/测试文件名称很长.txt";
        let truncated = truncate_path_start(cjk_path, 12);
        assert!(
            measure_text_width(&truncated) <= 12,
            "width={}: {truncated}",
            measure_text_width(&truncated)
        );
        assert!(truncated.starts_with('…'));

        for line in wrap_text("中文测试emoji😀路径换行检查", 8) {
            assert!(
                measure_text_width(&line) <= 8,
                "width={}: {line}",
                measure_text_width(&line)
            );
        }
    }

    #[test]
    fn small_terminal_renders_compact_notice() {
        let cats = veripii_core::DefaultCategoryRegistry::new();
        let plain = UiPalette::for_theme(ResolvedTheme::Dark, false);
        let view_small = ViewState {
            in_filter: false,
            is_tty: false,
            rows: 5,
            cols: 25,
            theme: ResolvedTheme::Dark,
            palette: &plain,
            confirm: None,
            show_help: false,
            show_values: false,
            status_msg: None,
        };
        let mut buf = Vec::new();
        let mut scroll = 0usize;
        render_screen_1(
            &mut buf,
            &view_small,
            &[],
            &[],
            0,
            &mut scroll,
            SortMode::Severity,
            "",
            None,
        )
        .unwrap();
        let s = String::from_utf8(buf).unwrap();
        assert_eq!(s.lines().count(), 5);
        assert!(s.contains("Terminal too small"), "{s}");
        for line in s.lines() {
            assert!(measure_text_width(line) <= 25, "{line}");
        }

        let group = FileGroup {
            filesystem_source: true,
            path: PathBuf::from("a.txt"),
            display_path: "a.txt".to_string(),
            container: None,
            commit_oid: None,
            findings: vec![],
            status: FileStatus::Active,
        };
        let mut buf2 = Vec::new();
        render_screen_2(
            &mut buf2,
            &view_small,
            &group,
            &cats,
            0,
            &mut scroll,
            false,
            None,
            None,
        )
        .unwrap();
        let s2 = String::from_utf8(buf2).unwrap();
        assert_eq!(s2.lines().count(), 5);
        assert!(s2.contains("Terminal too small"), "{s2}");
    }

    #[test]
    fn detail_cursor_skips_category_headers_and_single_redact_shifts_columns() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("two_emails.txt");
        let content = "a=bob@x.io b=alice@y.io\n";
        std::fs::write(&file, content).unwrap();

        let mut f1 = make_test_finding(
            file.to_str().unwrap(),
            "contact.email",
            Verdict::Warn,
            Some(1),
            "bob@x.io",
        );
        f1.category = veripii_core::CategoryId::new("contact");
        f1.location.column = Some(3);
        f1.redacted = veripii_core::RedactedMatch::from_raw(
            "contact.email",
            &veripii_core::SensitiveText::new("bob@x.io"),
            true,
        );

        let mut f2 = make_test_finding(
            file.to_str().unwrap(),
            "contact.email",
            Verdict::Warn,
            Some(1),
            "alice@y.io",
        );
        f2.category = veripii_core::CategoryId::new("contact");
        f2.location.column = Some(14);
        f2.redacted = veripii_core::RedactedMatch::from_raw(
            "contact.email",
            &veripii_core::SensitiveText::new("alice@y.io"),
            true,
        );

        let mut group = FileGroup {
            filesystem_source: true,
            path: file.clone(),
            display_path: file.display().to_string(),
            container: None,
            commit_oid: None,
            findings: vec![
                DetailFinding {
                    finding: f1,
                    status: FindingStatus::Active,
                    allowed_hash: None,
                },
                DetailFinding {
                    finding: f2,
                    status: FindingStatus::Active,
                    allowed_hash: None,
                },
            ],
            status: FileStatus::Active,
        };

        let cats = veripii_core::DefaultCategoryRegistry::new();
        assert_eq!(selected_detail_finding_idx(&group, &cats, 0), Some(0));
        assert_eq!(selected_detail_finding_idx(&group, &cats, 1), Some(1));

        redact_single_finding_in_place(&mut group, 0).unwrap();
        assert_eq!(group.findings[0].status, FindingStatus::Redacted);
        assert_eq!(group.findings[1].status, FindingStatus::Active);
        assert_eq!(group.active_counts(), (0, 0, 1));
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "a=[veripii:contact.email] b=alice@y.io\n"
        );
        // "bob@x.io" (8) -> "[veripii:contact.email]" (23), delta = +15; 14 + 15 = 29.
        assert_eq!(group.findings[1].finding.location.column, Some(29));

        redact_single_finding_in_place(&mut group, 1).unwrap();
        assert_eq!(group.active_counts(), (0, 0, 0));
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "a=[veripii:contact.email] b=[veripii:contact.email]\n"
        );
    }

    #[test]
    fn single_redact_marks_overlapping_findings_and_rejects_stale_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("overlap.txt");
        std::fs::write(&file, "MRN-12345 end\n").unwrap();

        let mut f1 = make_test_finding(
            file.to_str().unwrap(),
            "custom.mrn",
            Verdict::Block,
            Some(1),
            "MRN-12345",
        );
        f1.location.column = Some(1);
        f1.redacted =
            RedactedMatch::from_raw("custom.mrn", &SensitiveText::new("MRN-12345"), false);

        let mut f2 = make_test_finding(
            file.to_str().unwrap(),
            "custom.suffix",
            Verdict::Warn,
            Some(1),
            "12345 end",
        );
        f2.location.column = Some(5);
        f2.redacted =
            RedactedMatch::from_raw("custom.suffix", &SensitiveText::new("12345 end"), false);

        let mut group = FileGroup {
            filesystem_source: true,
            path: file.clone(),
            display_path: file.display().to_string(),
            container: None,
            commit_oid: None,
            findings: vec![
                DetailFinding {
                    finding: f1,
                    status: FindingStatus::Active,
                    allowed_hash: None,
                },
                DetailFinding {
                    finding: f2,
                    status: FindingStatus::Active,
                    allowed_hash: None,
                },
            ],
            status: FileStatus::Active,
        };

        redact_single_finding_in_place(&mut group, 0).unwrap();
        assert_eq!(group.findings[0].status, FindingStatus::Redacted);
        assert_eq!(group.findings[1].status, FindingStatus::Redacted);
        assert_eq!(group.active_counts(), (0, 0, 0));
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "[veripii:custom.mrn] end\n"
        );

        // Stale file modification is rejected before writing.
        let file2 = dir.path().join("stale.txt");
        std::fs::write(&file2, "email=bob@x.io\n").unwrap();
        let mut f_stale = make_test_finding(
            file2.to_str().unwrap(),
            "contact.email",
            Verdict::Warn,
            Some(1),
            "bob@x.io",
        );
        f_stale.location.column = Some(7);
        f_stale.redacted =
            RedactedMatch::from_raw("contact.email", &SensitiveText::new("bob@x.io"), false);
        let mut group_stale = FileGroup {
            filesystem_source: true,
            path: file2.clone(),
            display_path: file2.display().to_string(),
            container: None,
            commit_oid: None,
            findings: vec![DetailFinding {
                finding: f_stale,
                status: FindingStatus::Active,
                allowed_hash: None,
            }],
            status: FileStatus::Active,
        };
        std::fs::write(&file2, "email=cat@x.io\n").unwrap();
        let err = redact_single_finding_in_place(&mut group_stale, 0).unwrap_err();
        assert!(err.contains("file changed since scan"), "{err}");
    }

    #[test]
    fn scripted_input_parses_open_and_footers_advertise_o() {
        let mut src = InputSource::Scripted(
            vec![
                "o".to_string(),
                "O".to_string(),
                "open".to_string(),
                "OPEN".to_string(),
            ],
            0,
        );
        for _ in 0..4 {
            assert_eq!(src.next_event(false, false), Some(InputEvent::Open));
        }
        assert_eq!(src.next_event(false, false), None);

        let plain = UiPalette::for_theme(ResolvedTheme::Dark, false);
        let group = FileGroup {
            filesystem_source: true,
            path: PathBuf::from("notes.txt"),
            display_path: "notes.txt".to_string(),
            container: None,
            commit_oid: None,
            findings: vec![],
            status: FileStatus::Active,
        };

        for show_help in [false, true] {
            let view = ViewState {
                in_filter: false,
                is_tty: false,
                rows: 24,
                cols: 120,
                theme: ResolvedTheme::Dark,
                palette: &plain,
                confirm: None,
                show_help,
                show_values: false,
                status_msg: None,
            };
            let s1 = build_screen_1_footer(&view, Some("notes.txt")).join("\n");
            assert!(s1.contains("[o]") && s1.contains("open"), "{s1}");
            let s2 = build_screen_2_footer(&view, &group).join("\n");
            assert!(s2.contains("[o]") && s2.contains("open"), "{s2}");
        }
    }

    #[test]
    fn resolve_open_target_and_build_open_command_enforce_safety() {
        let dir = tempfile::tempdir().unwrap();
        let txt = dir.path().join("notes.txt");
        std::fs::write(&txt, "hello world\n").unwrap();
        let canonical_txt = std::fs::canonicalize(&txt).unwrap();

        let make_group = |path: PathBuf| FileGroup {
            filesystem_source: true,
            path,
            display_path: "item".to_string(),
            container: None,
            commit_oid: None,
            findings: vec![],
            status: FileStatus::Active,
        };

        // Regular text file resolves to canonical absolute path.
        let target = resolve_open_target(&make_group(txt.clone())).unwrap();
        assert_eq!(target.abs_path, canonical_txt);
        assert!(!target.is_binary);
        assert!(!target.has_shebang);
        assert_eq!(
            build_open_command_with_env(
                &target.abs_path,
                false,
                false,
                false,
                true,
                OpenPlatform::Macos
            )
            .unwrap(),
            OpenCommandSpec {
                program: "open",
                args: vec![
                    OsString::from("-t"),
                    canonical_txt.as_os_str().to_os_string()
                ],
                current_dir: None,
                action: OpenAction::Launched,
            }
        );
        assert_eq!(
            build_open_command_with_env(
                &target.abs_path,
                false,
                false,
                false,
                true,
                OpenPlatform::UnixOther
            )
            .unwrap(),
            OpenCommandSpec {
                program: "xdg-open",
                args: vec![canonical_txt.as_os_str().to_os_string()],
                current_dir: None,
                action: OpenAction::Launched,
            }
        );
        assert!(
            build_open_command_with_env(
                &target.abs_path,
                false,
                false,
                false,
                false,
                OpenPlatform::UnixOther
            )
            .is_err()
        );
        let expected_win_txt = OsString::from(strip_windows_verbatim_prefix(
            &canonical_txt.to_string_lossy(),
        ));
        assert_eq!(
            build_open_command_with_env(
                &target.abs_path,
                false,
                false,
                false,
                true,
                OpenPlatform::Windows
            )
            .unwrap(),
            OpenCommandSpec {
                program: "notepad.exe",
                args: vec![expected_win_txt],
                current_dir: None,
                action: OpenAction::Launched,
            }
        );

        // Non-TTY refuses without spawning.
        let err = open_file_in_os(&make_group(txt.clone()), false).unwrap_err();
        assert_eq!(err, "open requires an interactive terminal");

        // macOS forces `open -t` for any non-binary file (including scripts/web/xml/unknown),
        // while Linux refuses scripts/web-active/xml/+x files.
        for name in [
            "run.sh",
            "run.command",
            "page.html",
            "icon.svg",
            "data.xml",
            "notes.xyz",
        ] {
            let p = dir.path().join(name);
            std::fs::write(&p, "echo hi\n").unwrap();
            let t = resolve_open_target(&make_group(p)).unwrap();
            assert_eq!(
                build_open_command_with_env(
                    &t.abs_path,
                    false,
                    t.is_binary,
                    t.has_shebang,
                    true,
                    OpenPlatform::Macos
                )
                .unwrap(),
                OpenCommandSpec {
                    program: "open",
                    args: vec![OsString::from("-t"), t.abs_path.as_os_str().to_os_string()],
                    current_dir: None,
                    action: OpenAction::Launched,
                },
                "{name}"
            );
            assert!(
                build_open_command_with_env(
                    &t.abs_path,
                    false,
                    t.is_binary,
                    t.has_shebang,
                    true,
                    OpenPlatform::UnixOther
                )
                .is_err(),
                "{name}"
            );
        }
        assert_eq!(
            build_open_command_with_env(
                &canonical_txt,
                true,
                false,
                false,
                true,
                OpenPlatform::Macos
            )
            .unwrap(),
            OpenCommandSpec {
                program: "open",
                args: vec![
                    OsString::from("-t"),
                    canonical_txt.as_os_str().to_os_string()
                ],
                current_dir: None,
                action: OpenAction::Launched,
            }
        );
        assert!(
            build_open_command_with_env(
                &canonical_txt,
                true,
                false,
                false,
                true,
                OpenPlatform::UnixOther
            )
            .is_err()
        );

        // Linux refuses extensionless files (even plain text without +x or `#!` shebang)
        // because xdg-open sniffs MIME by content magic bytes.
        let makefile = dir.path().join("Makefile");
        std::fs::write(&makefile, "all:\n\techo ok\n").unwrap();
        let t_make = resolve_open_target(&make_group(makefile)).unwrap();
        assert!(!t_make.has_shebang);
        assert!(
            build_open_command_with_env(
                &t_make.abs_path,
                false,
                t_make.is_binary,
                t_make.has_shebang,
                true,
                OpenPlatform::UnixOther
            )
            .is_err()
        );
        let shebang_file = dir.path().join("runner");
        std::fs::write(&shebang_file, "#!/bin/sh\necho hi\n").unwrap();
        let t_shebang = resolve_open_target(&make_group(shebang_file)).unwrap();
        assert!(t_shebang.has_shebang);
        assert!(
            build_open_command_with_env(
                &t_shebang.abs_path,
                false,
                t_shebang.is_binary,
                t_shebang.has_shebang,
                true,
                OpenPlatform::UnixOther
            )
            .is_err()
        );

        // macOS allows bare `open` only for safe binary media/pdf without +x,
        // and reveals all other binary files (including .exe, .dmg, .pkg, .docx, .zip, +x) via `open -R`.
        let mac_png = dir.path().join("photo.png");
        std::fs::write(&mac_png, b"\x89PNG\r\n\x1a\n\x00").unwrap();
        let t_png = resolve_open_target(&make_group(mac_png)).unwrap();
        assert_eq!(
            build_open_command_with_env(
                &t_png.abs_path,
                false,
                t_png.is_binary,
                t_png.has_shebang,
                true,
                OpenPlatform::Macos
            )
            .unwrap(),
            OpenCommandSpec {
                program: "open",
                args: vec![t_png.abs_path.as_os_str().to_os_string()],
                current_dir: None,
                action: OpenAction::Launched,
            }
        );
        assert_eq!(
            build_open_command_with_env(
                &t_png.abs_path,
                true,
                t_png.is_binary,
                t_png.has_shebang,
                true,
                OpenPlatform::Macos
            )
            .unwrap(),
            OpenCommandSpec {
                program: "open",
                args: vec![
                    OsString::from("-R"),
                    t_png.abs_path.as_os_str().to_os_string()
                ],
                current_dir: None,
                action: OpenAction::Revealed,
            }
        );

        // Office files without macros open in their application. Archives open on Linux
        // only: on macOS the default application would unpack them next to the archive.
        for (name, macos_action) in [
            ("doc.docx", OpenAction::Launched),
            ("table.xlsx", OpenAction::Launched),
            ("slides.pptx", OpenAction::Launched),
            ("archive.zip", OpenAction::Revealed),
            ("backup.tar", OpenAction::Revealed),
        ] {
            let p = dir.path().join(name);
            std::fs::write(&p, b"BIN\x00data").unwrap();
            let t = resolve_open_target(&make_group(p)).unwrap();
            for (platform, action) in [
                (OpenPlatform::Macos, macos_action),
                (OpenPlatform::UnixOther, OpenAction::Launched),
            ] {
                let build = |exec_bit| {
                    build_open_command_with_env(
                        &t.abs_path,
                        exec_bit,
                        t.is_binary,
                        t.has_shebang,
                        true,
                        platform,
                    )
                };
                assert_eq!(build(false).unwrap().action, action, "{name}");
                // A file with the execute bit is never launched.
                assert!(
                    build(true).map_or(true, |spec| spec.action == OpenAction::Revealed),
                    "{name}"
                );
            }
        }

        for name in [
            "setup.exe",
            "disk.dmg",
            "install.pkg",
            "App.app",
            "evil.desktop",
            "doc.docm",
            "legacy.doc",
            "data.db",
        ] {
            let p = dir.path().join(name);
            std::fs::write(&p, b"BIN\x00data").unwrap();
            let t = resolve_open_target(&make_group(p)).unwrap();
            assert_eq!(
                build_open_command_with_env(
                    &t.abs_path,
                    false,
                    t.is_binary,
                    t.has_shebang,
                    true,
                    OpenPlatform::Macos
                )
                .unwrap(),
                OpenCommandSpec {
                    program: "open",
                    args: vec![OsString::from("-R"), t.abs_path.as_os_str().to_os_string()],
                    current_dir: None,
                    action: OpenAction::Revealed,
                },
                "{name}"
            );
            assert!(
                build_open_command_with_env(
                    &t.abs_path,
                    false,
                    t.is_binary,
                    t.has_shebang,
                    true,
                    OpenPlatform::UnixOther
                )
                .is_err(),
                "{name}"
            );
        }

        let bin_exec = dir.path().join("macho_bin");
        std::fs::write(&bin_exec, b"\xcf\xfa\xed\xfe\x00\x00").unwrap();
        let t_bin = resolve_open_target(&make_group(bin_exec)).unwrap();
        assert!(t_bin.is_binary);
        assert_eq!(
            build_open_command_with_env(
                &t_bin.abs_path,
                true,
                t_bin.is_binary,
                t_bin.has_shebang,
                true,
                OpenPlatform::Macos
            )
            .unwrap(),
            OpenCommandSpec {
                program: "open",
                args: vec![
                    OsString::from("-R"),
                    t_bin.abs_path.as_os_str().to_os_string()
                ],
                current_dir: None,
                action: OpenAction::Revealed,
            }
        );

        // Windows refuses executables/shortcuts and uses explorer /select for safe binary files.
        let win_exe = dir.path().join("payload.exe");
        assert!(
            build_open_command_with_env(&win_exe, false, true, false, true, OpenPlatform::Windows)
                .is_err()
        );
        let safe_png = dir.path().join("image.png");
        let expected_win_png = strip_windows_verbatim_prefix(&safe_png.to_string_lossy());
        assert_eq!(
            build_open_command_with_env(&safe_png, false, true, false, true, OpenPlatform::Windows)
                .unwrap(),
            OpenCommandSpec {
                program: "explorer.exe",
                args: vec![OsString::from(format!("/select,{expected_win_png}"))],
                current_dir: safe_png.parent().map(Path::to_path_buf),
                action: OpenAction::Revealed,
            }
        );

        // Refuses directory, symlink, deleted, and Git sources.
        let subdir = dir.path().join("subdir");
        std::fs::create_dir(&subdir).unwrap();
        assert!(resolve_open_target(&make_group(subdir)).is_err());

        #[cfg(unix)]
        {
            let link = dir.path().join("link.txt");
            std::os::unix::fs::symlink(&txt, &link).unwrap();
            assert!(resolve_open_target(&make_group(link)).is_err());
        }

        let mut deleted = make_group(txt.clone());
        deleted.status = FileStatus::Deleted;
        assert_eq!(
            resolve_open_target(&deleted).unwrap_err(),
            "cannot open deleted file"
        );

        let mut git_group = make_group(txt.clone());
        git_group.filesystem_source = false;
        assert_eq!(
            resolve_open_target(&git_group).unwrap_err(),
            "cannot open Git or non-filesystem sources"
        );

        let mut commit_group = make_group(txt.clone());
        commit_group.commit_oid = Some("deadbeef".to_string());
        assert_eq!(
            resolve_open_target(&commit_group).unwrap_err(),
            "cannot open Git or non-filesystem sources"
        );

        // A PDF page, an archive entry and a nested entry open the file on disk.
        let pdf = dir.path().join("report.pdf");
        std::fs::write(&pdf, b"%PDF-1.7\n\0").unwrap();
        for inner in ["page-5", "a/b.txt", "inner.zip!/deep.txt"] {
            let mut group = make_group(PathBuf::from(format!("{}!/{inner}", pdf.display())));
            group.display_path = format!("report.pdf!/{inner}");
            group.container = Some(pdf.clone());
            let target = resolve_open_target(&group).unwrap();
            assert_eq!(target.abs_path, std::fs::canonicalize(&pdf).unwrap());
            assert_eq!(open_display_path(&group), "report.pdf");
            let spec = build_open_command_with_env(
                &target.abs_path,
                target.has_exec_bit,
                target.is_binary,
                target.has_shebang,
                true,
                OpenPlatform::Macos,
            )
            .unwrap();
            assert_eq!(spec.action, OpenAction::Launched);
            assert_eq!(spec.args, vec![target.abs_path.into_os_string()]);

            group.commit_oid = Some("deadbeef".to_string());
            assert!(resolve_open_target(&group).is_err());
        }
        let mut missing = make_group(dir.path().join("gone.zip!/a.txt"));
        missing.container = Some(dir.path().join("gone.zip"));
        assert!(resolve_open_target(&missing).is_err());
    }

    #[test]
    fn split_escape_sequences_become_one_key() {
        // `console` returns the first characters as `UnknownEscSeq` and the rest as keys.
        let read = |first: &str, rest: &str| {
            let mut keys = vec![Key::UnknownEscSeq(first.chars().collect())];
            keys.extend(rest.chars().map(Key::Char));
            keys.push(Key::Tab);
            let mut keys = keys.into_iter();
            let key = read_full_key(|| Ok(keys.next().unwrap())).unwrap();
            assert_eq!(keys.next(), Some(Key::Tab), "{first}{rest}: keys left over");
            key
        };
        for (first, rest, expected) in [
            ("O", "A", Key::ArrowUp),
            ("O", "B", Key::ArrowDown),
            ("O", "C", Key::ArrowRight),
            ("O", "D", Key::ArrowLeft),
            ("O", "H", Key::Home),
            ("O", "F", Key::End),
            ("O", "M", Key::Enter),
            ("[1;", "1B", Key::ArrowDown),
            ("[1;", "129A", Key::ArrowUp),
            ("[5;", "5~", Key::PageUp),
            ("[6;", "5~", Key::PageDown),
            ("[", "B", Key::ArrowDown),
        ] {
            assert_eq!(read(first, rest), expected, "{first}{rest}");
        }
        // F1-F4 and unknown sequences must not reach the `R`, `P` or `d` hotkeys.
        for (first, rest) in [
            ("O", "R"),
            ("O", "P"),
            ("[1;", "5R"),
            ("[20", "0~"),
            ("x", ""),
        ] {
            assert!(
                matches!(read(first, rest), Key::UnknownEscSeq(_)),
                "{first}{rest}"
            );
        }
        // Ordinary keys pass through.
        assert_eq!(
            read_full_key(|| Ok(Key::Char('B'))).unwrap(),
            Key::Char('B')
        );
    }

    #[test]
    fn open_command_blocks_dangerous_and_unknown_extensions_from_bare_open() {
        let dir = tempfile::tempdir().unwrap();
        let cases = [
            "shortcut.fileloc",
            "Shortcut.FileLoc",
            "notes.txt.fileloc",
            "shell.terminal",
            "script.py",
            "script.pyw",
            "page.xhtml",
            "page.xht",
            "page.shtml",
            "mail.mht",
            "mail.mhtml",
            "saved.webarchive",
            "app.jnlp",
            "profile.mobileconfig",
            "settings.prefpane",
            "screen.saver",
            "preview.qlgenerator",
            "scriptadd.osax",
            "driver.kext",
            "daemon.service",
        ];

        for name in cases {
            let p = dir.path().join(name);
            let abs = p.as_os_str().to_os_string();

            // Non-binary on macOS must ALWAYS use `open -t`, never bare `open <path>`.
            let mac_text =
                build_open_command_with_env(&p, false, false, false, true, OpenPlatform::Macos)
                    .unwrap();
            assert_eq!(
                mac_text,
                OpenCommandSpec {
                    program: "open",
                    args: vec![OsString::from("-t"), abs.clone()],
                    current_dir: None,
                    action: OpenAction::Launched,
                },
                "macOS text for {name}"
            );

            // Binary on macOS must ALWAYS use `open -R`, never bare `open <path>`.
            let mac_bin =
                build_open_command_with_env(&p, false, true, false, true, OpenPlatform::Macos)
                    .unwrap();
            assert_eq!(
                mac_bin,
                OpenCommandSpec {
                    program: "open",
                    args: vec![OsString::from("-R"), abs],
                    current_dir: None,
                    action: OpenAction::Revealed,
                },
                "macOS binary for {name}"
            );

            // Linux must refuse all of these (both text and binary).
            for is_binary in [false, true] {
                assert!(
                    build_open_command_with_env(
                        &p,
                        false,
                        is_binary,
                        false,
                        true,
                        OpenPlatform::UnixOther
                    )
                    .is_err(),
                    "Linux should refuse {name} (is_binary={is_binary})"
                );
            }
        }
    }

    #[test]
    fn windows_open_command_strips_verbatim_prefixes_and_handles_commas() {
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\C:\Users\alice\notes.txt"),
            r"C:\Users\alice\notes.txt"
        );
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\UNC\srv\share\image.png"),
            r"\\srv\share\image.png"
        );
        assert_eq!(
            strip_windows_verbatim_prefix(r"C:\Users\alice\plain.txt"),
            r"C:\Users\alice\plain.txt"
        );

        assert_eq!(
            build_windows_open_command(r"\\?\C:\Users\alice\notes.txt", "txt", false).unwrap(),
            OpenCommandSpec {
                program: "notepad.exe",
                args: vec![OsString::from(r"C:\Users\alice\notes.txt")],
                current_dir: None,
                action: OpenAction::Launched,
            }
        );

        assert_eq!(
            build_windows_open_command(r"\\?\C:\Users\alice\image.png", "png", true).unwrap(),
            OpenCommandSpec {
                program: "explorer.exe",
                args: vec![OsString::from(r"/select,C:\Users\alice\image.png")],
                current_dir: Some(PathBuf::from(r"C:\Users\alice")),
                action: OpenAction::Revealed,
            }
        );

        assert_eq!(
            build_windows_open_command(r"\\?\UNC\srv\share\data.db", "db", true).unwrap(),
            OpenCommandSpec {
                program: "explorer.exe",
                args: vec![OsString::from(r"/select,\\srv\share\data.db")],
                current_dir: Some(PathBuf::from(r"\\srv\share")),
                action: OpenAction::Revealed,
            }
        );

        assert_eq!(
            build_windows_open_command(r"C:\image.png", "png", true).unwrap(),
            OpenCommandSpec {
                program: "explorer.exe",
                args: vec![OsString::from(r"/select,C:\image.png")],
                current_dir: Some(PathBuf::from(r"C:\")),
                action: OpenAction::Revealed,
            }
        );

        // Paths containing commas or double quotes are refused for explorer.exe /select.
        for bad_path in [
            r"\\?\C:\Users\alice\a,b\image.png",
            r"\\?\C:\Users\alice\a,b.png",
            r"C:\a,b.png",
            r#"\\?\C:\Users\alice\a"b.png"#,
            r#"\\?\C:\Users\alice\a"b\image.png"#,
        ] {
            assert_eq!(
                build_windows_open_command(bad_path, "png", true).unwrap_err(),
                "cannot reveal path containing a comma or quote",
                "{bad_path}"
            );
        }
    }

    #[test]
    fn context_preview_and_diff_enforce_zero_leak_and_sanitize_ansi() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("leak_check.txt");
        let email = format!("{}@{}", "jane.doe", "corp-test.invalid");
        let content = format!("header line\ncontact=\x1b[31m{email}\x1b[0m ok\nfooter line\n");
        std::fs::write(&file, &content).unwrap();

        let col = "contact=\x1b[31m".len() as u32 + 1;
        let mut f = make_test_finding(
            file.to_str().unwrap(),
            "contact.email",
            Verdict::Warn,
            Some(2),
            &email,
        );
        f.category = veripii_core::CategoryId::new("contact");
        f.location.column = Some(col);
        f.redacted = RedactedMatch::from_raw("contact.email", &SensitiveText::new(&email), false);

        let group = FileGroup {
            filesystem_source: true,
            path: file.clone(),
            display_path: "leak_check.txt".to_string(),
            container: None,
            commit_oid: None,
            findings: vec![DetailFinding {
                finding: f,
                status: FindingStatus::Active,
                allowed_hash: None,
            }],
            status: FileStatus::Active,
        };

        let scanner = Scanner::new_with_overrides(dir.path(), None, ScannerOverrides::default())
            .expect("scanner init");
        let cache = build_context_cache(&group, Some(&scanner));
        let preview = build_item_diff_preview(&scanner, &group, 0).unwrap();
        let confirm = ConfirmAction::RedactItem {
            finding_idx: 0,
            rule_id: "contact.email".to_string(),
            line: 2,
            column: col,
            preview: Box::new(preview),
        };
        let cats = veripii_core::DefaultCategoryRegistry::new();
        let plain = UiPalette::for_theme(ResolvedTheme::Dark, false);

        // show_values == false: raw email MUST NOT appear in Screen 2 or diff confirm!
        let view_masked = ViewState {
            in_filter: false,
            is_tty: false,
            rows: 22,
            cols: 100,
            theme: ResolvedTheme::Dark,
            palette: &plain,
            confirm: Some(&confirm),
            show_help: false,
            show_values: false,
            status_msg: None,
        };
        let mut buf_masked = Vec::new();
        let mut scroll = 0usize;
        render_screen_2(
            &mut buf_masked,
            &view_masked,
            &group,
            &cats,
            0,
            &mut scroll,
            false,
            None,
            Some(&cache),
        )
        .unwrap();
        let out_masked = String::from_utf8(buf_masked).unwrap();
        assert_eq!(out_masked.lines().count(), 22, "{out_masked}");
        assert!(
            !out_masked.contains(&email),
            "Zero-Leak violated!\n{out_masked}"
        );
        assert!(!out_masked.contains("\x1b["), "ANSI leak!\n{out_masked}");
        assert!(out_masked.contains("Context Preview"), "{out_masked}");
        assert!(out_masked.contains("<contact.email:"), "{out_masked}");
        assert!(
            out_masked.contains("[veripii:contact.email]"),
            "{out_masked}"
        );

        // show_values == true: raw email appears, ANSI escapes MUST still be sanitized.
        let view_raw = ViewState {
            show_values: true,
            ..view_masked
        };
        let mut buf_raw = Vec::new();
        render_screen_2(
            &mut buf_raw,
            &view_raw,
            &group,
            &cats,
            0,
            &mut scroll,
            true,
            None,
            Some(&cache),
        )
        .unwrap();
        let out_raw = String::from_utf8(buf_raw).unwrap();
        assert_eq!(out_raw.lines().count(), 22, "{out_raw}");
        assert!(out_raw.contains(&email), "{out_raw}");
        assert!(!out_raw.contains("\x1b["), "ANSI leak!\n{out_raw}");
    }

    #[test]
    fn file_diff_preview_marker_pseudonymize_and_toctou_guard() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("contacts.txt");
        let email = format!("{}@{}", "bob.sample", "acme-billing.org");
        let orig = format!("owner={email}\nbackup={email}\n");
        std::fs::write(&file, &orig).unwrap();

        let scanner = Scanner::new_with_overrides(dir.path(), None, ScannerOverrides::default())
            .expect("scanner init");
        let group = FileGroup {
            filesystem_source: true,
            path: file.clone(),
            display_path: "contacts.txt".to_string(),
            container: None,
            commit_oid: None,
            findings: vec![],
            status: FileStatus::Active,
        };

        // 1. Dry-run marker diff does not mutate disk and masks raw email.
        let marker_preview =
            build_file_diff_preview(&scanner, &group, RedactMode::Marker, None).unwrap();
        assert_eq!(marker_preview.total_changed_lines, 2);
        assert!(
            marker_preview.lines[0]
                .before_masked
                .contains("<contact.email:")
        );
        assert!(!marker_preview.lines[0].before_masked.contains(&email));
        assert!(
            marker_preview.lines[0]
                .after_masked
                .contains("[veripii:contact.email]")
        );
        assert_eq!(std::fs::read_to_string(&file).unwrap(), orig);

        // 2. Pseudonymize diff uses deterministic session key and produces consistent tokens.
        let key = Zeroizing::new([42u8; 32]);
        let pseudo_preview =
            build_file_diff_preview(&scanner, &group, RedactMode::Pseudonymize, Some(&*key))
                .unwrap();
        assert_eq!(pseudo_preview.total_changed_lines, 2);
        let tok1 = pseudo_preview.lines[0]
            .after_masked
            .strip_prefix("owner=")
            .unwrap()
            .to_string();
        let tok2 = pseudo_preview.lines[1]
            .after_masked
            .strip_prefix("backup=")
            .unwrap()
            .to_string();
        assert_eq!(
            tok1, tok2,
            "same session key must yield consistent pseudonyms"
        );
        assert!(!tok1.contains(&email));
        assert!(tok1.contains("@example.invalid"), "{tok1}");

        // 3. TOCTOU guard rejects write when file changes after preview.
        let modified = format!("owner={email}\nchanged=yes\n");
        std::fs::write(&file, &modified).unwrap();
        let err = apply_file_edit_with_preview(
            &scanner,
            &file,
            &pseudo_preview,
            RedactMode::Pseudonymize,
            Some(&*key),
        )
        .unwrap_err();
        assert!(
            err.contains("file changed since preview"),
            "unexpected TOCTOU error: {err}"
        );
        assert_eq!(std::fs::read_to_string(&file).unwrap(), modified);

        // 4. Fresh preview applies pseudonymization atomically.
        let fresh_preview =
            build_file_diff_preview(&scanner, &group, RedactMode::Pseudonymize, Some(&*key))
                .unwrap();
        let applied = apply_file_edit_with_preview(
            &scanner,
            &file,
            &fresh_preview,
            RedactMode::Pseudonymize,
            Some(&*key),
        )
        .unwrap();
        assert!(applied);
        let after_disk = std::fs::read_to_string(&file).unwrap();
        assert!(!after_disk.contains(&email));
        assert!(after_disk.contains(&tok1));
    }

    #[test]
    fn is_redactable_image_file_distinguishes_standalone_from_archives_apng_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let png_path = dir.path().join("photo.png");
        let img = image::RgbaImage::from_pixel(40, 20, image::Rgba([255, 255, 255, 255]));
        let mut png_bytes = Vec::new();
        {
            use image::ImageEncoder;
            let enc = image::codecs::png::PngEncoder::new(&mut png_bytes);
            enc.write_image(img.as_raw(), 40, 20, image::ColorType::Rgba8.into())
                .unwrap();
        }
        std::fs::write(&png_path, &png_bytes).unwrap();

        let make_img_group = |path: PathBuf, container: Option<PathBuf>, fs_src: bool| FileGroup {
            filesystem_source: fs_src,
            path,
            display_path: "img".to_string(),
            container,
            commit_oid: None,
            findings: vec![],
            status: FileStatus::Active,
        };

        // Standalone PNG OCR and metadata entries are redactable.
        assert!(is_redactable_image_file(&make_img_group(
            PathBuf::from(format!("{}!/ocr", png_path.display())),
            Some(png_path.clone()),
            true,
        )));
        assert!(is_redactable_image_file(&make_img_group(
            PathBuf::from(format!("{}!/metadata", png_path.display())),
            Some(png_path.clone()),
            true,
        )));
        assert!(is_redactable_image_file(&make_img_group(
            png_path.clone(),
            None,
            true,
        )));

        // Image inside an archive (nested `!/`) is NOT redactable.
        assert!(!is_redactable_image_file(&make_img_group(
            PathBuf::from(format!(
                "{}/archive.zip!/photo.png!/ocr",
                dir.path().display()
            )),
            Some(dir.path().join("archive.zip")),
            true,
        )));

        // Git source is NOT redactable.
        assert!(!is_redactable_image_file(&make_img_group(
            PathBuf::from(format!("{}!/ocr", png_path.display())),
            Some(png_path.clone()),
            false,
        )));
        let mut commit_grp = make_img_group(png_path.clone(), None, true);
        commit_grp.commit_oid = Some("deadbeef".to_string());
        assert!(!is_redactable_image_file(&commit_grp));

        // Symlink to PNG is NOT redactable.
        #[cfg(unix)]
        {
            let link = dir.path().join("link.png");
            std::os::unix::fs::symlink(&png_path, &link).unwrap();
            assert!(!is_redactable_image_file(&make_img_group(
                PathBuf::from(format!("{}!/ocr", link.display())),
                Some(link),
                true,
            )));
        }

        // APNG (contains `acTL` chunk) is rejected (animated == true).
        let apng_path = dir.path().join("anim.png");
        let mut apng_bytes = png_bytes[..33].to_vec(); // sig + IHDR (8 + 25)
        apng_bytes.extend_from_slice(&8u32.to_be_bytes());
        apng_bytes.extend_from_slice(b"acTL");
        apng_bytes.extend_from_slice(&2u32.to_be_bytes()); // num_frames
        apng_bytes.extend_from_slice(&0u32.to_be_bytes()); // num_plays
        apng_bytes.extend_from_slice(&0u32.to_be_bytes()); // dummy CRC
        apng_bytes.extend_from_slice(&png_bytes[33..]);
        std::fs::write(&apng_path, &apng_bytes).unwrap();
        let apng_grp = make_img_group(apng_path.clone(), None, true);
        let apng_info = inspect_redactable_image(&apng_grp).unwrap();
        assert!(apng_info.animated);
        assert!(!is_redactable_image_file(&apng_grp));
    }

    #[test]
    fn screen_2_context_preview_omitted_on_short_terminal_and_exact_height_preserved() {
        let cats = veripii_core::DefaultCategoryRegistry::new();
        let plain = UiPalette::for_theme(ResolvedTheme::Dark, false);
        let group = FileGroup {
            filesystem_source: true,
            path: PathBuf::from("nonexistent.txt"),
            display_path: "nonexistent.txt".to_string(),
            container: None,
            commit_oid: None,
            findings: vec![],
            status: FileStatus::Active,
        };
        let view_short = ViewState {
            in_filter: false,
            is_tty: false,
            rows: 15,
            cols: 80,
            theme: ResolvedTheme::Dark,
            palette: &plain,
            confirm: None,
            show_help: false,
            show_values: false,
            status_msg: None,
        };
        let mut buf = Vec::new();
        let mut scroll = 0usize;
        render_screen_2(
            &mut buf,
            &view_short,
            &group,
            &cats,
            0,
            &mut scroll,
            false,
            None,
            None,
        )
        .unwrap();
        let out = String::from_utf8(buf).unwrap();
        assert_eq!(out.lines().count(), 15, "{out}");
        assert!(!out.contains("Context Preview"), "{out}");
    }

    #[test]
    fn mask_line_with_spans_merges_overlapping_ranges_without_leaking_tail() {
        let line = "pre SECRET_12345_TAIL post";
        let masked = mask_line_with_spans(line, &[(4, 16, "rule.a"), (11, 21, "rule.b")]);
        assert!(!masked.contains("SECRET"), "{masked}");
        assert!(!masked.contains("12345"), "{masked}");
        assert!(!masked.contains("_TAIL"), "{masked}");
        assert_eq!(masked, "pre <rule.a:17> post");
    }

    #[test]
    fn full_scan_masking_hides_inline_allow_composite_table_and_sibling_on_plus_line() {
        let dir = tempfile::tempdir().unwrap();
        let scanner = Scanner::new_with_overrides(dir.path(), None, ScannerOverrides::default())
            .expect("scanner init");

        // (a) Inline veripii:allow email and active email on same line.
        let f_allow = dir.path().join("inline_allow.txt");
        let e1 = format!("{}@{}", "active.user", "acme-billing.org");
        let e2 = format!("{}@{}", "allowed.user", "acme-billing.org");
        std::fs::write(
            &f_allow,
            format!("a={e1} b={e2} // veripii:allow contact.email\n"),
        )
        .unwrap();
        let col1 = "a=".len() as u32 + 1;
        let mut finding1 = make_test_finding(
            f_allow.to_str().unwrap(),
            "contact.email",
            Verdict::Warn,
            Some(1),
            &e1,
        );
        finding1.category = veripii_core::CategoryId::new("contact");
        finding1.location.column = Some(col1);
        finding1.redacted =
            RedactedMatch::from_raw("contact.email", &SensitiveText::new(&e1), false);
        let group_allow = FileGroup {
            filesystem_source: true,
            path: f_allow.clone(),
            display_path: "inline_allow.txt".to_string(),
            container: None,
            commit_oid: None,
            findings: vec![DetailFinding {
                finding: finding1,
                status: FindingStatus::Active,
                allowed_hash: None,
            }],
            status: FileStatus::Active,
        };
        let cache_allow = build_context_cache(&group_allow, Some(&scanner));
        let rendered_ctx = mask_single_line(&cache_allow.mask_info, 1, &cache_allow.lines[0]);
        assert!(!rendered_ctx.contains(&e1), "{rendered_ctx}");
        assert!(!rendered_ctx.contains(&e2), "{rendered_ctx}");

        let item_prev = build_item_diff_preview(&scanner, &group_allow, 0).unwrap();
        assert!(!item_prev.lines[0].before_masked.contains(&e1));
        assert!(!item_prev.lines[0].before_masked.contains(&e2));
        assert!(
            !item_prev.lines[0].after_masked.contains(&e2),
            "sibling PII leaked on `+` line: {}",
            item_prev.lines[0].after_masked.as_str()
        );
        assert!(
            item_prev.lines[0]
                .after_masked
                .contains("[veripii:contact.email]")
        );

        // (b) CSV table dump masks every data line completely as `<redacted line>`.
        let f_csv = dir.path().join("dump.csv");
        let csv_email = format!("{}@{}", "table.person", "acme-billing.org");
        let csv_pan = concat!("45320151", "12830366");
        let mut csv_body = String::from("full_name,email,card_number,ssn,city\n");
        for i in 0..10 {
            csv_body.push_str(&format!(
                "Alice Smith,{csv_email},{csv_pan},123-45-{:04},Berlin\n",
                6700 + i
            ));
        }
        std::fs::write(&f_csv, &csv_body).unwrap();
        let group_csv = FileGroup {
            filesystem_source: true,
            path: f_csv.clone(),
            display_path: "dump.csv".to_string(),
            container: None,
            commit_oid: None,
            findings: vec![],
            status: FileStatus::Active,
        };
        let cache_csv = build_context_cache(&group_csv, Some(&scanner));
        let row2 = mask_single_line(&cache_csv.mask_info, 2, &cache_csv.lines[1]);
        assert_eq!(row2, "<redacted line>");
        assert!(!row2.contains(&csv_email) && !row2.contains("Alice"));
        let diff_csv =
            build_file_diff_preview(&scanner, &group_csv, RedactMode::Marker, None).unwrap();
        for dl in &diff_csv.lines {
            assert!(!dl.before_masked.contains(&csv_email));
            assert!(!dl.before_masked.contains(csv_pan));
            assert!(!dl.after_masked.contains(&csv_email));
            assert!(!dl.after_masked.contains(csv_pan));
        }

        // (c) Unavailable scanner fails closed in ContextCache.
        let cache_no_scanner = build_context_cache(&group_allow, None);
        assert!(cache_no_scanner.lines.is_empty());
        assert!(cache_no_scanner.unavailable_reason.is_some());
    }

    #[test]
    fn confirm_mode_fits_within_exact_terminal_height() {
        let cats = veripii_core::DefaultCategoryRegistry::new();
        let plain = UiPalette::for_theme(ResolvedTheme::Dark, false);
        let diff_lines: Vec<DiffLine> = (0..6)
            .map(|i| DiffLine {
                line_no: i + 1,
                before_masked: Zeroizing::new("owner=<contact.email:20>".to_string()),
                before_raw: None,
                after_masked: Zeroizing::new("owner=[veripii:contact.email]".to_string()),
                after_raw: None,
                focus_col: Some(6),
            })
            .collect();
        let confirm = ConfirmAction::RedactFile {
            preview: Box::new(DiffPreview {
                lines: diff_lines,
                total_changed_lines: 10,
                total_findings: 10,
                oversized: false,
                file_len: 100,
                file_modified: None,
                file_hash: None,
            }),
        };
        let group = FileGroup {
            filesystem_source: true,
            path: PathBuf::from("dir/long_file_name.txt"),
            display_path: "dir/long_file_name.txt".to_string(),
            container: None,
            commit_oid: None,
            findings: vec![DetailFinding {
                finding: make_test_finding(
                    "dir/long_file_name.txt",
                    "contact.email",
                    Verdict::Warn,
                    Some(1),
                    "synthetic",
                ),
                status: FindingStatus::Active,
                allowed_hash: None,
            }],
            status: FileStatus::Active,
        };
        let groups = vec![group];
        let visible = vec![0usize];
        for (rows, cols) in [(24, 80), (24, 60), (24, 40), (18, 60), (10, 40)] {
            let view = ViewState {
                in_filter: false,
                is_tty: false,
                rows,
                cols,
                theme: ResolvedTheme::Dark,
                palette: &plain,
                confirm: Some(&confirm),
                show_help: false,
                show_values: false,
                status_msg: None,
            };
            let mut buf1 = Vec::new();
            let mut s1 = 0usize;
            render_screen_1(
                &mut buf1,
                &view,
                &groups,
                &visible,
                0,
                &mut s1,
                SortMode::Severity,
                "",
                None,
            )
            .unwrap();
            let out1 = String::from_utf8(buf1).unwrap();
            assert!(
                out1.lines().count() <= rows,
                "screen1 {cols}x{rows} overflowed ({}):\n{out1}",
                out1.lines().count()
            );

            let mut buf2 = Vec::new();
            let mut s2 = 0usize;
            render_screen_2(
                &mut buf2, &view, &groups[0], &cats, 0, &mut s2, false, None, None,
            )
            .unwrap();
            let out2 = String::from_utf8(buf2).unwrap();
            assert!(
                out2.lines().count() <= rows,
                "screen2 {cols}x{rows} overflowed ({}):\n{out2}",
                out2.lines().count()
            );
        }
    }

    #[test]
    fn window_around_focus_centers_long_line_around_late_match() {
        let prefix = "x".repeat(500);
        let line = format!("{prefix} TARGET_MARKER tail");
        let win = window_around_focus(&line, 501, 40);
        assert!(win.starts_with('…'), "{win}");
        assert!(win.contains("TARGET_MARKER"), "{win}");
        assert!(measure_text_width(&win) <= 40);
    }

    #[test]
    fn verify_image_preview_fresh_rejects_modified_image() {
        let dir = tempfile::tempdir().unwrap();
        let png_path = dir.path().join("toctou.png");
        let img = image::RgbaImage::from_pixel(20, 20, image::Rgba([10, 20, 30, 255]));
        let mut png_bytes = Vec::new();
        {
            use image::ImageEncoder;
            image::codecs::png::PngEncoder::new(&mut png_bytes)
                .write_image(img.as_raw(), 20, 20, image::ColorType::Rgba8.into())
                .unwrap();
        }
        std::fs::write(&png_path, &png_bytes).unwrap();
        let group = FileGroup {
            filesystem_source: true,
            path: png_path.clone(),
            display_path: "toctou.png".to_string(),
            container: None,
            commit_oid: None,
            findings: vec![],
            status: FileStatus::Active,
        };
        let info = inspect_redactable_image(&group).unwrap();
        verify_image_preview_fresh(
            &info.path,
            info.file_len,
            info.file_modified,
            info.file_hash.as_deref(),
        )
        .unwrap();

        let mut alt = png_bytes.clone();
        alt.push(0);
        std::fs::write(&png_path, &alt).unwrap();
        let err = verify_image_preview_fresh(
            &info.path,
            info.file_len,
            info.file_modified,
            info.file_hash.as_deref(),
        )
        .unwrap_err();
        assert!(err.contains("file changed since preview"), "{err}");
    }

    #[test]
    fn window_around_focus_never_panics_on_any_utf8_byte_offset() {
        let s = "Привет мир 😀🔐 проверка длинной строки с кириллицей и эмодзи 🚀✨ конец строки! Привет ещё раз 😀🔥";
        for offset in 0..=s.len() {
            let win = window_around_focus(s, offset, 24);
            assert!(
                measure_text_width(&win) <= 24,
                "offset={offset} width={}: {win}",
                measure_text_width(&win)
            );
        }
        // Also test beyond string length.
        let win_end = window_around_focus(s, s.len() + 50, 24);
        assert!(measure_text_width(&win_end) <= 24, "{win_end}");
    }

    #[test]
    fn context_preview_cyrillic_emoji_three_findings_both_visibility_modes() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("utf8_ctx.txt");
        let e1 = format!("{}@{}", "a", "acme-billing.org");
        let e2 = format!("{}@{}", "longer.person.name", "acme-billing.org");
        let e3 = format!("{}@{}", "z9", "acme-billing.org");
        let pad = "Кириллица😀 ";
        let line = format!(
            "{p}{p}{p}{e1} {p}{p}{p}{e2} {p}{p}{p}{e3} {p}{p}{p}\n",
            p = pad
        );
        std::fs::write(&file, &line).unwrap();

        let scanner = Scanner::new_with_overrides(dir.path(), None, ScannerOverrides::default())
            .expect("scanner init");
        let make_email_finding = |raw: &str| {
            let byte_pos = line.find(raw).unwrap();
            let mut f = make_test_finding(
                file.to_str().unwrap(),
                "contact.email",
                Verdict::Warn,
                Some(1),
                raw,
            );
            f.category = veripii_core::CategoryId::new("contact");
            f.location.column = Some((byte_pos + 1) as u32);
            f.redacted = RedactedMatch::from_raw("contact.email", &SensitiveText::new(raw), false);
            DetailFinding {
                finding: f,
                status: FindingStatus::Active,
                allowed_hash: None,
            }
        };
        let group = FileGroup {
            filesystem_source: true,
            path: file.clone(),
            display_path: "utf8_ctx.txt".to_string(),
            container: None,
            commit_oid: None,
            findings: vec![
                make_email_finding(&e1),
                make_email_finding(&e2),
                make_email_finding(&e3),
            ],
            status: FileStatus::Active,
        };
        let cache = build_context_cache(&group, Some(&scanner));
        let cats = veripii_core::DefaultCategoryRegistry::new();
        let plain = UiPalette::for_theme(ResolvedTheme::Dark, false);

        for width in [40usize, 80] {
            for show_values in [false, true] {
                for cursor_idx in 0..3 {
                    let view = ViewState {
                        in_filter: false,
                        is_tty: false,
                        rows: 22,
                        cols: width,
                        theme: ResolvedTheme::Dark,
                        palette: &plain,
                        confirm: None,
                        show_help: false,
                        show_values,
                        status_msg: None,
                    };
                    let mut buf = Vec::new();
                    let mut scroll = 0usize;
                    render_screen_2(
                        &mut buf,
                        &view,
                        &group,
                        &cats,
                        cursor_idx,
                        &mut scroll,
                        show_values,
                        None,
                        Some(&cache),
                    )
                    .unwrap();
                    let out = String::from_utf8(buf).unwrap();
                    assert_eq!(out.lines().count(), 22);
                    if !show_values {
                        assert!(
                            !out.contains(&e1),
                            "leaked e1 at w={width} idx={cursor_idx}"
                        );
                        assert!(
                            !out.contains(&e2),
                            "leaked e2 at w={width} idx={cursor_idx}"
                        );
                        assert!(
                            !out.contains(&e3),
                            "leaked e3 at w={width} idx={cursor_idx}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn build_item_diff_preview_masks_overlapping_remainders_left_right_and_enclosing() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("veripii.toml");
        std::fs::write(
            &cfg,
            r#"
[[rules]]
id = "custom.short_zq"
description = "short ZQ prefix"
category = "pci"
base_verdict = "uncertain"
pattern = "ZQ[0-9]{8}"

[[rules]]
id = "custom.long_q"
description = "long Q digits"
category = "pci"
base_verdict = "uncertain"
pattern = "Q[0-9]{20}"

[[rules]]
id = "custom.mid_d"
description = "middle digits"
category = "pci"
base_verdict = "uncertain"
pattern = "999999"
"#,
        )
        .unwrap();
        let scanner =
            Scanner::new_with_overrides(dir.path(), Some(&cfg), ScannerOverrides::default())
                .expect("scanner init");

        // 22-char token: "ZQ" + 20 digits.
        // - `custom.short_zq`: bytes 0..10  (overlaps left of `custom.long_q`)
        // - `custom.long_q`:   bytes 1..22  (overlaps right of `custom.short_zq` and encloses `custom.mid_d`)
        // - `custom.mid_d`:    bytes 6..12  (strictly nested inside `custom.long_q`)
        let token = "ZQ12349999995678901234";
        let file = dir.path().join("overlap_plus.txt");
        std::fs::write(&file, format!("v={token} ok\n")).unwrap();

        let make_custom = |rule_id: &str, start: usize, slice: &str| {
            let mut f = make_test_finding(
                file.to_str().unwrap(),
                rule_id,
                Verdict::Warn,
                Some(1),
                slice,
            );
            f.location.column = Some((start + 1) as u32);
            f.redacted = RedactedMatch::from_raw(rule_id, &SensitiveText::new(slice), false);
            DetailFinding {
                finding: f,
                status: FindingStatus::Active,
                allowed_hash: None,
            }
        };

        let group = FileGroup {
            filesystem_source: true,
            path: file.clone(),
            display_path: "overlap_plus.txt".to_string(),
            container: None,
            commit_oid: None,
            findings: vec![
                make_custom("custom.short_zq", 2, &token[0..10]),
                make_custom("custom.long_q", 3, &token[1..22]),
                make_custom("custom.mid_d", 8, "999999"),
            ],
            status: FileStatus::Active,
        };

        // 1. Selecting `custom.short_zq`: right remainder of `custom.long_q` ("5678901234") MUST be masked!
        let p_left = build_item_diff_preview(&scanner, &group, 0).unwrap();
        let after_left = p_left.lines[0].after_masked.as_str();
        assert!(
            after_left.contains("[veripii:custom.short_zq]"),
            "{after_left}"
        );
        assert!(
            !after_left.contains("5678901234"),
            "right tail leaked: {after_left}"
        );
        assert!(
            !after_left.contains("999999"),
            "middle leaked: {after_left}"
        );

        // 2. Selecting `custom.long_q`: left remainder of `custom.short_zq` ("Z") MUST be masked!
        let p_right = build_item_diff_preview(&scanner, &group, 1).unwrap();
        let after_right = p_right.lines[0].after_masked.as_str();
        assert!(
            after_right.contains("[veripii:custom.long_q]"),
            "{after_right}"
        );
        assert!(
            !after_right.contains("v=Z["),
            "left head leaked: {after_right}"
        );
        assert!(!after_right.contains("1234"), "{after_right}");

        // 3. Selecting nested `custom.mid_d`: both left ("ZQ1234") and right ("5678901234") MUST be masked!
        let p_mid = build_item_diff_preview(&scanner, &group, 2).unwrap();
        let after_mid = p_mid.lines[0].after_masked.as_str();
        assert!(after_mid.contains("[veripii:custom.mid_d]"), "{after_mid}");
        assert!(
            !after_mid.contains("ZQ1234"),
            "enclosing left leaked: {after_mid}"
        );
        assert!(
            !after_mid.contains("5678901234"),
            "enclosing right leaked: {after_mid}"
        );
    }
}
