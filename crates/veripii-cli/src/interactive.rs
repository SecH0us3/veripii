//! Two-level interactive post-scan explorer (`Screen 1`: file list, `Screen 2`:
//! file details grouped by category) with Zero-Leak defaults, global config
//! exclusions, safe file deletion, in-place redaction, and baseline updates.

use std::collections::{BTreeMap, HashSet};
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use console::{Key, Term};
use veripii_core::{
    BaselineEntry, BaselineFile, BaselineFingerprintTracker, CategoryRegistry, Finding,
    ReportError, Reporter, ScanSummary, Verdict,
};
use veripii_reporters::should_display_finding;
use zeroize::Zeroizing;

use crate::baseline_key;
use crate::cli::{Commands, GlobalOpts, OutputFormat, ScanTarget};
use crate::global_config;
use crate::scanner::{Scanner, ScannerOverrides};
use crate::triage::{redact_file_in_place, sanitize_terminal};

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
enum ConfirmAction {
    Delete,
    Redact,
}

struct FileGroup {
    filesystem_source: bool,
    path: PathBuf,
    display_path: String,
    container: Option<PathBuf>,
    commit_oid: Option<String>,
    findings: Vec<Finding>,
    hard_blocks: usize,
    blocks: usize,
    warns: usize,
    status: FileStatus,
}

impl FileGroup {
    fn protected_source(&self) -> bool {
        !self.filesystem_source
            || self.container.is_some()
            || self.commit_oid.is_some()
            || self.findings.iter().any(|f| f.rule_id == "binary.archive")
    }

    fn total_findings(&self) -> usize {
        self.findings.len()
    }

    fn max_severity(&self) -> u8 {
        if self.hard_blocks > 0 {
            0
        } else if self.blocks > 0 {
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
    pub(crate) scanner_overrides: ScannerOverrides,
    pub(crate) warn_exit_code: bool,
    pub(crate) fail_on_inline_allow: bool,
    pub(crate) fail_on_skipped: bool,
}

struct AltScreenGuard {
    active: bool,
}

impl AltScreenGuard {
    fn enter(is_tty: bool) -> Self {
        if is_tty {
            let mut err = std::io::stderr();
            let _ = err.write_all(b"\x1b[?1049h\x1b[?25l");
            let _ = err.flush();
        }
        Self { active: is_tty }
    }
}

impl Drop for AltScreenGuard {
    fn drop(&mut self) {
        if self.active {
            let mut err = std::io::stderr();
            let _ = err.write_all(b"\x1b[?25h\x1b[?1049l");
            let _ = err.flush();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum InputEvent {
    Up,
    Down,
    Enter,
    Back,
    Exclude,
    UndoExclude,
    Delete,
    Redact,
    Baseline,
    ToggleValue,
    Sort,
    StartFilter,
    SetFilter(String),
    FilterChar(char),
    FilterBackspace,
    Help,
    Yes,
    No,
    Quit,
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
                let Ok(key) = term.read_key() else {
                    return None;
                };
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
                        Key::Char('n' | 'N') | Key::Escape => Some(InputEvent::No),
                        _ => continue,
                    };
                }
                return match key {
                    Key::ArrowUp | Key::Char('k') => Some(InputEvent::Up),
                    Key::ArrowDown | Key::Char('j') => Some(InputEvent::Down),
                    Key::Enter => Some(InputEvent::Enter),
                    Key::Escape | Key::ArrowLeft | Key::Backspace => Some(InputEvent::Back),
                    Key::Char('-') => Some(InputEvent::Exclude),
                    Key::Char('u' | 'U') => Some(InputEvent::UndoExclude),
                    Key::Char('d' | 'D') => Some(InputEvent::Delete),
                    Key::Char('r' | 'R') => Some(InputEvent::Redact),
                    Key::Char('b' | 'B') => Some(InputEvent::Baseline),
                    Key::Char('v' | 'V') => Some(InputEvent::ToggleValue),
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
                match tok.to_ascii_lowercase().as_str() {
                    "up" | "k" => Some(InputEvent::Up),
                    "down" | "j" => Some(InputEvent::Down),
                    "enter" => Some(InputEvent::Enter),
                    "back" | "esc" | "left" | "backspace" => Some(InputEvent::Back),
                    "-" => Some(InputEvent::Exclude),
                    "u" => Some(InputEvent::UndoExclude),
                    "d" => Some(InputEvent::Delete),
                    "r" => Some(InputEvent::Redact),
                    "b" => Some(InputEvent::Baseline),
                    "v" => Some(InputEvent::ToggleValue),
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

fn group_findings(findings: &[Finding], filesystem_source: bool) -> Vec<FileGroup> {
    let mut map: BTreeMap<String, FileGroup> = BTreeMap::new();
    for f in findings {
        let key = f.location.path.display().to_string();
        let entry = map.entry(key.clone()).or_insert_with(|| FileGroup {
            filesystem_source,
            path: f.location.path.clone(),
            display_path: sanitize_terminal(&key),
            container: f.location.container.clone(),
            commit_oid: f.location.commit_oid.clone(),
            findings: Vec::new(),
            hard_blocks: 0,
            blocks: 0,
            warns: 0,
            status: FileStatus::Active,
        });
        match f.verdict {
            Verdict::HardBlock => entry.hard_blocks += 1,
            Verdict::Block => entry.blocks += 1,
            Verdict::Warn => entry.warns += 1,
            Verdict::SuppressedByAi | Verdict::Ignored => {}
        }
        entry.findings.push(f.clone());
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
                std::cmp::Reverse(ga.total_findings()),
                &ga.display_path,
            )
                .cmp(&(
                    gb.max_severity(),
                    std::cmp::Reverse(gb.total_findings()),
                    &gb.display_path,
                )),
            SortMode::Count => (
                std::cmp::Reverse(ga.total_findings()),
                ga.max_severity(),
                &ga.display_path,
            )
                .cmp(&(
                    std::cmp::Reverse(gb.total_findings()),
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

fn wrap_text(text: &str, width: usize) -> Vec<String> {
    let w = width.max(20);
    let mut lines = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if cur.chars().count() >= w {
            lines.push(std::mem::take(&mut cur));
        }
        cur.push(ch);
    }
    if !cur.is_empty() || lines.is_empty() {
        lines.push(cur);
    }
    lines
}

struct ViewState<'a> {
    in_filter: bool,
    is_tty: bool,
    width: usize,
    confirm: Option<ConfirmAction>,
    show_help: bool,
    status_msg: Option<&'a str>,
}

fn render_screen_1(
    out: &mut impl Write,
    view: &ViewState,
    groups: &[FileGroup],
    visible: &[usize],
    cursor: usize,
    sort: SortMode,
    filter: &str,
) -> std::io::Result<()> {
    let in_filter = view.in_filter;
    let ViewState {
        is_tty,
        width,
        confirm,
        show_help,
        status_msg,
        ..
    } = *view;
    if is_tty {
        write!(out, "\x1b[2J\x1b[H")?;
    }
    writeln!(
        out,
        "veripii interactive explorer  [files: {}/{}  sort: {}  filter: {}]",
        visible.len(),
        groups.len(),
        sort.label(),
        if in_filter {
            format!("/{filter}_")
        } else if filter.is_empty() {
            "(none)".to_string()
        } else {
            format!("/{filter}")
        }
    )?;
    writeln!(out, "{}", "-".repeat(width.min(120)))?;

    if visible.is_empty() {
        writeln!(out, "  (no files match filter)")?;
    } else {
        for (pos, &idx) in visible.iter().enumerate() {
            let g = &groups[idx];
            let marker = if pos == cursor { ">" } else { " " };
            let tag = g.status.tag();
            let tag_part = if tag.is_empty() {
                String::new()
            } else {
                format!(" {tag}")
            };
            writeln!(
                out,
                "{marker} HB:{:<3} B:{:<3} W:{:<3}{tag_part} {}",
                g.hard_blocks, g.blocks, g.warns, g.display_path
            )?;
        }
    }

    writeln!(out, "{}", "-".repeat(width.min(120)))?;
    if let Some(&idx) = visible.get(cursor) {
        writeln!(out, "Path: {}", groups[idx].display_path)?;
    }
    if let Some(action) = confirm {
        let selected_path = visible
            .get(cursor)
            .map(|&i| groups[i].display_path.as_str())
            .unwrap_or("");
        let verb = match action {
            ConfirmAction::Delete => "Delete file",
            ConfirmAction::Redact => "Redact file in place",
        };
        writeln!(out, "CONFIRM: {verb} '{selected_path}'? [y/N]")?;
    } else if show_help {
        writeln!(
            out,
            "Help: Up/Down move | Enter details | - exclude globally | u undo exclude | d delete | / filter | s sort | q/Esc quit"
        )?;
    } else {
        writeln!(
            out,
            "Keys: [Up/Down] move  [Enter] details  [-] exclude  [u] undo  [d] delete  [/] filter  [s] sort  [?] help  [q] quit"
        )?;
    }
    if let Some(msg) = status_msg {
        writeln!(out, "Status: {}", sanitize_terminal(msg))?;
    }
    out.flush()
}

fn render_screen_2(
    out: &mut impl Write,
    view: &ViewState,
    group: &FileGroup,
    categories: &dyn CategoryRegistry,
    show_values: bool,
) -> std::io::Result<()> {
    let ViewState {
        is_tty,
        width,
        confirm,
        show_help,
        status_msg,
        ..
    } = *view;
    if is_tty {
        write!(out, "\x1b[2J\x1b[H")?;
    }
    for (i, line) in wrap_text(&group.display_path, width.saturating_sub(6))
        .iter()
        .enumerate()
    {
        if i == 0 {
            writeln!(out, "File: {line}")?;
        } else {
            writeln!(out, "      {line}")?;
        }
    }
    let tag = group.status.tag();
    writeln!(
        out,
        "Summary: HB:{} B:{} W:{}  values: {}{}",
        group.hard_blocks,
        group.blocks,
        group.warns,
        if show_values { "VISIBLE" } else { "REDACTED" },
        if tag.is_empty() {
            String::new()
        } else {
            format!("  status: {tag}")
        }
    )?;
    writeln!(out, "{}", "-".repeat(width.min(120)))?;

    let mut by_cat: BTreeMap<String, Vec<&Finding>> = BTreeMap::new();
    for f in &group.findings {
        let cat_name = categories
            .get(&f.category)
            .map(|m| m.display_name.clone())
            .unwrap_or_else(|| f.category.as_str().to_string());
        by_cat.entry(cat_name).or_default().push(f);
    }

    for (cat_name, items) in by_cat {
        writeln!(out, "[{}] ({})", sanitize_terminal(&cat_name), items.len())?;
        for f in items {
            let verdict = match f.verdict {
                Verdict::HardBlock => "HARD_BLOCK",
                Verdict::Block => "BLOCK",
                Verdict::Warn => "WARN",
                Verdict::SuppressedByAi => "SUPPRESSED_BY_AI",
                Verdict::Ignored => "IGNORED",
            };
            let line_str = f.location.line.map(|l| format!(":{l}")).unwrap_or_default();
            let rule_id = sanitize_terminal(&f.rule_id);
            let val_display = if show_values {
                match extract_raw_value_from_file(f) {
                    Some(raw) => format!("{:?}", sanitize_terminal(&raw)),
                    None => format!(
                        "[REDACTED:{rule_id} fp={} len={}]",
                        f.redacted.fingerprint, f.redacted.length
                    ),
                }
            } else {
                format!("[REDACTED:{rule_id}]")
            };
            writeln!(out, "  [{verdict}] {rule_id}{line_str} -> {val_display}")?;
        }
    }

    writeln!(out, "{}", "-".repeat(width.min(120)))?;
    if let Some(action) = confirm {
        let verb = match action {
            ConfirmAction::Delete => "Delete file",
            ConfirmAction::Redact => "Redact file in place",
        };
        writeln!(out, "CONFIRM: {verb} '{}'? [y/N]", group.display_path)?;
    } else if show_help {
        writeln!(
            out,
            "Help: Esc/Left/Backspace back | v toggle values | - exclude globally | u undo exclude | d delete | r redact | b baseline"
        )?;
    } else {
        writeln!(
            out,
            "Keys: [Esc/Left/Backspace] back  [v] values  [-] exclude  [u] undo  [d] delete  [r] redact  [b] baseline  [?] help  [q] quit"
        )?;
    }
    if let Some(msg) = status_msg {
        writeln!(out, "Status: {}", sanitize_terminal(msg))?;
    }
    out.flush()
}

pub(crate) fn run(ctx: InteractiveContext<'_>) -> i32 {
    let is_tty = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    let width = if is_tty {
        usize::from(Term::stderr().size().1).clamp(80, 220)
    } else {
        100
    };

    let baseline_path = sanitize_terminal(&ctx.baseline_target.display().to_string());
    let baseline_hint = (!ctx.baseline_configured).then(|| format!(
        r#"Use --baseline {baseline_path} or set baseline = {baseline_path:?} under [scan] in veripii.toml"#
    ));
    let mut wrote_baseline = false;
    let mut groups = group_findings(&ctx.findings, ctx.filesystem_source);
    let mut sort = SortMode::Severity;
    let mut filter = String::new();
    let mut visible = sort_indices(&groups, &filter, sort);
    let mut cursor = 0usize;
    let mut screen = Screen::FileList;
    let mut show_values = ctx.global_opts.unsafe_unredacted;
    let mut in_filter = false;
    let mut confirm: Option<ConfirmAction> = None;
    let mut show_help = false;
    let mut status_msg: Option<String> = None;

    let mut scanner_cache: Option<Scanner> = None;
    let mut input = InputSource::new(is_tty);
    let _alt_guard = AltScreenGuard::enter(is_tty);
    let mut err = std::io::stderr();

    loop {
        if cursor >= visible.len() && !visible.is_empty() {
            cursor = visible.len() - 1;
        }
        let view = ViewState {
            in_filter,
            is_tty,
            width,
            confirm,
            show_help,
            status_msg: status_msg.as_deref(),
        };
        let render_res = match screen {
            Screen::FileList => {
                render_screen_1(&mut err, &view, &groups, &visible, cursor, sort, &filter)
            }
            Screen::FileDetails => {
                if let Some(&idx) = visible.get(cursor) {
                    render_screen_2(&mut err, &view, &groups[idx], ctx.categories, show_values)
                } else {
                    screen = Screen::FileList;
                    continue;
                }
            }
        };
        if render_res.is_err() {
            break;
        }

        let Some(event) = input.next_event(in_filter, confirm.is_some()) else {
            break;
        };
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
                }
                InputEvent::FilterBackspace => {
                    filter.pop();
                    visible = sort_indices(&groups, &filter, sort);
                    cursor = 0;
                }
                _ => {}
            }
            continue;
        }

        if let Some(pending) = confirm {
            confirm = None;
            match event {
                InputEvent::Yes => {
                    if let Some(&idx) = visible.get(cursor) {
                        match pending {
                            ConfirmAction::Delete => {
                                let g = &mut groups[idx];
                                if g.protected_source() {
                                    status_msg = Some(
                                        "cannot delete container entries or Git sources (including staged files)"
                                            .to_string(),
                                    );
                                } else {
                                    match delete_regular_file(&g.path) {
                                        Ok(()) => {
                                            g.status = FileStatus::Deleted;
                                            status_msg =
                                                Some(format!("deleted {}", g.display_path));
                                        }
                                        Err(msg) => status_msg = Some(msg),
                                    }
                                }
                            }
                            ConfirmAction::Redact => {
                                let g = &mut groups[idx];
                                if g.protected_source() {
                                    status_msg = Some(
                                        "cannot redact container entries or Git sources (including staged files)"
                                            .to_string(),
                                    );
                                } else {
                                    if scanner_cache.is_none() {
                                        let cwd = std::env::current_dir()
                                            .unwrap_or_else(|_| PathBuf::from("."));
                                        match Scanner::new_with_overrides(
                                            &cwd,
                                            ctx.config_path,
                                            ctx.scanner_overrides.clone(),
                                        ) {
                                            Ok(s) => scanner_cache = Some(s),
                                            Err(msg) => {
                                                status_msg = Some(msg);
                                                continue;
                                            }
                                        }
                                    }
                                    if let Some(ref scanner) = scanner_cache {
                                        match redact_file_in_place(scanner, &g.path) {
                                            Ok(true) => {
                                                g.status = FileStatus::Redacted;
                                                status_msg =
                                                    Some(format!("redacted {}", g.display_path));
                                            }
                                            Ok(false) => {
                                                status_msg = Some(
                                                    "skipped non-text file during redact"
                                                        .to_string(),
                                                );
                                            }
                                            Err(msg) => status_msg = Some(msg),
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {
                    status_msg = Some("cancelled".to_string());
                }
            }
            continue;
        }

        match event {
            InputEvent::Quit => break,
            InputEvent::Back => {
                if screen == Screen::FileDetails {
                    screen = Screen::FileList;
                    show_help = false;
                } else {
                    break;
                }
            }
            InputEvent::Up => {
                if screen == Screen::FileList && cursor > 0 {
                    cursor -= 1;
                }
            }
            InputEvent::Down => {
                if screen == Screen::FileList && cursor + 1 < visible.len() {
                    cursor += 1;
                }
            }
            InputEvent::Enter => {
                if screen == Screen::FileList && !visible.is_empty() {
                    screen = Screen::FileDetails;
                    show_help = false;
                }
            }
            InputEvent::Sort => {
                if screen == Screen::FileList {
                    sort = sort.next();
                    visible = sort_indices(&groups, &filter, sort);
                    cursor = 0;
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
                }
            }
            InputEvent::Help => {
                show_help = !show_help;
            }
            InputEvent::ToggleValue => {
                if screen == Screen::FileDetails {
                    show_values = !show_values;
                }
            }
            InputEvent::Exclude => {
                if let Some(&idx) = visible.get(cursor) {
                    if let Some(cfg_path) = global_config::applied_path() {
                        let g = &mut groups[idx];
                        let pattern = build_exclude_pattern(&g.path, g.container.as_deref());
                        match global_config::append_exclude_path(cfg_path, &pattern) {
                            Ok(_) => {
                                g.status = FileStatus::Excluded {
                                    pattern: pattern.clone(),
                                };
                                status_msg = Some(format!("excluded in {}", cfg_path.display()));
                            }
                            Err(msg) => status_msg = Some(msg),
                        }
                    } else {
                        status_msg = Some("cannot exclude: global configuration is disabled or was not loaded for this scan".to_string());
                    }
                }
            }
            InputEvent::UndoExclude => {
                if let Some(&idx) = visible.get(cursor) {
                    let g = &mut groups[idx];
                    if let FileStatus::Excluded { ref pattern } = g.status {
                        if let Some(cfg_path) = global_config::applied_path() {
                            match global_config::remove_exclude_path(cfg_path, pattern) {
                                Ok(_) => {
                                    g.status = FileStatus::Active;
                                    status_msg = Some("removed exclusion".to_string());
                                }
                                Err(msg) => status_msg = Some(msg),
                            }
                        }
                    } else {
                        status_msg = Some("file is not excluded in this session".to_string());
                    }
                }
            }
            InputEvent::Delete => {
                if let Some(&idx) = visible.get(cursor) {
                    let g = &groups[idx];
                    if g.protected_source() {
                        status_msg =
                            Some("cannot delete container entries or Git sources (including staged files)".to_string());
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
                        status_msg = Some(format!("cannot delete '{}': {msg}", g.display_path));
                    } else {
                        confirm = Some(ConfirmAction::Delete);
                    }
                }
            }
            InputEvent::Redact => {
                if screen == Screen::FileDetails
                    && let Some(&idx) = visible.get(cursor)
                {
                    let g = &groups[idx];
                    if g.protected_source() {
                        status_msg = Some(
                            "cannot redact container entries or Git sources (including staged files)"
                                .to_string(),
                        );
                    } else {
                        confirm = Some(ConfirmAction::Redact);
                    }
                }
            }
            InputEvent::Baseline => {
                if screen == Screen::FileDetails
                    && let Some(&idx) = visible.get(cursor)
                {
                    match apply_file_baseline(&ctx.baseline_target, &ctx.findings, &mut groups[idx])
                    {
                        Ok(added) => {
                            wrote_baseline = true;
                            let mut message =
                                format!("baselined {added} entries to {baseline_path}.");
                            if let Some(hint) = &baseline_hint {
                                message.push(' ');
                                message.push_str(hint);
                            }
                            status_msg = Some(message);
                        }
                        Err(msg) => status_msg = Some(msg),
                    }
                }
            }
            InputEvent::FilterChar(_)
            | InputEvent::FilterBackspace
            | InputEvent::Yes
            | InputEvent::No => {}
        }
    }

    drop(_alt_guard);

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
                remaining += g.findings.len();
                if g.hard_blocks > 0 || g.blocks > 0 {
                    has_remaining_block = true;
                }
                if g.warns > 0 {
                    has_remaining_warn = true;
                }
            }
        }
    }

    eprintln!(
        "Interactive session: excluded={excluded} deleted={deleted} redacted={redacted} baselined={baselined} remaining={remaining}"
    );

    if wrote_baseline && let Some(baseline_hint) = baseline_hint {
        eprintln!("{baseline_hint}");
    }

    if ctx.summary.scan_errors > 0 || (ctx.fail_on_skipped && ctx.summary.skipped > 0) {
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

fn apply_file_baseline(
    baseline_target: &Path,
    all_findings: &[Finding],
    group: &mut FileGroup,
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
    let mut added = 0usize;
    for f in all_findings {
        let (fp, norm_path) = tracker.fingerprint_for(f);
        if f.location.path == group.path {
            let key = (fp.clone(), f.rule_id.clone(), norm_path.clone());
            if seen.insert(key) {
                existing_entries.push(BaselineEntry {
                    fingerprint: fp,
                    rule_id: f.rule_id.clone(),
                    path: norm_path,
                });
                added += 1;
            }
        }
    }

    let baseline_file = BaselineFile::new(write_key.key.key_id(), existing_entries);
    baseline_file
        .save(baseline_target)
        .map_err(|e| format!("baseline error ({}): {e}", baseline_target.display()))?;
    group.status = FileStatus::Baselined;
    Ok(added)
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
}
