//! `veripii clip`: offline clipboard PII/PCI guard with explicit user control
//! and RAM-only (`Zeroizing`) undo.

use std::collections::BTreeSet;
use std::io::{IsTerminal, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use console::{Key, Term};
use serde_json::json;
use veripii_core::Verdict;
use zeroize::Zeroizing;

use crate::redact::{self, RedactMode, RedactOptions};
use crate::scanner::{Hit, Scanner, ScannerOverrides};
use crate::triage::sanitize_terminal;

/// Hard upper bound on clipboard payload size (10 MiB).
pub(crate) const MAX_CLIP_BYTES: usize = 10 * 1024 * 1024;

/// Timeout for clipboard utility subprocesses.
const CLIP_TIMEOUT: Duration = Duration::from_secs(5);

/// Poll interval while waiting for a clipboard subprocess with a timeout.
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Maximum number of masked preview lines printed in human mode.
const MAX_PREVIEW_LINES: usize = 8;

/// Maximum displayed line width in masked previews.
const MAX_PREVIEW_WIDTH: usize = 120;

/// Abstraction over platform clipboard access for unit testing.
pub(crate) trait ClipboardBackend {
    fn read(&self) -> Result<Zeroizing<String>, String>;
    fn write(&self, text: &str) -> Result<(), String>;
}

/// Action explicitly requested via CLI flags or chosen interactively.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClipAction {
    Prompt,
    Redact,
    Pseudonymize,
    Clear,
    DryRun,
}

/// Configuration for a `veripii clip` run.
#[derive(Debug, Clone)]
pub(crate) struct ClipOptions {
    pub(crate) action: ClipAction,
    pub(crate) block_only: bool,
    pub(crate) name: String,
    pub(crate) json: bool,
    pub(crate) quiet: bool,
}

/// Interactive choice returned by the user prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InteractiveChoice {
    Redact,
    Pseudonymize,
    Clear,
    Keep,
}

/// Platform clipboard backed by standard OS utilities (`pbpaste`/`pbcopy`,
/// `wl-paste`/`wl-copy`, `xclip`, `xsel`, or PowerShell on Windows).
///
/// Raw clipboard content is never passed in command-line arguments.
pub(crate) struct SystemClipboard;

impl ClipboardBackend for SystemClipboard {
    fn read(&self) -> Result<Zeroizing<String>, String> {
        let candidates = read_candidates();
        if candidates.is_empty() {
            return Err("no supported clipboard utility configured for this platform".to_string());
        }
        let mut last_err = None;
        for (prog, args) in candidates {
            match run_read_cmd(prog, args) {
                Ok(bytes) => {
                    let s = std::str::from_utf8(&bytes).map_err(|_| {
                        "clipboard contains non-text or invalid UTF-8 data (no text in clipboard)"
                            .to_string()
                    })?;
                    return Ok(Zeroizing::new(s.to_owned()));
                }
                Err(ReadAttemptErr::NotFound) => {
                    last_err = Some(format!("clipboard utility '{prog}' not found in PATH"));
                }
                Err(ReadAttemptErr::Fatal(msg)) => return Err(msg),
                Err(ReadAttemptErr::Failed(msg)) => {
                    last_err = Some(msg);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| "failed to read clipboard".to_string()))
    }

    fn write(&self, text: &str) -> Result<(), String> {
        let candidates = write_candidates();
        if candidates.is_empty() {
            return Err("no supported clipboard utility configured for this platform".to_string());
        }
        let mut last_err = None;
        for (prog, args) in candidates {
            match run_write_cmd(prog, args, text.as_bytes()) {
                Ok(()) => return Ok(()),
                Err(WriteAttemptErr::NotFound) => {
                    last_err = Some(format!("clipboard utility '{prog}' not found in PATH"));
                }
                Err(WriteAttemptErr::Fatal(msg)) => return Err(msg),
                Err(WriteAttemptErr::Failed(msg)) => {
                    last_err = Some(msg);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| "failed to write clipboard".to_string()))
    }
}

enum ReadAttemptErr {
    NotFound,
    Failed(String),
    Fatal(String),
}

enum WriteAttemptErr {
    NotFound,
    Failed(String),
    Fatal(String),
}

fn read_candidates() -> Vec<(&'static str, &'static [&'static str])> {
    #[cfg(target_os = "macos")]
    {
        vec![("pbpaste", &[])]
    }
    #[cfg(target_os = "windows")]
    {
        vec![(
            "powershell",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; [Console]::Out.Write((Get-Clipboard -Raw))",
            ],
        )]
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
        if wayland {
            vec![
                ("wl-paste", &["--no-newline"]),
                ("xclip", &["-selection", "clipboard", "-o"]),
                ("xsel", &["--clipboard", "--output"]),
            ]
        } else {
            vec![
                ("xclip", &["-selection", "clipboard", "-o"]),
                ("xsel", &["--clipboard", "--output"]),
            ]
        }
    }
}

fn write_candidates() -> Vec<(&'static str, &'static [&'static str])> {
    #[cfg(target_os = "macos")]
    {
        vec![("pbcopy", &[])]
    }
    #[cfg(target_os = "windows")]
    {
        vec![(
            "powershell",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; [Console]::In.ReadToEnd() | Set-Clipboard",
            ],
        )]
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
        if wayland {
            vec![
                ("wl-copy", &[]),
                ("xclip", &["-selection", "clipboard", "-i"]),
                ("xsel", &["--clipboard", "--input"]),
            ]
        } else {
            vec![
                ("xclip", &["-selection", "clipboard", "-i"]),
                ("xsel", &["--clipboard", "--input"]),
            ]
        }
    }
}

fn wait_with_timeout(
    child: &mut Child,
    timeout: Duration,
) -> Result<std::process::ExitStatus, String> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("clipboard command timed out".to_string());
                }
                thread::sleep(POLL_INTERVAL);
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed waiting for clipboard command: {e}"));
            }
        }
    }
}

fn apply_utf8_locale_env(cmd: &mut Command) {
    #[cfg(target_os = "macos")]
    {
        // `LC_ALL` overrides `LC_CTYPE` and `LANG`, so set it explicitly to prevent
        // `LC_ALL=C` / `POSIX` from corrupting non-ASCII clipboard data in pbpaste/pbcopy.
        cmd.env("LC_ALL", "en_US.UTF-8");
        cmd.env("LC_CTYPE", "UTF-8");
        if std::env::var_os("LANG").is_none_or(|v| v.is_empty()) {
            cmd.env("LANG", "en_US.UTF-8");
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = cmd;
    }
}

fn run_read_cmd(prog: &str, args: &[&str]) -> Result<Zeroizing<Vec<u8>>, ReadAttemptErr> {
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    apply_utf8_locale_env(&mut cmd);
    let mut child = cmd.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            ReadAttemptErr::NotFound
        } else {
            ReadAttemptErr::Failed(format!("failed to start '{prog}': {e}"))
        }
    })?;

    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| ReadAttemptErr::Failed(format!("failed to capture stdout from '{prog}'")))?;

    let reader = thread::spawn(move || {
        // Reserve the full bounded limit up front so `read_to_end` never reallocates
        // and leaves an unzeroized copy of raw clipboard data on the heap.
        let mut buf = Zeroizing::new(Vec::with_capacity(MAX_CLIP_BYTES + 1));
        let res = (&mut stdout)
            .take((MAX_CLIP_BYTES + 1) as u64)
            .read_to_end(&mut buf);
        res.map(|_| buf)
    });

    let status = match wait_with_timeout(&mut child, CLIP_TIMEOUT) {
        Ok(s) => s,
        Err(msg) => {
            let _ = reader.join();
            return Err(ReadAttemptErr::Fatal(msg));
        }
    };

    let buf = reader
        .join()
        .map_err(|_| ReadAttemptErr::Failed("clipboard reader thread failed".to_string()))?
        .map_err(|e| ReadAttemptErr::Failed(format!("failed reading clipboard stdout: {e}")))?;

    if buf.len() > MAX_CLIP_BYTES {
        return Err(ReadAttemptErr::Fatal(format!(
            "clipboard exceeds maximum size limit of {MAX_CLIP_BYTES} bytes"
        )));
    }

    if !status.success() {
        return Err(ReadAttemptErr::Failed(format!(
            "clipboard utility '{prog}' exited with status {status}"
        )));
    }

    Ok(buf)
}

fn run_write_cmd(prog: &str, args: &[&str], payload: &[u8]) -> Result<(), WriteAttemptErr> {
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    apply_utf8_locale_env(&mut cmd);
    let mut child = cmd.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            WriteAttemptErr::NotFound
        } else {
            WriteAttemptErr::Failed(format!("failed to start '{prog}': {e}"))
        }
    })?;

    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| WriteAttemptErr::Failed(format!("failed to open stdin for '{prog}'")))?;

    let data = Zeroizing::new(payload.to_vec());
    let writer = thread::spawn(move || {
        let mut stdin = stdin;
        let res = stdin.write_all(&data);
        let _ = stdin.flush();
        drop(stdin);
        res
    });

    let status = match wait_with_timeout(&mut child, CLIP_TIMEOUT) {
        Ok(s) => s,
        Err(msg) => {
            let _ = writer.join();
            return Err(WriteAttemptErr::Fatal(msg));
        }
    };

    let write_res = writer
        .join()
        .map_err(|_| WriteAttemptErr::Failed("clipboard writer thread failed".to_string()))?;

    if !status.success() {
        return Err(WriteAttemptErr::Failed(format!(
            "clipboard utility '{prog}' exited with status {status}"
        )));
    }

    write_res.map_err(|e| WriteAttemptErr::Failed(format!("failed writing to '{prog}': {e}")))
}

/// Entry point for `veripii clip`.
pub(crate) fn run(
    opts: ClipOptions,
    explicit_config: Option<&Path>,
    mut overrides: ScannerOverrides,
) -> i32 {
    let cwd = match std::env::current_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: cannot determine current directory: {e}");
            return 2;
        }
    };
    overrides.no_extract_containers = true;
    overrides.no_scan_filenames = true;
    let scanner = match Scanner::new_with_overrides(&cwd, explicit_config, overrides) {
        Ok(s) => s.without_exclude_paths(),
        Err(msg) => {
            eprintln!("error: {msg}");
            return 2;
        }
    };
    let is_tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let backend = SystemClipboard;
    let mut out = std::io::stdout();
    let mut err = std::io::stderr();
    run_with_backend(
        &backend,
        &scanner,
        &opts,
        is_tty,
        &mut out,
        &mut err,
        read_interactive_choice,
        read_undo_choice,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_with_backend<B, WOut, WErr, FChoice, FUndo>(
    backend: &B,
    scanner: &Scanner,
    opts: &ClipOptions,
    is_tty: bool,
    out: &mut WOut,
    err: &mut WErr,
    mut choose_action: FChoice,
    mut choose_undo: FUndo,
) -> i32
where
    B: ClipboardBackend,
    WOut: Write,
    WErr: Write,
    FChoice: FnMut() -> InteractiveChoice,
    FUndo: FnMut() -> bool,
{
    let original = match backend.read() {
        Ok(text) => text,
        Err(msg) => {
            let _ = writeln!(err, "error: {msg}");
            return 2;
        }
    };

    if original.len() > MAX_CLIP_BYTES {
        let _ = writeln!(
            err,
            "error: clipboard exceeds maximum size limit of {MAX_CLIP_BYTES} bytes"
        );
        return 2;
    }

    let virtual_name = Path::new(&opts.name);
    let scan = match scanner.scan(original.as_bytes(), virtual_name) {
        Ok(s) => s,
        Err(msg) => {
            let _ = writeln!(err, "error: {msg}");
            return 2;
        }
    };

    let relevant_hits: Vec<&Hit> = scan
        .hits
        .iter()
        .filter(|h| !opts.block_only || h.blocks())
        .collect();

    if relevant_hits.is_empty() && scan.skipped.is_empty() {
        if opts.json {
            emit_json(out, "CLEAN", "none", 0, &[]);
        } else if !opts.quiet {
            let _ = writeln!(out, "Clipboard is clean (0 findings).");
        }
        return 0;
    }

    let verdict = highest_verdict(&relevant_hits);
    let verdict_str = verdict_label(verdict);
    let rules = unique_rules(&relevant_hits);
    let findings_count = relevant_hits.len();

    match opts.action {
        ClipAction::DryRun => {
            if opts.json {
                emit_json(out, verdict_str, "dry_run", findings_count, &rules);
            } else {
                write_summary(out, verdict_str, findings_count, &rules, &relevant_hits);
                let _ = writeln!(out);
                write_masked_preview(
                    out,
                    scanner,
                    original.as_str(),
                    virtual_name,
                    &scan,
                    opts.block_only,
                );
                let _ = writeln!(
                    out,
                    "Dry run: clipboard was not modified. Run 'veripii clip --redact', '--pseudonymize', or '--clear' to apply."
                );
            }
            1
        }
        ClipAction::Redact => {
            let redacted = redact::redact_with_options(
                scanner,
                original.as_str(),
                virtual_name,
                &scan,
                &RedactOptions {
                    placeholder: None,
                    block_only: opts.block_only,
                    mode: RedactMode::Marker,
                    pseudonym_key: None,
                },
            );
            let sanitized_text = Zeroizing::new(redacted.text);
            if let Err(msg) = backend.write(sanitized_text.as_str()) {
                let _ = writeln!(err, "error: {msg}");
                return 2;
            }
            if opts.json {
                emit_json(out, verdict_str, "redact", findings_count, &rules);
            } else if !opts.quiet {
                if !scan.skipped.is_empty() || original.as_bytes().contains(&0) {
                    let _ = writeln!(
                        out,
                        "Clipboard replaced (binary/NUL content could not be fully checked)."
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "Clipboard redacted ({findings_count} finding(s): {}).",
                        rules.join(", ")
                    );
                }
            }
            0
        }
        ClipAction::Pseudonymize => {
            let redacted = redact::redact_with_options(
                scanner,
                original.as_str(),
                virtual_name,
                &scan,
                &RedactOptions {
                    placeholder: None,
                    block_only: opts.block_only,
                    mode: RedactMode::Pseudonymize,
                    pseudonym_key: None,
                },
            );
            let sanitized_text = Zeroizing::new(redacted.text);
            if let Err(msg) = backend.write(sanitized_text.as_str()) {
                let _ = writeln!(err, "error: {msg}");
                return 2;
            }
            if opts.json {
                emit_json(out, verdict_str, "pseudonymize", findings_count, &rules);
            } else if !opts.quiet {
                let _ = writeln!(
                    out,
                    "Clipboard pseudonymized ({findings_count} finding(s): {}).",
                    rules.join(", ")
                );
            }
            0
        }
        ClipAction::Clear => {
            if let Err(msg) = backend.write("") {
                let _ = writeln!(err, "error: {msg}");
                return 2;
            }
            if opts.json {
                emit_json(out, verdict_str, "clear", findings_count, &rules);
            } else if !opts.quiet {
                let _ = writeln!(
                    out,
                    "Clipboard cleared ({findings_count} finding(s): {}).",
                    rules.join(", ")
                );
            }
            0
        }
        ClipAction::Prompt => {
            if opts.json {
                emit_json(out, verdict_str, "none", findings_count, &rules);
                return 1;
            }

            write_summary(out, verdict_str, findings_count, &rules, &relevant_hits);
            let _ = writeln!(out);
            write_masked_preview(
                out,
                scanner,
                original.as_str(),
                virtual_name,
                &scan,
                opts.block_only,
            );

            if !is_tty {
                let _ = writeln!(
                    out,
                    "Run 'veripii clip --redact', '--pseudonymize', or '--clear' to update the clipboard."
                );
                return 1;
            }

            let _ = writeln!(
                err,
                "Action: [r] redact (markers)  [p] pseudonymize  [c] clear clipboard  [k] keep unchanged (cancel)"
            );
            let choice = choose_action();
            match choice {
                InteractiveChoice::Keep => {
                    let _ = writeln!(out, "Clipboard kept unchanged.");
                    1
                }
                InteractiveChoice::Redact
                | InteractiveChoice::Pseudonymize
                | InteractiveChoice::Clear => {
                    let replacement = match choice {
                        InteractiveChoice::Redact => {
                            let r = redact::redact_with_options(
                                scanner,
                                original.as_str(),
                                virtual_name,
                                &scan,
                                &RedactOptions {
                                    placeholder: None,
                                    block_only: opts.block_only,
                                    mode: RedactMode::Marker,
                                    pseudonym_key: None,
                                },
                            );
                            Zeroizing::new(r.text)
                        }
                        InteractiveChoice::Pseudonymize => {
                            let r = redact::redact_with_options(
                                scanner,
                                original.as_str(),
                                virtual_name,
                                &scan,
                                &RedactOptions {
                                    placeholder: None,
                                    block_only: opts.block_only,
                                    mode: RedactMode::Pseudonymize,
                                    pseudonym_key: None,
                                },
                            );
                            Zeroizing::new(r.text)
                        }
                        InteractiveChoice::Clear => Zeroizing::new(String::new()),
                        InteractiveChoice::Keep => unreachable!(),
                    };

                    // Guard against concurrent clipboard changes before writing.
                    let current = match backend.read() {
                        Ok(cur) => cur,
                        Err(msg) => {
                            let _ = writeln!(err, "error: failed to re-read clipboard: {msg}");
                            return 2;
                        }
                    };
                    if current.as_str() != original.as_str() {
                        let _ = writeln!(
                            err,
                            "Clipboard changed while waiting for confirmation; leaving it untouched."
                        );
                        return 1;
                    }

                    if let Err(msg) = backend.write(replacement.as_str()) {
                        let _ = writeln!(err, "error: {msg}");
                        return 2;
                    }

                    let _ = writeln!(
                        err,
                        "Clipboard updated ({findings_count} finding(s) handled). Press [u] to undo (restore original) or [Enter]/[q] to finish and wipe original from memory."
                    );
                    if choose_undo() {
                        let after = match backend.read() {
                            Ok(cur) => cur,
                            Err(msg) => {
                                let _ = writeln!(err, "error: failed to re-read clipboard: {msg}");
                                return 2;
                            }
                        };
                        if after.as_str() != replacement.as_str() {
                            let _ = writeln!(
                                err,
                                "Clipboard changed after update; undo cancelled to avoid overwriting new content."
                            );
                            return 1;
                        }
                        if let Err(msg) = backend.write(original.as_str()) {
                            let _ = writeln!(err, "error: failed to restore clipboard: {msg}");
                            return 2;
                        }
                        let _ = writeln!(out, "Original clipboard restored.");
                        return 1;
                    }
                    drop(replacement);
                    drop(original);
                    0
                }
            }
        }
    }
}

fn read_interactive_choice() -> InteractiveChoice {
    let term = Term::stderr();
    loop {
        match term.read_key() {
            Ok(Key::Char('r' | 'R')) => return InteractiveChoice::Redact,
            Ok(Key::Char('p' | 'P')) => return InteractiveChoice::Pseudonymize,
            Ok(Key::Char('c' | 'C')) => return InteractiveChoice::Clear,
            Ok(Key::Char('k' | 'K' | 'n' | 'N' | 'q' | 'Q' | '\x03'))
            | Ok(Key::Escape)
            | Ok(Key::Enter)
            | Err(_) => return InteractiveChoice::Keep,
            Ok(_) => {}
        }
    }
}

fn read_undo_choice() -> bool {
    let term = Term::stderr();
    loop {
        match term.read_key() {
            Ok(Key::Char('u' | 'U')) => return true,
            Ok(Key::Char('q' | 'Q' | '\x03')) | Ok(Key::Escape) | Ok(Key::Enter) | Err(_) => {
                return false;
            }
            Ok(_) => {}
        }
    }
}

fn highest_verdict(hits: &[&Hit]) -> Verdict {
    if hits.iter().any(|h| h.verdict == Verdict::HardBlock) {
        Verdict::HardBlock
    } else if hits.iter().any(|h| h.verdict == Verdict::Block) {
        Verdict::Block
    } else if hits.iter().any(|h| h.verdict == Verdict::Warn) {
        Verdict::Warn
    } else {
        Verdict::Block
    }
}

fn verdict_label(v: Verdict) -> &'static str {
    match v {
        Verdict::HardBlock => "HARD_BLOCK",
        Verdict::Block => "BLOCK",
        Verdict::Warn => "WARN",
        Verdict::Ignored | Verdict::SuppressedByAi => "CLEAN",
    }
}

fn unique_rules(hits: &[&Hit]) -> Vec<String> {
    let set: BTreeSet<String> = hits.iter().map(|h| h.rule_id.clone()).collect();
    set.into_iter().collect()
}

fn emit_json<W: Write>(
    out: &mut W,
    verdict: &str,
    action: &str,
    findings_count: usize,
    rules: &[String],
) {
    let payload = json!({
        "verdict": verdict,
        "action": action,
        "findings_count": findings_count,
        "rules": rules,
    });
    let _ = writeln!(out, "{payload}");
}

fn write_summary<W: Write>(
    out: &mut W,
    verdict: &str,
    findings_count: usize,
    rules: &[String],
    hits: &[&Hit],
) {
    let categories: BTreeSet<&str> = hits.iter().map(|h| h.category.as_str()).collect();
    let cats_str = categories.into_iter().collect::<Vec<_>>().join(", ");
    let _ = writeln!(
        out,
        "Clipboard finding(s): {findings_count} ({verdict}) | rules: {} | categories: {cats_str}",
        rules.join(", ")
    );
}

/// Renders a strictly Zero-Leak masked diff/preview of affected lines.
fn write_masked_preview<W: Write>(
    out: &mut W,
    scanner: &Scanner,
    original: &str,
    virtual_name: &Path,
    scan: &crate::scanner::Scan,
    block_only: bool,
) {
    let redacted = redact::redact_with_options(
        scanner,
        original,
        virtual_name,
        scan,
        &RedactOptions {
            placeholder: None,
            block_only,
            mode: RedactMode::Marker,
            pseudonym_key: None,
        },
    );
    let redacted_text = Zeroizing::new(redacted.text);

    // Mask every detected span (including ignored/baseline/veripii:allow/composite) in BOTH
    // the "before" and "after" preview lines so raw PII is never printed (e.g. under --block-only).
    let orig_spans = scanner.scan_all_spans_for_masking(original.as_bytes(), virtual_name);
    let after_spans = scanner.scan_all_spans_for_masking(redacted_text.as_bytes(), virtual_name);
    let masked_lines: BTreeSet<usize> = scan
        .hits
        .iter()
        .filter(|h| !block_only || h.blocks())
        .filter_map(|h| h.line.map(|l| l.saturating_sub(1) as usize))
        .collect();

    if masked_lines.is_empty() {
        let _ = writeln!(out, "  (content redacted in preview)");
        return;
    }

    let orig_lines: Vec<&str> = original.split('\n').collect();
    let new_lines: Vec<&str> = redacted_text.split('\n').collect();

    for (shown, &idx) in masked_lines.iter().enumerate() {
        if shown >= MAX_PREVIEW_LINES {
            let remaining = masked_lines.len().saturating_sub(shown);
            let _ = writeln!(out, "  ... and {remaining} more affected line(s)");
            break;
        }
        let line_no = idx + 1;
        let orig_line = orig_lines.get(idx).copied().unwrap_or("");
        let masked_before = match &orig_spans {
            Ok(spans) => mask_line_zero_leak(orig_line, line_no as u32, spans),
            Err(_) => "<redacted line>".to_string(),
        };
        let after_line = new_lines
            .get(idx)
            .copied()
            .unwrap_or("[veripii: line hidden]");
        let orig_has_multi_pii = orig_spans.as_ref().is_ok_and(|spans| {
            spans
                .iter()
                .any(|h| h.line == Some(line_no as u32) && h.rule_id == "composite.multi_pii_line")
        });
        let masked_after = if orig_has_multi_pii || masked_before == "<redacted line>" {
            "<redacted line>".to_string()
        } else {
            match &after_spans {
                Ok(spans) => mask_line_zero_leak_preserve_clean(after_line, line_no as u32, spans),
                Err(_) => "<redacted line>".to_string(),
            }
        };
        let before_clean = truncate_chars(&sanitize_terminal(&masked_before), MAX_PREVIEW_WIDTH);
        let after_clean = truncate_chars(&sanitize_terminal(&masked_after), MAX_PREVIEW_WIDTH);
        let _ = writeln!(out, "  line {line_no}:");
        let _ = writeln!(out, "    - {before_clean}");
        let _ = writeln!(out, "    + {after_clean}");
    }
}

/// Masks all detected spans on `after_line`, while leaving clean lines (with no
/// remaining hits, e.g. `[veripii:pci.pan]` markers) intact.
fn mask_line_zero_leak_preserve_clean(line: &str, line_no: u32, spans: &[Hit]) -> String {
    let has_line_hit = spans.iter().any(|h| h.line == Some(line_no));
    if !has_line_hit {
        return line.to_string();
    }
    mask_line_zero_leak(line, line_no, spans)
}

fn mask_line_zero_leak(line: &str, line_no: u32, spans: &[Hit]) -> String {
    let mut ranges: Vec<(usize, usize, &str)> = Vec::new();
    for hit in spans {
        if hit.line != Some(line_no) {
            continue;
        }
        if hit.rule_id.starts_with("composite.") {
            return "<redacted line>".to_string();
        }
        if let Some(col) = hit.column
            && hit.length > 0
            && let Some(start) = (col as usize).checked_sub(1)
        {
            let end = start.saturating_add(hit.length).min(line.len());
            if start < end {
                ranges.push((start, end, hit.rule_id.as_str()));
            }
        }
    }
    if ranges.is_empty() {
        return "<redacted line>".to_string();
    }
    ranges.sort_by_key(|(s, e, _)| (*s, *e));
    let mut merged: Vec<(usize, usize, String)> = Vec::new();
    for (start, end, rule) in ranges {
        if let Some(last) = merged.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
            continue;
        }
        merged.push((
            start,
            end,
            format!("<{rule}:{}>", end.saturating_sub(start)),
        ));
    }
    let mut out = Zeroizing::new(String::with_capacity(line.len()));
    let mut cursor = 0usize;
    for (start, end, marker) in merged {
        if !line.is_char_boundary(start) || !line.is_char_boundary(end) || start < cursor {
            return "<redacted line>".to_string();
        }
        out.push_str(&line[cursor..start]);
        out.push_str(&marker);
        cursor = end;
    }
    out.push_str(&line[cursor..]);
    out.to_string()
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut iter = s.chars();
    let collected: String = iter.by_ref().take(max_chars).collect();
    if iter.next().is_some() {
        format!("{collected}...")
    } else {
        collected
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const TEST_PAN: &str = concat!("4532", "0151", "1283", "0366");
    const TEST_EMAIL: &str = concat!("alice", "@example-corp", ".org");

    struct MockClipboard {
        read_res: RefCell<Result<Zeroizing<String>, String>>,
        reads_override: RefCell<std::collections::VecDeque<Zeroizing<String>>>,
        writes: RefCell<Vec<Zeroizing<String>>>,
        fail_write: bool,
    }

    impl MockClipboard {
        fn with_text(text: &str) -> Self {
            Self {
                read_res: RefCell::new(Ok(Zeroizing::new(text.to_string()))),
                reads_override: RefCell::new(std::collections::VecDeque::new()),
                writes: RefCell::new(Vec::new()),
                fail_write: false,
            }
        }
    }

    impl ClipboardBackend for MockClipboard {
        fn read(&self) -> Result<Zeroizing<String>, String> {
            if let Some(next) = self.reads_override.borrow_mut().pop_front() {
                return Ok(next);
            }
            match &*self.read_res.borrow() {
                Ok(s) => Ok(Zeroizing::new(s.to_string())),
                Err(e) => Err(e.clone()),
            }
        }

        fn write(&self, text: &str) -> Result<(), String> {
            if self.fail_write {
                return Err("mock write error".to_string());
            }
            let owned = Zeroizing::new(text.to_string());
            *self.read_res.borrow_mut() = Ok(Zeroizing::new(owned.to_string()));
            self.writes.borrow_mut().push(owned);
            Ok(())
        }
    }

    fn test_scanner() -> Scanner {
        let dir = tempfile::tempdir().unwrap();
        Scanner::new_with_overrides(
            dir.path(),
            None,
            ScannerOverrides {
                no_extract_containers: true,
                no_scan_filenames: true,
                ..ScannerOverrides::default()
            },
        )
        .unwrap()
    }

    fn base_opts(action: ClipAction) -> ClipOptions {
        ClipOptions {
            action,
            block_only: false,
            name: "clipboard.txt".to_string(),
            json: false,
            quiet: false,
        }
    }

    #[test]
    fn clean_clipboard_returns_0_and_never_writes() {
        let backend = MockClipboard::with_text("hello world\n");
        let scanner = test_scanner();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_backend(
            &backend,
            &scanner,
            &base_opts(ClipAction::Prompt),
            false,
            &mut out,
            &mut err,
            || InteractiveChoice::Keep,
            || false,
        );
        assert_eq!(code, 0);
        assert!(backend.writes.borrow().is_empty());
        assert!(String::from_utf8_lossy(&out).contains("Clipboard is clean"));
    }

    #[test]
    fn non_tty_prompt_does_not_modify_clipboard_and_never_leaks_pii() {
        let payload = format!("card={TEST_PAN}\ncontact={TEST_EMAIL}\n");
        let backend = MockClipboard::with_text(&payload);
        let scanner = test_scanner();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_backend(
            &backend,
            &scanner,
            &base_opts(ClipAction::Prompt),
            false,
            &mut out,
            &mut err,
            || panic!("should not prompt in non-TTY"),
            || false,
        );
        assert_eq!(code, 1);
        assert!(backend.writes.borrow().is_empty());
        let stdout = String::from_utf8_lossy(&out);
        let stderr = String::from_utf8_lossy(&err);
        assert!(!stdout.contains(TEST_PAN), "raw PAN leaked to stdout");
        assert!(!stdout.contains(TEST_EMAIL), "raw email leaked to stdout");
        assert!(!stderr.contains(TEST_PAN), "raw PAN leaked to stderr");
        assert!(stdout.contains("veripii clip --redact"));
    }

    #[test]
    fn redact_flag_replaces_with_markers_and_returns_0() {
        let payload = format!("card={TEST_PAN}\n");
        let backend = MockClipboard::with_text(&payload);
        let scanner = test_scanner();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_backend(
            &backend,
            &scanner,
            &base_opts(ClipAction::Redact),
            false,
            &mut out,
            &mut err,
            || InteractiveChoice::Keep,
            || false,
        );
        assert_eq!(code, 0);
        let writes = backend.writes.borrow();
        assert_eq!(writes.len(), 1);
        assert!(!writes[0].contains(TEST_PAN));
        assert!(writes[0].contains("[veripii:pci.pan]"));
        assert!(!String::from_utf8_lossy(&out).contains(TEST_PAN));
    }

    #[test]
    fn pseudonymize_flag_replaces_without_leaking() {
        let payload = format!("contact={TEST_EMAIL}\n");
        let backend = MockClipboard::with_text(&payload);
        let scanner = test_scanner();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_backend(
            &backend,
            &scanner,
            &base_opts(ClipAction::Pseudonymize),
            false,
            &mut out,
            &mut err,
            || InteractiveChoice::Keep,
            || false,
        );
        assert_eq!(code, 0);
        let writes = backend.writes.borrow();
        assert_eq!(writes.len(), 1);
        assert!(!writes[0].contains(TEST_EMAIL));
        assert!(writes[0].contains("@example.invalid"));
        assert!(!String::from_utf8_lossy(&out).contains(TEST_EMAIL));
    }

    #[test]
    fn clear_flag_empties_clipboard_on_pii_and_skips_clean() {
        let payload = format!("card={TEST_PAN}\n");
        let backend = MockClipboard::with_text(&payload);
        let scanner = test_scanner();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_backend(
            &backend,
            &scanner,
            &base_opts(ClipAction::Clear),
            false,
            &mut out,
            &mut err,
            || InteractiveChoice::Keep,
            || false,
        );
        assert_eq!(code, 0);
        assert_eq!(backend.writes.borrow().len(), 1);
        assert_eq!(backend.writes.borrow()[0].as_str(), "");

        let clean = MockClipboard::with_text("nothing sensitive");
        let mut out2 = Vec::new();
        let mut err2 = Vec::new();
        let code2 = run_with_backend(
            &clean,
            &scanner,
            &base_opts(ClipAction::Clear),
            false,
            &mut out2,
            &mut err2,
            || InteractiveChoice::Keep,
            || false,
        );
        assert_eq!(code2, 0);
        assert!(clean.writes.borrow().is_empty());
    }

    #[test]
    fn interactive_keep_does_not_write() {
        let payload = format!("card={TEST_PAN}\n");
        let backend = MockClipboard::with_text(&payload);
        let scanner = test_scanner();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_backend(
            &backend,
            &scanner,
            &base_opts(ClipAction::Prompt),
            true,
            &mut out,
            &mut err,
            || InteractiveChoice::Keep,
            || false,
        );
        assert_eq!(code, 1);
        assert!(backend.writes.borrow().is_empty());
        assert!(String::from_utf8_lossy(&out).contains("Clipboard kept unchanged"));
    }

    #[test]
    fn interactive_redact_then_undo_restores_original() {
        let payload = format!("card={TEST_PAN}\n");
        let backend = MockClipboard::with_text(&payload);
        let scanner = test_scanner();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_backend(
            &backend,
            &scanner,
            &base_opts(ClipAction::Prompt),
            true,
            &mut out,
            &mut err,
            || InteractiveChoice::Redact,
            || true,
        );
        assert_eq!(code, 1);
        let writes = backend.writes.borrow();
        assert_eq!(writes.len(), 2);
        assert!(!writes[0].contains(TEST_PAN));
        assert_eq!(writes[1].as_str(), payload);
        assert!(String::from_utf8_lossy(&out).contains("Original clipboard restored"));
        assert!(!String::from_utf8_lossy(&out).contains(TEST_PAN));
        assert!(!String::from_utf8_lossy(&err).contains(TEST_PAN));
    }

    #[test]
    fn interactive_pseudonymize_then_finish_returns_0() {
        let payload = format!("contact={TEST_EMAIL}\n");
        let backend = MockClipboard::with_text(&payload);
        let scanner = test_scanner();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_backend(
            &backend,
            &scanner,
            &base_opts(ClipAction::Prompt),
            true,
            &mut out,
            &mut err,
            || InteractiveChoice::Pseudonymize,
            || false,
        );
        assert_eq!(code, 0);
        let writes = backend.writes.borrow();
        assert_eq!(writes.len(), 1);
        assert!(!writes[0].contains(TEST_EMAIL));
    }

    #[test]
    fn json_output_contains_no_raw_pii() {
        let payload = format!("card={TEST_PAN}\n");
        let backend = MockClipboard::with_text(&payload);
        let scanner = test_scanner();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut opts = base_opts(ClipAction::DryRun);
        opts.json = true;
        let code = run_with_backend(
            &backend,
            &scanner,
            &opts,
            false,
            &mut out,
            &mut err,
            || InteractiveChoice::Keep,
            || false,
        );
        assert_eq!(code, 1);
        let stdout = String::from_utf8_lossy(&out);
        assert!(!stdout.contains(TEST_PAN));
        let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
        assert_eq!(parsed["action"], "dry_run");
        assert!(parsed["findings_count"].as_u64().unwrap() >= 1);
        assert!(
            parsed["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r == "pci.pan")
        );
    }

    #[test]
    fn oversized_clipboard_fails_closed_with_exit_2() {
        let oversized = "a".repeat(MAX_CLIP_BYTES + 1);
        let backend = MockClipboard::with_text(&oversized);
        let scanner = test_scanner();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_backend(
            &backend,
            &scanner,
            &base_opts(ClipAction::Prompt),
            false,
            &mut out,
            &mut err,
            || InteractiveChoice::Keep,
            || false,
        );
        assert_eq!(code, 2);
        assert!(String::from_utf8_lossy(&err).contains("maximum size limit"));
    }

    #[test]
    fn write_failure_returns_exit_2() {
        let payload = format!("card={TEST_PAN}\n");
        let mut backend = MockClipboard::with_text(&payload);
        backend.fail_write = true;
        let scanner = test_scanner();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_backend(
            &backend,
            &scanner,
            &base_opts(ClipAction::Redact),
            false,
            &mut out,
            &mut err,
            || InteractiveChoice::Keep,
            || false,
        );
        assert_eq!(code, 2);
    }

    #[test]
    fn dry_run_and_name_hint_preserve_clipboard() {
        let payload = format!("card={TEST_PAN}\n");
        let backend = MockClipboard::with_text(&payload);
        let scanner = test_scanner();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut opts = base_opts(ClipAction::DryRun);
        opts.name = "export.csv".to_string();
        let code = run_with_backend(
            &backend,
            &scanner,
            &opts,
            false,
            &mut out,
            &mut err,
            || InteractiveChoice::Keep,
            || false,
        );
        assert_eq!(code, 1);
        assert!(backend.writes.borrow().is_empty());
        let stdout = String::from_utf8_lossy(&out);
        assert!(!stdout.contains(TEST_PAN));
        assert!(stdout.contains("Dry run"));
    }

    #[test]
    fn dry_run_block_only_masks_warn_email_in_plus_line() {
        let payload = format!("card={TEST_PAN} email={TEST_EMAIL}\n");
        let backend = MockClipboard::with_text(&payload);
        let scanner = test_scanner();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut opts = base_opts(ClipAction::DryRun);
        opts.block_only = true;
        let code = run_with_backend(
            &backend,
            &scanner,
            &opts,
            false,
            &mut out,
            &mut err,
            || InteractiveChoice::Keep,
            || false,
        );
        assert_eq!(code, 1);
        let stdout = String::from_utf8_lossy(&out);
        assert!(!stdout.contains(TEST_PAN), "raw PAN leaked:\n{stdout}");
        assert!(
            !stdout.contains(TEST_EMAIL),
            "raw email leaked in '+' line:\n{stdout}"
        );
    }

    #[test]
    fn dry_run_masks_inline_allow_and_overlapping_spans() {
        let payload =
            format!("card={TEST_PAN} contact={TEST_EMAIL} # veripii:allow contact.email\n");
        let backend = MockClipboard::with_text(&payload);
        let scanner = test_scanner();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let opts = base_opts(ClipAction::DryRun);
        let code = run_with_backend(
            &backend,
            &scanner,
            &opts,
            false,
            &mut out,
            &mut err,
            || InteractiveChoice::Keep,
            || false,
        );
        assert_eq!(code, 1);
        let stdout = String::from_utf8_lossy(&out);
        assert!(!stdout.contains(TEST_PAN), "raw PAN leaked:\n{stdout}");
        assert!(
            !stdout.contains(TEST_EMAIL),
            "raw inline-allowed email leaked:\n{stdout}"
        );

        // Overlapping spans must merge cleanly without leaking tail bytes.
        let line = format!("x {TEST_PAN} y");
        let hits = vec![
            Hit {
                rule_id: "rule.a".to_string(),
                category: "pci".to_string(),
                verdict: Verdict::Block,
                place: None,
                path: "clipboard.txt".to_string(),
                line: Some(1),
                column: Some(3),
                length: 10,
            },
            Hit {
                rule_id: "rule.b".to_string(),
                category: "pci".to_string(),
                verdict: Verdict::Block,
                place: None,
                path: "clipboard.txt".to_string(),
                line: Some(1),
                column: Some(8),
                length: 11,
            },
        ];
        let masked = mask_line_zero_leak(&line, 1, &hits);
        assert!(!masked.contains(TEST_PAN));
        assert!(!masked.contains("0366"));
    }

    #[test]
    fn without_exclude_paths_still_scans_clipboard_txt() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("veripii.toml"),
            "[scan]\nexclude_paths = [\"**/*.txt\"]\n",
        )
        .unwrap();
        let scanner = Scanner::new_with_overrides(
            dir.path(),
            None,
            ScannerOverrides {
                no_extract_containers: true,
                no_scan_filenames: true,
                ..ScannerOverrides::default()
            },
        )
        .unwrap()
        .without_exclude_paths();
        let payload = format!("card={TEST_PAN}\n");
        let backend = MockClipboard::with_text(&payload);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_backend(
            &backend,
            &scanner,
            &base_opts(ClipAction::DryRun),
            false,
            &mut out,
            &mut err,
            || InteractiveChoice::Keep,
            || false,
        );
        assert_eq!(code, 1);
        assert!(!String::from_utf8_lossy(&out).contains(TEST_PAN));
    }

    #[test]
    fn interactive_aborts_write_if_clipboard_changed_before_apply() {
        let payload = format!("card={TEST_PAN}\n");
        let backend = MockClipboard::with_text(&payload);
        backend
            .reads_override
            .borrow_mut()
            .push_back(Zeroizing::new(payload.clone()));
        backend
            .reads_override
            .borrow_mut()
            .push_back(Zeroizing::new("user copied something new".to_string()));
        let scanner = test_scanner();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_backend(
            &backend,
            &scanner,
            &base_opts(ClipAction::Prompt),
            true,
            &mut out,
            &mut err,
            || InteractiveChoice::Redact,
            || false,
        );
        assert_eq!(code, 1);
        assert!(backend.writes.borrow().is_empty());
        assert!(String::from_utf8_lossy(&err).contains("Clipboard changed"));
    }

    #[test]
    fn interactive_aborts_undo_if_clipboard_changed_after_update() {
        let payload = format!("card={TEST_PAN}\n");
        let backend = MockClipboard::with_text(&payload);
        backend
            .reads_override
            .borrow_mut()
            .push_back(Zeroizing::new(payload.clone()));
        backend
            .reads_override
            .borrow_mut()
            .push_back(Zeroizing::new(payload.clone()));
        backend
            .reads_override
            .borrow_mut()
            .push_back(Zeroizing::new("other copy".to_string()));
        let scanner = test_scanner();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_backend(
            &backend,
            &scanner,
            &base_opts(ClipAction::Prompt),
            true,
            &mut out,
            &mut err,
            || InteractiveChoice::Redact,
            || true,
        );
        assert_eq!(code, 1);
        assert_eq!(backend.writes.borrow().len(), 1);
        assert!(String::from_utf8_lossy(&err).contains("undo cancelled"));
    }

    #[test]
    fn nul_byte_clipboard_reports_binary_replacement_message() {
        let backend = MockClipboard::with_text("prefix\0suffix");
        let scanner = test_scanner();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_backend(
            &backend,
            &scanner,
            &base_opts(ClipAction::Redact),
            false,
            &mut out,
            &mut err,
            || InteractiveChoice::Keep,
            || false,
        );
        assert_eq!(code, 0);
        let stdout = String::from_utf8_lossy(&out);
        assert!(
            stdout.contains("binary/NUL content"),
            "unexpected message: {stdout}"
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_read_command_avoids_trailing_crlf_and_sets_utf8() {
        let candidates = read_candidates();
        assert!(!candidates.is_empty());
        let cmd_str = candidates[0].1.join(" ");
        assert!(cmd_str.contains("[Console]::OutputEncoding = [System.Text.Encoding]::UTF8"));
        assert!(cmd_str.contains("[Console]::Out.Write((Get-Clipboard -Raw))"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_utf8_locale_overrides_lc_all_c() {
        let mut cmd = Command::new("env");
        cmd.env("LC_ALL", "C");
        apply_utf8_locale_env(&mut cmd);
        let envs: std::collections::HashMap<_, _> = cmd.get_envs().collect();
        assert_eq!(
            envs.get(std::ffi::OsStr::new("LC_ALL")).and_then(|v| *v),
            Some(std::ffi::OsStr::new("en_US.UTF-8"))
        );
    }

    #[test]
    fn multi_pii_line_hides_both_before_and_after_preview_lines() {
        let line = format!("Иван Петров card={TEST_PAN} email={TEST_EMAIL}");
        let backend = MockClipboard::with_text(&line);
        let scanner = test_scanner();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_backend(
            &backend,
            &scanner,
            &base_opts(ClipAction::DryRun),
            false,
            &mut out,
            &mut err,
            || InteractiveChoice::Keep,
            || false,
        );
        assert_eq!(code, 1);
        let stdout = String::from_utf8_lossy(&out);
        assert!(
            !stdout.contains("Иван Петров"),
            "raw name leaked:\n{stdout}"
        );
        assert!(!stdout.contains(TEST_PAN), "raw PAN leaked:\n{stdout}");
        assert!(!stdout.contains(TEST_EMAIL), "raw email leaked:\n{stdout}");
        // Verify `composite.multi_pii_line` always collapses to `<redacted line>`.
        let synthetic_multi = vec![Hit {
            rule_id: "composite.multi_pii_line".to_string(),
            category: "composite".to_string(),
            verdict: Verdict::Block,
            place: None,
            path: "clipboard.txt".to_string(),
            line: Some(1),
            column: None,
            length: 0,
        }];
        assert_eq!(
            mask_line_zero_leak(&line, 1, &synthetic_multi),
            "<redacted line>"
        );
    }
}
