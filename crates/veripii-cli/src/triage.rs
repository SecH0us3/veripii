//! Interactive `veripii triage` command: review active findings one by one and
//! resolve them via baseline, `[[scan.path_ignores]]`, inline `veripii:allow`, or
//! in-place redaction.

use std::collections::HashMap;
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};

use console::{Key, Term};
use veripii_core::{
    Baseline, BaselineEntry, BaselineFile, BaselineFingerprintTracker, Finding, NameEmailLineMode,
    PathIgnoreRule, ReportError, Reporter, ScanConfig, ScanEngine, ScanSummary, Verdict,
    normalize_baseline_path,
};
use veripii_reporters::create_progress_sink;
use veripii_rules::config::VeripiiConfig;
use veripii_sources::FsSource;
use zeroize::Zeroizing;

use crate::baseline_key::{self, WriteKey};
use crate::cli::GlobalOpts;
use crate::commands::{
    load_effective_rules_exact, resolve_config_relative_path, resolve_effective_config_path,
};
use crate::fs_atomic::{self, OverwritePolicy};
use crate::redact::{self, RedactOptions};
use crate::scanner::{Scanner, ScannerOverrides};
use crate::{build_verifier, load_baseline};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TriageAction {
    Baseline,
    Ignore,
    Allow,
    Redact,
    Skip,
    Quit,
    Help,
}

#[derive(Clone)]
struct TriageItem {
    finding: Finding,
    baseline_fp: String,
    norm_path: String,
    resolved: bool,
}

type LineSpans = HashMap<(PathBuf, u32), Vec<(usize, usize, String)>>;

struct TriageCollector {
    tracker: BaselineFingerprintTracker,
    items: Vec<TriageItem>,
    line_spans: LineSpans,
}

impl TriageCollector {
    fn new(key: veripii_core::BaselineKey) -> Self {
        Self {
            tracker: BaselineFingerprintTracker::new(key),
            items: Vec::new(),
            line_spans: HashMap::new(),
        }
    }
}

impl Reporter for TriageCollector {
    fn write_finding(&mut self, finding: &Finding) -> Result<(), ReportError> {
        if finding.verdict != Verdict::Ignored
            || finding.suppression_reason.as_deref() == Some("baseline")
        {
            let (fp, norm_path) = self.tracker.fingerprint_for(finding);
            if finding.inline_allowed != Some(true)
                && matches!(
                    finding.verdict,
                    Verdict::HardBlock | Verdict::Block | Verdict::Warn
                )
            {
                if finding.location.container.is_none()
                    && !finding.location.is_binary
                    && let (Some(line), Some(col)) =
                        (finding.location.line, finding.location.column)
                    && finding.redacted.length > 0
                    && let Some(start) = (col as usize).checked_sub(1)
                {
                    let end = start.saturating_add(finding.redacted.length);
                    self.line_spans
                        .entry((finding.location.path.clone(), line))
                        .or_default()
                        .push((start, end, finding.rule_id.clone()));
                }
                self.items.push(TriageItem {
                    finding: finding.clone(),
                    baseline_fp: fp,
                    norm_path,
                    resolved: false,
                });
            }
        }
        Ok(())
    }

    fn finish(&mut self, _summary: &ScanSummary) -> Result<(), ReportError> {
        Ok(())
    }
}

enum InputReader {
    Tty(Term),
    Pipe(std::io::Bytes<std::io::StdinLock<'static>>),
}

impl InputReader {
    fn new() -> Self {
        if std::io::stdin().is_terminal() {
            Self::Tty(Term::stderr())
        } else {
            let stdin: &'static std::io::Stdin = Box::leak(Box::new(std::io::stdin()));
            Self::Pipe(stdin.lock().bytes())
        }
    }

    fn next_action(&mut self) -> Option<TriageAction> {
        match self {
            Self::Tty(term) => loop {
                match term.read_key() {
                    Ok(Key::Char('b' | 'B')) => return Some(TriageAction::Baseline),
                    Ok(Key::Char('i' | 'I')) => return Some(TriageAction::Ignore),
                    Ok(Key::Char('a' | 'A')) => return Some(TriageAction::Allow),
                    Ok(Key::Char('r' | 'R')) => return Some(TriageAction::Redact),
                    Ok(Key::Char('s' | 'S')) => return Some(TriageAction::Skip),
                    Ok(Key::Char('q' | 'Q' | '\x03')) | Ok(Key::Escape) => {
                        return Some(TriageAction::Quit);
                    }
                    Ok(Key::Char('?' | 'h' | 'H')) => return Some(TriageAction::Help),
                    Ok(Key::Enter) => {
                        eprintln!("Press [b/i/a/r/s/q/?] to choose an action.");
                        print_prompt();
                    }
                    Ok(_) => {
                        eprintln!("Unknown key. Press [?] for help.");
                        print_prompt();
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::Interrupted | std::io::ErrorKind::UnexpectedEof
                        ) =>
                    {
                        return Some(TriageAction::Quit);
                    }
                    Err(_) => return Some(TriageAction::Quit),
                }
            },
            Self::Pipe(bytes) => {
                for b in bytes.by_ref() {
                    let Ok(byte) = b else {
                        return None;
                    };
                    let ch = byte as char;
                    if ch.is_ascii_whitespace() {
                        continue;
                    }
                    match ch {
                        'b' | 'B' => return Some(TriageAction::Baseline),
                        'i' | 'I' => return Some(TriageAction::Ignore),
                        'a' | 'A' => return Some(TriageAction::Allow),
                        'r' | 'R' => return Some(TriageAction::Redact),
                        's' | 'S' => return Some(TriageAction::Skip),
                        'q' | 'Q' => return Some(TriageAction::Quit),
                        '?' | 'h' | 'H' => return Some(TriageAction::Help),
                        other => {
                            eprintln!("Unknown key '{other}'. Press [?] for help.");
                            print_prompt();
                        }
                    }
                }
                None
            }
        }
    }
}

pub(crate) fn run(
    path: &Path,
    baseline_out: Option<&Path>,
    config_out: Option<&Path>,
    global: &GlobalOpts,
    overrides: ScannerOverrides,
) -> i32 {
    let resolved_cfg_path = resolve_effective_config_path(global.config.as_deref());
    let (file_cfg, cats, all_rules) = match load_effective_rules_exact(resolved_cfg_path.as_deref())
    {
        Ok(res) => res,
        Err(msg) => {
            eprintln!("config error: {msg}");
            return 2;
        }
    };

    let parsed_cfg_preset = file_cfg
        .scan
        .preset
        .as_deref()
        .and_then(veripii_rules::ScanPreset::parse);
    let effective_preset = global.preset.map(Into::into).or(parsed_cfg_preset);
    let preset_defaults = effective_preset
        .map(veripii_rules::ScanPreset::scan_defaults)
        .unwrap_or_default();
    let custom_rule_ids: Vec<String> = file_cfg.rules.iter().map(|r| r.id.clone()).collect();

    let analyzers = match veripii_rules::filter_analyzers_with_preset(
        all_rules.clone(),
        &cats,
        &global.only,
        effective_preset,
        &custom_rule_ids,
        &global.exclude,
    ) {
        Ok(res) => res,
        Err(msg) => {
            eprintln!("error: {msg}");
            return 2;
        }
    };
    let rules = analyzers.rules;
    let scan_binaries = !analyzers.enabled_binary_rules.is_empty();

    let extract_containers = file_cfg.scan.extract_containers.unwrap_or(true);
    let ocr_enabled = !global.no_ocr && file_cfg.scan.ocr.unwrap_or(true);
    veripii_sources::set_ocr_enabled(ocr_enabled);
    let source = FsSource::new(path, None).extract_containers(extract_containers);

    let validators = veripii_validators::default_validators();
    let engine = ScanEngine::new(rules, validators).with_all_rules_context(&all_rules);

    let ai_enabled = if global.no_ai {
        false
    } else {
        global.ai || global.ai_model.is_some() || file_cfg.scan.ai_enabled.unwrap_or(false)
    };
    let explicit_ai_model = if ai_enabled {
        match crate::commands::resolve_explicit_ai_model(
            global.ai_model.as_deref(),
            file_cfg.scan.ai_model.as_deref(),
            resolved_cfg_path.as_deref(),
        ) {
            Ok(p) => p,
            Err(msg) => {
                eprintln!("config error: {msg}");
                return 2;
            }
        }
    } else {
        None
    };
    let (verifier, _ai_model_label) = match build_verifier(
        ai_enabled,
        explicit_ai_model.as_deref(),
        global.max_ai_calls,
    ) {
        Ok(res) => res,
        Err(msg) => {
            eprintln!("ai model error: {msg}");
            return 2;
        }
    };

    let decode_base64 = global.decode_base64
        || file_cfg
            .scan
            .decode_base64
            .unwrap_or(preset_defaults.decode_base64);
    let warn_exit_code = global.warn_exit_code
        || file_cfg
            .scan
            .warn_exit_code
            .unwrap_or(preset_defaults.warn_exit_code);
    let fail_on_skipped = global.fail_on_skipped
        || file_cfg
            .scan
            .fail_on_skipped
            .unwrap_or(preset_defaults.fail_on_skipped);
    let fail_on_inline_allow = global.fail_on_inline_allow
        || file_cfg
            .scan
            .fail_on_inline_allow
            .unwrap_or(preset_defaults.fail_on_inline_allow);

    let ai_threshold = global
        .ai_threshold
        .or(file_cfg.scan.ai_threshold)
        .unwrap_or(ScanConfig::default().block_threshold);
    if !ai_threshold.is_finite() || !(0.0..=1.0).contains(&ai_threshold) {
        eprintln!("config error: --ai-threshold must be between 0.0 and 1.0 (got {ai_threshold})");
        return 2;
    }

    let baseline_target: PathBuf = baseline_out
        .map(Path::to_path_buf)
        .or_else(|| global.baseline.clone())
        .or_else(|| {
            file_cfg
                .scan
                .baseline
                .as_deref()
                .map(|raw| resolve_config_relative_path(resolved_cfg_path.as_deref(), raw))
        })
        .unwrap_or_else(|| PathBuf::from(".veripii-baseline.json"));

    let config_target: PathBuf = config_out
        .map(Path::to_path_buf)
        .or_else(|| global.config.clone())
        .unwrap_or_else(|| PathBuf::from("veripii.toml"));

    let explicit_read_baseline: Option<PathBuf> = if global.no_baseline {
        None
    } else if let Some(ref p) = global.baseline {
        Some(p.clone())
    } else if baseline_out.is_none() {
        file_cfg
            .scan
            .baseline
            .as_deref()
            .map(|raw| resolve_config_relative_path(resolved_cfg_path.as_deref(), raw))
    } else {
        None
    };

    let loaded_baseline: Option<std::sync::Arc<Baseline>> = if global.no_baseline {
        None
    } else if let Some(ref p) = explicit_read_baseline {
        match load_baseline(p) {
            Ok(b) => Some(std::sync::Arc::new(b)),
            Err(msg) => {
                eprintln!(
                    "baseline error ({}): {msg} (--no-baseline scans without one)",
                    p.display()
                );
                return 2;
            }
        }
    } else if baseline_target.exists() {
        match load_baseline(&baseline_target) {
            Ok(b) => Some(std::sync::Arc::new(b)),
            Err(msg) => {
                eprintln!(
                    "baseline error ({}): {msg} (--no-baseline scans without one)",
                    baseline_target.display()
                );
                return 2;
            }
        }
    } else {
        None
    };

    let write_key: WriteKey = match baseline_key::key_for_writing(&baseline_target) {
        Ok(k) => k,
        Err(msg) => {
            eprintln!("baseline error ({}): {msg}", baseline_target.display());
            return 2;
        }
    };

    let mut baseline_entries: Vec<BaselineEntry> =
        if std::fs::metadata(&baseline_target).is_ok_and(|m| m.is_file() && m.len() > 0) {
            match BaselineFile::load(&baseline_target) {
                Ok(f) => f.entries,
                Err(err) => {
                    eprintln!("baseline error ({}): {err}", baseline_target.display());
                    return 2;
                }
            }
        } else {
            Vec::new()
        };

    let scan_commit_trailers = global.scan_commit_trailers
        || file_cfg
            .scan
            .scan_commit_trailers
            .unwrap_or(preset_defaults.scan_commit_trailers);
    let scan_filenames = !global.no_scan_filenames && file_cfg.scan.scan_filenames.unwrap_or(true);
    let builtin_path_ignores = file_cfg.scan.builtin_path_ignores.unwrap_or(true);
    let path_ignores: Vec<PathIgnoreRule> = file_cfg
        .scan
        .path_ignores
        .into_iter()
        .map(|pi| PathIgnoreRule {
            paths: pi.paths,
            rules: pi.rules,
            reason: pi.reason,
        })
        .collect();
    let name_email_line = match global.name_email_line {
        Some(m) => m.into(),
        None => match file_cfg.scan.name_email_line.as_deref() {
            Some("block") => NameEmailLineMode::Block,
            Some("warn") => NameEmailLineMode::Warn,
            Some("off") => NameEmailLineMode::Off,
            Some(other) => {
                eprintln!(
                    "config error: invalid scan.name_email_line '{other}' (expected 'block', 'warn', or 'off')"
                );
                return 2;
            }
            None => preset_defaults
                .name_email_line
                .unwrap_or(NameEmailLineMode::Block),
        },
    };

    let allowlist_key = match crate::global_config::load_allowlist_key(&file_cfg.allowlist) {
        Ok(key) => key,
        Err(msg) => {
            eprintln!("config error: {msg}");
            return 2;
        }
    };

    let scan_cfg = ScanConfig {
        ai_enabled,
        block_threshold: ai_threshold,
        unsafe_unredacted: global.unsafe_unredacted,
        decode_base64,
        exclude_paths: file_cfg.scan.exclude_paths,
        custom_synthetic_values: file_cfg.allowlist.synthetic_values,
        custom_synthetic_hashes: file_cfg.allowlist.value_hashes.into_iter().collect(),
        allowlist_key,
        max_ai_calls: global.max_ai_calls,
        scan_binaries,
        enabled_binary_rules: Some(analyzers.enabled_binary_rules),
        enabled_composite_rules: Some(analyzers.enabled_composite_rules),
        scan_commit_trailers,
        builtin_path_ignores,
        no_path_ignores: global.no_path_ignores,
        path_ignores,
        name_email_line,
        max_findings_per_file: 0,
        scan_filenames,
        baseline: loaded_baseline,
        ..ScanConfig::default()
    };

    if global.unsafe_unredacted {
        eprintln!(
            "WARNING: --unsafe-unredacted is enabled; raw PII/PCI values will be printed (do NOT use in CI/CD logs)."
        );
    }

    let progress = create_progress_sink(global.quiet, global.color.into());
    let mut collector = TriageCollector::new(write_key.key.clone());
    let summary = match engine.run(
        &source,
        verifier.as_ref(),
        progress.as_ref(),
        &mut collector,
        &scan_cfg,
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("scan error: {e}");
            return 2;
        }
    };

    let has_scan_failure = summary.scan_errors > 0 || (fail_on_skipped && summary.skipped > 0);
    if summary.scan_errors > 0 {
        eprintln!("scan error: {} file(s) failed to scan", summary.scan_errors);
    }
    if fail_on_skipped && summary.skipped > 0 {
        eprintln!(
            "scan error: {} file(s) skipped (e.g. binary or oversized) with --fail-on-skipped enabled",
            summary.skipped
        );
    }

    let total = collector.items.len();
    if total == 0 {
        eprintln!("No active findings to triage.");
        eprintln!("Triage summary: total=0 baselined=0 ignored=0 allowed=0 redacted=0 remaining=0");
        return if has_scan_failure { 2 } else { 0 };
    }

    let mut baselined = 0usize;
    let mut ignored = 0usize;
    let mut allowed = 0usize;
    let mut redacted = 0usize;
    let mut key_stored = false;
    let mut redact_scanner: Option<Scanner> = None;
    let mut input = InputReader::new();
    let mut quit = false;

    for idx in 0..total {
        if collector.items[idx].resolved {
            continue;
        }
        if quit {
            break;
        }

        print_finding_header(
            idx + 1,
            total,
            &collector.items[idx].finding,
            &collector.line_spans,
            global.unsafe_unredacted,
        );
        print_prompt();

        loop {
            let Some(action) = input.next_action() else {
                quit = true;
                break;
            };

            match action {
                TriageAction::Help => {
                    print_help();
                    print_prompt();
                }
                TriageAction::Skip => {
                    break;
                }
                TriageAction::Quit => {
                    quit = true;
                    break;
                }
                TriageAction::Baseline => {
                    let item = &mut collector.items[idx];
                    baseline_entries.push(BaselineEntry {
                        fingerprint: item.baseline_fp.clone(),
                        rule_id: item.finding.rule_id.clone(),
                        path: item.norm_path.clone(),
                    });
                    let baseline_file =
                        BaselineFile::new(write_key.key.key_id(), baseline_entries.clone());
                    // Store the key before writing the baseline: a baseline without its key is useless.
                    if !key_stored {
                        match baseline_key::store_new_key(&write_key) {
                            Ok(new_key_path) => {
                                key_stored = true;
                                if let Some(kp) = new_key_path {
                                    eprintln!(
                                        "New baseline key: {}\nDo not commit it. To use the baseline in CI or on another machine, set {} to the contents of this file.",
                                        sanitize_terminal(&kp.display().to_string()),
                                        baseline_key::BASELINE_KEY_VAR
                                    );
                                }
                            }
                            Err(msg) => {
                                eprintln!("baseline error: {msg}");
                                return 2;
                            }
                        }
                    }
                    if let Err(err) = baseline_file.save(&baseline_target) {
                        eprintln!(
                            "baseline error ({}): {err}",
                            sanitize_terminal(&baseline_target.display().to_string())
                        );
                        return 2;
                    }
                    item.resolved = true;
                    baselined += 1;
                    eprintln!(
                        "Added to baseline: {}",
                        sanitize_terminal(&baseline_target.display().to_string())
                    );
                    break;
                }
                TriageAction::Ignore => {
                    let target_path = ignore_target_path(&collector.items[idx].finding);
                    let rule_id = collector.items[idx].finding.rule_id.clone();
                    if rule_id.starts_with("binary.")
                        || rule_id.starts_with("composite.")
                        || !all_rules.iter().any(|r| r.id == rule_id)
                    {
                        eprintln!(
                            "[[scan.path_ignores]] does not support rule '{rule_id}'; use [b]aseline instead"
                        );
                        print_prompt();
                        continue;
                    }
                    if let Err(msg) = append_path_ignore(&config_target, &target_path, &rule_id) {
                        eprintln!(
                            "config error ({}): {msg}",
                            sanitize_terminal(&config_target.display().to_string())
                        );
                        return 2;
                    }
                    for item in &mut collector.items {
                        if !item.resolved
                            && item.finding.rule_id == rule_id
                            && ignore_target_path(&item.finding) == target_path
                        {
                            item.resolved = true;
                            ignored += 1;
                        }
                    }
                    eprintln!(
                        "Added [[scan.path_ignores]] for ({}, {rule_id}) in {}",
                        sanitize_terminal(&target_path),
                        sanitize_terminal(&config_target.display().to_string())
                    );
                    break;
                }
                TriageAction::Allow => {
                    let (container_or_binary_or_noline, file_path, line_no, rule_id) = {
                        let finding = &collector.items[idx].finding;
                        (
                            finding.location.container.is_some()
                                || finding.location.is_binary
                                || finding.location.line.is_none(),
                            finding.location.path.clone(),
                            finding.location.line,
                            finding.rule_id.clone(),
                        )
                    };
                    if container_or_binary_or_noline {
                        eprintln!(
                            "inline veripii:allow is only available for plain text files; use [b]aseline or [i]gnore"
                        );
                        print_prompt();
                        continue;
                    }
                    if fail_on_inline_allow {
                        eprintln!(
                            "inline veripii:allow is disabled when --fail-on-inline-allow is active; use [b]aseline, [i]gnore, or [r]edact"
                        );
                        print_prompt();
                        continue;
                    }
                    if inline_allow_comment(&file_path, &rule_id).is_none() {
                        eprintln!(
                            "File type '{}' does not support inline comments; use [b]aseline, [i]gnore, or [r]edact",
                            sanitize_terminal(&file_path.display().to_string())
                        );
                        print_prompt();
                        continue;
                    }
                    let line_no = line_no.expect("checked is_some");
                    match insert_inline_allow(&file_path, line_no, &rule_id) {
                        Ok(InlineAllowOutcome::Inserted) => {
                            collector.items[idx].resolved = true;
                            allowed += 1;
                            eprintln!(
                                "Inserted inline veripii:allow {rule_id} at {}:{}",
                                sanitize_terminal(&file_path.display().to_string()),
                                line_no
                            );
                            break;
                        }
                        Ok(InlineAllowOutcome::AlreadyPresent) => {
                            collector.items[idx].resolved = true;
                            allowed += 1;
                            eprintln!(
                                "Inline veripii:allow {rule_id} already present at {}:{}",
                                sanitize_terminal(&file_path.display().to_string()),
                                line_no
                            );
                            break;
                        }
                        Ok(InlineAllowOutcome::NonText) => {
                            eprintln!(
                                "inline veripii:allow is only available for plain text files; use [b]aseline or [i]gnore"
                            );
                            print_prompt();
                        }
                        Err(msg) => {
                            eprintln!("error: {msg}");
                            return 2;
                        }
                    }
                }
                TriageAction::Redact => {
                    let finding = &collector.items[idx].finding;
                    if finding.location.container.is_some()
                        || finding.location.is_binary
                        || finding.location.line.is_none()
                    {
                        eprintln!(
                            "in-place redact is only available for plain text files; use [b]aseline or [i]gnore"
                        );
                        print_prompt();
                        continue;
                    }
                    let file_path = finding.location.path.clone();
                    if redact_scanner.is_none() {
                        let cwd = match std::env::current_dir() {
                            Ok(d) => d,
                            Err(e) => {
                                eprintln!("error: cannot determine current directory: {e}");
                                return 2;
                            }
                        };
                        let mut r_overrides = overrides.clone();
                        r_overrides.no_extract_containers = true;
                        r_overrides.no_scan_filenames = true;
                        match Scanner::new_with_overrides(
                            &cwd,
                            resolved_cfg_path.as_deref(),
                            r_overrides,
                        ) {
                            Ok(s) => redact_scanner = Some(s),
                            Err(msg) => {
                                eprintln!("error: {msg}");
                                return 2;
                            }
                        }
                    }
                    let scanner = redact_scanner.as_ref().expect("initialized above");
                    match redact_file_in_place(scanner, &file_path) {
                        Ok(true) => {
                            for item in &mut collector.items {
                                if !item.resolved
                                    && item.finding.location.path == file_path
                                    && item.finding.location.container.is_none()
                                    && !item.finding.location.is_binary
                                    && item.finding.location.line.is_some()
                                {
                                    item.resolved = true;
                                    redacted += 1;
                                }
                            }
                            eprintln!(
                                "Redacted file in place: {}",
                                sanitize_terminal(&file_path.display().to_string())
                            );
                            break;
                        }
                        Ok(false) => {
                            eprintln!(
                                "in-place redact is only available for plain text files; use [b]aseline or [i]gnore"
                            );
                            print_prompt();
                        }
                        Err(msg) => {
                            eprintln!("error: {msg}");
                            return 2;
                        }
                    }
                }
            }
        }
    }

    let mut remaining = 0usize;
    let mut has_remaining_block = false;
    let mut has_remaining_warn = false;
    for item in &collector.items {
        if !item.resolved {
            remaining += 1;
            match item.finding.verdict {
                Verdict::HardBlock | Verdict::Block => has_remaining_block = true,
                Verdict::Warn => has_remaining_warn = true,
                Verdict::SuppressedByAi | Verdict::Ignored => {}
            }
        }
    }

    eprintln!(
        "Triage summary: total={total} baselined={baselined} ignored={ignored} allowed={allowed} redacted={redacted} remaining={remaining}"
    );
    if baselined > 0 && file_cfg.scan.baseline.is_none() {
        let display_target = sanitize_terminal(&baseline_target.display().to_string());
        eprintln!(
            "Tip: pass --baseline {display_target} or set baseline = \"{display_target}\" under [scan] in veripii.toml"
        );
    }

    if has_scan_failure {
        2
    } else if has_remaining_block
        || (fail_on_inline_allow && (allowed > 0 || summary.inline_allow_count > 0))
    {
        1
    } else if has_remaining_warn && warn_exit_code {
        3
    } else {
        0
    }
}

fn print_prompt() {
    eprint!("[b]aseline  [i]gnore  [a]llow  [r]edact  [s]kip  [q]uit  [?]: ");
}

fn print_help() {
    eprintln!(
        "Keys:\n  \
         [b] Baseline  - add zero-leak fingerprint to baseline JSON\n  \
         [i] Ignore    - add [[scan.path_ignores]] rule to veripii.toml\n  \
         [a] Allow     - insert inline `veripii:allow <rule_id>` comment\n  \
         [r] Redact    - redact plain text file in place\n  \
         [s] Skip      - leave finding active and move to next\n  \
         [q] Quit      - save applied changes and exit\n  \
         [?] Help      - show this help"
    );
}

fn verdict_label(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::HardBlock => "HARD_BLOCK",
        Verdict::Block => "BLOCK",
        Verdict::Warn => "WARN",
        Verdict::SuppressedByAi => "SUPPRESSED_BY_AI",
        Verdict::Ignored => "IGNORED",
    }
}

fn format_location(finding: &Finding) -> String {
    let path = sanitize_terminal(&finding.location.path.display().to_string());
    match (finding.location.line, finding.location.column) {
        (Some(l), Some(c)) => format!("{path}:{l}:{c}"),
        (Some(l), None) => format!("{path}:{l}"),
        (None, _) => path,
    }
}

fn print_finding_header(
    index: usize,
    total: usize,
    finding: &Finding,
    line_spans: &LineSpans,
    unsafe_unredacted: bool,
) {
    let label = verdict_label(finding.verdict);
    let loc = format_location(finding);
    let fp = &finding.redacted.fingerprint;
    let len = finding.redacted.length;

    let preview_part = if unsafe_unredacted {
        finding
            .redacted
            .preview
            .as_deref()
            .map(|p| format!(", preview={:?}", sanitize_terminal(p)))
            .unwrap_or_default()
    } else {
        String::new()
    };

    eprintln!(
        "[{index}/{total}] [{label}] {} ({}) {loc} [len={len}, fp={fp}{preview_part}]",
        finding.rule_id, finding.category
    );

    // Filtered or suppressed findings may share this line and have no recorded span.
    if unsafe_unredacted && let Some(ctx) = render_safe_line_context(finding, line_spans) {
        eprintln!("  > {ctx}");
    }
}

pub(crate) fn sanitize_terminal(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            c if c.is_control() => '?',
            '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => '?',
            c => c,
        })
        .collect()
}

fn render_safe_line_context(finding: &Finding, line_spans: &LineSpans) -> Option<String> {
    if finding.location.container.is_some() || finding.location.is_binary {
        return None;
    }
    let line_no = finding.location.line?;
    let spans = line_spans.get(&(finding.location.path.clone(), line_no))?;
    if spans.is_empty() {
        return None;
    }
    let bytes = Zeroizing::new(std::fs::read(&finding.location.path).ok()?);
    if bytes.contains(&0) {
        return None;
    }
    let text = std::str::from_utf8(&bytes).ok()?;
    let line = text
        .split('\n')
        .nth(line_no.checked_sub(1)? as usize)?
        .trim_end_matches('\r');
    let span_refs: Vec<(usize, usize, &str)> =
        spans.iter().map(|(s, e, r)| (*s, *e, r.as_str())).collect();
    let redacted = redact_line_with_markers(line, &span_refs)?;
    Some(sanitize_terminal(&redacted))
}

/// Replaces each byte range `start..end` in `line` with `[REDACTED:<rule_id>]`.
/// Returns `None` if any span is out of bounds or not on UTF-8 char boundaries.
pub(crate) fn redact_line_with_markers(
    line: &str,
    spans: &[(usize, usize, &str)],
) -> Option<String> {
    let mut sorted = spans.to_vec();
    sorted.sort_by_key(|s| s.0);
    let mut out = String::with_capacity(line.len());
    let mut at = 0usize;
    for (start, end, rule_id) in sorted {
        line.get(start..end)?;
        if start < at {
            at = at.max(end);
            continue;
        }
        out.push_str(line.get(at..start)?);
        out.push_str(&format!("[REDACTED:{rule_id}]"));
        at = end;
    }
    out.push_str(line.get(at..)?);
    Some(out)
}

pub(crate) fn ignore_target_path(finding: &Finding) -> String {
    if let Some(ref container) = finding.location.container {
        return normalize_baseline_path(container);
    }
    let raw = finding.location.path.to_string_lossy();
    if let Some((before, _)) = raw.split_once("!/") {
        return normalize_baseline_path(Path::new(before));
    }
    normalize_baseline_path(&finding.location.path)
}

pub(crate) fn format_path_ignore_toml(target_path: &str, rule_id: &str) -> String {
    let escaped_path = globset::escape(target_path);
    let toml_path = toml::Value::String(escaped_path).to_string();
    let toml_rule = toml::Value::String(rule_id.to_string()).to_string();
    format!(
        "[[scan.path_ignores]]\npaths = [{toml_path}]\nrules = [{toml_rule}]\nreason = \"triaged\"\n"
    )
}

pub(crate) fn append_path_ignore(
    config_path: &Path,
    target_path: &str,
    rule_id: &str,
) -> Result<(), String> {
    match std::fs::symlink_metadata(config_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "'{}' is a symlink; refusing to overwrite",
                    config_path.display()
                ));
            }
            if meta.is_dir() {
                return Err(format!(
                    "'{}' is a directory; refusing to write",
                    config_path.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("cannot inspect '{}': {e}", config_path.display())),
    }

    let existing = match std::fs::read_to_string(config_path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("cannot read '{}': {e}", config_path.display())),
    };

    let block = format_path_ignore_toml(target_path, rule_id);
    let mut updated = existing;
    if !updated.is_empty() {
        if !updated.ends_with('\n') {
            updated.push('\n');
        }
        updated.push('\n');
    }
    updated.push_str(&block);

    let cfg = VeripiiConfig::from_toml_str(&updated)
        .map_err(|e| format!("generated invalid config TOML: {e}"))?;
    crate::commands::validate_rules(&cfg)?;

    fs_atomic::write_bytes(config_path, updated.as_bytes(), OverwritePolicy::Force)
        .map_err(|e| e.to_string())
}

pub(crate) fn inline_allow_comment(path: &Path, rule_id: &str) -> Option<String> {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();

    if file_name == "makefile" {
        return Some(format!("# veripii:allow {rule_id}"));
    }

    match ext.as_str() {
        "py" | "sh" | "bash" | "zsh" | "fish" | "rb" | "yml" | "yaml" | "toml" | "env" | "pl"
        | "pm" | "r" | "tf" | "tfvars" | "hcl" | "mk" | "ps1" | "psm1" => {
            Some(format!("# veripii:allow {rule_id}"))
        }
        "html" | "htm" | "xml" | "svg" | "md" | "markdown" | "xhtml" => {
            Some(format!("<!-- veripii:allow {rule_id} -->"))
        }
        "sql" | "lua" | "hs" | "elm" | "ada" => Some(format!("-- veripii:allow {rule_id}")),
        "css" | "scss" | "less" => Some(format!("/* veripii:allow {rule_id} */")),
        "rs" | "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "mts" | "cts" | "go" | "java"
        | "kt" | "kts" | "scala" | "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" | "cs"
        | "swift" | "php" | "dart" | "groovy" | "gradle" | "jsonc" | "json5" | "proto" | "zig"
        | "v" | "sol" => Some(format!("// veripii:allow {rule_id}")),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InlineAllowOutcome {
    Inserted,
    AlreadyPresent,
    NonText,
}

pub(crate) fn insert_inline_allow_in_text(
    text: &str,
    line_no: u32,
    path: &Path,
    rule_id: &str,
) -> Result<(String, InlineAllowOutcome), String> {
    let target_idx = (line_no as usize)
        .checked_sub(1)
        .ok_or_else(|| "invalid line number 0".to_string())?;
    let mut out = String::with_capacity(text.len() + 32);
    let mut found = false;
    let mut outcome = InlineAllowOutcome::Inserted;
    let comment = inline_allow_comment(path, rule_id).ok_or_else(|| {
        format!(
            "file type '{}' does not support inline comments",
            path.display()
        )
    })?;

    for (idx, chunk) in text.split_inclusive('\n').enumerate() {
        if idx == target_idx {
            found = true;
            let (body, ending) = if let Some(stripped) = chunk.strip_suffix("\r\n") {
                (stripped, "\r\n")
            } else if let Some(stripped) = chunk.strip_suffix('\n') {
                (stripped, "\n")
            } else {
                (chunk, "")
            };
            if veripii_core::pipeline::line_allows_rule(body, rule_id) {
                outcome = InlineAllowOutcome::AlreadyPresent;
                out.push_str(chunk);
            } else {
                out.push_str(body);
                if !body.is_empty() && !body.ends_with([' ', '\t']) {
                    out.push(' ');
                }
                out.push_str(&comment);
                out.push_str(ending);
            }
        } else {
            out.push_str(chunk);
        }
    }

    if !found {
        return Err(format!(
            "line {line_no} out of range for '{}'",
            path.display()
        ));
    }

    Ok((out, outcome))
}

fn insert_inline_allow(
    path: &Path,
    line_no: u32,
    rule_id: &str,
) -> Result<InlineAllowOutcome, String> {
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
    let perms = meta.permissions();

    let raw = Zeroizing::new(
        std::fs::read(path).map_err(|e| format!("cannot read '{}': {e}", path.display()))?,
    );
    if raw.contains(&0) {
        return Ok(InlineAllowOutcome::NonText);
    }
    let Ok(text) = std::str::from_utf8(&raw) else {
        return Ok(InlineAllowOutcome::NonText);
    };

    let (updated, outcome) = insert_inline_allow_in_text(text, line_no, path, rule_id)?;
    let updated = Zeroizing::new(updated);
    if outcome == InlineAllowOutcome::Inserted {
        fs_atomic::write_bytes(path, updated.as_bytes(), OverwritePolicy::Force)
            .map_err(|e| e.to_string())?;
        std::fs::set_permissions(path, perms)
            .map_err(|e| format!("cannot restore permissions on '{}': {e}", path.display()))?;
    }
    Ok(outcome)
}

pub(crate) fn redact_file_in_place(scanner: &Scanner, path: &Path) -> Result<bool, String> {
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
    let perms = meta.permissions();

    let raw = Zeroizing::new(
        std::fs::read(path).map_err(|e| format!("cannot read '{}': {e}", path.display()))?,
    );
    if raw.contains(&0) {
        return Ok(false);
    }
    let Ok(text) = std::str::from_utf8(&raw) else {
        return Ok(false);
    };

    let scan = scanner.scan(text.as_bytes(), path)?;
    if !scan.skipped.is_empty() {
        return Ok(false);
    }
    let result = redact::redact_with_options(scanner, text, path, &scan, &RedactOptions::default());
    let out = Zeroizing::new(result.text);
    fs_atomic::write_bytes(path, out.as_bytes(), OverwritePolicy::Force)
        .map_err(|e| e.to_string())?;
    std::fs::set_permissions(path, perms)
        .map_err(|e| format!("cannot restore permissions on '{}': {e}", path.display()))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comment_syntax_whitelist_and_unsupported_formats() {
        assert_eq!(
            inline_allow_comment(Path::new("app.py"), "contact.email").as_deref(),
            Some("# veripii:allow contact.email")
        );
        assert_eq!(
            inline_allow_comment(Path::new("Makefile"), "contact.email").as_deref(),
            Some("# veripii:allow contact.email")
        );
        assert_eq!(
            inline_allow_comment(Path::new("index.html"), "contact.email").as_deref(),
            Some("<!-- veripii:allow contact.email -->")
        );
        assert_eq!(
            inline_allow_comment(Path::new("query.sql"), "contact.email").as_deref(),
            Some("-- veripii:allow contact.email")
        );
        assert_eq!(
            inline_allow_comment(Path::new("style.css"), "contact.email").as_deref(),
            Some("/* veripii:allow contact.email */")
        );
        assert_eq!(
            inline_allow_comment(Path::new("main.rs"), "contact.email").as_deref(),
            Some("// veripii:allow contact.email")
        );

        assert_eq!(
            inline_allow_comment(Path::new("data.json"), "contact.email"),
            None
        );
        assert_eq!(
            inline_allow_comment(Path::new("events.jsonl"), "contact.email"),
            None
        );
        assert_eq!(
            inline_allow_comment(Path::new("users.csv"), "contact.email"),
            None
        );
        assert_eq!(
            inline_allow_comment(Path::new("Dockerfile"), "contact.email"),
            None
        );
        assert_eq!(
            inline_allow_comment(Path::new("prod.dockerfile"), "contact.email"),
            None
        );
        assert_eq!(
            inline_allow_comment(Path::new("notes.txt"), "contact.email"),
            None
        );
        assert_eq!(
            inline_allow_comment(Path::new("README"), "contact.email"),
            None
        );
        for unsupported in ["app.properties", "config.ini", "settings.cfg", "app.conf"] {
            assert_eq!(
                inline_allow_comment(Path::new(unsupported), "contact.email"),
                None,
                "{unsupported} must not support inline comments"
            );
        }
    }

    #[test]
    fn insert_inline_allow_handles_multiple_rules_and_prefix_collision() {
        let line = "let a = \"x\"; // veripii:allow corp.id_card\n";
        let (updated, outcome) =
            insert_inline_allow_in_text(line, 1, Path::new("app.rs"), "corp.id").unwrap();
        assert_eq!(outcome, InlineAllowOutcome::Inserted);
        assert_eq!(
            updated,
            "let a = \"x\"; // veripii:allow corp.id_card // veripii:allow corp.id\n"
        );
        assert!(veripii_core::pipeline::line_allows_rule(
            &updated, "corp.id"
        ));
        assert!(veripii_core::pipeline::line_allows_rule(
            &updated,
            "corp.id_card"
        ));
    }

    #[test]
    fn insert_inline_allow_preserves_crlf_and_avoids_duplication() {
        let crlf = "let a = 1;\r\nlet email = \"a@b.com\";\r\nlet b = 2;\r\n";
        let (updated, outcome) =
            insert_inline_allow_in_text(crlf, 2, Path::new("app.rs"), "contact.email").unwrap();
        assert_eq!(outcome, InlineAllowOutcome::Inserted);
        assert_eq!(
            updated,
            "let a = 1;\r\nlet email = \"a@b.com\"; // veripii:allow contact.email\r\nlet b = 2;\r\n"
        );

        let (again, outcome2) =
            insert_inline_allow_in_text(&updated, 2, Path::new("app.rs"), "contact.email").unwrap();
        assert_eq!(outcome2, InlineAllowOutcome::AlreadyPresent);
        assert_eq!(again, updated);
    }

    #[test]
    fn insert_inline_allow_preserves_lf_without_trailing_newline() {
        let lf = "email=a@b.com";
        let (updated, outcome) =
            insert_inline_allow_in_text(lf, 1, Path::new("app.env"), "contact.email").unwrap();
        assert_eq!(outcome, InlineAllowOutcome::Inserted);
        assert_eq!(updated, "email=a@b.com # veripii:allow contact.email");
    }

    #[test]
    fn toml_path_ignore_escaping_produces_valid_config() {
        let tricky_path = "dir with \"quotes\"\\and\\slashes/[id].txt";
        let block = format_path_ignore_toml(tricky_path, "contact.email");
        let cfg = VeripiiConfig::from_toml_str(&block).expect("must parse as valid VeripiiConfig");
        assert_eq!(cfg.scan.path_ignores.len(), 1);
        assert_eq!(
            cfg.scan.path_ignores[0].paths,
            vec![globset::escape(tricky_path)]
        );
        assert_eq!(cfg.scan.path_ignores[0].rules, vec!["contact.email"]);
    }

    #[test]
    fn zero_leak_context_and_terminal_sanitization() {
        let raw_line = "user=alice@example.com\x1b[31m card=abcdefghijklmnop";
        let redacted = redact_line_with_markers(
            raw_line,
            &[(5, 22, "contact.email"), (33, 49, "pci.pan.visa")],
        )
        .unwrap();
        let sanitized = sanitize_terminal(&redacted);
        assert!(!sanitized.contains("alice@example.com"));
        assert!(!sanitized.contains("abcdefghijklmnop"));
        assert!(!sanitized.contains('\x1b'));
        assert_eq!(
            sanitized,
            "user=[REDACTED:contact.email]?[31m card=[REDACTED:pci.pan.visa]"
        );
    }
}
