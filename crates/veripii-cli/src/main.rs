#![forbid(unsafe_code)]

mod agent_hook;
mod audit;
mod baseline_key;
mod cli;
mod clip;
mod codex_cursor_hook;
mod commands;
mod doctor;
mod fs_atomic;
mod git_blame;
mod global_config;
mod interactive;
mod mcp;
mod mcp_install;
mod push_hook;
mod redact;
mod redact_image;
mod reports;
mod scanner;
mod source;
mod triage;
mod watch;

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};

use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use veripii_ai::{
    EmbeddedDecisionVerifier, GuardConfig, GuardedVerifier, append_model_payload,
    verify_file_sha256,
};
use veripii_core::{
    CategoryRegistry, Finding, GitDiffMode, NameEmailLineMode, NoopVerifier, PathIgnoreRule,
    ReportError, Reporter, ReporterOptions, ReporterRegistry, ScanConfig, ScanEngine, ScanSummary,
    SourceOptions, SourceRegistry, Verdict, Verifier,
};
use veripii_reporters::{
    ColorChoice, DefaultReporterRegistry, MultiReporter, create_progress_sink, should_use_color,
};
use veripii_rules::config::VeripiiConfig;
use veripii_sources::{
    DefaultSourceRegistry, GitHistorySource, GitPushSource, ImageSource, PushRemote, PushUpdate,
    parse_pre_push, parse_pre_receive,
};

use cli::*;
use commands::*;
use push_hook::*;
use reports::*;
use source::*;

fn main() -> ExitCode {
    // The same binary reads PDF files in a child process (see `veripii-sources`).
    #[cfg(feature = "pdf")]
    {
        if std::env::args_os().nth(1).as_deref()
            == Some(std::ffi::OsStr::new(veripii_sources::PDF_WORKER_ARG))
        {
            std::panic::set_hook(Box::new(|_| {}));
            return ExitCode::from(veripii_sources::run_pdf_worker() as u8);
        }
    }

    std::panic::set_hook(Box::new(|info| {
        let loc = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_else(|| "unknown".to_string());
        eprintln!("veripii internal error at {loc} (details redacted for zero-leak safety)");
    }));

    let cli = Cli::parse();
    global_config::configure(cli.global.no_global_config, &cli.command);
    if let Some(msg) = baseline_flag_conflict(&cli.global) {
        eprintln!("error: {msg}");
        return ExitCode::from(2);
    }
    if matches!(cli.command, Some(Commands::Triage { .. })) && cli.global.write_baseline.is_some() {
        eprintln!(
            "error: --write-baseline cannot be used with 'triage'; use --baseline-out instead"
        );
        return ExitCode::from(2);
    }
    let is_agent_hook = matches!(cli.command, Some(Commands::Hook { action: None, .. }));
    if is_agent_hook {
        veripii_sources::set_ocr_timeout(agent_hook::HOOK_OCR_TIMEOUT);
        veripii_sources::set_ocr_total_budget(agent_hook::HOOK_OCR_TIMEOUT);
        veripii_sources::set_ocr_max_pdf_pages(agent_hook::HOOK_OCR_MAX_PDF_PAGES);
        veripii_sources::set_ocr_allow_jit_compile(false);
    }
    #[cfg(feature = "pdf")]
    if let Some(mut worker) = veripii_sources::PdfWorker::current_exe() {
        // An agent hook must answer before its own timeout.
        if is_agent_hook {
            worker.timeout = agent_hook::HOOK_PDF_TIMEOUT;
        }
        veripii_sources::set_pdf_worker(worker);
    }
    let code = run(cli);
    ExitCode::from(code as u8)
}

/// clap checks `conflicts_with` only among global flags given on the same side
/// of the subcommand, so these are checked again after parsing.
fn baseline_flag_conflict(global: &cli::GlobalOpts) -> Option<&'static str> {
    if global.write_baseline.is_some() {
        if global.unsafe_unredacted {
            return Some("--write-baseline cannot be used with --unsafe-unredacted");
        }
        if global.baseline.is_some() {
            return Some("--write-baseline cannot be used with --baseline");
        }
    }
    (global.baseline.is_some() && global.no_baseline)
        .then_some("--baseline cannot be used with --no-baseline")
        .or_else(|| {
            (global.preset.is_some() && !global.only.is_empty()).then_some(
                "--preset cannot be combined with --only; use --exclude to refine a preset",
            )
        })
        .or_else(|| {
            (global.interactive && global.no_interactive)
                .then_some("--interactive cannot be used with --no-interactive")
        })
}

fn run(cli: Cli) -> i32 {
    if let Some(Commands::Rules { action }) = &cli.command {
        let code = match action {
            RulesAction::Check => run_config_check(cli.global.config.as_deref()),
            RulesAction::List => run_rules_list(cli.global.config.as_deref()),
        };
        if code == 2 {
            cleanup_reports_on_early_exit2(&cli.global.reports);
        }
        return code;
    }
    if let Some(Commands::Config { action }) = &cli.command {
        let code = match action {
            ConfigAction::Init {
                output,
                force,
                stdout,
                preset,
            } => match (*preset, cli.global.preset) {
                (Some(a), Some(b)) if a != b => {
                    eprintln!(
                        "error: conflicting --preset values '{}' and '{}'",
                        veripii_rules::ScanPreset::from(b),
                        veripii_rules::ScanPreset::from(a)
                    );
                    2
                }
                (a, b) => {
                    run_config_init(output.as_deref(), *force, *stdout, a.or(b).map(Into::into))
                }
            },
            ConfigAction::Check => run_config_check(cli.global.config.as_deref()),
        };
        if code == 2 {
            cleanup_reports_on_early_exit2(&cli.global.reports);
        }
        return code;
    }
    if let Some(Commands::Models { action }) = cli.command {
        let code = run_models_cmd(
            action,
            cli.global.ai_model.as_deref(),
            cli.global.config.as_deref(),
        );
        if code == 2 {
            cleanup_reports_on_early_exit2(&cli.global.reports);
        }
        return code;
    }
    if let Some(Commands::Completions { shell }) = cli.command {
        let mut cmd = Cli::command();
        clap_complete::generate(shell, &mut cmd, "veripii", &mut std::io::stdout());
        return 0;
    }
    if let Some(Commands::Doctor { json }) = cli.command {
        let code = doctor::run(cli.global.config.as_deref(), json);
        if code == 2 {
            cleanup_reports_on_early_exit2(&cli.global.reports);
        }
        return code;
    }
    if let Some(Commands::Audit {
        path,
        attest,
        preset,
        git_history,
        out_json,
        out_md,
        out_dir,
        timestamp,
    }) = cli.command
    {
        let code = audit::run(
            audit::AuditArgs {
                path,
                attest,
                preset,
                git_history,
                out_json,
                out_md,
                out_dir,
                timestamp,
            },
            &cli.global,
        );
        if code == 2 {
            cleanup_reports_on_early_exit2(&cli.global.reports);
        }
        return code;
    }

    let mut overrides = scanner::ScannerOverrides {
        no_ocr: cli.global.no_ocr,
        no_scan_filenames: cli.global.no_scan_filenames,
        no_extract_containers: false,
        decode_base64: cli.global.decode_base64,
        preset: cli.global.preset.map(Into::into),
        only: cli.global.only.clone(),
        exclude: cli.global.exclude.clone(),
        no_path_ignores: cli.global.no_path_ignores,
        name_email_line: cli.global.name_email_line.map(Into::into),
    };

    if let Some(Commands::Redact {
        path,
        output,
        in_place,
        placeholder,
        mode,
        block_only,
    }) = &cli.command
    {
        overrides.no_extract_containers = true;
        overrides.no_scan_filenames = true;
        return redact::run(
            path.as_deref(),
            output.as_deref(),
            *in_place,
            placeholder.as_deref(),
            (*mode).into(),
            *block_only,
            cli.global.quiet,
            cli.global.config.as_deref(),
            overrides,
        );
    }

    if let Some(Commands::RedactImage {
        file,
        out,
        in_place,
        label,
        fill,
        block_only,
    }) = &cli.command
    {
        let fill_rgba = match redact_image::parse_hex_color(fill) {
            Ok(c) => c,
            Err(msg) => {
                eprintln!("error: {msg}");
                return 2;
            }
        };
        let cwd = match std::env::current_dir() {
            Ok(dir) => dir,
            Err(e) => {
                eprintln!("error: cannot determine current directory: {e}");
                return 2;
            }
        };
        overrides.no_extract_containers = false;
        overrides.no_scan_filenames = true;
        let scanner = match scanner::Scanner::new_with_overrides(
            &cwd,
            cli.global.config.as_deref(),
            overrides,
        ) {
            Ok(s) => s,
            Err(msg) => {
                eprintln!("error: {msg}");
                return 2;
            }
        };
        if scanner.is_excluded(file) {
            eprintln!(
                "error: '{}' is excluded by exclude_paths and cannot be redacted safely",
                file.display()
            );
            return 2;
        }
        let opts = redact_image::ImageRedactOptions {
            label: label.clone(),
            fill: fill_rgba,
            block_only: *block_only,
        };
        return match redact_image::redact_image_file(
            &scanner,
            file,
            out.as_deref(),
            *in_place,
            &opts,
        ) {
            Ok((report, dest)) => {
                if !cli.global.quiet {
                    let meta_msg = if report.metadata_stripped {
                        ", stripped metadata"
                    } else {
                        ""
                    };
                    eprintln!(
                        "Redacted {} region(s){meta_msg} -> {}",
                        report.redacted_regions,
                        dest.display()
                    );
                    if report.inline_allowed_count > 0 {
                        eprintln!(
                            "warning: {} finding(s) were suppressed by inline veripii:allow and not redacted",
                            report.inline_allowed_count
                        );
                    }
                    if report.redacted_regions == 0 {
                        eprintln!(
                            "warning: OCR found no PII/PCI regions to redact; visually inspect '{}' to confirm nothing sensitive remains",
                            dest.display()
                        );
                    }
                }
                0
            }
            Err(msg) => {
                eprintln!("error: {msg}");
                2
            }
        };
    }

    if let Some(Commands::Clip {
        redact,
        pseudonymize,
        clear,
        dry_run,
        block_only,
        name,
        json,
    }) = &cli.command
    {
        let action = if *redact {
            clip::ClipAction::Redact
        } else if *pseudonymize {
            clip::ClipAction::Pseudonymize
        } else if *clear {
            clip::ClipAction::Clear
        } else if *dry_run {
            clip::ClipAction::DryRun
        } else {
            clip::ClipAction::Prompt
        };
        let opts = clip::ClipOptions {
            action,
            block_only: *block_only,
            name: name.clone(),
            json: *json,
            quiet: cli.global.quiet,
        };
        return clip::run(opts, cli.global.config.as_deref(), overrides);
    }

    if let Some(Commands::Watch {
        paths,
        interval,
        scan_existing,
        no_recursive,
        max_depth,
        notify,
        jsonl,
        max_events,
        duration,
    }) = &cli.command
    {
        let opts = watch::WatchOptions {
            paths: paths.clone(),
            interval_secs: *interval,
            scan_existing: *scan_existing,
            no_recursive: *no_recursive,
            max_depth: *max_depth,
            notify: *notify,
            jsonl: *jsonl,
            max_events: *max_events,
            duration_secs: *duration,
        };
        return watch::run(opts, cli.global.config.as_deref(), overrides);
    }

    if let Some(Commands::Triage {
        path,
        baseline_out,
        config_out,
    }) = &cli.command
    {
        return triage::run(
            path,
            baseline_out.as_deref(),
            config_out.as_deref(),
            &cli.global,
            overrides,
        );
    }

    if let Some(Commands::Mcp { action, root }) = &cli.command {
        return match action {
            None => mcp::run(root, cli.global.config.as_deref(), overrides),
            Some(McpAction::Install {
                client,
                scope,
                root,
                yes,
            }) => mcp_install::install(
                (*client).into(),
                scope.map(|s| s == CliHookScope::User),
                root,
                *yes,
            ),
        };
    }

    if let Some(Commands::Hook { action, agent }) = &cli.command {
        return match action {
            None => match agent {
                Some(agent) => {
                    agent_hook::run((*agent).into(), cli.global.config.as_deref(), overrides)
                }
                None => 2,
            },
            Some(HookAction::Install {
                agent,
                scope,
                absolute_path,
                yes,
            }) => agent_hook::install(
                (*agent).into(),
                *scope == CliHookScope::User,
                *absolute_path,
                *yes,
            ),
        };
    }

    let reporter_registry = DefaultReporterRegistry::default();
    let mut staged_reports = match prepare_staged_reports(&cli.global.reports, &reporter_registry) {
        Ok(reports) => reports,
        Err(msg) => {
            eprintln!("report error: {msg}");
            return 2;
        }
    };

    let code = match hook_args(&cli.command) {
        Some(hook) => run_hook(cli, hook, &reporter_registry, &mut staged_reports),
        None => run_scan_with_reports(cli, &reporter_registry, &mut staged_reports, None),
    };
    if code == 2 {
        cleanup_failed_reports(&mut staged_reports);
    }
    code
}

fn run_scan_with_reports(
    cli: Cli,
    reporter_registry: &DefaultReporterRegistry,
    staged_reports: &mut Vec<StagedReport>,
    hook_state: Option<&Arc<HookState>>,
) -> i32 {
    // `--blame` does not trust configs of the scanned repository.
    let blame_configs = match git_blame_target(&cli.command)
        .map(|(repo, ..)| git_blame::RunConfigs::find(repo, cli.global.config.as_deref()))
        .transpose()
    {
        Ok(configs) => configs,
        Err(msg) => {
            eprintln!("config error: {msg}");
            return 2;
        }
    };
    let resolved_cfg_path = match &blame_configs {
        Some(configs) => configs.effective_path().map(Path::to_path_buf),
        None => resolve_effective_config_path(cli.global.config.as_deref()),
    };
    let loaded_config = match &blame_configs {
        Some(configs) => configs.load_effective(),
        None => load_effective_rules_exact(resolved_cfg_path.as_deref()),
    };
    let (file_cfg, cats, all_rules) = match loaded_config {
        Ok(res) => res,
        Err(msg) => {
            eprintln!("config error: {msg}");
            return 2;
        }
    };
    let effective_interactive = file_cfg.scan.interactive.unwrap_or(true);
    let effective_theme = file_cfg.scan.theme.clone();

    let parsed_cfg_preset = file_cfg
        .scan
        .preset
        .as_deref()
        .and_then(veripii_rules::ScanPreset::parse);
    let effective_preset = cli.global.preset.map(Into::into).or(parsed_cfg_preset);
    let preset_defaults = effective_preset
        .map(veripii_rules::ScanPreset::scan_defaults)
        .unwrap_or_default();
    let custom_rule_ids: Vec<String> = file_cfg.rules.iter().map(|r| r.id.clone()).collect();

    let analyzers = match veripii_rules::filter_analyzers_with_preset(
        all_rules.clone(),
        &cats,
        &cli.global.only,
        effective_preset,
        &custom_rule_ids,
        &cli.global.exclude,
    ) {
        Ok(res) => res,
        Err(msg) => {
            eprintln!("error: {msg}");
            return 2;
        }
    };
    let rules = analyzers.rules;
    let scan_binaries = !analyzers.enabled_binary_rules.is_empty();

    let registry = DefaultSourceRegistry::default();
    let extract_containers = file_cfg.scan.extract_containers.unwrap_or(true);
    let ocr_enabled = !cli.global.no_ocr && file_cfg.scan.ocr.unwrap_or(true);
    veripii_sources::set_ocr_enabled(ocr_enabled);
    let source = match resolve_source(&registry, &cli.command, extract_containers) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };
    // `--blame` needs the real path of every finding, which the engine masks.
    let blame_paths = blame_configs
        .as_ref()
        .map(|_| git_blame::SharedUnitPaths::default());
    let blame_masker = match blame_configs.map(|c| c.build_masker()).transpose() {
        Ok(masker) => masker.map(Arc::new),
        Err(msg) => {
            eprintln!("blame error: {msg}");
            return 2;
        }
    };
    let source: Box<dyn veripii_core::Source> = match &blame_paths {
        Some(paths) => Box::new(git_blame::PathTaggingSource::new(source, paths)),
        None => source,
    };

    let validators = veripii_validators::default_validators();
    let engine = ScanEngine::new(rules, validators).with_all_rules_context(&all_rules);

    let ai_enabled = if cli.global.no_ai {
        false
    } else {
        cli.global.ai || cli.global.ai_model.is_some() || file_cfg.scan.ai_enabled.unwrap_or(false)
    };
    let explicit_ai_model = if ai_enabled {
        match resolve_explicit_ai_model(
            cli.global.ai_model.as_deref(),
            file_cfg.scan.ai_model.as_deref(),
            resolved_cfg_path.as_deref(),
        ) {
            Ok(path) => path,
            Err(msg) => {
                eprintln!("config error: {msg}");
                return 2;
            }
        }
    } else {
        None
    };
    let (verifier, ai_model_label) = match build_verifier(
        ai_enabled,
        explicit_ai_model.as_deref(),
        cli.global.max_ai_calls,
    ) {
        Ok(res) => res,
        Err(msg) => {
            eprintln!("ai model error: {msg}");
            return 2;
        }
    };
    let decode_base64 = cli.global.decode_base64
        || file_cfg
            .scan
            .decode_base64
            .unwrap_or(preset_defaults.decode_base64);
    let warn_exit_code = cli.global.warn_exit_code
        || file_cfg
            .scan
            .warn_exit_code
            .unwrap_or(preset_defaults.warn_exit_code);
    let fail_on_inline_allow = cli.global.fail_on_inline_allow
        || file_cfg
            .scan
            .fail_on_inline_allow
            .unwrap_or(preset_defaults.fail_on_inline_allow);
    let fail_on_skipped = cli.global.fail_on_skipped
        || file_cfg
            .scan
            .fail_on_skipped
            .unwrap_or(preset_defaults.fail_on_skipped);

    let config_label = if let Some(ref p) = cli.global.config {
        p.display().to_string()
    } else if std::path::Path::new("veripii.toml").exists() {
        "veripii.toml".to_string()
    } else {
        "none".to_string()
    };
    let ai_threshold = cli
        .global
        .ai_threshold
        .or(file_cfg.scan.ai_threshold)
        .unwrap_or(ScanConfig::default().block_threshold);
    if !ai_threshold.is_finite() || !(0.0..=1.0).contains(&ai_threshold) {
        eprintln!("config error: --ai-threshold must be between 0.0 and 1.0 (got {ai_threshold})");
        return 2;
    }

    let format_label = match cli.global.format {
        OutputFormat::Human => "human",
        OutputFormat::Jsonl => "jsonl",
        OutputFormat::Json => "json",
        OutputFormat::Sarif => "sarif",
        OutputFormat::Markdown => "markdown",
        OutputFormat::Html => "html",
        OutputFormat::Github => "github",
        OutputFormat::GitlabCodequality => "gitlab-codequality",
    };
    let ai_budget_label = if ai_enabled {
        let budget = if cli.global.max_ai_calls == 0 {
            "unlimited".to_string()
        } else {
            cli.global.max_ai_calls.to_string()
        };
        let unconf = if cli.global.show_ai_unconfirmed {
            "on"
        } else {
            "off"
        };
        format!(
            " ai_model={ai_model_label} max_ai_calls={budget} ai_threshold={ai_threshold:.2} show_ai_unconfirmed={unconf}"
        )
    } else {
        String::new()
    };
    let effective_baseline_path: Option<PathBuf> =
        if cli.global.write_baseline.is_some() || cli.global.no_baseline {
            None
        } else if let Some(ref p) = cli.global.baseline {
            Some(p.clone())
        } else {
            file_cfg
                .scan
                .baseline
                .as_deref()
                .map(|raw| resolve_config_relative_path(resolved_cfg_path.as_deref(), raw))
        };
    let write_key = match cli.global.write_baseline.as_deref() {
        Some(path) => match baseline_key::key_for_writing(path) {
            Ok(key) => Some(key),
            Err(msg) => {
                eprintln!("baseline error ({}): {msg}", path.display());
                return 2;
            }
        },
        None => None,
    };
    let loaded_baseline: Option<Arc<veripii_core::Baseline>> = match effective_baseline_path {
        Some(ref path) => match load_baseline(path) {
            Ok(b) => Some(Arc::new(b)),
            Err(msg) => {
                eprintln!(
                    "baseline error ({}): {msg} (--no-baseline scans without one)",
                    path.display()
                );
                return 2;
            }
        },
        None => None,
    };

    let only_label = if !cli.global.only.is_empty() {
        cli.global.only.join(",")
    } else if let Some(preset) = effective_preset {
        format!("preset:{}", preset.as_str())
    } else {
        "all".to_string()
    };
    let preset_label = effective_preset
        .map(|p| format!(" preset={}", p.as_str()))
        .unwrap_or_default();
    let baseline_label = if let Some(ref p) = cli.global.write_baseline {
        format!(" baseline=write:{}", p.display())
    } else if let Some(ref p) = effective_baseline_path {
        format!(" baseline={}", p.display())
    } else {
        String::new()
    };
    let global_label = global_config::applied_path()
        .map(|p| {
            format!(
                " global_config={}",
                triage::sanitize_terminal(&p.display().to_string())
            )
        })
        .unwrap_or_default();
    let effective_flags_summary = format!(
        "format={format_label}{preset_label} only={only_label} ai={}{} base64={} warn_exit_code={} fail_on_inline_allow={} redacted={} config={config_label}{global_label}{baseline_label}",
        if ai_enabled { "on" } else { "off" },
        ai_budget_label,
        if decode_base64 { "on" } else { "off" },
        if warn_exit_code { "on" } else { "off" },
        if fail_on_inline_allow { "on" } else { "off" },
        if cli.global.unsafe_unredacted {
            "off(UNSAFE)"
        } else {
            "on"
        },
    );

    let scan_commit_trailers = cli.global.scan_commit_trailers
        || file_cfg
            .scan
            .scan_commit_trailers
            .unwrap_or(preset_defaults.scan_commit_trailers);
    let scan_filenames =
        !cli.global.no_scan_filenames && file_cfg.scan.scan_filenames.unwrap_or(true);
    let builtin_path_ignores = file_cfg.scan.builtin_path_ignores.unwrap_or(true);
    let no_path_ignores = cli.global.no_path_ignores;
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
    let name_email_line = match cli.global.name_email_line {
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

    let allowlist_key = match global_config::load_allowlist_key(&file_cfg.allowlist) {
        Ok(key) => key,
        Err(msg) => {
            eprintln!("config error: {msg}");
            cleanup_reports_on_early_exit2(&cli.global.reports);
            return 2;
        }
    };

    let scan_cfg = ScanConfig {
        ai_enabled,
        block_threshold: ai_threshold,
        unsafe_unredacted: cli.global.unsafe_unredacted,
        decode_base64,
        exclude_paths: file_cfg.scan.exclude_paths,
        custom_synthetic_values: file_cfg.allowlist.synthetic_values,
        custom_synthetic_hashes: file_cfg.allowlist.value_hashes.into_iter().collect(),
        allowlist_key,
        max_ai_calls: cli.global.max_ai_calls,
        scan_binaries,
        enabled_binary_rules: Some(analyzers.enabled_binary_rules),
        enabled_composite_rules: Some(analyzers.enabled_composite_rules),
        scan_commit_trailers,
        builtin_path_ignores,
        no_path_ignores,
        path_ignores,
        name_email_line,
        effective_flags_summary: Some(effective_flags_summary),
        // A baseline records every finding, whatever the listing limit.
        max_findings_per_file: if cli.global.write_baseline.is_some() {
            0
        } else {
            cli.global
                .max_findings_per_file
                .or(file_cfg.scan.max_findings_per_file)
                .unwrap_or(veripii_core::DEFAULT_MAX_FINDINGS_PER_FILE)
        },
        scan_filenames,
        baseline: loaded_baseline,
        ..ScanConfig::default()
    };

    if cli.global.unsafe_unredacted {
        eprintln!(
            "WARNING: --unsafe-unredacted is enabled; raw PII/PCI values will be printed (do NOT use in CI/CD logs)."
        );
    }

    let color_choice: ColorChoice = cli.global.color.into();
    let progress = create_progress_sink(cli.global.quiet, color_choice);

    let scan_root: Option<PathBuf> = match &cli.command {
        Some(Commands::Scan {
            target: Some(ScanTarget::Fs { path }),
            ..
        }) => path.is_dir().then(|| path.clone()),
        Some(Commands::Scan {
            target: None,
            raw_target,
        }) if source.name() == "fs" => {
            let raw = raw_target.as_deref().unwrap_or(".");
            let p = PathBuf::from(raw.strip_prefix("fs://").unwrap_or(raw));
            p.is_dir().then_some(p)
        }
        None if source.name() == "fs" => {
            let p = PathBuf::from(".");
            p.is_dir().then_some(p)
        }
        _ => None,
    };

    let stdout = std::io::stdout();
    let use_stdout_color = should_use_color(color_choice, stdout.is_terminal());
    let reporter_opts = ReporterOptions {
        use_color: use_stdout_color,
        warn_exit_code,
        fail_on_inline_allow,
        fail_on_skipped,
        ai_enabled,
        show_ai_unconfirmed: cli.global.show_ai_unconfirmed,
        chart: match cli.global.chart {
            CliChart::Always => true,
            CliChart::Never => false,
            CliChart::Auto => stdout.is_terminal(),
        },
        display_root: scan_root.clone(),
    };

    let collected_baseline_entries: Option<Arc<Mutex<Vec<veripii_core::BaselineEntry>>>> = cli
        .global
        .write_baseline
        .as_ref()
        .map(|_| Arc::new(Mutex::new(Vec::new())));

    let collect_for_interactive = hook_state.is_none()
        && interactive::might_run_interactive(&cli.global, &cli.command, effective_interactive);
    let collected_interactive_findings: Option<Arc<Mutex<Vec<Finding>>>> =
        collect_for_interactive.then(|| Arc::new(Mutex::new(Vec::new())));

    let finish_scan = |summary: &ScanSummary| {
        if let Some(ref findings_arc) = collected_interactive_findings {
            let findings = findings_arc
                .lock()
                .map(|mut g| std::mem::take(&mut *g))
                .unwrap_or_default();
            if interactive::should_run_interactive(
                &cli.global,
                &cli.command,
                effective_interactive,
                findings.len(),
            ) {
                let baseline_target = effective_baseline_path
                    .clone()
                    .unwrap_or_else(|| PathBuf::from(".veripii-baseline.json"));
                let scanner_overrides = scanner::ScannerOverrides {
                    no_ocr: cli.global.no_ocr,
                    no_scan_filenames: cli.global.no_scan_filenames,
                    no_extract_containers: false,
                    decode_base64: cli.global.decode_base64,
                    preset: cli.global.preset.map(Into::into),
                    only: cli.global.only.clone(),
                    exclude: cli.global.exclude.clone(),
                    no_path_ignores: cli.global.no_path_ignores,
                    name_email_line: cli.global.name_email_line.map(Into::into),
                };
                return interactive::run(interactive::InteractiveContext {
                    findings,
                    summary,
                    categories: &cats,
                    global_opts: &cli.global,
                    config_path: cli.global.config.as_deref(),
                    baseline_target,
                    baseline_configured: cli.global.baseline.is_some()
                        || (file_cfg.scan.baseline.is_some() && !cli.global.no_baseline),
                    filesystem_source: source.name() == "fs",
                    scan_root: scan_root.clone(),
                    scanner_overrides,
                    theme: effective_theme.as_deref(),
                    warn_exit_code,
                    fail_on_inline_allow,
                    fail_on_skipped,
                });
            }
        }
        summary.effective_exit_code(warn_exit_code, fail_on_inline_allow, fail_on_skipped)
    };

    if staged_reports.is_empty() {
        let reporter =
            match reporter_registry.create(format_label, Box::new(stdout.lock()), &reporter_opts) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("reporter error: {e}");
                    return 2;
                }
            };
        let reporter: Box<dyn Reporter + '_> = if let Some(ref entries) = collected_baseline_entries
        {
            match &write_key {
                Some(key) => Box::new(BaselineCollectorReporter::new(
                    reporter,
                    Arc::clone(entries),
                    key.key.clone(),
                )),
                None => reporter,
            }
        } else if let Some(ref findings_arc) = collected_interactive_findings {
            Box::new(interactive::InteractiveCollectorReporter::new(
                reporter,
                Arc::clone(findings_arc),
                ai_enabled,
                cli.global.show_ai_unconfirmed,
            ))
        } else {
            reporter
        };
        let reporter = track_hook(reporter, hook_state, &reporter_opts);
        let mut reporter: Box<dyn Reporter + '_> =
            if let (Some((repo, blame_mode, target_head)), Some(paths), Some(masker)) =
                (git_blame_target(&cli.command), &blame_paths, &blame_masker)
            {
                let resolver = git_blame::GitBlameResolver::new(
                    repo,
                    blame_mode,
                    target_head,
                    extract_containers,
                    &engine,
                    verifier.as_ref(),
                    &scan_cfg,
                    Arc::clone(masker),
                );
                Box::new(git_blame::BlameEnrichingReporter::new(
                    reporter,
                    resolver,
                    Arc::clone(paths),
                ))
            } else {
                reporter
            };
        return match engine.run(
            source.as_ref(),
            verifier.as_ref(),
            progress.as_ref(),
            reporter.as_mut(),
            &scan_cfg,
        ) {
            Ok(summary) => {
                if let Some(ref write_path) = cli.global.write_baseline {
                    if summary.scan_errors > 0 || (fail_on_skipped && summary.skipped > 0) {
                        return 2;
                    }
                    return finalize_write_baseline(
                        write_path,
                        collected_baseline_entries.as_ref(),
                        write_key.as_ref(),
                        cli.global.quiet,
                    );
                }
                finish_scan(&summary)
            }
            Err(e) => {
                eprintln!("scan error: {e}");
                2
            }
        };
    }

    let scan_result: Result<Result<_, _>, String> = (|| {
        let primary = reporter_registry
            .create(format_label, Box::new(stdout.lock()), &reporter_opts)
            .map_err(|e| format!("reporter error: {e}"))?;
        let mut sub_opts = reporter_opts.clone();
        sub_opts.use_color = false;
        sub_opts.chart = cli.global.chart == CliChart::Always;
        let mut reporters: Vec<Box<dyn Reporter + '_>> =
            Vec::with_capacity(1 + staged_reports.len());
        reporters.push(primary);
        for staged in staged_reports.iter() {
            let shared = staged
                .writer
                .as_ref()
                .ok_or_else(|| "report writer unexpectedly missing".to_string())?;
            let writer = Box::new(SharedReportWriter(Arc::clone(shared)));
            let r = reporter_registry
                .create(&staged.format, writer, &sub_opts)
                .map_err(|e| format!("reporter error: {e}"))?;
            reporters.push(r);
        }
        let multi: Box<dyn Reporter + '_> = Box::new(MultiReporter::new(reporters));
        let multi: Box<dyn Reporter + '_> = if let Some(ref entries) = collected_baseline_entries {
            match &write_key {
                Some(key) => Box::new(BaselineCollectorReporter::new(
                    multi,
                    Arc::clone(entries),
                    key.key.clone(),
                )),
                None => multi,
            }
        } else if let Some(ref findings_arc) = collected_interactive_findings {
            Box::new(interactive::InteractiveCollectorReporter::new(
                multi,
                Arc::clone(findings_arc),
                ai_enabled,
                cli.global.show_ai_unconfirmed,
            ))
        } else {
            multi
        };
        let multi = track_hook(multi, hook_state, &reporter_opts);
        let mut multi: Box<dyn Reporter + '_> =
            if let (Some((repo, blame_mode, target_head)), Some(paths), Some(masker)) =
                (git_blame_target(&cli.command), &blame_paths, &blame_masker)
            {
                let resolver = git_blame::GitBlameResolver::new(
                    repo,
                    blame_mode,
                    target_head,
                    extract_containers,
                    &engine,
                    verifier.as_ref(),
                    &scan_cfg,
                    Arc::clone(masker),
                );
                Box::new(git_blame::BlameEnrichingReporter::new(
                    multi,
                    resolver,
                    Arc::clone(paths),
                ))
            } else {
                multi
            };
        Ok(engine.run(
            source.as_ref(),
            verifier.as_ref(),
            progress.as_ref(),
            multi.as_mut(),
            &scan_cfg,
        ))
    })();

    match scan_result {
        Ok(Ok(summary)) => {
            if let Some(ref write_path) = cli.global.write_baseline {
                if summary.scan_errors > 0 || (fail_on_skipped && summary.skipped > 0) {
                    return 2;
                }
                if let Err(msg) = commit_staged_reports(staged_reports) {
                    eprintln!("report error: {msg}");
                    return 2;
                }
                return finalize_write_baseline(
                    write_path,
                    collected_baseline_entries.as_ref(),
                    write_key.as_ref(),
                    cli.global.quiet,
                );
            }
            if let Err(msg) = commit_staged_reports(staged_reports) {
                eprintln!("report error: {msg}");
                return 2;
            }
            // A skipped-file policy failure also returns 2. Keep the completed
            // reports out of the caller's error cleanup in that case.
            if fail_on_skipped && summary.skipped > 0 && summary.scan_errors == 0 {
                staged_reports.clear();
            }
            finish_scan(&summary)
        }
        Ok(Err(e)) => {
            eprintln!("scan error: {e}");
            2
        }
        Err(msg) => {
            eprintln!("{msg}");
            2
        }
    }
}

fn git_blame_target(
    command: &Option<Commands>,
) -> Option<(&Path, git_blame::GitBlameMode, Option<&str>)> {
    match command {
        Some(Commands::Scan {
            target:
                Some(ScanTarget::Git {
                    repo,
                    head,
                    mode,
                    all_history,
                    blame: true,
                    ..
                }),
            ..
        }) => Some((
            repo.as_path(),
            git_blame::GitBlameMode::from_diff_mode(*all_history, mode.map(Into::into)),
            if *all_history { None } else { head.as_deref() },
        )),
        _ => None,
    }
}

fn build_verifier(
    ai_enabled: bool,
    explicit_ai_model: Option<&Path>,
    max_ai_calls: usize,
) -> Result<(Box<dyn Verifier>, String), String> {
    if !ai_enabled {
        return Ok((Box::new(NoopVerifier), "off".to_string()));
    }

    if let Some(path) = explicit_ai_model {
        #[cfg(feature = "ml")]
        {
            let ner = veripii_ai::OnnxNerVerifier::from_path(path)
                .map_err(|e| format!("failed to load ONNX NER model '{}': {e}", path.display()))?;
            let label = format!("onnx:{}", ner.model_id());
            let guarded = GuardedVerifier::new(
                ner,
                GuardConfig {
                    max_calls: max_ai_calls,
                    ..GuardConfig::default()
                },
            );
            return Ok((Box::new(guarded), label));
        }
        #[cfg(not(feature = "ml"))]
        {
            return Err(format!(
                "cannot load AI model '{}': binary was built without the 'ml' feature",
                path.display()
            ));
        }
    }

    let guarded = GuardedVerifier::new(
        EmbeddedDecisionVerifier::default(),
        GuardConfig {
            max_calls: max_ai_calls,
            ..GuardConfig::default()
        },
    );
    Ok((Box::new(guarded), "builtin".to_string()))
}

fn load_baseline(path: &Path) -> Result<veripii_core::Baseline, String> {
    let file = veripii_core::BaselineFile::load(path).map_err(|e| e.to_string())?;
    let key = baseline_key::find_key(&file.key_id)?;
    veripii_core::Baseline::from_file(&file, key).map_err(|e| e.to_string())
}

fn finalize_write_baseline(
    write_path: &Path,
    collected: Option<&Arc<Mutex<Vec<veripii_core::BaselineEntry>>>>,
    key: Option<&baseline_key::WriteKey>,
    quiet: bool,
) -> i32 {
    let Some(key) = key else {
        eprintln!("baseline error: no key");
        return 2;
    };
    let entries = match collected {
        Some(arc) => match arc.lock() {
            Ok(guard) => guard.clone(),
            Err(_) => {
                eprintln!("baseline error: collector lock poisoned");
                return 2;
            }
        },
        None => Vec::new(),
    };
    let baseline_file = veripii_core::BaselineFile::new(key.key.key_id(), entries);
    // Before the baseline: a baseline without its key is useless.
    let new_key_path = match baseline_key::store_new_key(key) {
        Ok(path) => path,
        Err(msg) => {
            eprintln!("baseline error: {msg}");
            return 2;
        }
    };
    if let Err(err) = baseline_file.save(write_path) {
        eprintln!("baseline error ({}): {err}", write_path.display());
        return 2;
    }
    if !quiet {
        eprintln!(
            "Baseline written: {} ({} entries)",
            write_path.display(),
            baseline_file.entries.len()
        );
    }
    // Shown even with --quiet: a secret was created.
    if let Some(path) = new_key_path {
        eprintln!(
            "New baseline key: {}\nDo not commit it. To use the baseline in CI or on another machine, \
             set {} to the contents of this file.",
            path.display(),
            baseline_key::BASELINE_KEY_VAR
        );
    }
    0
}
