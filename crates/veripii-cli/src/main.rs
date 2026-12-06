#![forbid(unsafe_code)]

mod agent_hook;
mod codex_cursor_hook;
mod mcp;
mod mcp_install;
mod scanner;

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
    read_appended_payload, verify_file_sha256,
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

#[derive(Parser)]
#[command(
    name = "veripii",
    version,
    about = "Autonomous offline PII/PCI scanner for Git & CI/CD",
    after_help = "\
Exit codes:
  0  Clean (or only WARN findings when --warn-exit-code is not set)
  1  HARD_BLOCK or BLOCK findings present (or veripii:allow with --fail-on-inline-allow)
  2  Configuration, git (e.g. shallow clone), or runtime error
  3  WARN findings present when --warn-exit-code is enabled (e.g. GitLab allow_failure)

Examples:
  cat export.csv | veripii --format sarif > report.sarif
  veripii scan fs ./src
  veripii --only email,phone scan fs ./src
  veripii scan git --base origin/main --head HEAD
  veripii --ai --warn-exit-code scan ci"
)]
#[cfg_attr(
    feature = "net",
    command(version = concat!(env!("CARGO_PKG_VERSION"), " (veripii-net)"))
)]
struct Cli {
    #[command(flatten)]
    global: GlobalOpts,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Args, Clone)]
struct GlobalOpts {
    /// Output report format written to stdout (progress always goes to stderr)
    #[arg(long, value_enum, default_value_t = OutputFormat::Human, global = true)]
    format: OutputFormat,

    /// Color mode ('auto' disables colors in CI, non-TTY, or when NO_COLOR is set)
    #[arg(long, value_enum, default_value_t = CliColor::Auto, global = true)]
    color: CliColor,

    /// Suppress live progress output on stderr
    #[arg(long, global = true)]
    quiet: bool,

    /// Enable built-in offline heuristic verifier (Pass 2 scoring of UNCERTAIN findings; no neural network)
    #[arg(long, global = true)]
    ai: bool,

    /// Force-disable heuristic verification even if enabled in veripii.toml
    #[arg(long, global = true)]
    no_ai: bool,

    /// Exit with code 3 instead of 0 when WARN findings remain
    #[arg(long, global = true)]
    warn_exit_code: bool,

    /// Exit with code 1 if any inline `veripii:allow` suppression is used
    #[arg(long, global = true)]
    fail_on_inline_allow: bool,

    /// LOCAL DEBUG ONLY: include raw matched PII/PCI in 'preview' (human, jsonl, json, markdown, html). NEVER enable in CI/CD logs; SARIF, github, and gitlab-codequality always stay redacted
    #[arg(long, global = true)]
    unsafe_unredacted: bool,

    /// Write an additional report to a file (FORMAT=PATH; repeatable, does not affect stdout --format)
    #[arg(long = "report", value_name = "FORMAT=PATH", action = clap::ArgAction::Append, global = true)]
    reports: Vec<String>,

    /// Decode Base64 tokens (recursion depth = 1) and scan decoded text
    #[arg(long, global = true)]
    decode_base64: bool,

    /// Path to TOML config file (auto-loads ./veripii.toml if present)
    #[arg(long, value_name = "PATH", global = true)]
    config: Option<PathBuf>,

    /// Max unique uncertain findings scored by heuristic verifier (0 = unlimited; protects CI runners from timeouts)
    #[arg(long, value_name = "N", default_value_t = 500, global = true)]
    max_ai_calls: usize,

    /// Minimum heuristic score (0.0..=1.0) to confirm an UNCERTAIN finding as BLOCK (below this stays WARN / hidden in human/markdown/html unless --show-ai-unconfirmed) [default: 0.85]
    #[arg(long, value_name = "FLOAT", global = true)]
    ai_threshold: Option<f32>,

    /// Comma-separated list of analyzers to run: categories (pci,national_id,contact,binary_dump), rule IDs (contact.email, composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases (email,phone,card,iban,ssn,composite,binary). Omit to run all analyzers
    #[arg(long, value_name = "LIST", value_delimiter = ',', global = true)]
    only: Vec<String>,

    /// Comma-separated list of analyzers to exclude: categories, rule IDs (e.g. composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases
    #[arg(long, value_name = "LIST", value_delimiter = ',', global = true)]
    exclude: Vec<String>,

    /// Show unconfirmed findings (grey-zone WARN and SUPPRESSED_BY_AI) in human, markdown, and html reports when --ai is enabled (json, jsonl, and sarif always emit all findings)
    #[arg(long, global = true)]
    show_ai_unconfirmed: bool,

    /// Exit with code 2 if any files were skipped (e.g. non-text binary files)
    #[arg(long, global = true)]
    fail_on_skipped: bool,

    /// Scan names and emails in Git commit/tag trailers (Signed-off-by, Co-authored-by, etc.)
    #[arg(long, global = true)]
    scan_commit_trailers: bool,

    /// Disable all path-based name/email ignores (both built-in metadata files and [[scan.path_ignores]])
    #[arg(long, global = true)]
    no_path_ignores: bool,

    /// Verdict for name + email on the same line when no other PII is present (block, warn, or off)
    #[arg(long, value_enum, global = true)]
    name_email_line: Option<CliNameEmailLine>,
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum CliNameEmailLine {
    Block,
    Warn,
    Off,
}

impl From<CliNameEmailLine> for NameEmailLineMode {
    fn from(value: CliNameEmailLine) -> Self {
        match value {
            CliNameEmailLine::Block => NameEmailLineMode::Block,
            CliNameEmailLine::Warn => NameEmailLineMode::Warn,
            CliNameEmailLine::Off => NameEmailLineMode::Off,
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Human,
    Jsonl,
    Json,
    Sarif,
    #[value(alias = "md")]
    Markdown,
    Html,
    Github,
    #[value(name = "gitlab-codequality")]
    GitlabCodequality,
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum CliColor {
    Auto,
    Always,
    Never,
}

impl From<CliColor> for ColorChoice {
    fn from(value: CliColor) -> Self {
        match value {
            CliColor::Auto => ColorChoice::Auto,
            CliColor::Always => ColorChoice::Always,
            CliColor::Never => ColorChoice::Never,
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum CliGitMode {
    Commits,
    NetDiff,
    Staged,
}

impl From<CliGitMode> for GitDiffMode {
    fn from(value: CliGitMode) -> Self {
        match value {
            CliGitMode::Commits => GitDiffMode::PerCommit,
            CliGitMode::NetDiff => GitDiffMode::NetDiff,
            CliGitMode::Staged => GitDiffMode::Staged,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a specific source (fs, git, image, stdin, ci, or '-' for stdin)
    Scan {
        #[command(subcommand)]
        target: Option<ScanTarget>,
        /// Shorthand target (e.g. '-' for stdin or path for fs)
        #[arg(value_name = "TARGET")]
        raw_target: Option<String>,
    },
    /// List or verify built-in and custom rules
    Rules {
        #[command(subcommand)]
        action: RulesAction,
    },
    /// Validate veripii.toml configuration and run rule self-tests
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Inspect heuristic verifier metadata or verify/pack external payloads
    Models {
        #[command(subcommand)]
        action: ModelsAction,
    },
    /// Hook for AI coding agents: keep personal data away from the model
    #[command(subcommand_negates_reqs = true)]
    Hook {
        #[command(subcommand)]
        action: Option<HookAction>,
        /// Agent that sends the hook event on stdin
        #[arg(long, value_enum, required = true)]
        agent: Option<CliAgent>,
    },
    /// MCP server over stdio: tools for AI agents to check text, files and diffs
    Mcp {
        #[command(subcommand)]
        action: Option<McpAction>,
        /// Folders whose files may be checked (one or more; repeatable). The first
        /// one's veripii.toml is used. Default: the current folder
        #[arg(long, value_name = "DIR", num_args = 1.., action = clap::ArgAction::Append)]
        root: Vec<PathBuf>,
    },
    /// Generate shell autocompletion script for fish, zsh, bash, elvish, or powershell
    Completions {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum CliAgent {
    Claude,
    Codex,
    Cursor,
}

impl From<CliAgent> for agent_hook::Agent {
    fn from(agent: CliAgent) -> Self {
        match agent {
            CliAgent::Claude => agent_hook::Agent::Claude,
            CliAgent::Codex => agent_hook::Agent::Codex,
            CliAgent::Cursor => agent_hook::Agent::Cursor,
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum CliHookScope {
    Project,
    User,
}

#[derive(Subcommand)]
enum HookAction {
    /// Show the settings changes, ask, then add the hooks
    Install {
        /// Agent to set up
        #[arg(long, value_enum)]
        agent: CliAgent,
        /// Where to add the hooks: this project or your user settings
        #[arg(long, value_enum, default_value_t = CliHookScope::Project)]
        scope: CliHookScope,
        /// Write the full path of this binary instead of `veripii`, for agents
        /// that do not see your shell's PATH (Claude Code lets every action
        /// through when it cannot find the command)
        #[arg(long)]
        absolute_path: bool,
        /// Apply without asking
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum McpAction {
    /// Show the configuration changes, ask, then add the MCP server to a client
    Install {
        /// Client to set up
        #[arg(long, value_enum)]
        client: CliMcpClient,
        /// Where to add the server: this project or your user settings (Claude
        /// Desktop has only user settings). Default: project, user for Claude Desktop
        #[arg(long, value_enum)]
        scope: Option<CliHookScope>,
        /// Folders whose files may be checked (repeatable; required for Claude
        /// Desktop, which starts servers in the root of the disk)
        #[arg(long, value_name = "DIR")]
        root: Vec<PathBuf>,
        /// Apply without asking
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum CliMcpClient {
    ClaudeDesktop,
    Cursor,
    Codex,
}

impl From<CliMcpClient> for mcp_install::Client {
    fn from(client: CliMcpClient) -> Self {
        match client {
            CliMcpClient::ClaudeDesktop => mcp_install::Client::ClaudeDesktop,
            CliMcpClient::Cursor => mcp_install::Client::Cursor,
            CliMcpClient::Codex => mcp_install::Client::Codex,
        }
    }
}

#[derive(Subcommand)]
enum ScanTarget {
    /// Scan local filesystem directory or file (.gitignore aware)
    Fs {
        /// Path to file or directory to scan
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Scan Git diff / commit range or full history
    Git {
        /// Path to the Git repository
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Base Git revision/commit (default: HEAD~1)
        #[arg(long)]
        base: Option<String>,
        /// Head Git revision/commit (default: HEAD)
        #[arg(long)]
        head: Option<String>,
        /// Git diff scanning mode (commits, net-diff, or staged; default: commits)
        #[arg(long, value_enum)]
        mode: Option<CliGitMode>,
        /// Scan all reachable commits and blobs across full Git history
        #[arg(long, conflicts_with_all = ["base", "head", "mode"])]
        all_history: bool,
    },
    /// Scan a container image: every layer, files deleted or replaced by later layers, and the image settings
    Image {
        /// Image in a registry (needs the veripii-net build; save it with `docker save` and use --input instead)
        #[cfg_attr(
            feature = "net",
            arg(
                help = "Image in a registry, e.g. ghcr.io/org/app:1.2 or alpine@sha256:... (credentials: docker login, GITHUB_TOKEN for ghcr.io, CI_REGISTRY_USER/CI_REGISTRY_PASSWORD for GitLab)"
            )
        )]
        #[arg(value_name = "REFERENCE", conflicts_with = "input")]
        reference: Option<String>,
        /// Image file from `docker save`/`podman save`, or an OCI image layout (tar or folder)
        #[arg(long, value_name = "PATH", required_unless_present = "reference")]
        input: Option<PathBuf>,
        /// Image this one is built on: its layers are not scanned (repeatable)
        #[arg(long = "base-image", value_name = "PATH")]
        #[cfg_attr(
            feature = "net",
            arg(
                value_name = "PATH|REFERENCE",
                help = "Image this one is built on, saved to a file or in a registry: its layers are neither downloaded nor scanned (repeatable)"
            )
        )]
        base_image: Vec<PathBuf>,
        /// Platform to read from a multi-platform image, as os/arch[/variant] (default: the first)
        #[arg(long, value_name = "PLATFORM")]
        platform: Option<String>,
    },
    /// Scan data piped via stdin
    Stdin {
        /// Virtual file path reported for stdin findings
        #[arg(long)]
        name: Option<PathBuf>,
    },
    /// Git pre-push hook: scan the commits and tags that are about to be pushed
    PrePush {
        /// Remote name passed by Git to the hook
        remote: Option<String>,
        /// Remote URL passed by Git to the hook
        url: Option<String>,
        #[command(flatten)]
        hook: HookArgs,
    },
    /// Git pre-receive hook: scan incoming commits and tags on a Git server
    PreReceive {
        #[command(flatten)]
        hook: HookArgs,
    },
    /// Auto-detect GitHub Actions / GitLab CI PR/MR range
    Ci {
        /// Path to the Git repository
        #[arg(default_value = ".")]
        repo: PathBuf,
    },
}

#[derive(Subcommand)]
enum RulesAction {
    /// Compile all rules and run built-in positive/negative self-tests
    Check,
    /// List all available categories, aliases, and rule IDs for use with --only
    List,
}

#[derive(Subcommand)]
enum ConfigAction {
    /// Load config, compile custom + built-in rules, and run self-tests
    Check,
}

#[derive(Subcommand)]
enum ModelsAction {
    /// Print built-in heuristic verifier metadata and manifest SHA-256
    Info,
    /// Verify external payload file against expected SHA-256
    Verify {
        /// Path to payload file
        #[arg(long)]
        file: PathBuf,
        /// Expected SHA-256 hex digest
        #[arg(long)]
        sha256: String,
    },
    /// [EXPERIMENTAL] Append an external payload + SHA-256 trailer to a binary (not loaded by the heuristic verifier at runtime)
    Pack {
        /// Path to input veripii binary
        #[arg(long)]
        binary: PathBuf,
        /// Path to payload bytes file
        #[arg(long)]
        weights: PathBuf,
        /// Output binary path
        #[arg(long)]
        output: PathBuf,
    },
}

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
    #[cfg(feature = "pdf")]
    if let Some(mut worker) = veripii_sources::PdfWorker::current_exe() {
        // An agent hook must answer before its own timeout.
        if matches!(cli.command, Some(Commands::Hook { action: None, .. })) {
            worker.timeout = agent_hook::HOOK_PDF_TIMEOUT;
        }
        veripii_sources::set_pdf_worker(worker);
    }
    let code = run(cli);
    ExitCode::from(code as u8)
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
    if let Some(Commands::Config {
        action: ConfigAction::Check,
    }) = cli.command
    {
        let code = run_config_check(cli.global.config.as_deref());
        if code == 2 {
            cleanup_reports_on_early_exit2(&cli.global.reports);
        }
        return code;
    }
    if let Some(Commands::Models { action }) = cli.command {
        let code = run_models_cmd(action);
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

    if let Some(Commands::Mcp { action, root }) = &cli.command {
        return match action {
            None => mcp::run(root, cli.global.config.as_deref()),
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
                Some(agent) => agent_hook::run((*agent).into(), cli.global.config.as_deref()),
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

fn cleanup_reports_on_early_exit2(raw_specs: &[String]) {
    if raw_specs.is_empty() {
        return;
    }
    let registry = DefaultReporterRegistry::default();
    if let Ok(mut staged) = prepare_staged_reports(raw_specs, &registry) {
        cleanup_failed_reports(&mut staged);
    }
}

#[derive(Args, Clone)]
struct HookArgs {
    /// Path to the Git repository
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Give up after this many seconds (rejects the push unless --fail-open)
    #[arg(long, value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..))]
    timeout: Option<u64>,
    /// Let the push through on errors or timeout (findings still reject it)
    #[arg(long)]
    fail_open: bool,
}

fn hook_args(command: &Option<Commands>) -> Option<HookArgs> {
    match command {
        Some(Commands::Scan {
            target: Some(ScanTarget::PrePush { hook, .. } | ScanTarget::PreReceive { hook }),
            ..
        }) => Some(hook.clone()),
        _ => None,
    }
}

/// What has been decided so far, shared with the hook watchdog and `--fail-open`.
#[derive(Default)]
struct HookState {
    /// A blocking finding was reported.
    blocking: AtomicBool,
    /// Exit code required by findings and policy flags (0 when there is none).
    policy_code: AtomicI32,
}

struct HookReporter<'a> {
    inner: Box<dyn Reporter + 'a>,
    state: Arc<HookState>,
    opts: ReporterOptions,
}

impl Reporter for HookReporter<'_> {
    fn write_finding(&mut self, finding: &Finding) -> Result<(), ReportError> {
        if finding.inline_allowed != Some(true)
            && matches!(finding.verdict, Verdict::Block | Verdict::HardBlock)
        {
            self.state.blocking.store(true, Ordering::SeqCst);
        }
        self.inner.write_finding(finding)
    }

    fn finish(&mut self, summary: &ScanSummary) -> Result<(), ReportError> {
        let mut code = summary.exit_code(self.opts.warn_exit_code, self.opts.fail_on_inline_allow);
        if code != 1 && self.opts.fail_on_skipped && summary.skipped > 0 {
            code = 2;
        }
        self.state.policy_code.store(code, Ordering::SeqCst);
        self.inner.finish(summary)
    }
}

/// Runs a Git hook scan with its deadline and `--fail-open` rules.
fn run_hook(
    cli: Cli,
    hook: HookArgs,
    reporter_registry: &DefaultReporterRegistry,
    staged_reports: &mut [StagedReport],
) -> i32 {
    // Hook output reaches terminals and server logs of other people.
    if cli.global.unsafe_unredacted {
        eprintln!("error: --unsafe-unredacted is not allowed in Git hooks");
        return 2;
    }
    let state = Arc::new(HookState::default());
    let fail_open = hook.fail_open;
    if let Some(seconds) = hook.timeout {
        let state = Arc::clone(&state);
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(seconds));
            let code = if state.blocking.load(Ordering::SeqCst) {
                1
            } else if fail_open {
                0
            } else {
                2
            };
            if code == 0 {
                eprintln!(
                    "WARNING: veripii timed out after {seconds}s; --fail-open lets this push through UNCHECKED"
                );
            } else {
                eprintln!("veripii timed out after {seconds}s; push rejected");
            }
            std::process::exit(code);
        });
    }
    let code = run_scan_with_reports(cli, reporter_registry, staged_reports, Some(&state));
    if code != 2 || !fail_open {
        return code;
    }
    let policy = state.policy_code.load(Ordering::SeqCst);
    if policy != 0 {
        return policy;
    }
    if state.blocking.load(Ordering::SeqCst) {
        return 1;
    }
    eprintln!("WARNING: veripii failed; --fail-open lets this push through UNCHECKED");
    0
}

fn run_scan_with_reports(
    cli: Cli,
    reporter_registry: &DefaultReporterRegistry,
    staged_reports: &mut [StagedReport],
    hook_state: Option<&Arc<HookState>>,
) -> i32 {
    let (file_cfg, cats, all_rules) = match load_effective_rules(cli.global.config.as_deref()) {
        Ok(res) => res,
        Err(msg) => {
            eprintln!("config error: {msg}");
            return 2;
        }
    };

    let analyzers = match veripii_rules::filter_analyzers_by_only_and_exclude(
        all_rules.clone(),
        &cats,
        &cli.global.only,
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
    let source = match resolve_source(&registry, &cli.command, extract_containers) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };

    let validators = veripii_validators::default_validators();
    let engine = ScanEngine::new(rules, validators).with_all_rules_context(&all_rules);

    let ai_enabled = if cli.global.no_ai {
        false
    } else {
        cli.global.ai || file_cfg.scan.ai_enabled.unwrap_or(false)
    };
    let decode_base64 = cli.global.decode_base64 || file_cfg.scan.decode_base64.unwrap_or(false);
    let warn_exit_code = cli.global.warn_exit_code || file_cfg.scan.warn_exit_code.unwrap_or(false);
    let fail_on_inline_allow =
        cli.global.fail_on_inline_allow || file_cfg.scan.fail_on_inline_allow.unwrap_or(false);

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
            " max_ai_calls={budget} ai_threshold={ai_threshold:.2} show_ai_unconfirmed={unconf}"
        )
    } else {
        String::new()
    };
    let only_label = if cli.global.only.is_empty() {
        "all".to_string()
    } else {
        cli.global.only.join(",")
    };
    let effective_flags_summary = format!(
        "format={format_label} only={only_label} ai={}{} base64={} warn_exit_code={} fail_on_inline_allow={} redacted={} config={config_label}",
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

    let scan_commit_trailers =
        cli.global.scan_commit_trailers || file_cfg.scan.scan_commit_trailers.unwrap_or(false);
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
            Some("block") | None => NameEmailLineMode::Block,
            Some("warn") => NameEmailLineMode::Warn,
            Some("off") => NameEmailLineMode::Off,
            Some(other) => {
                eprintln!(
                    "config error: invalid scan.name_email_line '{other}' (expected 'block', 'warn', or 'off')"
                );
                return 2;
            }
        },
    };

    let scan_cfg = ScanConfig {
        ai_enabled,
        block_threshold: ai_threshold,
        unsafe_unredacted: cli.global.unsafe_unredacted,
        decode_base64,
        exclude_paths: file_cfg.scan.exclude_paths,
        custom_synthetic_values: file_cfg.allowlist.synthetic_values,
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
        ..ScanConfig::default()
    };

    if cli.global.unsafe_unredacted {
        eprintln!(
            "WARNING: --unsafe-unredacted is enabled; raw PII/PCI values will be printed (do NOT use in CI/CD logs)."
        );
    }

    let color_choice: ColorChoice = cli.global.color.into();
    let progress = create_progress_sink(cli.global.quiet, color_choice);

    let verifier: Box<dyn Verifier> = if ai_enabled {
        Box::new(GuardedVerifier::new(
            EmbeddedDecisionVerifier::default(),
            GuardConfig {
                max_calls: cli.global.max_ai_calls,
                ..GuardConfig::default()
            },
        ))
    } else {
        Box::new(NoopVerifier)
    };

    let stdout = std::io::stdout();
    let use_stdout_color = should_use_color(color_choice, stdout.is_terminal());
    let reporter_opts = ReporterOptions {
        use_color: use_stdout_color,
        warn_exit_code,
        fail_on_inline_allow,
        fail_on_skipped: cli.global.fail_on_skipped,
        ai_enabled,
        show_ai_unconfirmed: cli.global.show_ai_unconfirmed,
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
        let mut reporter = track_hook(reporter, hook_state, &reporter_opts);
        return match engine.run(
            source.as_ref(),
            verifier.as_ref(),
            progress.as_ref(),
            reporter.as_mut(),
            &scan_cfg,
        ) {
            Ok(summary) => summary.effective_exit_code(
                warn_exit_code,
                fail_on_inline_allow,
                cli.global.fail_on_skipped,
            ),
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
        let mut multi = track_hook(
            Box::new(MultiReporter::new(reporters)),
            hook_state,
            &reporter_opts,
        );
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
            if let Err(msg) = commit_staged_reports(staged_reports) {
                eprintln!("report error: {msg}");
                return 2;
            }
            summary.effective_exit_code(
                warn_exit_code,
                fail_on_inline_allow,
                cli.global.fail_on_skipped,
            )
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

fn track_hook<'a>(
    inner: Box<dyn Reporter + 'a>,
    hook_state: Option<&Arc<HookState>>,
    opts: &ReporterOptions,
) -> Box<dyn Reporter + 'a> {
    match hook_state {
        Some(state) => Box::new(HookReporter {
            inner,
            state: Arc::clone(state),
            opts: opts.clone(),
        }),
        None => inner,
    }
}

struct SharedReportWriter(Arc<Mutex<BufWriter<File>>>);

impl Write for SharedReportWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut guard = self
            .0
            .lock()
            .map_err(|_| std::io::Error::other("report writer lock poisoned"))?;
        guard.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let mut guard = self
            .0
            .lock()
            .map_err(|_| std::io::Error::other("report writer lock poisoned"))?;
        guard.flush()
    }
}

struct StagedReport {
    format: String,
    dest: PathBuf,
    tmp_path: PathBuf,
    writer: Option<Arc<Mutex<BufWriter<File>>>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ReportFileId {
    #[cfg(unix)]
    Unix { dev: u64, ino: u64 },
    #[cfg(not(unix))]
    Canonical(PathBuf),
}

fn file_identity(path: &Path) -> Result<ReportFileId, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(path)
            .map_err(|e| format!("cannot access report path '{}': {e}", path.display()))?;
        Ok(ReportFileId::Unix {
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
    #[cfg(not(unix))]
    {
        let canon = path
            .canonicalize()
            .map_err(|e| format!("cannot access report path '{}': {e}", path.display()))?;
        Ok(ReportFileId::Canonical(canon))
    }
}

fn create_temp_file_near(dest: &Path, idx: usize) -> Result<(PathBuf, File), String> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let pid = std::process::id();
    for attempt in 0u32..1000 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let tmp_name = format!(".veripii-report-{pid}-{idx}-{attempt}-{nanos}.tmp");
        let tmp_path = parent.join(tmp_name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(file) => return Ok((tmp_path, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "cannot create temporary report file in '{}': {e}",
                    parent.display()
                ));
            }
        }
    }
    Err(format!(
        "failed to allocate temporary report file for '{}'",
        dest.display()
    ))
}

struct ValidatedCandidate {
    staged: StagedReport,
    file_id: ReportFileId,
    pre_existing: bool,
}

fn prepare_staged_reports(
    raw_specs: &[String],
    registry: &DefaultReporterRegistry,
) -> Result<Vec<StagedReport>, String> {
    let mut candidates: Vec<ValidatedCandidate> = Vec::with_capacity(raw_specs.len());
    let mut created_probes: Vec<PathBuf> = Vec::new();
    let mut id_counts: HashMap<ReportFileId, usize> = HashMap::new();
    let mut first_error: Option<String> = None;
    let mut set_err = |msg: String| {
        if first_error.is_none() {
            first_error = Some(msg);
        }
    };

    for (idx, spec) in raw_specs.iter().enumerate() {
        let Some((fmt_raw, path_raw)) = spec.split_once('=') else {
            set_err(format!("invalid --report '{spec}': expected FORMAT=PATH"));
            continue;
        };
        let fmt = fmt_raw.trim().to_ascii_lowercase();
        if fmt.is_empty() {
            set_err(format!("invalid --report '{spec}': empty format"));
            continue;
        }
        if path_raw.is_empty() {
            set_err(format!("invalid --report '{spec}': empty path"));
            continue;
        }
        if registry
            .create(&fmt, Box::new(std::io::sink()), &ReporterOptions::default())
            .is_err()
        {
            set_err(format!("unknown report format '{fmt}' in --report"));
            continue;
        }

        let dest = PathBuf::from(path_raw);
        let (file_id, pre_existing) = match std::fs::symlink_metadata(&dest) {
            Ok(lmeta) => {
                if lmeta.file_type().is_symlink() {
                    set_err(format!(
                        "report path '{}' is a symlink (symlinks are not allowed as --report targets)",
                        dest.display()
                    ));
                    continue;
                }
                if lmeta.is_dir() {
                    set_err(format!("report path '{}' is a directory", dest.display()));
                    continue;
                }
                if !lmeta.file_type().is_file() {
                    set_err(format!(
                        "report path '{}' is not a regular file",
                        dest.display()
                    ));
                    continue;
                }
                if let Err(e) = OpenOptions::new().write(true).open(&dest) {
                    set_err(format!(
                        "cannot write report file '{}': {e}",
                        dest.display()
                    ));
                    continue;
                }
                match file_identity(&dest) {
                    Ok(fid) => (fid, true),
                    Err(e) => {
                        set_err(e);
                        continue;
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                match OpenOptions::new().write(true).create_new(true).open(&dest) {
                    Ok(probe) => {
                        drop(probe);
                        created_probes.push(dest.clone());
                        match file_identity(&dest) {
                            Ok(fid) => (fid, false),
                            Err(err) => {
                                set_err(err);
                                continue;
                            }
                        }
                    }
                    Err(err) => {
                        set_err(format!(
                            "cannot create report file '{}': {err}",
                            dest.display()
                        ));
                        continue;
                    }
                }
            }
            Err(e) => {
                set_err(format!(
                    "cannot access report path '{}': {e}",
                    dest.display()
                ));
                continue;
            }
        };

        let count_entry = id_counts.entry(file_id.clone()).or_insert(0);
        *count_entry += 1;
        if *count_entry > 1 {
            set_err(format!(
                "duplicate --report destination file '{}'",
                dest.display()
            ));
            continue;
        }

        let (tmp_path, file) = match create_temp_file_near(&dest, idx) {
            Ok(pair) => pair,
            Err(err) => {
                set_err(err);
                continue;
            }
        };

        candidates.push(ValidatedCandidate {
            staged: StagedReport {
                format: fmt,
                dest,
                tmp_path,
                writer: Some(Arc::new(Mutex::new(BufWriter::new(file)))),
            },
            file_id,
            pre_existing,
        });
    }

    for probe in &created_probes {
        let _ = std::fs::remove_file(probe);
    }

    if let Some(err) = first_error {
        for cand in &mut candidates {
            cand.staged.writer.take();
            let _ = std::fs::remove_file(&cand.staged.tmp_path);
            if cand.pre_existing && id_counts.get(&cand.file_id).copied().unwrap_or(0) == 1 {
                let _ = std::fs::remove_file(&cand.staged.dest);
            }
        }
        return Err(err);
    }

    Ok(candidates.into_iter().map(|c| c.staged).collect())
}

fn commit_staged_reports(staged: &mut [StagedReport]) -> Result<(), String> {
    for item in staged.iter_mut() {
        if let Some(writer) = item.writer.take() {
            {
                let mut guard = writer
                    .lock()
                    .map_err(|_| "report writer lock poisoned".to_string())?;
                guard.flush().map_err(|e| {
                    format!("failed to flush report '{}': {e}", item.dest.display())
                })?;
            }
            drop(writer);
        }
    }
    for item in staged.iter() {
        if let Err(err) = std::fs::rename(&item.tmp_path, &item.dest) {
            #[cfg(windows)]
            if item.dest.exists() && std::fs::remove_file(&item.dest).is_ok() {
                if let Err(err2) = std::fs::rename(&item.tmp_path, &item.dest) {
                    return Err(format!(
                        "failed to finalize report '{}': {err2}",
                        item.dest.display()
                    ));
                }
                continue;
            }
            return Err(format!(
                "failed to finalize report '{}': {err}",
                item.dest.display()
            ));
        }
    }
    Ok(())
}

fn cleanup_failed_reports(staged: &mut [StagedReport]) {
    for item in staged.iter_mut() {
        item.writer.take();
        let _ = std::fs::remove_file(&item.tmp_path);
        let _ = std::fs::remove_file(&item.dest);
    }
}

fn read_hook_stdin() -> Result<String, veripii_core::SourceError> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        return Err(veripii_core::SourceError::Config(
            "this command is a Git hook and reads the list of refs from stdin".to_string(),
        ));
    }
    let mut input = String::new();
    stdin.lock().read_to_string(&mut input)?;
    Ok(input)
}

/// The pre-commit framework consumes Git's stdin and describes one ref in the environment.
fn pre_commit_updates<F: Fn(&str) -> Option<String>>(
    env: F,
    remote_arg: Option<&str>,
) -> Result<(Vec<PushUpdate>, String), veripii_core::SourceError> {
    let get = |key: &str| env(key).filter(|value| !value.is_empty());
    let remote_name = get("PRE_COMMIT_REMOTE_NAME");
    let remote = remote_arg
        .map(str::to_string)
        .or_else(|| remote_name.clone())
        .unwrap_or_default();
    if remote_name.is_none() && get("PRE_COMMIT").is_none() {
        // Plain Git hook with nothing to push.
        return Ok((Vec::new(), remote));
    }
    let Some(new_rev) = get("PRE_COMMIT_TO_REF").or_else(|| get("PRE_COMMIT_LOCAL_BRANCH")) else {
        return Err(veripii_core::SourceError::Config(
            "running under pre-commit, but it did not say what is being pushed".to_string(),
        ));
    };
    Ok((
        vec![PushUpdate {
            new_rev,
            old_oid: get("PRE_COMMIT_FROM_REF"),
        }],
        remote,
    ))
}

fn resolve_source(
    registry: &DefaultSourceRegistry,
    command: &Option<Commands>,
    extract_containers: bool,
) -> Result<Box<dyn veripii_core::Source>, veripii_core::SourceError> {
    let defaults = SourceOptions {
        skip_containers: !extract_containers,
        ..SourceOptions::default()
    };
    match command {
        None => registry.resolve(None, &defaults),
        Some(Commands::Scan { target, raw_target }) => match target {
            Some(ScanTarget::Fs { path }) => {
                let target_str = format!("fs://{}", path.display());
                registry.resolve(Some(&target_str), &defaults)
            }
            Some(ScanTarget::Git {
                repo,
                base,
                head,
                mode,
                all_history,
            }) => {
                if *all_history {
                    return Ok(Box::new(
                        GitHistorySource::new(repo, None).extract_containers(extract_containers),
                    ));
                }
                let opts = SourceOptions {
                    base_ref: base.clone(),
                    head_ref: head.clone(),
                    diff_mode: Some(mode.unwrap_or(CliGitMode::Commits).into()),
                    ..defaults.clone()
                };
                let target_str = format!("git://{}", repo.display());
                registry.resolve(Some(&target_str), &opts)
            }
            Some(ScanTarget::Image {
                reference,
                input,
                base_image,
                platform,
            }) => {
                #[cfg(feature = "net")]
                {
                    use veripii_net::{ImageTarget, NetImageSource};
                    // A reference, or a base image that is not a file: the
                    // network build downloads what it needs.
                    if reference.is_some() || base_image.iter().any(|p| !p.exists()) {
                        let target = match (reference, input) {
                            (Some(reference), _) => ImageTarget::Registry(reference.clone()),
                            (None, Some(input)) => ImageTarget::File(input.clone()),
                            (None, None) => {
                                return Err(veripii_core::SourceError::Config(
                                    "give an image reference or --input".to_string(),
                                ));
                            }
                        };
                        let base = base_image
                            .iter()
                            .map(|p| p.to_string_lossy().into_owned())
                            .collect();
                        return Ok(Box::new(
                            NetImageSource::new(target)
                                .with_base_images(base)
                                .with_platform(platform.clone())
                                .with_extract_containers(extract_containers),
                        ));
                    }
                }
                let Some(input) = input else {
                    return Err(veripii_core::SourceError::Config(format!(
                        "this build does not download images; save '{}' to a file with \
                         `docker save -o image.tar {0}` (or `skopeo copy docker://{0} \
                         docker-archive:image.tar`) and run `veripii scan image --input image.tar`",
                        reference.as_deref().unwrap_or_default()
                    )));
                };
                Ok(Box::new(
                    ImageSource::new(input.clone())
                        .with_base_images(base_image.clone())
                        .with_platform(platform.clone())
                        .with_extract_containers(extract_containers),
                ))
            }
            Some(ScanTarget::Stdin { name }) => {
                let opts = SourceOptions {
                    virtual_name: name.clone(),
                    ..defaults.clone()
                };
                registry.resolve(Some("stdin://"), &opts)
            }
            Some(ScanTarget::PrePush {
                remote, url, hook, ..
            }) => {
                let updates = read_hook_stdin().and_then(|input| parse_pre_push(&input))?;
                let (updates, remote) = if updates.is_empty() {
                    pre_commit_updates(|key| std::env::var(key).ok(), remote.as_deref())?
                } else {
                    let name = remote.clone().or_else(|| url.clone()).unwrap_or_default();
                    (updates, name)
                };
                Ok(Box::new(
                    GitPushSource::new(&hook.repo, updates, PushRemote::Tracking(remote))
                        .extract_containers(extract_containers),
                ))
            }
            Some(ScanTarget::PreReceive { hook }) => {
                let updates = read_hook_stdin().and_then(|input| parse_pre_receive(&input))?;
                Ok(Box::new(
                    GitPushSource::new(&hook.repo, updates, PushRemote::AllRefs)
                        .extract_containers(extract_containers),
                ))
            }
            Some(ScanTarget::Ci { repo }) => {
                let target_str = format!("ci://{}", repo.display());
                registry.resolve(Some(&target_str), &defaults)
            }
            None => registry.resolve(raw_target.as_deref(), &defaults),
        },
        Some(
            Commands::Rules { .. }
            | Commands::Config { .. }
            | Commands::Models { .. }
            | Commands::Hook { .. }
            | Commands::Mcp { .. }
            | Commands::Completions { .. },
        ) => {
            unreachable!()
        }
    }
}

fn load_effective_rules(
    explicit_config: Option<&std::path::Path>,
) -> Result<
    (
        VeripiiConfig,
        veripii_core::DefaultCategoryRegistry,
        Vec<veripii_core::Rule>,
    ),
    String,
> {
    let (mut cats, mut rules) = veripii_rules::load_default_rules_and_categories();
    let cfg = if let Some(path) = explicit_config {
        VeripiiConfig::from_file(path).map_err(|e| e.to_string())?
    } else {
        let default_path = std::path::Path::new("veripii.toml");
        if default_path.exists() {
            VeripiiConfig::from_file(default_path).map_err(|e| e.to_string())?
        } else {
            VeripiiConfig::default()
        }
    };
    let validators = veripii_validators::default_validators();
    let known: std::collections::HashSet<&str> = validators.keys().map(String::as_str).collect();
    veripii_rules::config::validate_config_and_apply(&cfg, &mut cats, &mut rules, Some(&known))
        .map_err(|e| e.to_string())?;
    Ok((cfg, cats, rules))
}

fn run_config_check(explicit_config: Option<&std::path::Path>) -> i32 {
    let (_cfg, _cats, rules) = match load_effective_rules(explicit_config) {
        Ok(res) => res,
        Err(msg) => {
            eprintln!("FAIL: {msg}");
            return 2;
        }
    };
    let validators = veripii_validators::default_validators();
    match veripii_rules::verify_all_rules(&rules, &validators) {
        Ok(count) => {
            println!(
                "OK: {} rules verified ({} test cases passed)",
                rules.len(),
                count
            );
            0
        }
        Err(errors) => {
            for err in errors {
                eprintln!("FAIL: {err}");
            }
            2
        }
    }
}

fn run_rules_list(explicit_config: Option<&std::path::Path>) -> i32 {
    use std::io::Write as _;

    let (_cfg, cats, rules) = match load_effective_rules(explicit_config) {
        Ok(res) => res,
        Err(msg) => {
            eprintln!("FAIL: {msg}");
            return 2;
        }
    };

    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let write_all = || -> std::io::Result<()> {
        writeln!(out, "Categories:")?;
        for c in cats.all() {
            writeln!(out, "  {:<14} {}", c.id.as_str(), c.display_name)?;
        }
        writeln!(out, "\nShort aliases (--only):")?;
        writeln!(
            out,
            "  Regions (--only/--exclude): us, eu, uk, br, cis/ru, ca, in"
        )?;
        writeln!(
            out,
            "  Aliases: email, phone, name, full_name/person_name, imei, imsi, mac, ip, gps/geo, dob, address, security_qa/maiden_name, gdpr_special/health, vin, card/pan, track/track1/track2, iban, cvv, pin/banking_pin, aba, ssn, itin, npi, mbi/medicare, dea, nir, siren/siret, cf, piva, steuer, rvnr, kvnr, pesel, bsn, btw, nino, dni/nie, nuss/naf, personnummer, mrz/passport, ehic, snils, inn, rnokpp, iin, sin, cpf, cns, cnh, pis/pasep/nit, cnpj, titulo, aadhaar, ahv/avs, nhs, dvla, utr, chi, uk_vat, composite, binary"
        )?;
        writeln!(out, "\nRules:")?;
        for r in rules {
            writeln!(out, "  {:<26} [{}] {}", r.id, r.category, r.description)?;
        }
        writeln!(
            out,
            "\nComposite rules (--only/--exclude composite or exact ID):"
        )?;
        for (id, desc) in [
            (
                "composite.multi_pii_line",
                "Escalation when >= 2 distinct non-overlapping uncertain PII rules match on one line",
            ),
            (
                "composite.pii_table_dump",
                "CSV/TSV dump with >= 3 PII header columns and >= 3 data rows",
            ),
            (
                "composite.bulk_emails",
                "> 50 distinct emails in a built-in path-ignored metadata file",
            ),
        ] {
            writeln!(out, "  {:<26} [contact] {}", id, desc)?;
        }
        writeln!(out, "\nBinary detectors (--only binary or binary.<kind>):")?;
        for (id, desc) in [
            ("binary.sqlite_db", "SQLite 3 database (magic bytes)"),
            ("binary.pg_dump", "PostgreSQL custom dump (magic bytes)"),
            ("binary.parquet", "Apache Parquet file (magic bytes)"),
            ("binary.excel", "Excel OOXML spreadsheet (.xlsx)"),
            (
                "binary.archive",
                "Archive / compressed dump (.zip/.tar/.gz/.7z/.bak/.dump)",
            ),
            (
                "binary.database_backup",
                "Binary database/backup file (.sqlite/.db/.dump/.bak)",
            ),
        ] {
            writeln!(out, "  {:<26} [binary_dump] {}", id, desc)?;
        }
        Ok(())
    };

    if let Err(e) = write_all()
        && e.kind() != std::io::ErrorKind::BrokenPipe
    {
        eprintln!("output error: {e}");
        return 2;
    }
    0
}

fn run_models_cmd(action: ModelsAction) -> i32 {
    match action {
        ModelsAction::Info => {
            let verifier = EmbeddedDecisionVerifier::default();
            let exe_status = std::env::current_exe()
                .ok()
                .and_then(|p| read_appended_payload(&p).ok())
                .flatten()
                .map(|b| format!("appended ({} bytes)", b.len()))
                .unwrap_or_else(|| "builtin-weights".to_string());
            println!("model_id: {}", verifier.id());
            println!("sha256:   {}", verifier.model_sha256());
            println!("payload:  {exe_status}");
            0
        }
        ModelsAction::Verify { file, sha256 } => match verify_file_sha256(&file, &sha256) {
            Ok(actual) => {
                println!("OK: {} sha256={actual}", file.display());
                0
            }
            Err(e) => {
                eprintln!("FAIL: {e}");
                2
            }
        },
        ModelsAction::Pack {
            binary,
            weights,
            output,
        } => run_models_pack(&binary, &weights, &output),
    }
}

fn run_models_pack(binary: &PathBuf, weights: &PathBuf, output: &PathBuf) -> i32 {
    if let Err(e) = std::fs::copy(binary, output) {
        eprintln!("FAIL: failed to copy binary: {e}");
        return 2;
    }
    let weights_bytes = match std::fs::read(weights) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("FAIL: failed to read weights: {e}");
            return 2;
        }
    };
    let digest = match append_model_payload(output, &weights_bytes) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("FAIL: failed to append payload: {e}");
            return 2;
        }
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = std::fs::set_permissions(output, std::fs::Permissions::from_mode(0o755)) {
            eprintln!("FAIL: failed to set permissions: {e}");
            return 2;
        }
    }

    println!(
        "OK: packed {} ({} bytes payload, sha256={digest})",
        output.display(),
        weights_bytes.len()
    );
    0
}
