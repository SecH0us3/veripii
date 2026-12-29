//! Command-line arguments (clap) and their conversions.

use super::*;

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
pub(crate) struct Cli {
    #[command(flatten)]
    pub(crate) global: GlobalOpts,

    #[command(subcommand)]
    pub(crate) command: Option<Commands>,
}

#[derive(Args, Clone)]
pub(crate) struct GlobalOpts {
    /// Output report format written to stdout (progress always goes to stderr)
    #[arg(long, value_enum, default_value_t = OutputFormat::Human, global = true)]
    pub(crate) format: OutputFormat,

    /// Color mode ('auto' disables colors in CI, non-TTY, or when NO_COLOR is set)
    #[arg(long, value_enum, default_value_t = CliColor::Auto, global = true)]
    pub(crate) color: CliColor,

    /// Heatmap of findings by category and file at the end of the human report ('auto' shows it when stdout is a terminal)
    #[arg(long, value_enum, default_value_t = CliChart::Auto, global = true)]
    pub(crate) chart: CliChart,

    /// Suppress live progress output on stderr
    #[arg(long, global = true)]
    pub(crate) quiet: bool,

    /// Enable Pass 2 offline AI verification of UNCERTAIN findings (uses --ai-model or built-in heuristic verifier)
    #[arg(long, global = true)]
    pub(crate) ai: bool,

    /// Path to local ONNX NER model bundle (directory or .tar/.tar.gz archive; implies --ai)
    #[arg(long, value_name = "PATH", global = true)]
    pub(crate) ai_model: Option<PathBuf>,

    /// Force-disable AI verification even if enabled in veripii.toml or via --ai-model
    #[arg(long, global = true)]
    pub(crate) no_ai: bool,

    /// Exit with code 3 instead of 0 when WARN findings remain
    #[arg(long, global = true)]
    pub(crate) warn_exit_code: bool,

    /// Exit with code 1 if any inline `veripii:allow` suppression is used
    #[arg(long, global = true)]
    pub(crate) fail_on_inline_allow: bool,

    /// LOCAL DEBUG ONLY: include raw matched PII/PCI in 'preview' (human, jsonl, json, markdown, html). NEVER enable in CI/CD logs; SARIF, github, and gitlab-codequality always stay redacted
    #[arg(long, global = true)]
    pub(crate) unsafe_unredacted: bool,

    /// Write an additional report to a file (FORMAT=PATH; repeatable, does not affect stdout --format)
    #[arg(long = "report", value_name = "FORMAT=PATH", action = clap::ArgAction::Append, global = true)]
    pub(crate) reports: Vec<String>,

    /// Decode Base64 tokens (recursion depth = 1) and scan decoded text
    #[arg(long, global = true)]
    pub(crate) decode_base64: bool,

    /// Path to TOML config file (auto-loads ./veripii.toml if present)
    #[arg(long, value_name = "PATH", global = true)]
    pub(crate) config: Option<PathBuf>,

    /// Max unique uncertain findings scored by heuristic verifier (0 = unlimited; protects CI runners from timeouts)
    #[arg(long, value_name = "N", default_value_t = 500, global = true)]
    pub(crate) max_ai_calls: usize,

    /// Minimum heuristic score (0.0..=1.0) to confirm an UNCERTAIN finding as BLOCK (below this stays WARN / hidden in human/markdown/html unless --show-ai-unconfirmed) [default: 0.85]
    #[arg(long, value_name = "FLOAT", global = true)]
    pub(crate) ai_threshold: Option<f32>,

    /// Named compliance/strictness scan preset (pci-dss, gdpr, hipaa, or strict). Cannot be combined with --only; use --exclude to refine a preset
    #[arg(long, value_enum, global = true, conflicts_with = "only")]
    pub(crate) preset: Option<CliPreset>,

    /// Comma-separated list of analyzers to run: categories (pci,national_id,contact,binary_dump,crypto), rule IDs (contact.email, composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases (email,phone,card,iban,ssn,composite,binary). Omit to run all analyzers
    #[arg(long, value_name = "LIST", value_delimiter = ',', global = true)]
    pub(crate) only: Vec<String>,

    /// Comma-separated list of analyzers to exclude: categories, rule IDs (e.g. composite.multi_pii_line), region groups (us,eu,uk,br,cis), or short aliases
    #[arg(long, value_name = "LIST", value_delimiter = ',', global = true)]
    pub(crate) exclude: Vec<String>,

    /// Show unconfirmed findings (grey-zone WARN and SUPPRESSED_BY_AI) in human, markdown, and html reports when --ai is enabled (json, jsonl, and sarif always emit all findings)
    #[arg(long, global = true)]
    pub(crate) show_ai_unconfirmed: bool,

    /// Exit with code 2 if any files were skipped (e.g. non-text binary files)
    #[arg(long, global = true)]
    pub(crate) fail_on_skipped: bool,

    /// Scan names and emails in Git commit/tag trailers (Signed-off-by, Co-authored-by, etc.)
    #[arg(long, global = true)]
    pub(crate) scan_commit_trailers: bool,

    /// Disable all path-based name/email ignores (both built-in metadata files and [[scan.path_ignores]])
    #[arg(long, global = true)]
    pub(crate) no_path_ignores: bool,

    /// Verdict for name + email on the same line when no other PII is present (block, warn, or off)
    #[arg(long, value_enum, global = true)]
    pub(crate) name_email_line: Option<CliNameEmailLine>,

    /// Findings of one rule and verdict listed per file; the rest are counted in the summary and the exit code (default: 100, 0: list all)
    #[arg(long, global = true, value_name = "N")]
    pub(crate) max_findings_per_file: Option<usize>,

    /// Disable offline OCR on images and scanned PDF pages
    #[arg(long, global = true)]
    pub(crate) no_ocr: bool,

    /// Disable PII/PCI scanning of file and directory names
    #[arg(long, global = true)]
    pub(crate) no_scan_filenames: bool,

    /// Path to a baseline JSON file to suppress known findings (overrides scan.baseline in veripii.toml)
    #[arg(long, value_name = "PATH", global = true, conflicts_with_all = ["write_baseline", "no_baseline"])]
    pub(crate) baseline: Option<PathBuf>,

    /// Write active findings (zero-leak fingerprints only) to a baseline JSON file and exit 0 on success
    #[arg(long, value_name = "PATH", global = true, conflicts_with_all = ["baseline", "unsafe_unredacted"])]
    pub(crate) write_baseline: Option<PathBuf>,

    /// Ignore scan.baseline configured in veripii.toml for this run
    #[arg(long, global = true, conflicts_with = "baseline")]
    pub(crate) no_baseline: bool,

    /// Force-enable the interactive post-scan explorer (even in non-TTY/scripted mode)
    #[arg(long, global = true, conflicts_with = "no_interactive")]
    pub(crate) interactive: bool,

    /// Disable the interactive post-scan explorer on TTY
    #[arg(long, global = true, conflicts_with = "interactive")]
    pub(crate) no_interactive: bool,

    /// Disable reading the user's global config file (~/.config/veripii/config.toml)
    #[arg(long, global = true)]
    pub(crate) no_global_config: bool,
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
pub(crate) enum CliPreset {
    #[value(name = "pci-dss")]
    PciDss,
    Gdpr,
    Hipaa,
    Strict,
}

impl From<CliPreset> for veripii_rules::ScanPreset {
    fn from(value: CliPreset) -> Self {
        match value {
            CliPreset::PciDss => veripii_rules::ScanPreset::PciDss,
            CliPreset::Gdpr => veripii_rules::ScanPreset::Gdpr,
            CliPreset::Hipaa => veripii_rules::ScanPreset::Hipaa,
            CliPreset::Strict => veripii_rules::ScanPreset::Strict,
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
pub(crate) enum CliNameEmailLine {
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
pub(crate) enum OutputFormat {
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
pub(crate) enum CliColor {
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
pub(crate) enum CliChart {
    Auto,
    Always,
    Never,
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
pub(crate) enum CliGitMode {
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
pub(crate) enum Commands {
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
    /// Initialize or validate veripii.toml configuration and run rule self-tests
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Inspect AI verifier metadata, external model bundles, or verify/pack external payloads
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
    /// Redact PII/PCI in a text file, stdin stream, or PNG/JPEG/WebP image
    Redact {
        /// File to redact (omit or pass '-' to read from stdin)
        #[arg(value_name = "PATH")]
        path: Option<PathBuf>,

        /// Write redacted output to PATH instead of stdout
        #[arg(short, long, value_name = "PATH", conflicts_with = "in_place")]
        output: Option<PathBuf>,

        /// Modify the input file in place (requires PATH; cannot be used with stdin or '-')
        #[arg(long, requires = "path", conflicts_with = "output")]
        in_place: bool,

        /// Custom placeholder text for redacted values (default: [veripii:<rule_id>])
        #[arg(long, value_name = "TEXT")]
        placeholder: Option<String>,

        /// Redaction mode: static markers ([veripii:<rule_id>]) or consistent, format-safe pseudonyms
        #[arg(
            long,
            value_enum,
            default_value_t = CliRedactMode::Marker,
            conflicts_with = "placeholder"
        )]
        mode: CliRedactMode,

        /// Only redact BLOCK and HARD_BLOCK findings, leaving WARN findings untouched
        #[arg(long)]
        block_only: bool,
    },
    /// Destructively redact PII/PCI in an image (PNG, JPEG, WebP) and strip all metadata
    #[command(group(clap::ArgGroup::new("dest").required(true).args(["out", "in_place"])))]
    RedactImage {
        /// Image file to redact (PNG, JPEG, or WebP)
        #[arg(value_name = "FILE")]
        file: PathBuf,

        /// Write the redacted image to PATH
        #[arg(short, long, value_name = "PATH", conflicts_with = "in_place")]
        out: Option<PathBuf>,

        /// Overwrite the input image atomically in place (refuses symlinks)
        #[arg(short, long, conflicts_with = "out")]
        in_place: bool,

        /// Label drawn inside each solid redaction box (clipped to box bounds)
        #[arg(long, value_name = "TEXT", default_value = redact_image::DEFAULT_LABEL)]
        label: String,

        /// Solid fill color for redaction boxes as #RRGGBB
        #[arg(long, value_name = "HEX", default_value = redact_image::DEFAULT_FILL_HEX)]
        fill: String,

        /// Only redact BLOCK and HARD_BLOCK findings, leaving WARN findings untouched
        #[arg(long)]
        block_only: bool,
    },
    /// Interactively review findings: add to baseline, path_ignores, inline veripii:allow, or redact
    Triage {
        /// Path to file or directory to scan and triage
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Baseline JSON file to read and update when choosing [b]aseline (default: --baseline, scan.baseline in veripii.toml, or .veripii-baseline.json)
        #[arg(long, value_name = "PATH")]
        baseline_out: Option<PathBuf>,

        /// Config file to update when choosing [i]gnore (default: --config or ./veripii.toml)
        #[arg(long, value_name = "PATH")]
        config_out: Option<PathBuf>,
    },
    /// Inspect and optionally redact or clear PII/PCI in the system clipboard (RAM-only undo)
    Clip {
        /// Replace PII/PCI in the clipboard with [veripii:<rule_id>] markers
        #[arg(long, conflicts_with_all = ["pseudonymize", "clear", "dry_run"])]
        redact: bool,

        /// Replace PII/PCI in the clipboard with consistent, format-safe pseudonyms
        #[arg(long, conflicts_with_all = ["redact", "clear", "dry_run"])]
        pseudonymize: bool,

        /// Clear the clipboard if PII/PCI findings are detected (leaves clean clipboards untouched)
        #[arg(long, conflicts_with_all = ["redact", "pseudonymize", "dry_run"])]
        clear: bool,

        /// Show findings summary and zero-leak masked diff without modifying the clipboard
        #[arg(long, conflicts_with_all = ["redact", "pseudonymize", "clear"])]
        dry_run: bool,

        /// Only consider and redact BLOCK and HARD_BLOCK findings
        #[arg(long)]
        block_only: bool,

        /// Virtual filename/extension hint for table and format rules (e.g. export.csv, payload.json)
        #[arg(long, value_name = "FILENAME", default_value = "clipboard.txt")]
        name: String,

        /// Output machine-readable JSON summary (verdict, action, findings_count, rules; never raw values)
        #[arg(long)]
        json: bool,
    },
    /// Watch directories (read-only) for new or modified files containing PII/PCI
    Watch {
        /// Directories or files to watch (default: current directory)
        #[arg(value_name = "PATH", default_value = ".")]
        paths: Vec<PathBuf>,

        /// Polling interval in seconds (1..=3600)
        #[arg(long, value_name = "SECS", default_value_t = 2, value_parser = clap::value_parser!(u64).range(1..=3600))]
        interval: u64,

        /// Also scan already existing files at startup (default: alert only on new or modified files)
        #[arg(long)]
        scan_existing: bool,

        /// Watch only the top level of each directory
        #[arg(long)]
        no_recursive: bool,

        /// Maximum directory traversal depth
        #[arg(long, value_name = "N")]
        max_depth: Option<usize>,

        /// Send zero-leak desktop notifications on findings (disabled by default)
        #[arg(long)]
        notify: bool,

        /// Emit one JSON event per file with findings (never raw PII values)
        #[arg(long)]
        jsonl: bool,

        /// Stop automatically after N processed scan events
        #[arg(long, value_name = "N")]
        max_events: Option<usize>,

        /// Stop automatically after SECS seconds
        #[arg(long, value_name = "SECS")]
        duration: Option<u64>,
    },
    /// Generate shell autocompletion script for fish, zsh, bash, elvish, or powershell
    Completions {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Check local environment, configuration, Git, OCR, and AI agent integrations
    Doctor {
        /// Output diagnostics as JSON
        #[arg(long)]
        json: bool,
    },
    /// Run a compliance scan and generate deterministic, zero-leak audit attestation evidence
    Audit {
        /// Target directory, file, or Git repository to audit (default: current directory)
        #[arg(value_name = "PATH", default_value = ".")]
        path: PathBuf,

        /// Emit deterministic compliance attestation bundle (JSON + optional Markdown + SHA-256 digest & signing instructions)
        #[arg(long)]
        attest: bool,

        /// Compliance preset to evaluate (pci-dss, gdpr, hipaa, or strict; defaults to global --preset if set)
        #[arg(long, value_enum)]
        preset: Option<CliPreset>,

        /// Audit full Git history (--all-history) with attribution instead of filesystem only
        #[arg(long)]
        git_history: bool,

        /// Write deterministic JSON attestation to PATH (default: stdout when --attest is set and no output flags given)
        #[arg(long, value_name = "PATH")]
        out_json: Option<PathBuf>,

        /// Write human-readable Markdown compliance report to PATH
        #[arg(long, value_name = "PATH")]
        out_md: Option<PathBuf>,

        /// Write attestation.json, attestation.md, and attestation.sha256 into DIR
        #[arg(long, value_name = "DIR", conflicts_with_all = ["out_json", "out_md"])]
        out_dir: Option<PathBuf>,

        /// Fixed UTC ISO-8601 timestamp (YYYY-MM-DDTHH:MM:SSZ) for reproducible attestation digests
        #[arg(long, value_name = "ISO8601")]
        timestamp: Option<String>,
    },
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
pub(crate) enum CliRedactMode {
    Marker,
    Pseudonymize,
}

impl From<CliRedactMode> for redact::RedactMode {
    fn from(mode: CliRedactMode) -> Self {
        match mode {
            CliRedactMode::Marker => redact::RedactMode::Marker,
            CliRedactMode::Pseudonymize => redact::RedactMode::Pseudonymize,
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
pub(crate) enum CliAgent {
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
pub(crate) enum CliHookScope {
    Project,
    User,
}

#[derive(Subcommand)]
pub(crate) enum HookAction {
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
pub(crate) enum McpAction {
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
pub(crate) enum CliMcpClient {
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
pub(crate) enum ScanTarget {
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
        /// Also scan `git stash` entries (requires --all-history)
        #[arg(long, requires = "all_history")]
        include_stashes: bool,
        /// Also scan commit author/committer names and emails (requires --all-history)
        #[arg(long, requires = "all_history")]
        scan_authors: bool,
        /// Attribute each finding to its introducing commit/author/date, HEAD presence, and safe remediation guidance
        #[arg(long)]
        blame: bool,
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
pub(crate) enum RulesAction {
    /// Compile all rules and run built-in positive/negative self-tests
    Check,
    /// List all available categories, aliases, and rule IDs for use with --only
    List,
}

#[derive(Subcommand)]
pub(crate) enum ConfigAction {
    /// Generate a commented veripii.toml tailored to the current project
    Init {
        /// Output path [default: veripii.toml]
        #[arg(short, long, value_name = "PATH")]
        output: Option<PathBuf>,
        /// Overwrite an existing configuration file
        #[arg(long)]
        force: bool,
        /// Print generated configuration to stdout instead of writing a file
        #[arg(long, conflicts_with_all = ["output", "force"])]
        stdout: bool,
        /// Initialize veripii.toml with a named scan preset (pci-dss, gdpr, hipaa, or strict)
        #[arg(long, value_enum)]
        preset: Option<CliPreset>,
    },
    /// Load config, compile custom + built-in rules, and run self-tests
    Check,
}

#[derive(Subcommand)]
pub(crate) enum ModelsAction {
    /// Print active AI verifier metadata, payload status, and SHA-256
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
