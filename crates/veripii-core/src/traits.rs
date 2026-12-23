use std::path::PathBuf;

use thiserror::Error;

use crate::category::{CategoryId, CategoryMeta};
use crate::model::{
    Finding, GitDiffMode, ReasonCode, Rule, ScanSummary, ScanUnit, ValidationContext,
    ValidationStatus, Verdict, VerificationDecision, VerificationRequest,
};

#[derive(Debug, Error)]
pub enum SourceError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("git error: {0}")]
    Git(String),
    #[error(
        "shallow clone detected: {0}. Hint: set fetch-depth: 0 (GitHub Actions) or GIT_DEPTH: 0 (GitLab CI)"
    )]
    ShallowClone(String),
    #[error("source configuration error: {0}")]
    Config(String),
}

#[derive(Debug, Error)]
pub enum VerifyError {
    #[error("verifier error: {0}")]
    Internal(String),
    #[error("verifier timeout")]
    Timeout,
    #[error("AI call budget exceeded")]
    BudgetExceeded,
}

#[derive(Debug, Error)]
pub enum ReportError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("unknown report format '{0}'")]
    UnknownFormat(String),
}

pub trait Source: Send + Sync {
    fn name(&self) -> &'static str;
    fn stream(
        &self,
    ) -> Result<Box<dyn Iterator<Item = Result<ScanUnit, SourceError>> + Send>, SourceError>;
    /// Adds what the source knows about the whole scan to the summary,
    /// after the stream has ended and before the report is written.
    fn summarize(&self, _summary: &mut ScanSummary) {}
    /// Root path being scanned, when the source walks a directory/file tree.
    /// Used so parent directories above the scan root are not treated as filename PII.
    fn scan_root(&self) -> Option<&std::path::Path> {
        None
    }
    /// Optional human-readable progress tag (e.g. `YYYY-MM-DD` commit date
    /// while streaming `git-history`).
    fn progress_label(&self) -> Option<String> {
        None
    }
}

#[derive(Debug, Clone, Default)]
pub struct SourceOptions {
    pub base_ref: Option<String>,
    pub head_ref: Option<String>,
    pub diff_mode: Option<GitDiffMode>,
    pub virtual_name: Option<PathBuf>,
    pub max_file_size_bytes: Option<u64>,
    /// Leave archives and office files closed.
    pub skip_containers: bool,
}

pub trait SourceDescriptor: Send + Sync {
    fn scheme(&self) -> &'static str;
    fn can_auto_detect(&self) -> bool;
    fn build(&self, target: &str, opts: &SourceOptions) -> Result<Box<dyn Source>, SourceError>;
}

/// Реестр источников: позволяет подключать новые бэкенды (S3, remote Git API и т.д.) без правок ядра.
pub trait SourceRegistry: Send + Sync {
    fn register(&mut self, descriptor: Box<dyn SourceDescriptor>);
    fn resolve(
        &self,
        explicit_target: Option<&str>,
        opts: &SourceOptions,
    ) -> Result<Box<dyn Source>, SourceError>;
}

pub trait Validator: Send + Sync {
    fn id(&self) -> &'static str;
    fn validate(&self, candidate: &str, ctx: &ValidationContext<'_>) -> ValidationStatus;

    /// Optional fast per-token membership check for multi-token submatch extractors
    /// (e.g. BIP-39 dictionary lookup). Returns `None` if not supported.
    fn is_dictionary_word(&self, _word: &str) -> Option<bool> {
        None
    }
}

pub trait RulePack: Send + Sync {
    fn pack_id(&self) -> &'static str;
    fn categories(&self) -> Vec<CategoryMeta>;
    fn rules(&self) -> Vec<Rule>;
}

pub trait Verifier: Send + Sync {
    fn id(&self) -> &'static str;
    fn verify(&self, req: &VerificationRequest<'_>) -> Result<VerificationDecision, VerifyError>;
}

#[derive(Debug, Default)]
pub struct NoopVerifier;

impl Verifier for NoopVerifier {
    fn id(&self) -> &'static str {
        "noop"
    }

    fn verify(&self, _req: &VerificationRequest<'_>) -> Result<VerificationDecision, VerifyError> {
        Ok(VerificationDecision {
            p_real_pii: 0.5,
            reason_code: ReasonCode::FallbackTimeout,
        })
    }
}

#[derive(Debug, Clone)]
pub enum ProgressEvent {
    ScanStarted {
        source_name: String,
        total_units: Option<u64>,
        effective_flags: String,
    },
    UnitScanned {
        current_path: PathBuf,
        bytes_delta: u64,
        progress_label: Option<String>,
    },
    FindingDetected {
        category: CategoryId,
        verdict: Verdict,
    },
    AiPhaseStarted {
        total_uncertain: usize,
    },
    AiItemVerified {
        completed: usize,
        total: usize,
        decision: Verdict,
    },
    Finished,
}

pub trait ProgressSink: Send + Sync {
    fn emit(&self, event: ProgressEvent);
}

#[derive(Debug, Default)]
pub struct SilentProgressSink;

impl ProgressSink for SilentProgressSink {
    fn emit(&self, _event: ProgressEvent) {}
}

pub trait Reporter {
    fn write_finding(&mut self, finding: &Finding) -> Result<(), ReportError>;
    fn finish(&mut self, summary: &ScanSummary) -> Result<(), ReportError>;
}

#[derive(Debug, Clone, Default)]
pub struct ReporterOptions {
    pub use_color: bool,
    pub warn_exit_code: bool,
    pub fail_on_inline_allow: bool,
    pub fail_on_skipped: bool,
    pub ai_enabled: bool,
    pub show_ai_unconfirmed: bool,
    /// `human` only: end the report with the heatmap.
    pub chart: bool,
    /// `human` only: strip this directory prefix when displaying paths.
    pub display_root: Option<std::path::PathBuf>,
}

pub trait ReporterFactory: Send + Sync {
    fn format_id(&self) -> &'static str;
    fn aliases(&self) -> &'static [&'static str] {
        &[]
    }
    fn description(&self) -> &'static str;
    fn build<'a>(
        &self,
        writer: Box<dyn std::io::Write + 'a>,
        opts: &ReporterOptions,
    ) -> Box<dyn Reporter + 'a>;
}

pub trait ReporterRegistry: Send + Sync {
    fn register(&mut self, factory: Box<dyn ReporterFactory>);
    fn create<'a>(
        &self,
        format: &str,
        writer: Box<dyn std::io::Write + 'a>,
        opts: &ReporterOptions,
    ) -> Result<Box<dyn Reporter + 'a>, ReportError>;
    fn formats(&self) -> Vec<&'static str>;
}
