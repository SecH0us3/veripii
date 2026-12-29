#![forbid(unsafe_code)]

pub mod baseline;
pub mod category;
pub mod model;
pub mod pipeline;
pub mod sensitive;
pub mod traits;

pub use baseline::{
    BASELINE_KEY_MIN_LEN, BASELINE_VERSION, Baseline, BaselineEntry, BaselineError, BaselineFile,
    BaselineFingerprintTracker, BaselineKey, generate_baseline_secret, normalize_baseline_path,
};

pub use category::{CategoryId, CategoryMeta, CategoryRegistry, DefaultCategoryRegistry};
pub use model::{
    BaseImageSummary, BaseVerdict, BinaryKind, Finding, GitAttribution, GitDiffMode, GitPresence,
    Location, OmittedFindings, ReasonCode, Rule, RuleTestCases, ScanSummary, ScanUnit,
    ValidationContext, ValidationStatus, Verdict, VerificationDecision, VerificationRequest,
};
pub use pipeline::{
    DEFAULT_MAX_FINDINGS_PER_FILE, NameEmailLineMode, PathIgnoreRule, ScanConfig, ScanEngine,
    is_path_excluded, normalize_component_for_scan, pii_header_column_kind,
};
pub use sensitive::{
    RedactedMatch, SensitiveText, hash_bytes_hex, hash_redacted_line, pseudonym_for, pseudonym_key,
    stable_sarif_fingerprint,
};
pub use traits::{
    NoopVerifier, ProgressEvent, ProgressSink, ReportError, Reporter, ReporterFactory,
    ReporterOptions, ReporterRegistry, RulePack, SilentProgressSink, Source, SourceDescriptor,
    SourceError, SourceOptions, SourceRegistry, Validator, Verifier, VerifyError,
};
