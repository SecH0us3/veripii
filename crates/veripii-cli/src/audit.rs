//! Compliance evidence attestation (`veripii audit --attest`).
//!
//! Runs a deterministic, strictly zero-leak compliance scan (refusing
//! `--unsafe-unredacted`), masks PII in file paths and Git branch names using
//! the compiled-in default rules and custom `[[rules]]` (fail-closed), and emits a
//! reproducible JSON attestation bundle (`veripii.attestation/v1`) with SHA-256 digest and
//! Cosign 3.x / SSH signing instructions, plus an optional Markdown report.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;
use sha2::{Digest, Sha256};
use veripii_core::{
    CategoryId, Finding, GitAttribution, NameEmailLineMode, PathIgnoreRule, ReportError, Reporter,
    ScanConfig, ScanEngine, ScanSummary, Source, SourceRegistry, Verdict,
};
use veripii_rules::ScanPreset;
use veripii_sources::{DefaultSourceRegistry, GitHistorySource};

use crate::cli::{CliPreset, GlobalOpts, OutputFormat};
use crate::commands::{
    load_effective_rules_exact, resolve_config_relative_path, resolve_effective_config_path,
};
use crate::fs_atomic::{OverwritePolicy, write_bytes};
use crate::git_blame::{
    BlameEnrichingReporter, FullMasker, GIT_SAFE_CONFIG_ARGS, GitBlameMode, GitBlameResolver,
    build_full_masker, sanitize_git_text,
};
use crate::{build_verifier, global_config, load_baseline, resolve_explicit_ai_model};

const SCHEMA_VERSION: &str = "veripii.attestation/v1";

pub(crate) struct AuditArgs {
    pub(crate) path: PathBuf,
    pub(crate) attest: bool,
    pub(crate) preset: Option<CliPreset>,
    pub(crate) git_history: bool,
    pub(crate) out_json: Option<PathBuf>,
    pub(crate) out_md: Option<PathBuf>,
    pub(crate) out_dir: Option<PathBuf>,
    pub(crate) timestamp: Option<String>,
}

struct AttestationBundle {
    schema_version: &'static str,
    statement: AttestationStatement,
    integrity: AttestationIntegrity,
}

impl AttestationBundle {
    fn to_json_value(&self) -> serde_json::Value {
        json!({
            "schema_version": self.schema_version,
            "statement": self.statement.to_json_value(),
            "integrity": {
                "algorithm": self.integrity.algorithm,
                "statement_sha256": self.integrity.statement_sha256,
                "signing": {
                    "cosign_sign": self.integrity.signing.cosign_sign,
                    "cosign_verify": self.integrity.signing.cosign_verify,
                    "ssh_sign": self.integrity.signing.ssh_sign,
                    "ssh_verify": self.integrity.signing.ssh_verify,
                }
            }
        })
    }
}

struct AttestationStatement {
    tool: ToolInfo,
    generated_at: String,
    compliance: ComplianceInfo,
    subject: SubjectInfo,
    result: ResultInfo,
    findings: Vec<AttestationFinding>,
}

impl AttestationStatement {
    fn to_json_value(&self) -> serde_json::Value {
        let git_val = self.subject.git.as_ref().map(|g| {
            json!({
                "head_commit": g.head_commit,
                "branch": g.branch,
                "dirty": g.dirty,
            })
        });
        let findings_val: Vec<serde_json::Value> = self
            .findings
            .iter()
            .map(|f| {
                let mut obj = serde_json::Map::new();
                obj.insert("rule_id".to_string(), json!(f.rule_id));
                obj.insert("category".to_string(), json!(f.category));
                obj.insert("verdict".to_string(), json!(f.verdict));
                obj.insert("path".to_string(), json!(f.path));
                obj.insert("line".to_string(), json!(f.line));
                obj.insert("column".to_string(), json!(f.column));
                obj.insert("length".to_string(), json!(f.length));
                if let Some(ref fp) = f.fingerprint {
                    obj.insert("fingerprint".to_string(), json!(fp));
                }
                if let Some(ref attr) = f.git_attribution {
                    obj.insert(
                        "git_attribution".to_string(),
                        serde_json::to_value(attr).unwrap_or_default(),
                    );
                }
                serde_json::Value::Object(obj)
            })
            .collect();
        json!({
            "tool": {
                "name": self.tool.name,
                "version": self.tool.version,
            },
            "generated_at": self.generated_at,
            "compliance": {
                "preset": self.compliance.preset,
                "framework": self.compliance.framework,
                "active_rules_count": self.compliance.active_rules_count,
                "active_rules_sha256": self.compliance.active_rules_sha256,
                "config_sha256": self.compliance.config_sha256,
                "deterministic_fingerprints": self.compliance.deterministic_fingerprints,
                "scope": {
                    "only": self.compliance.scope.only,
                    "exclude": self.compliance.scope.exclude,
                    "exclude_paths": self.compliance.scope.exclude_paths,
                    "excluded_output_paths": self.compliance.scope.excluded_output_paths,
                    "no_path_ignores": self.compliance.scope.no_path_ignores,
                    "builtin_path_ignores": self.compliance.scope.builtin_path_ignores,
                    "path_ignores_count": self.compliance.scope.path_ignores_count,
                    "no_ocr": self.compliance.scope.no_ocr,
                    "no_scan_filenames": self.compliance.scope.no_scan_filenames,
                    "extract_containers": self.compliance.scope.extract_containers,
                    "baseline_sha256": self.compliance.scope.baseline_sha256,
                    "allowlist_values_count": self.compliance.scope.allowlist_values_count,
                    "allowlist_hashes_count": self.compliance.scope.allowlist_hashes_count,
                    "git_status_ignore_submodules": self.compliance.scope.git_status_ignore_submodules,
                },
            },
            "subject": {
                "target": self.subject.target,
                "mode": self.subject.mode,
                "git": git_val,
            },
            "result": {
                "status": self.result.status,
                "exit_code": self.result.exit_code,
                "units_scanned": self.result.units_scanned,
                "bytes_scanned": self.result.bytes_scanned,
                "hard_blocks": self.result.hard_blocks,
                "blocks": self.result.blocks,
                "warns": self.result.warns,
                "ignored": self.result.ignored,
                "baseline_ignored": self.result.baseline_ignored,
                "inline_allow_count": self.result.inline_allow_count,
                "path_ignored": self.result.path_ignored,
                "path_ignored_by_reason": self.result.path_ignored_by_reason,
                "skipped": self.result.skipped,
                "skipped_by_reason": self.result.skipped_by_reason,
                "scan_errors": self.result.scan_errors,
                "by_category": self.result.by_category,
                "by_rule": self.result.by_rule,
            },
            "findings": findings_val,
        })
    }
}

struct ToolInfo {
    name: &'static str,
    version: &'static str,
}

struct ComplianceInfo {
    preset: String,
    framework: String,
    active_rules_count: usize,
    active_rules_sha256: String,
    config_sha256: Option<String>,
    deterministic_fingerprints: bool,
    scope: AuditScopeInfo,
}

struct AuditScopeInfo {
    only: Vec<String>,
    exclude: Vec<String>,
    exclude_paths: Vec<String>,
    excluded_output_paths: Vec<String>,
    no_path_ignores: bool,
    builtin_path_ignores: bool,
    path_ignores_count: usize,
    no_ocr: bool,
    no_scan_filenames: bool,
    extract_containers: bool,
    baseline_sha256: Option<String>,
    allowlist_values_count: usize,
    allowlist_hashes_count: usize,
    git_status_ignore_submodules: bool,
}

struct SubjectInfo {
    target: String,
    mode: &'static str,
    git: Option<GitSubject>,
}

struct GitSubject {
    head_commit: Option<String>,
    branch: Option<String>,
    dirty: bool,
}

struct ResultInfo {
    status: &'static str,
    exit_code: i32,
    units_scanned: u64,
    bytes_scanned: u64,
    hard_blocks: usize,
    blocks: usize,
    warns: usize,
    ignored: usize,
    baseline_ignored: usize,
    inline_allow_count: usize,
    path_ignored: usize,
    path_ignored_by_reason: BTreeMap<String, usize>,
    skipped: usize,
    skipped_by_reason: BTreeMap<String, usize>,
    scan_errors: usize,
    by_category: BTreeMap<String, usize>,
    by_rule: BTreeMap<String, usize>,
}

struct AttestationFinding {
    rule_id: String,
    category: CategoryId,
    verdict: Verdict,
    path: String,
    line: Option<u32>,
    column: Option<u32>,
    length: usize,
    fingerprint: Option<String>,
    git_attribution: Option<GitAttribution>,
}

struct AttestationIntegrity {
    algorithm: &'static str,
    statement_sha256: String,
    signing: SigningInstructions,
}

struct SigningInstructions {
    cosign_sign: String,
    cosign_verify: String,
    ssh_sign: String,
    ssh_verify: String,
}

#[derive(Default)]
struct AuditCollector {
    findings: Arc<Mutex<Vec<Finding>>>,
}

impl Reporter for AuditCollector {
    fn write_finding(&mut self, finding: &Finding) -> Result<(), ReportError> {
        if let Ok(mut guard) = self.findings.lock() {
            guard.push(finding.clone());
        }
        Ok(())
    }

    fn finish(&mut self, _summary: &ScanSummary) -> Result<(), ReportError> {
        Ok(())
    }
}

pub(crate) fn run(args: AuditArgs, global: &GlobalOpts) -> i32 {
    if global.unsafe_unredacted {
        eprintln!(
            "error: veripii audit refuses --unsafe-unredacted: compliance attestations must remain strictly zero-leak"
        );
        return 2;
    }

    if !global.reports.is_empty() {
        eprintln!(
            "error: veripii audit does not support --report; use --out-json, --out-md, or --out-dir"
        );
        return 2;
    }

    if global.write_baseline.is_some() {
        eprintln!("error: veripii audit does not support --write-baseline");
        return 2;
    }

    if global.format != OutputFormat::Human {
        eprintln!(
            "error: veripii audit does not support --format; use --attest for JSON, omit for Markdown, or pass --out-json / --out-md / --out-dir"
        );
        return 2;
    }

    if let Some((first, second)) = find_conflicting_cli_presets() {
        eprintln!("error: conflicting --preset values '{first}' and '{second}'");
        return 2;
    }

    if let (Some(g), Some(a)) = (global.preset, args.preset)
        && g != a
    {
        eprintln!(
            "error: conflicting --preset values '{}' (global) and '{}' (audit)",
            ScanPreset::from(g),
            ScanPreset::from(a)
        );
        return 2;
    }

    let generated_at = match args.timestamp.as_deref() {
        Some(ts) => {
            if !is_valid_utc_iso8601(ts) {
                eprintln!("error: invalid --timestamp '{ts}' (expected YYYY-MM-DDTHH:MM:SSZ)");
                return 2;
            }
            ts.to_string()
        }
        None => current_utc_iso8601(),
    };

    if !args.path.exists() {
        eprintln!(
            "error: audit target '{}' does not exist",
            args.path.display()
        );
        return 2;
    }

    let resolved_cfg_path = resolve_effective_config_path(global.config.as_deref());
    let (file_cfg, cats, all_rules) = match load_effective_rules_exact(resolved_cfg_path.as_deref())
    {
        Ok(res) => res,
        Err(msg) => {
            eprintln!("config error: {msg}");
            return 2;
        }
    };

    let parsed_cfg_preset = file_cfg.scan.preset.as_deref().and_then(ScanPreset::parse);
    let effective_preset = args
        .preset
        .or(global.preset)
        .map(Into::into)
        .or(parsed_cfg_preset);
    let preset_defaults = effective_preset
        .map(ScanPreset::scan_defaults)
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
    let enabled_binary_rules = analyzers.enabled_binary_rules;
    let scan_binaries = !enabled_binary_rules.is_empty();
    let total_active_rules = rules.len() + enabled_binary_rules.len();

    if total_active_rules == 0 || (effective_preset.is_some() && rules.is_empty()) {
        eprintln!(
            "error: veripii audit refuses to run with 0 active compliance text rules (check --preset, --only, and --exclude)"
        );
        return 2;
    }

    let mask_root = if args.path.is_dir() {
        args.path.as_path()
    } else {
        args.path.parent().unwrap_or_else(|| Path::new("."))
    };
    // Fail closed: path/branch/author masking must use the compiled-in default rules
    // and the custom `[[rules]]` of the config that the scan uses and of the target's own config.
    let full_masker = match build_full_masker(mask_root, resolved_cfg_path.as_deref()) {
        Ok(m) => m,
        Err(msg) => {
            eprintln!("error: failed to initialize zero-leak PII masker: {msg}");
            return 2;
        }
    };

    let active_rules_sha256 = compute_rules_sha256(&rules, &enabled_binary_rules);
    let config_sha256 = resolved_cfg_path
        .as_deref()
        .and_then(|p| std::fs::read(p).ok())
        .map(|bytes| sha256_hex(&bytes));

    let output_files = collect_exact_output_files(&args);
    let git_subject =
        match collect_git_subject(&args.path, args.git_history, &full_masker, &output_files) {
            Ok(g) => g,
            Err(msg) => {
                eprintln!("error: {msg}");
                return 2;
            }
        };

    let extract_containers = file_cfg.scan.extract_containers.unwrap_or(true);
    let ocr_enabled = !global.no_ocr && file_cfg.scan.ocr.unwrap_or(true);
    veripii_sources::set_ocr_enabled(ocr_enabled);

    let ai_enabled = if global.no_ai {
        false
    } else {
        global.ai || global.ai_model.is_some() || file_cfg.scan.ai_enabled.unwrap_or(false)
    };
    let explicit_ai_model = if ai_enabled {
        match resolve_explicit_ai_model(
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
    let (verifier, _) = match build_verifier(
        ai_enabled,
        explicit_ai_model.as_deref(),
        global.max_ai_calls,
    ) {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("ai model error: {msg}");
            return 2;
        }
    };

    let ai_threshold = global
        .ai_threshold
        .or(file_cfg.scan.ai_threshold)
        .unwrap_or(ScanConfig::default().block_threshold);
    if !ai_threshold.is_finite() || !(0.0..=1.0).contains(&ai_threshold) {
        eprintln!("config error: --ai-threshold must be between 0.0 and 1.0 (got {ai_threshold})");
        return 2;
    }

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
    let fail_on_inline_allow = global.fail_on_inline_allow
        || file_cfg
            .scan
            .fail_on_inline_allow
            .unwrap_or(preset_defaults.fail_on_inline_allow);
    let fail_on_skipped = global.fail_on_skipped
        || file_cfg
            .scan
            .fail_on_skipped
            .unwrap_or(preset_defaults.fail_on_skipped);

    let effective_baseline_path: Option<PathBuf> = if global.no_baseline {
        None
    } else if let Some(ref p) = global.baseline {
        Some(p.clone())
    } else {
        file_cfg
            .scan
            .baseline
            .as_deref()
            .map(|raw| resolve_config_relative_path(resolved_cfg_path.as_deref(), raw))
    };
    let baseline_sha256 = effective_baseline_path
        .as_deref()
        .and_then(|p| std::fs::read(p).ok())
        .map(|bytes| sha256_hex(&bytes));
    let loaded_baseline = match effective_baseline_path {
        Some(ref p) => match load_baseline(p) {
            Ok(b) => Some(std::sync::Arc::new(b)),
            Err(msg) => {
                eprintln!("baseline error ({}): {msg}", p.display());
                return 2;
            }
        },
        None => None,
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
    let allowlist_key = match global_config::load_allowlist_key(&file_cfg.allowlist) {
        Ok(k) => k,
        Err(msg) => {
            eprintln!("config error: {msg}");
            return 2;
        }
    };

    let reported_exclude_paths: Vec<String> = file_cfg
        .scan
        .exclude_paths
        .iter()
        .map(|p| full_masker.mask_text(p))
        .collect();

    let mut effective_exclude_paths = file_cfg.scan.exclude_paths;
    let (excluded_output_paths, excluded_canon_files) = if !args.git_history {
        build_exact_output_exclusions(
            &args.path,
            &output_files,
            &full_masker,
            &mut effective_exclude_paths,
        )
    } else {
        (Vec::new(), BTreeSet::new())
    };

    let allowlist_values_count = file_cfg.allowlist.synthetic_values.len();
    let allowlist_hashes_count = file_cfg.allowlist.value_hashes.len();
    let scope_info = AuditScopeInfo {
        only: global.only.clone(),
        exclude: global.exclude.clone(),
        exclude_paths: reported_exclude_paths,
        excluded_output_paths,
        no_path_ignores: global.no_path_ignores,
        builtin_path_ignores,
        path_ignores_count: path_ignores.len(),
        no_ocr: !ocr_enabled,
        no_scan_filenames: !scan_filenames,
        extract_containers,
        baseline_sha256,
        allowlist_values_count,
        allowlist_hashes_count,
        git_status_ignore_submodules: git_subject.is_some(),
    };

    let scan_cfg = ScanConfig {
        ai_enabled,
        block_threshold: ai_threshold,
        unsafe_unredacted: false,
        decode_base64,
        exclude_paths: effective_exclude_paths,
        custom_synthetic_values: file_cfg.allowlist.synthetic_values,
        custom_synthetic_hashes: file_cfg.allowlist.value_hashes.into_iter().collect(),
        allowlist_key,
        max_ai_calls: global.max_ai_calls,
        scan_binaries,
        enabled_binary_rules: Some(enabled_binary_rules),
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

    let engine = ScanEngine::new(rules, veripii_validators::default_validators())
        .with_all_rules_context(&all_rules);

    let source: Box<dyn Source> = if args.git_history {
        Box::new(GitHistorySource::new(&args.path, None).extract_containers(extract_containers))
    } else {
        let registry = DefaultSourceRegistry::default();
        let target_str = format!("fs://{}", args.path.display());
        let fs_source = match registry.resolve(
            Some(&target_str),
            &veripii_core::SourceOptions {
                skip_containers: !extract_containers,
                ..Default::default()
            },
        ) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: {e}");
                return 2;
            }
        };
        if excluded_canon_files.is_empty() {
            fs_source
        } else {
            Box::new(ExcludingOutputSource {
                inner: fs_source,
                excluded_canon_files,
            })
        }
    };

    let unit_paths = Arc::new(Mutex::new(UnitPaths::default()));
    let source = PathTaggingSource {
        inner: source,
        paths: Arc::clone(&unit_paths),
    };
    let target_root = args.path.canonicalize().ok();

    let collected_findings = Arc::new(Mutex::new(Vec::new()));
    let collector = Box::new(AuditCollector {
        findings: Arc::clone(&collected_findings),
    });
    let inner: Box<dyn Reporter + '_> = if args.git_history {
        match GitBlameResolver::new(
            &args.path,
            GitBlameMode::AllHistory,
            None,
            extract_containers,
            &engine,
            verifier.as_ref(),
            &scan_cfg,
            resolved_cfg_path.as_deref(),
        ) {
            Ok(resolver) => Box::new(BlameEnrichingReporter::new(collector, resolver)),
            Err(msg) => {
                eprintln!("error: {msg}");
                return 2;
            }
        }
    } else {
        collector
    };
    let mut reporter = PathRestoringReporter {
        inner,
        paths: unit_paths,
        format: |path: &Path| {
            format_attestation_path(path, &args.path, target_root.as_deref(), &full_masker)
        },
        formatted: HashMap::new(),
        report_paths: Vec::new(),
    };
    let summary = match engine.run(
        &source,
        verifier.as_ref(),
        &veripii_core::SilentProgressSink,
        &mut reporter,
        &scan_cfg,
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("scan error: {e}");
            return 2;
        }
    };
    let report_paths = std::mem::take(&mut reporter.report_paths);

    if summary.scan_errors > 0 || (fail_on_skipped && summary.skipped > 0) {
        eprintln!(
            "error: audit scan encountered {} scan error(s) and {} skipped file(s)",
            summary.scan_errors, summary.skipped
        );
        return 2;
    }

    let deterministic_fingerprints =
        std::env::var_os("VERIPII_FINGERPRINT_KEY").is_some_and(|v| !v.is_empty());

    let raw_findings = collected_findings
        .lock()
        .map(|mut g| std::mem::take(&mut *g))
        .unwrap_or_default();
    if raw_findings.len() != report_paths.len() {
        eprintln!("error: audit could not collect all findings");
        return 2;
    }
    let mut findings: Vec<AttestationFinding> = raw_findings
        .into_iter()
        .zip(report_paths)
        .map(|(f, masked_path)| {
            let fp = deterministic_fingerprints.then_some(f.redacted.fingerprint);
            AttestationFinding {
                rule_id: f.rule_id,
                category: f.category,
                verdict: f.verdict,
                path: masked_path,
                line: f.location.line,
                column: f.location.column,
                length: f.redacted.length,
                fingerprint: fp,
                git_attribution: f.git_attribution,
            }
        })
        .collect();

    findings.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.column.cmp(&b.column))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.verdict.cmp(&b.verdict))
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });

    let mut by_rule: BTreeMap<String, usize> = BTreeMap::new();
    for f in &findings {
        if !matches!(f.verdict, Verdict::Ignored | Verdict::SuppressedByAi) {
            *by_rule.entry(f.rule_id.clone()).or_insert(0) += 1;
        }
    }

    let raw_exit =
        summary.effective_exit_code(warn_exit_code, fail_on_inline_allow, fail_on_skipped);
    let compliance_exit = if raw_exit == 0 { 0 } else { 1 };
    let status = if compliance_exit == 0 { "PASS" } else { "FAIL" };

    let preset_name = effective_preset
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "default".to_string());
    let framework = preset_framework(effective_preset).to_string();

    let subject_target = full_masker
        .mask_path(&PathBuf::from(sanitize_git_text(
            &args.path.display().to_string(),
        )))
        .replace('\\', "/");

    let statement = AttestationStatement {
        tool: ToolInfo {
            name: "veripii",
            version: env!("CARGO_PKG_VERSION"),
        },
        generated_at,
        compliance: ComplianceInfo {
            preset: preset_name,
            framework,
            active_rules_count: total_active_rules,
            active_rules_sha256,
            config_sha256,
            deterministic_fingerprints,
            scope: scope_info,
        },
        subject: SubjectInfo {
            target: subject_target,
            mode: if args.git_history {
                "git_history"
            } else {
                "filesystem"
            },
            git: git_subject,
        },
        result: ResultInfo {
            status,
            exit_code: compliance_exit,
            units_scanned: summary.units_scanned,
            bytes_scanned: summary.bytes_scanned,
            hard_blocks: summary.hard_blocks,
            blocks: summary.blocks,
            warns: summary.warns,
            ignored: summary.ignored,
            baseline_ignored: summary.baseline_ignored,
            inline_allow_count: summary.inline_allow_count,
            path_ignored: summary.path_ignored,
            path_ignored_by_reason: summary.path_ignored_by_reason,
            skipped: summary.skipped,
            skipped_by_reason: summary.skipped_by_reason,
            scan_errors: summary.scan_errors,
            by_category: summary.by_category,
            by_rule,
        },
        findings,
    };

    let canonical_statement = match serde_json::to_vec(&statement.to_json_value()) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: failed to serialize attestation statement: {e}");
            return 2;
        }
    };
    let statement_sha256 = sha256_hex(&canonical_statement);

    let json_target_name = args
        .out_dir
        .as_ref()
        .map(|_| "attestation.json".to_string())
        .or_else(|| {
            args.out_json
                .as_ref()
                .and_then(|p| p.file_name())
                .map(|n| n.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| "attestation.json".to_string());
    let cosign_bundle_name = format!("{json_target_name}.cosign.bundle");
    let ssh_sig_name = format!("{json_target_name}.sig");

    let bundle = AttestationBundle {
        schema_version: SCHEMA_VERSION,
        statement,
        integrity: AttestationIntegrity {
            algorithm: "sha256",
            statement_sha256: statement_sha256.clone(),
            signing: SigningInstructions {
                cosign_sign: format!(
                    "cosign sign-blob --bundle {} {}",
                    shell_quote(&cosign_bundle_name),
                    shell_quote(&json_target_name)
                ),
                cosign_verify: format!(
                    "cosign verify-blob --bundle {} --certificate-identity 'IDENTITY' --certificate-oidc-issuer 'ISSUER' {}",
                    shell_quote(&cosign_bundle_name),
                    shell_quote(&json_target_name)
                ),
                ssh_sign: format!(
                    "ssh-keygen -Y sign -f ~/.ssh/id_ed25519 -n veripii-attestation {}",
                    shell_quote(&json_target_name)
                ),
                ssh_verify: format!(
                    "ssh-keygen -Y verify -f allowed_signers -I 'signer' -n veripii-attestation -s {} < {}",
                    shell_quote(&ssh_sig_name),
                    shell_quote(&json_target_name)
                ),
            },
        },
    };

    let pretty_json = match serde_json::to_string_pretty(&bundle.to_json_value()) {
        Ok(mut s) => {
            s.push('\n');
            s
        }
        Err(e) => {
            eprintln!("error: failed to serialize attestation bundle: {e}");
            return 2;
        }
    };
    let md_report = render_markdown_report(&bundle);

    if let Some(ref dir) = args.out_dir {
        if let Err(msg) = ensure_safe_directory(dir) {
            eprintln!("error: {msg}");
            return 2;
        }
        let json_path = dir.join("attestation.json");
        let md_path = dir.join("attestation.md");
        let sha_path = dir.join("attestation.sha256");
        let file_sha256 = sha256_hex(pretty_json.as_bytes());
        let sha_content = format!("{file_sha256}  attestation.json\n");

        if let Err(e) = write_bytes(&json_path, pretty_json.as_bytes(), OverwritePolicy::Force) {
            eprintln!("error: failed to write '{}': {e}", json_path.display());
            return 2;
        }
        if let Err(e) = write_bytes(&md_path, md_report.as_bytes(), OverwritePolicy::Force) {
            eprintln!("error: failed to write '{}': {e}", md_path.display());
            return 2;
        }
        if let Err(e) = write_bytes(&sha_path, sha_content.as_bytes(), OverwritePolicy::Force) {
            eprintln!("error: failed to write '{}': {e}", sha_path.display());
            return 2;
        }
    } else {
        if let Some(ref out_json) = args.out_json
            && let Err(e) = write_bytes(out_json, pretty_json.as_bytes(), OverwritePolicy::Force)
        {
            eprintln!("error: failed to write '{}': {e}", out_json.display());
            return 2;
        }
        if let Some(ref out_md) = args.out_md
            && let Err(e) = write_bytes(out_md, md_report.as_bytes(), OverwritePolicy::Force)
        {
            eprintln!("error: failed to write '{}': {e}", out_md.display());
            return 2;
        }
        if args.out_json.is_none() && args.out_md.is_none() {
            if args.attest {
                print!("{pretty_json}");
                if !global.quiet {
                    eprintln!(
                        "audit={status} statement_sha256={statement_sha256} (sign with `cosign sign-blob --bundle` or `ssh-keygen -Y sign -n veripii-attestation`)"
                    );
                }
            } else {
                print!("{md_report}");
            }
        }
    }

    compliance_exit
}

fn collect_exact_output_files(args: &AuditArgs) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if let Some(ref dir) = args.out_dir {
        files.push(dir.join("attestation.json"));
        files.push(dir.join("attestation.json.sig"));
        files.push(dir.join("attestation.json.cosign.bundle"));
        files.push(dir.join("attestation.md"));
        files.push(dir.join("attestation.md.sig"));
        files.push(dir.join("attestation.md.cosign.bundle"));
        files.push(dir.join("attestation.sha256"));
    }
    if let Some(ref p) = args.out_json {
        files.push(p.clone());
        let s = p.to_string_lossy();
        files.push(PathBuf::from(format!("{s}.cosign.bundle")));
        files.push(PathBuf::from(format!("{s}.sig")));
    }
    if let Some(ref p) = args.out_md {
        files.push(p.clone());
        let s = p.to_string_lossy();
        files.push(PathBuf::from(format!("{s}.cosign.bundle")));
        files.push(PathBuf::from(format!("{s}.sig")));
    }
    files
}

fn resolve_lexical_with_canon_ancestor(p: &Path) -> Option<PathBuf> {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(p)
    };
    let mut existing = abs.as_path();
    let mut suffix = Vec::new();
    while !existing.exists() {
        let name = existing.file_name()?.to_os_string();
        suffix.push(name);
        existing = existing.parent()?;
    }
    let mut resolved = existing.canonicalize().ok()?;
    for part in suffix.into_iter().rev() {
        resolved.push(part);
    }
    Some(resolved)
}

fn escape_glob_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '*' => out.push_str("[*]"),
            '?' => out.push_str("[?]"),
            '[' => out.push_str("[[]"),
            ']' => out.push_str("[]]"),
            '{' => out.push_str("[{]"),
            '}' => out.push_str("[}]"),
            _ => out.push(c),
        }
    }
    out
}

fn build_exact_output_exclusions(
    target: &Path,
    output_files: &[PathBuf],
    full_masker: &FullMasker,
    exclude_paths: &mut Vec<String>,
) -> (Vec<String>, BTreeSet<PathBuf>) {
    let Ok(target_canon) = target.canonicalize() else {
        return (Vec::new(), BTreeSet::new());
    };
    let target_is_file = target.is_file();
    let mut excluded_rel = Vec::new();
    let mut excluded_canon = BTreeSet::new();
    for out_file in output_files {
        let Some(cand) = resolve_lexical_with_canon_ancestor(out_file) else {
            continue;
        };
        let rel = if target_is_file {
            if cand == target_canon {
                cand.file_name().map(PathBuf::from)
            } else {
                None
            }
        } else {
            cand.strip_prefix(&target_canon).ok().map(Path::to_path_buf)
        };
        let Some(rel_path) = rel else {
            continue;
        };
        let rel_posix = rel_path.to_string_lossy().replace('\\', "/");
        excluded_rel.push(
            full_masker
                .mask_path(&PathBuf::from(&rel_posix))
                .replace('\\', "/"),
        );

        let cand_posix = cand.to_string_lossy().replace('\\', "/");
        exclude_paths.push(escape_glob_literal(&cand_posix));
        excluded_canon.insert(cand);
    }
    (excluded_rel, excluded_canon)
}

/// Original paths of the scanned units. The engine replaces matches of the scan
/// rules in the paths of findings, but the rules of the full masker need the
/// original text. `PathTaggingSource` puts the number of the path into the
/// `commit_oid` of a unit, the engine copies that field to every finding of the
/// unit, and `PathRestoringReporter` takes the number out again. So the path of
/// a finding is looked up directly and not guessed from its masked form.
#[derive(Default)]
struct UnitPaths {
    entries: Vec<UnitPath>,
    index: HashMap<UnitPath, usize>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct UnitPath {
    path: PathBuf,
    container: Option<PathBuf>,
}

const PATH_TAG: &str = "veripii-audit-path:";

impl UnitPaths {
    fn tag(&mut self, location: &mut veripii_core::Location) {
        let entry = UnitPath {
            path: location.path.clone(),
            container: location.container.clone(),
        };
        let number = *self.index.entry(entry).or_insert_with_key(|entry| {
            self.entries.push(entry.clone());
            self.entries.len() - 1
        });
        let commit = location.commit_oid.take();
        location.commit_oid = Some(match commit {
            Some(oid) => format!("{PATH_TAG}{number}:{oid}"),
            None => format!("{PATH_TAG}{number}"),
        });
    }

    /// Restores `commit_oid` and returns the original of `location.path`, or
    /// `None` when it is not certain.
    fn untag(&self, location: &mut veripii_core::Location) -> Option<PathBuf> {
        let tag = location.commit_oid.as_deref()?.strip_prefix(PATH_TAG)?;
        let (number, oid) = match tag.split_once(':') {
            Some((number, oid)) => (number.parse::<usize>(), Some(oid.to_string())),
            None => (tag.parse::<usize>(), None),
        };
        location.commit_oid = oid;
        let unit = self.entries.get(number.ok()?)?;
        // A finding in a directory name has the path of that directory.
        let depth = location.path.components().count();
        std::iter::once(&unit.path)
            .chain(unit.container.as_ref())
            .filter_map(|raw| {
                let above = raw.components().count().checked_sub(depth)?;
                raw.ancestors().nth(above)
            })
            .find(|raw| is_masked_form_of(&location.path, raw))
            .map(Path::to_path_buf)
    }
}

struct PathTaggingSource {
    inner: Box<dyn Source>,
    paths: Arc<Mutex<UnitPaths>>,
}

impl Source for PathTaggingSource {
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    fn stream(
        &self,
    ) -> Result<
        Box<dyn Iterator<Item = Result<veripii_core::ScanUnit, veripii_core::SourceError>> + Send>,
        veripii_core::SourceError,
    > {
        let paths = Arc::clone(&self.paths);
        let iter = self.inner.stream()?.map(move |res| {
            let mut unit = res?;
            // Without a tag the masked parts of the path are hidden as a whole.
            if let Ok(mut paths) = paths.lock() {
                paths.tag(unit_location_mut(&mut unit));
            }
            Ok(unit)
        });
        Ok(Box::new(iter))
    }

    fn summarize(&self, summary: &mut ScanSummary) {
        self.inner.summarize(summary);
    }

    fn scan_root(&self) -> Option<&Path> {
        self.inner.scan_root()
    }

    fn progress_label(&self) -> Option<String> {
        self.inner.progress_label()
    }
}

/// Gives the findings to `inner` without the tag of `PathTaggingSource`, and
/// adds the masked path for the report to `report_paths`, one per finding.
struct PathRestoringReporter<'a, F> {
    inner: Box<dyn Reporter + 'a>,
    paths: Arc<Mutex<UnitPaths>>,
    /// Masks an original path for the report.
    format: F,
    formatted: HashMap<PathBuf, String>,
    report_paths: Vec<String>,
}

impl<F: Fn(&Path) -> String> Reporter for PathRestoringReporter<'_, F> {
    fn write_finding(&mut self, finding: &Finding) -> Result<(), ReportError> {
        let mut finding = finding.clone();
        let original = self
            .paths
            .lock()
            .ok()
            .and_then(|paths| paths.untag(&mut finding.location))
            .unwrap_or_else(|| hide_masked_components(&finding.location.path));
        let report_path = match self.formatted.get(&original) {
            Some(done) => done.clone(),
            None => {
                let done = (self.format)(&original);
                self.formatted.insert(original, done.clone());
                done
            }
        };
        self.inner.write_finding(&finding)?;
        self.report_paths.push(report_path);
        Ok(())
    }

    fn finish(&mut self, summary: &ScanSummary) -> Result<(), ReportError> {
        self.inner.finish(summary)
    }
}

fn unit_location(unit: &veripii_core::ScanUnit) -> &veripii_core::Location {
    match unit {
        veripii_core::ScanUnit::Text { location, .. }
        | veripii_core::ScanUnit::Correlation { location, .. }
        | veripii_core::ScanUnit::GitMessage { location, .. }
        | veripii_core::ScanUnit::DiffLines { location, .. }
        | veripii_core::ScanUnit::BinaryArtifact { location, .. }
        | veripii_core::ScanUnit::Skipped { location, .. } => location,
    }
}

fn unit_location_mut(unit: &mut veripii_core::ScanUnit) -> &mut veripii_core::Location {
    match unit {
        veripii_core::ScanUnit::Text { location, .. }
        | veripii_core::ScanUnit::Correlation { location, .. }
        | veripii_core::ScanUnit::GitMessage { location, .. }
        | veripii_core::ScanUnit::DiffLines { location, .. }
        | veripii_core::ScanUnit::BinaryArtifact { location, .. }
        | veripii_core::ScanUnit::Skipped { location, .. } => location,
    }
}

const PATH_MARKER: &str = "[REDACTED]";

/// Whether the engine can have made `masked` out of `raw` by replacing parts of
/// path components with `[REDACTED]`.
fn is_masked_form_of(masked: &Path, raw: &Path) -> bool {
    let component_matches = |masked: &str, raw: &str| {
        let Some((first, rest)) = masked.split_once(PATH_MARKER) else {
            return masked == raw;
        };
        let Some(mut raw) = raw.strip_prefix(first) else {
            return false;
        };
        let mut pieces: Vec<&str> = rest.split(PATH_MARKER).collect();
        let last = pieces.pop().unwrap_or("");
        for piece in pieces {
            let Some(at) = raw.find(piece) else {
                return false;
            };
            raw = &raw[at + piece.len()..];
        }
        raw.ends_with(last)
    };
    let mut raw = raw.components();
    masked.components().all(|m| {
        raw.next().is_some_and(|r| {
            component_matches(
                &m.as_os_str().to_string_lossy(),
                &r.as_os_str().to_string_lossy(),
            )
        })
    }) && raw.next().is_none()
}

/// Used when the original path is not known for sure: every component with a
/// replaced part is hidden as a whole, because another rule may match across the
/// replaced part.
fn hide_masked_components(path: &Path) -> PathBuf {
    path.components()
        .map(|c| {
            if c.as_os_str().to_string_lossy().contains(PATH_MARKER) {
                std::path::Component::Normal(PATH_MARKER.as_ref())
            } else {
                c
            }
        })
        .collect()
}

struct ExcludingOutputSource {
    inner: Box<dyn Source>,
    excluded_canon_files: BTreeSet<PathBuf>,
}

impl Source for ExcludingOutputSource {
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    fn stream(
        &self,
    ) -> Result<
        Box<dyn Iterator<Item = Result<veripii_core::ScanUnit, veripii_core::SourceError>> + Send>,
        veripii_core::SourceError,
    > {
        let excluded = self.excluded_canon_files.clone();
        let iter = self.inner.stream()?.filter(move |res| {
            let Ok(unit) = res else {
                return true;
            };
            let loc = unit_location(unit);
            let outer = loc.container.as_deref().unwrap_or(&loc.path);
            let Some(cand) = resolve_lexical_with_canon_ancestor(outer) else {
                return true;
            };
            !excluded.contains(&cand)
        });
        Ok(Box::new(iter))
    }

    fn summarize(&self, summary: &mut ScanSummary) {
        self.inner.summarize(summary);
    }

    fn scan_root(&self) -> Option<&Path> {
        self.inner.scan_root()
    }

    fn progress_label(&self) -> Option<String> {
        self.inner.progress_label()
    }
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

fn find_conflicting_cli_presets() -> Option<(String, String)> {
    let mut seen: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--" {
            break;
        }
        let val = if arg == "--preset" {
            args.next()
        } else {
            arg.strip_prefix("--preset=").map(str::to_string)
        };
        if let Some(v) = val {
            if let Some(ref prev) = seen {
                if prev != &v {
                    return Some((prev.clone(), v));
                }
            } else {
                seen = Some(v);
            }
        }
    }
    None
}

fn ensure_safe_directory(dir: &Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "'{}' is a symlink; refusing to write attestation directory",
                dir.display()
            ));
        }
        if !meta.is_dir() {
            return Err(format!("'{}' exists and is not a directory", dir.display()));
        }
        return Ok(());
    }
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("cannot create directory '{}': {e}", dir.display()))?;
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|e| format!("cannot stat directory '{}': {e}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "'{}' is not a real directory after creation",
            dir.display()
        ));
    }
    Ok(())
}

fn format_attestation_path(
    finding_path: &Path,
    target_path: &Path,
    target_root: Option<&Path>,
    masker: &FullMasker,
) -> String {
    let rel = if target_path.is_file() {
        finding_path
            .file_name()
            .map(PathBuf::from)
            .unwrap_or_else(|| finding_path.to_path_buf())
    } else if let Ok(stripped) = finding_path.strip_prefix(target_path) {
        stripped.to_path_buf()
    } else if let Some(root) = target_root
        && let Ok(canon) = finding_path.canonicalize()
        && let Ok(stripped) = canon.strip_prefix(root)
    {
        stripped.to_path_buf()
    } else {
        finding_path.to_path_buf()
    };

    let masked = masker.mask_path(&rel);
    let posix = masked.replace('\\', "/");
    let stripped = posix.strip_prefix("./").unwrap_or(&posix);
    sanitize_git_text(stripped)
}

fn preset_framework(preset: Option<ScanPreset>) -> &'static str {
    match preset {
        Some(ScanPreset::PciDss) => "PCI-DSS v4.0 (Payment Card Industry Data Security Standard)",
        Some(ScanPreset::Gdpr) => "GDPR (EU General Data Protection Regulation)",
        Some(ScanPreset::Hipaa) => "HIPAA (Health Insurance Portability and Accountability Act)",
        Some(ScanPreset::Strict) => "Strict (All PII, PCI, PHI, and credential categories)",
        None => "Default veripii compliance baseline",
    }
}

fn compute_rules_sha256(
    rules: &[veripii_core::Rule],
    enabled_binary_rules: &std::collections::HashSet<String>,
) -> String {
    let mut entries: Vec<String> = rules
        .iter()
        .map(|r| format!("{}:{}:{}", r.id, r.category.as_str(), r.pattern.as_str()))
        .collect();
    for bin_rule in enabled_binary_rules {
        entries.push(format!("binary:{bin_rule}"));
    }
    entries.sort();
    sha256_hex(entries.join("\n").as_bytes())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Turns bytes printed by git into an environment value without changing them.
#[cfg(unix)]
fn git_bytes_to_os_string(bytes: Vec<u8>) -> Result<OsString, String> {
    use std::os::unix::ffi::OsStringExt;
    Ok(OsString::from_vec(bytes))
}

/// Outside Unix the environment cannot carry arbitrary bytes, so a name that is
/// not UTF-8 is an error: the filter could not be switched off.
#[cfg(not(unix))]
fn git_bytes_to_os_string(bytes: Vec<u8>) -> Result<OsString, String> {
    String::from_utf8(bytes)
        .map(OsString::from)
        .map_err(|_| "a git filter name in the git config is not valid UTF-8".to_string())
}

/// Config overrides that switch off every `filter.<name>.*` command, so that
/// `git status` runs none of them. Fails closed when the names cannot be read.
///
/// Uses `--list` and not `--get-regexp '^filter\.'`: in a UTF-8 locale the
/// regex does not match a key that is not UTF-8, and git leaves it out silently.
fn collect_git_filter_env_overrides(repo_dir: &Path) -> Result<Vec<(OsString, OsString)>, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(GIT_SAFE_CONFIG_ARGS)
        .args([
            "--no-optional-locks",
            "-c",
            "core.hooksPath=/dev/null",
            "config",
            "--list",
            "--name-only",
            "-z",
        ])
        .output()
        .map_err(|e| format!("failed to run git config: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git config failed while listing git filters: {}",
            sanitize_git_text(&String::from_utf8_lossy(&out.stderr))
        ));
    }
    let mut names = BTreeSet::new();
    for key in out.stdout.split(|&b| b == 0) {
        // The name may be empty (`[filter ""]`, used by a `filter=` attribute).
        if let Some(rest) = key.strip_prefix(b"filter.")
            && let Some(dot) = rest.iter().rposition(|&b| b == b'.')
        {
            names.insert(&rest[..dot]);
        }
    }
    let mut entries = Vec::new();
    for name in names {
        for (variable, value) in [
            ("clean", ""),
            ("smudge", ""),
            ("process", ""),
            ("required", "false"),
        ] {
            let key = [b"filter.", name, b".", variable.as_bytes()].concat();
            entries.push((git_bytes_to_os_string(key)?, OsString::from(value)));
        }
    }
    Ok(entries)
}

fn collect_git_subject(
    path: &Path,
    require_git: bool,
    full_masker: &FullMasker,
    output_files: &[PathBuf],
) -> Result<Option<GitSubject>, String> {
    let repo_dir = if path.is_file() {
        path.parent().unwrap_or_else(|| Path::new("."))
    } else {
        path
    };

    let probe = Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(GIT_SAFE_CONFIG_ARGS)
        .args(["--no-optional-locks", "rev-parse", "--is-inside-work-tree"])
        .output();

    let is_git = matches!(
        probe,
        Ok(ref out) if out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == "true"
    );

    if !is_git {
        if require_git {
            return Err(format!(
                "'{}' is not inside a Git repository (--git-history requires a Git repository)",
                path.display()
            ));
        }
        return Ok(None);
    }

    if require_git {
        let shallow_out = Command::new("git")
            .arg("-C")
            .arg(repo_dir)
            .args(GIT_SAFE_CONFIG_ARGS)
            .args([
                "--no-optional-locks",
                "rev-parse",
                "--is-shallow-repository",
            ])
            .output()
            .map_err(|e| format!("failed to check git shallow status: {e}"))?;
        if shallow_out.status.success()
            && String::from_utf8_lossy(&shallow_out.stdout).trim() == "true"
        {
            return Err(
                "veripii audit --git-history refuses shallow clones: full commit history is required for compliance attestation"
                    .to_string(),
            );
        }
    }

    let head_commit = Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(GIT_SAFE_CONFIG_ARGS)
        .args(["--no-optional-locks", "rev-parse", "--verify", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| sanitize_git_text(&String::from_utf8_lossy(&o.stdout)));

    let branch = Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(GIT_SAFE_CONFIG_ARGS)
        .args(["--no-optional-locks", "symbolic-ref", "--short", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| full_masker.mask_text(&String::from_utf8_lossy(&o.stdout)))
        .filter(|s| !s.is_empty());

    let top_level = Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(GIT_SAFE_CONFIG_ARGS)
        .args(["--no-optional-locks", "rev-parse", "--show-toplevel"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            PathBuf::from(String::from_utf8_lossy(&o.stdout).trim())
                .canonicalize()
                .ok()
        });

    let mut excluded_repo_paths = BTreeSet::new();
    if let Some(ref root) = top_level {
        for out_file in output_files {
            if let Some(cand) = resolve_lexical_with_canon_ancestor(out_file)
                && let Ok(rel) = cand.strip_prefix(root)
            {
                excluded_repo_paths.insert(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }

    let filter_env_entries = collect_git_filter_env_overrides(repo_dir)?;
    let mut status_cmd = Command::new("git");
    status_cmd
        .arg("-C")
        .arg(repo_dir)
        .args(GIT_SAFE_CONFIG_ARGS)
        .args([
            "--no-optional-locks",
            "-c",
            "core.hooksPath=/dev/null",
            "status",
            "--porcelain",
            "-z",
            "-uall",
            "--ignore-submodules=all",
        ]);
    if !filter_env_entries.is_empty() {
        status_cmd.env("GIT_CONFIG_COUNT", filter_env_entries.len().to_string());
        for (idx, (k, v)) in filter_env_entries.iter().enumerate() {
            status_cmd.env(format!("GIT_CONFIG_KEY_{idx}"), k);
            status_cmd.env(format!("GIT_CONFIG_VALUE_{idx}"), v);
        }
    }
    let status_out = status_cmd
        .output()
        .map_err(|e| format!("failed to run git status: {e}"))?;
    if !status_out.status.success() {
        let stderr = String::from_utf8_lossy(&status_out.stderr)
            .trim()
            .to_string();
        return Err(format!(
            "git status failed while inspecting repository dirty state: {stderr}"
        ));
    }
    let dirty = has_non_excluded_git_status(&status_out.stdout, &excluded_repo_paths);

    Ok(Some(GitSubject {
        head_commit,
        branch,
        dirty,
    }))
}

fn has_non_excluded_git_status(stdout: &[u8], excluded_repo_paths: &BTreeSet<String>) -> bool {
    let mut tokens = stdout.split(|&b| b == 0);
    while let Some(entry) = tokens.next() {
        if entry.is_empty() {
            continue;
        }
        let s = String::from_utf8_lossy(entry);
        let status_code = s.get(..2).unwrap_or("");
        let path = s.get(3..).unwrap_or("").replace('\\', "/");
        if status_code.starts_with('R') || status_code.starts_with('C') {
            let _ = tokens.next();
        }
        if !excluded_repo_paths.contains(&path) {
            return true;
        }
    }
    false
}

fn escape_md_inline(s: &str) -> String {
    let clean = sanitize_git_text(s);
    clean
        .replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('`', "\\`")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('[', "\\[")
        .replace(']', "\\]")
        .replace('(', "\\(")
        .replace(')', "\\)")
        .replace('@', "&#64;")
}

fn render_markdown_report(bundle: &AttestationBundle) -> String {
    let st = &bundle.statement;
    let mut out = String::new();
    out.push_str(&format!(
        "# veripii Compliance Audit Report — {}\n\n",
        st.result.status
    ));
    out.push_str(&format!(
        "- **Schema:** `{}`\n\
         - **Status:** `{}` (`exit={}`)\n\
         - **Preset:** `{}` ({})\n\
         - **Active rules:** {}\n\
         - **Generated at:** `{}`\n\
         - **Tool:** `{} {}`\n\
         - **Target:** `{}` (`{}`)\n",
        bundle.schema_version,
        st.result.status,
        st.result.exit_code,
        escape_md_inline(&st.compliance.preset),
        escape_md_inline(&st.compliance.framework),
        st.compliance.active_rules_count,
        escape_md_inline(&st.generated_at),
        st.tool.name,
        st.tool.version,
        escape_md_inline(&st.subject.target),
        st.subject.mode,
    ));

    if let Some(ref git) = st.subject.git {
        out.push_str(&format!(
            "- **Git:** commit={}, branch={}, dirty={}\n",
            git.head_commit
                .as_deref()
                .map(escape_md_inline)
                .unwrap_or_else(|| "none".to_string()),
            git.branch
                .as_deref()
                .map(escape_md_inline)
                .unwrap_or_else(|| "detached".to_string()),
            git.dirty
        ));
    }

    let sc = &st.compliance.scope;
    out.push_str("\n## Scope & Exclusions\n\n");
    out.push_str("| Setting | Value |\n| :--- | :--- |\n");
    let fmt_list = |items: &[String], empty_label: &str| -> String {
        if items.is_empty() {
            empty_label.to_string()
        } else {
            items
                .iter()
                .map(|i| format!("`{}`", escape_md_inline(i)))
                .collect::<Vec<_>>()
                .join(", ")
        }
    };
    out.push_str(&format!("| `--only` | {} |\n", fmt_list(&sc.only, "all")));
    out.push_str(&format!(
        "| `--exclude` | {} |\n",
        fmt_list(&sc.exclude, "none")
    ));
    out.push_str(&format!(
        "| `exclude_paths` | {} |\n",
        fmt_list(&sc.exclude_paths, "none")
    ));
    out.push_str(&format!(
        "| `excluded_output_paths` | {} |\n",
        fmt_list(&sc.excluded_output_paths, "none")
    ));
    out.push_str(&format!(
        "| `no_path_ignores` / `builtin_path_ignores` | {} / {} |\n",
        sc.no_path_ignores, sc.builtin_path_ignores
    ));
    out.push_str(&format!(
        "| `path_ignores` rules | {} |\n",
        sc.path_ignores_count
    ));
    out.push_str(&format!(
        "| `no_ocr` / `no_scan_filenames` / `extract_containers` | {} / {} / {} |\n",
        sc.no_ocr, sc.no_scan_filenames, sc.extract_containers
    ));
    out.push_str(&format!(
        "| `baseline_sha256` | {} |\n",
        sc.baseline_sha256
            .as_deref()
            .map(escape_md_inline)
            .unwrap_or_else(|| "none".to_string())
    ));
    out.push_str(&format!(
        "| `allowlist_values_count` / `allowlist_hashes_count` | {} / {} |\n",
        sc.allowlist_values_count, sc.allowlist_hashes_count
    ));
    out.push_str(&format!(
        "| `git_status_ignore_submodules` | {} |\n",
        sc.git_status_ignore_submodules
    ));

    out.push_str("\n## Scan Metrics\n\n");
    out.push_str("| Metric | Value |\n| :--- | ---: |\n");
    out.push_str(&format!(
        "| Units scanned | {} |\n",
        st.result.units_scanned
    ));
    out.push_str(&format!(
        "| Bytes scanned | {} |\n",
        st.result.bytes_scanned
    ));
    out.push_str(&format!("| Hard Blocks | {} |\n", st.result.hard_blocks));
    out.push_str(&format!("| Blocks | {} |\n", st.result.blocks));
    out.push_str(&format!("| Warns | {} |\n", st.result.warns));
    out.push_str(&format!("| Ignored | {} |\n", st.result.ignored));
    out.push_str(&format!(
        "| Baseline Ignored | {} |\n",
        st.result.baseline_ignored
    ));
    out.push_str(&format!(
        "| Inline Allow Count | {} |\n",
        st.result.inline_allow_count
    ));
    out.push_str(&format!("| Path Ignored | {} |\n", st.result.path_ignored));
    out.push_str(&format!("| Skipped | {} |\n", st.result.skipped));

    if !st.result.by_category.is_empty() || !st.result.by_rule.is_empty() {
        out.push_str("\n## Findings Breakdown\n\n");
        if !st.result.by_category.is_empty() {
            out.push_str("| Category | Count |\n| :--- | ---: |\n");
            for (cat, cnt) in &st.result.by_category {
                out.push_str(&format!("| {} | {} |\n", escape_md_inline(cat), cnt));
            }
            out.push('\n');
        }
        if !st.result.by_rule.is_empty() {
            out.push_str("| Rule | Count |\n| :--- | ---: |\n");
            for (rule, cnt) in &st.result.by_rule {
                out.push_str(&format!("| {} | {} |\n", escape_md_inline(rule), cnt));
            }
            out.push('\n');
        }
    }

    if !st.findings.is_empty() {
        out.push_str("## Findings (Zero-Leak Redacted)\n\n");
        out.push_str("| Verdict | Rule | Category | Path | Location | Fingerprint |\n");
        out.push_str("| :--- | :--- | :--- | :--- | :--- | :--- |\n");
        for f in &st.findings {
            let loc = match (f.line, f.column) {
                (Some(l), Some(c)) => format!("{l}:{c}"),
                (Some(l), None) => format!("{l}"),
                _ => "-".to_string(),
            };
            let fp = f
                .fingerprint
                .as_deref()
                .map(escape_md_inline)
                .unwrap_or_else(|| "ephemeral".to_string());
            out.push_str(&format!(
                "| {:?} | {} | {} | {} | {} | {} |\n",
                f.verdict,
                escape_md_inline(&f.rule_id),
                escape_md_inline(f.category.as_str()),
                escape_md_inline(&f.path),
                loc,
                fp,
            ));
        }
        out.push('\n');
    }

    out.push_str("## Integrity & Signing\n\n");
    out.push_str(&format!(
        "- **statement_sha256:** `{}`\n\
         - **active_rules_sha256:** `{}`\n\n\
         ```sh\n\
         # Cosign\n\
         {}\n\
         {}\n\n\
         # SSH\n\
         {}\n\
         {}\n\
         ```\n",
        bundle.integrity.statement_sha256,
        st.compliance.active_rules_sha256,
        bundle.integrity.signing.cosign_sign,
        bundle.integrity.signing.cosign_verify,
        bundle.integrity.signing.ssh_sign,
        bundle.integrity.signing.ssh_verify,
    ));

    out
}

pub(crate) fn is_valid_utc_iso8601(ts: &str) -> bool {
    let b = ts.as_bytes();
    if b.len() != 20 {
        return false;
    }
    if b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return false;
    }
    let Ok(year) = ts[0..4].parse::<i64>() else {
        return false;
    };
    let Ok(month) = ts[5..7].parse::<u32>() else {
        return false;
    };
    let Ok(day) = ts[8..10].parse::<u32>() else {
        return false;
    };
    let Ok(hour) = ts[11..13].parse::<u32>() else {
        return false;
    };
    let Ok(min) = ts[14..16].parse::<u32>() else {
        return false;
    };
    let Ok(sec) = ts[17..19].parse::<u32>() else {
        return false;
    };
    if !(1..=12).contains(&month) || hour > 23 || min > 59 || sec > 59 {
        return false;
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => return false,
    };
    (1..=max_day).contains(&day)
}

fn current_utc_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    format_unix_utc(secs)
}

/// Converts Unix epoch seconds to `YYYY-MM-DDTHH:MM:SSZ` using Howard Hinnant's civil-from-days algorithm.
fn format_unix_utc(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_utc_formatter_matches_known_dates() {
        assert_eq!(format_unix_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_utc(1_767_225_600), "2026-01-01T00:00:00Z");
    }

    #[test]
    fn iso8601_validator_checks_calendar_bounds() {
        assert!(is_valid_utc_iso8601("2026-01-01T00:00:00Z"));
        assert!(is_valid_utc_iso8601("2024-02-29T23:59:59Z"));
        assert!(!is_valid_utc_iso8601("2025-02-29T00:00:00Z"));
        assert!(!is_valid_utc_iso8601("2026-13-01T00:00:00Z"));
        assert!(!is_valid_utc_iso8601("2026-01-01T00:00:00"));
    }

    #[test]
    fn markdown_escaping_neutralizes_injection() {
        let escaped = escape_md_inline("feat/a|b`<script>alert(1)</script>[x](y)@bob\x1b[31m");
        assert!(!escaped.contains('|') || escaped.contains("\\|"));
        assert!(!escaped.contains('<'));
        assert!(!escaped.contains('>'));
        assert!(!escaped.contains('\x1b'));
        assert!(!escaped.contains('@'));
        assert!(escaped.contains("\\[x\\]\\(y\\)"));
    }

    #[test]
    fn shell_quote_escapes_single_quotes_and_spaces() {
        assert_eq!(shell_quote("a'b c.json"), "'a'\"'\"'b c.json'");
    }

    #[test]
    fn escape_glob_literal_escapes_metacharacters() {
        assert_eq!(
            escape_glob_literal("a/*/b{c}?[0]"),
            "a/[*]/b[{]c[}][?][[]0[]]"
        );
    }

    fn location(path: &str, container: Option<&str>, oid: Option<&str>) -> veripii_core::Location {
        veripii_core::Location {
            path: PathBuf::from(path),
            line: None,
            column: None,
            commit_oid: oid.map(str::to_string),
            is_binary: false,
            container: container.map(PathBuf::from),
        }
    }

    #[test]
    fn masked_paths_are_bound_to_the_unit_they_come_from() {
        let mut paths = UnitPaths::default();
        // All of these could be the original of `d/x-[REDACTED].txt`.
        let raw = ["d/x-AAA.txt", "d/x-BBB.txt", "d/x-plain.txt"];
        let tagged: Vec<_> = raw
            .iter()
            .map(|path| {
                let mut unit = location(path, None, Some("c0ffee"));
                paths.tag(&mut unit);
                unit
            })
            .collect();
        for (mut found, raw) in tagged.into_iter().zip(raw) {
            found.path = PathBuf::from("d/x-[REDACTED].txt");
            assert_eq!(paths.untag(&mut found), Some(PathBuf::from(raw)));
            assert_eq!(found.commit_oid.as_deref(), Some("c0ffee"));
        }

        // The same path in many commits is kept once.
        for oid in [None, Some("a"), Some("b")] {
            let mut unit = location("d/x-AAA.txt", None, oid);
            paths.tag(&mut unit);
            assert_eq!(paths.untag(&mut unit), Some(PathBuf::from("d/x-AAA.txt")));
            assert_eq!(unit.commit_oid.as_deref(), oid);
        }
        assert_eq!(paths.entries.len(), 3);

        // A directory name, and the file that holds an archive entry.
        let mut unit = location("AAA/b.zip!/c/d.txt", Some("AAA/b.zip"), None);
        paths.tag(&mut unit);
        for (masked, raw) in [("[REDACTED]", "AAA"), ("[REDACTED]/b.zip", "AAA/b.zip")] {
            let mut found = unit.clone();
            found.path = PathBuf::from(masked);
            assert_eq!(paths.untag(&mut found), Some(PathBuf::from(raw)));
        }
    }

    #[test]
    fn uncertain_original_paths_are_not_returned() {
        let mut paths = UnitPaths::default();
        let mut unit = location("d/x-AAA-y.txt", None, None);
        paths.tag(&mut unit);
        let tag = unit.commit_oid.clone();
        for (path, oid) in [
            // Not a masked form of the path of the unit.
            ("d/z-[REDACTED]-y.txt", tag.as_deref()),
            ("d/e/x-[REDACTED]-y.txt", tag.as_deref()),
            // No tag, or a number that does not exist.
            ("d/x-[REDACTED]-y.txt", None),
            ("d/x-[REDACTED]-y.txt", Some("c0ffee")),
            ("d/x-[REDACTED]-y.txt", Some("veripii-audit-path:7")),
        ] {
            assert_eq!(paths.untag(&mut location(path, None, oid)), None, "{path}");
        }
        assert_eq!(
            hide_masked_components(Path::new("d/x-[REDACTED]-PRIVATE.txt")),
            PathBuf::from("d/[REDACTED]")
        );
    }

    #[test]
    fn masked_form_matches_only_possible_originals() {
        let check = |masked: &str, raw: &str| is_masked_form_of(Path::new(masked), Path::new(raw));
        assert!(check("a/[REDACTED]", "a/anything"));
        assert!(check("a/x-[REDACTED]_[REDACTED].txt", "a/x-1_2.txt"));
        assert!(!check("a/x-[REDACTED]_[REDACTED].txt", "a/x-12.txt"));
        assert!(!check("a/[REDACTED]", "a/b/c"));
        assert!(!check("a/[REDACTED]/c", "a/b"));
        assert!(!check("a/xy[REDACTED]yz", "a/xyz"));
    }
}
