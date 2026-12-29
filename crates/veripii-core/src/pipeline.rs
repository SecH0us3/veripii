use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use base64::Engine as _;
use bstr::ByteSlice;
use globset::{Glob, GlobSet, GlobSetBuilder};
use rayon::prelude::*;
use regex::bytes::{Regex, RegexSet, RegexSetBuilder};

use crate::baseline::{Baseline, BaselineFingerprintTracker, BaselineKey};
use crate::category::CategoryId;
use crate::model::{
    BaseVerdict, Finding, Location, OmittedFindings, Rule, ScanSummary, ScanUnit,
    ValidationContext, ValidationStatus, Verdict, VerificationRequest,
};
use crate::sensitive::{RedactedMatch, SensitiveText, hash_redacted_line};
use crate::traits::{ProgressEvent, ProgressSink, Reporter, Source, Validator, Verifier};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NameEmailLineMode {
    #[default]
    Block,
    Warn,
    Off,
}

#[derive(Debug, Clone)]
pub struct PathIgnoreRule {
    pub paths: Vec<String>,
    pub rules: Vec<String>,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub ai_enabled: bool,
    pub unsafe_unredacted: bool,
    pub decode_base64: bool,
    pub exclude_paths: Vec<String>,
    pub custom_synthetic_values: Vec<String>,
    pub custom_synthetic_hashes: HashSet<String>,
    pub allowlist_key: Option<BaselineKey>,
    pub block_threshold: f32,
    pub suppress_threshold: f32,
    pub max_ai_calls: usize,
    pub scan_binaries: bool,
    pub enabled_binary_rules: Option<HashSet<String>>,
    pub enabled_composite_rules: Option<HashSet<String>>,
    pub scan_commit_trailers: bool,
    pub builtin_path_ignores: bool,
    pub no_path_ignores: bool,
    pub path_ignores: Vec<PathIgnoreRule>,
    pub name_email_line: NameEmailLineMode,
    pub effective_flags_summary: Option<String>,
    /// Findings of one rule and verdict listed per file; the rest are only
    /// counted (`ScanSummary::omitted`). `0` lists them all.
    pub max_findings_per_file: usize,
    /// Scan file and directory names for PII/PCI (default: true).
    pub scan_filenames: bool,
    /// Optional baseline of known finding fingerprints to suppress as `IGNORED`.
    pub baseline: Option<Arc<Baseline>>,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            ai_enabled: false,
            unsafe_unredacted: false,
            decode_base64: false,
            exclude_paths: Vec::new(),
            custom_synthetic_values: Vec::new(),
            custom_synthetic_hashes: HashSet::new(),
            allowlist_key: None,
            block_threshold: 0.85,
            suppress_threshold: 0.10,
            max_ai_calls: 500,
            scan_binaries: true,
            enabled_binary_rules: None,
            enabled_composite_rules: None,
            scan_commit_trailers: false,
            builtin_path_ignores: true,
            no_path_ignores: false,
            path_ignores: Vec::new(),
            name_email_line: NameEmailLineMode::Block,
            effective_flags_summary: None,
            max_findings_per_file: DEFAULT_MAX_FINDINGS_PER_FILE,
            scan_filenames: true,
            baseline: None,
        }
    }
}

impl ScanConfig {
    pub fn is_binary_rule_enabled(&self, rule_id: &str) -> bool {
        if !self.scan_binaries {
            return false;
        }
        match &self.enabled_binary_rules {
            Some(set) => set.contains(rule_id),
            None => true,
        }
    }

    pub fn is_composite_rule_enabled(&self, rule_id: &str) -> bool {
        match &self.enabled_composite_rules {
            Some(set) => set.contains(rule_id),
            None => true,
        }
    }
}

struct CompiledPathIgnore {
    glob_set: GlobSet,
    rules: HashSet<String>,
    reason: String,
}

/// A database export with a card or an email on every line would otherwise
/// list millions of findings: a report nobody reads and a SARIF file that
/// code scanning refuses.
pub const DEFAULT_MAX_FINDINGS_PER_FILE: usize = 100;

struct BufferedUncertain {
    finding: Finding,
    context_window: SensitiveText,
    context_hash: [u8; 32],
}

/// Texts from this size on are checked in parallel by ranges of lines.
const PARALLEL_TEXT_BYTES: usize = 1024 * 1024;
/// About this many bytes of lines per range.
const PARALLEL_PART_BYTES: usize = 256 * 1024;

/// Findings of one range of lines and the emails it saw.
type TextPart = (UnitScanOutput, HashSet<[u8; 32]>);

/// A text unit split into lines, shared by the ranges checked in parallel.
#[derive(Clone, Copy)]
struct TextLines<'a> {
    location: &'a Location,
    lines: &'a [&'a [u8]],
    base_line: u32,
    added_set: Option<&'a HashSet<u32>>,
    header_line: Option<&'a [u8]>,
    skippable_trailers: &'a HashSet<usize>,
}

/// Ranges of line indexes of about `part_bytes` bytes each.
fn line_ranges(lines: &[&[u8]], part_bytes: usize) -> Vec<std::ops::Range<usize>> {
    let mut ranges = Vec::new();
    let mut start = 0;
    let mut bytes = 0;
    for (i, line) in lines.iter().enumerate() {
        bytes += line.len() + 1;
        if bytes >= part_bytes {
            ranges.push(start..i + 1);
            start = i + 1;
            bytes = 0;
        }
    }
    if start < lines.len() {
        ranges.push(start..lines.len());
    }
    ranges
}

/// `max_findings_per_file` across the parts of one file: a large file is
/// read as several units.
#[derive(Default)]
struct FileCaps {
    cap: usize,
    kept: HashMap<(String, String, Option<Verdict>), usize>,
    omitted: BTreeMap<(String, String, Verdict), (CategoryId, usize)>,
}

impl FileCaps {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            ..Self::default()
        }
    }

    fn take(&mut self, path: &str, finding: &Finding, verdict: Option<Verdict>) -> bool {
        if self.cap == 0 || finding.inline_allowed == Some(true) {
            return true;
        }
        let kept = self
            .kept
            .entry((path.to_string(), finding.rule_id.clone(), verdict))
            .or_insert(0);
        if *kept < self.cap {
            *kept += 1;
            return true;
        }
        let verdict = verdict.unwrap_or(Verdict::Warn);
        self.add(
            path,
            finding.rule_id.clone(),
            verdict,
            finding.category.clone(),
            1,
        );
        false
    }

    fn admit(&mut self, path: &str, finding: &Finding) -> bool {
        self.take(path, finding, Some(finding.verdict))
    }

    /// An uncertain finding, before WARN or AI decides; past the cap it
    /// counts as WARN.
    fn admit_undecided(&mut self, path: &str, finding: &Finding) -> bool {
        self.take(path, finding, None)
    }

    fn add(
        &mut self,
        path: &str,
        rule_id: String,
        verdict: Verdict,
        category: CategoryId,
        count: usize,
    ) {
        self.omitted
            .entry((path.to_string(), rule_id, verdict))
            .or_insert_with(|| (category, 0))
            .1 += count;
    }

    fn record(self, summary: &mut ScanSummary) {
        for ((path, rule_id, verdict), (category, count)) in self.omitted {
            let omitted = OmittedFindings {
                path,
                rule_id,
                verdict,
                count,
            };
            summary.record_omitted(omitted, &category);
        }
    }
}

#[derive(Default)]
struct UnitScanOutput {
    unit_path: PathBuf,
    bytes_scanned: u64,
    findings: Vec<Finding>,
    uncertain: Vec<BufferedUncertain>,
    commit_trailers_skipped: usize,
    path_ignored_by_reason: BTreeMap<String, usize>,
    /// `ScanConfig::max_findings_per_file`; `0` keeps every finding.
    cap: usize,
    /// Findings kept so far, by rule and verdict (`None`: not yet decided).
    kept: HashMap<(String, Option<Verdict>), usize>,
    /// Findings past the cap: rule, final verdict, category and count.
    omitted: BTreeMap<(String, Verdict), (CategoryId, usize)>,
}

impl UnitScanOutput {
    fn with_cap(cap: usize) -> Self {
        Self {
            cap,
            ..Self::default()
        }
    }

    /// Whether a finding is listed. Past the cap it is only counted, under
    /// the verdict it gets (an undecided one counts as WARN, unverified).
    fn admit(
        &mut self,
        rule_id: &str,
        verdict: Option<Verdict>,
        category: &CategoryId,
        inline_allowed: bool,
    ) -> bool {
        // `veripii:allow` findings are few and counted on their own.
        if self.cap == 0 || inline_allowed {
            return true;
        }
        let kept = self.kept.entry((rule_id.to_string(), verdict)).or_insert(0);
        if *kept < self.cap {
            *kept += 1;
            return true;
        }
        let verdict = verdict.unwrap_or(Verdict::Warn);
        self.omitted
            .entry((rule_id.to_string(), verdict))
            .or_insert_with(|| (category.clone(), 0))
            .1 += 1;
        false
    }

    /// Adds a part of the same unit checked separately, in order.
    fn absorb(&mut self, part: UnitScanOutput) {
        self.findings.extend(part.findings);
        self.uncertain.extend(part.uncertain);
        self.commit_trailers_skipped += part.commit_trailers_skipped;
        for (reason, count) in part.path_ignored_by_reason {
            *self.path_ignored_by_reason.entry(reason).or_insert(0) += count;
        }
        for (key, (category, count)) in part.omitted {
            self.omitted.entry(key).or_insert_with(|| (category, 0)).1 += count;
        }
    }

    fn push_finding(&mut self, finding: Finding) {
        if self.admit(
            &finding.rule_id,
            Some(finding.verdict),
            &finding.category,
            finding.inline_allowed == Some(true),
        ) {
            self.findings.push(finding);
        }
    }

    fn push_uncertain(&mut self, item: BufferedUncertain) {
        if self.admit(
            &item.finding.rule_id,
            None,
            &item.finding.category,
            item.finding.inline_allowed == Some(true),
        ) {
            self.uncertain.push(item);
        }
    }
}

pub struct ScanEngine {
    rules: Vec<Rule>,
    all_rule_patterns: Vec<(String, Regex)>,
    known_rule_ids: HashSet<String>,
    validators: HashMap<String, Arc<dyn Validator>>,
    prefilter_ac: Option<AhoCorasick>,
    /// Для каждого паттерна в prefilter_ac — индекс правила.
    prefilter_rule_map: Vec<usize>,
    /// Не-ASCII литералы (нижний регистр) для кириллицы/UTF-8 в любом регистре.
    unicode_prefilter_ac: Option<AhoCorasick>,
    unicode_prefilter_rule_map: Vec<usize>,
    /// Индексы ASCII-правил без prefilter_literals (без `-`, без Unicode `\p{}`).
    always_ascii_rules: Vec<usize>,
    /// Быстрый ASCII-префильтр (`unicode(false)`) для always_ascii_rules.
    always_ascii_regex_set: Option<RegexSet>,
    /// Индексы дефисных правил без prefilter_literals (`us.ssn_dashed`, `us.itin`, `recovery.bitlocker_key`).
    always_dashed_rules: Vec<usize>,
    /// RegexSet для дефисных правил (проверяется только при наличии `-`).
    always_dashed_regex_set: Option<RegexSet>,
    /// Индекс правила `contact.person_full_name` (вынесено из общего RegexSet за O(N) byte pre-check).
    always_person_full_name_idx: Option<usize>,
    /// Индекс правила `crypto.bip39_mnemonic` (вынесено за O(N) byte pre-check).
    always_bip39_mnemonic_idx: Option<usize>,
    /// Прочие правила без prefilter_literals (например, пользовательские Unicode-правила).
    always_unicode_rules: Vec<usize>,
    always_unicode_regex_set: Option<RegexSet>,
    /// Отдельный крошечный AC для ленивой проверки prev_line только для `recovery.apple_filevault_key`.
    filevault_prev_ac: Option<(usize, AhoCorasick)>,
    /// Предварительно собранный безопасный префильтр для редактирования по всем правилам.
    redaction_prefilter: RedactionPrefilter,
    /// Предварительно токенизированные context_keywords для каждого правила.
    rule_context_tokens: Vec<Vec<Vec<String>>>,
    base64_re: Regex,
    jwt_re: Regex,
}

impl ScanEngine {
    pub fn new(rules: Vec<Rule>, validators: HashMap<String, Arc<dyn Validator>>) -> Self {
        let mut literals = Vec::new();
        let mut rule_map = Vec::new();
        let mut unicode_literals = Vec::new();
        let mut unicode_rule_map = Vec::new();
        let mut always_ascii_rules = Vec::new();
        let mut always_ascii_patterns = Vec::new();
        let mut always_dashed_rules = Vec::new();
        let mut always_dashed_patterns = Vec::new();
        let mut always_person_full_name_idx = None;
        let mut always_bip39_mnemonic_idx = None;
        let mut always_unicode_rules = Vec::new();
        let mut always_unicode_patterns = Vec::new();
        let mut rule_context_tokens = Vec::with_capacity(rules.len());

        for (idx, rule) in rules.iter().enumerate() {
            let kw_tokens = rule
                .context_keywords
                .iter()
                .map(|kw| tokenize_identifiers(kw))
                .filter(|toks| !toks.is_empty())
                .collect();
            rule_context_tokens.push(kw_tokens);

            if rule.prefilter_literals.is_empty() {
                if rule.id == "contact.person_full_name" {
                    always_person_full_name_idx = Some(idx);
                } else if rule.id == "crypto.bip39_mnemonic" {
                    always_bip39_mnemonic_idx = Some(idx);
                } else if matches!(
                    rule.id.as_str(),
                    "us.ssn_dashed" | "us.itin" | "recovery.bitlocker_key"
                ) {
                    always_dashed_rules.push(idx);
                    always_dashed_patterns.push(rule.pattern.as_str().to_string());
                } else if is_guaranteed_ascii_superset_pattern(&rule.id, rule.pattern.as_str()) {
                    always_ascii_rules.push(idx);
                    always_ascii_patterns.push(rule.pattern.as_str().to_string());
                } else {
                    always_unicode_rules.push(idx);
                    always_unicode_patterns.push(rule.pattern.as_str().to_string());
                }
            } else {
                for lit in &rule.prefilter_literals {
                    if lit.is_ascii() {
                        literals.push(lit.clone());
                        rule_map.push(idx);
                    } else {
                        unicode_literals.push(lit.to_lowercase());
                        unicode_rule_map.push(idx);
                    }
                }
            }
        }

        let prefilter_ac = if literals.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .ascii_case_insensitive(true)
                    .match_kind(MatchKind::Standard)
                    .build(&literals)
                    .expect("valid prefilter literals"),
            )
        };

        let unicode_prefilter_ac = if unicode_literals.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .match_kind(MatchKind::Standard)
                    .build(&unicode_literals)
                    .expect("valid unicode prefilter literals"),
            )
        };

        let always_ascii_regex_set = if always_ascii_patterns.is_empty() {
            None
        } else {
            Some(
                RegexSetBuilder::new(&always_ascii_patterns)
                    .unicode(false)
                    .build()
                    .expect("valid always_check ascii regexes"),
            )
        };

        let always_dashed_regex_set = if always_dashed_patterns.is_empty() {
            None
        } else {
            Some(RegexSet::new(&always_dashed_patterns).expect("valid always_check dashed regexes"))
        };

        let always_unicode_regex_set = if always_unicode_patterns.is_empty() {
            None
        } else {
            Some(
                RegexSet::new(&always_unicode_patterns)
                    .expect("valid always_check unicode regexes"),
            )
        };

        let filevault_prev_ac = rules
            .iter()
            .enumerate()
            .find(|(_, r)| {
                r.id == "recovery.apple_filevault_key" && !r.prefilter_literals.is_empty()
            })
            .map(|(idx, r)| {
                let ac = AhoCorasickBuilder::new()
                    .ascii_case_insensitive(true)
                    .match_kind(MatchKind::Standard)
                    .build(&r.prefilter_literals)
                    .expect("valid filevault prefilter literals");
                (idx, ac)
            });

        let redaction_prefilter = RedactionPrefilter::new(&rules);

        let all_rule_patterns: Vec<(String, Regex)> = rules
            .iter()
            .map(|r| (r.id.clone(), r.pattern.clone()))
            .collect();
        let mut known_rule_ids: HashSet<String> = rules.iter().map(|r| r.id.clone()).collect();
        for id in [
            "composite.multi_pii_line",
            "composite.pii_table_dump",
            "composite.bulk_emails",
            "binary.sqlite_db",
            "binary.pg_dump",
            "binary.parquet",
            "binary.excel",
            "binary.archive",
            "binary.database_backup",
        ] {
            known_rule_ids.insert(id.to_string());
        }

        Self {
            rules,
            all_rule_patterns,
            known_rule_ids,
            validators,
            prefilter_ac,
            prefilter_rule_map: rule_map,
            unicode_prefilter_ac,
            unicode_prefilter_rule_map: unicode_rule_map,
            always_ascii_rules,
            always_ascii_regex_set,
            always_dashed_rules,
            always_dashed_regex_set,
            always_person_full_name_idx,
            always_bip39_mnemonic_idx,
            always_unicode_rules,
            always_unicode_regex_set,
            filevault_prev_ac,
            redaction_prefilter,
            rule_context_tokens,
            base64_re: Regex::new(r"[A-Za-z0-9+/]{16,4096}={0,2}").expect("valid base64 regex"),
            jwt_re: Regex::new(r"\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
                .expect("valid jwt regex"),
        }
    }

    pub fn with_all_rules_context(mut self, all_rules: &[Rule]) -> Self {
        self.all_rule_patterns = all_rules
            .iter()
            .map(|r| (r.id.clone(), r.pattern.clone()))
            .collect();
        self.redaction_prefilter = RedactionPrefilter::new(all_rules);
        for r in all_rules {
            self.known_rule_ids.insert(r.id.clone());
        }
        self
    }

    pub fn run(
        &self,
        source: &dyn Source,
        verifier: &dyn Verifier,
        progress: &dyn ProgressSink,
        reporter: &mut dyn Reporter,
        config: &ScanConfig,
    ) -> Result<ScanSummary, Box<dyn std::error::Error>> {
        let start = Instant::now();
        let mut summary = ScanSummary::default();
        let mut uncertain_buffer: Vec<BufferedUncertain> = Vec::new();
        let mut file_caps = FileCaps::new(config.max_findings_per_file);
        let exclude_set = build_exclude_globset(&config.exclude_paths)?;
        let compiled_path_ignores = build_compiled_path_ignores(&config.path_ignores)?;
        let allowlist = PreparedAllowlist::new(
            &config.custom_synthetic_values,
            &config.custom_synthetic_hashes,
            config.allowlist_key.as_ref(),
        );
        let mut baseline = config
            .baseline
            .as_deref()
            .map(|b| (b, BaselineFingerprintTracker::new(b.key().clone())));

        let effective_flags = config.effective_flags_summary.clone().unwrap_or_else(|| {
            format!(
                "ai={} base64={} redacted={}",
                if config.ai_enabled { "on" } else { "off" },
                if config.decode_base64 { "on" } else { "off" },
                if config.unsafe_unredacted {
                    "off(UNSAFE)"
                } else {
                    "on"
                },
            )
        });

        progress.emit(ProgressEvent::ScanStarted {
            source_name: source.name().to_string(),
            total_units: None,
            effective_flags,
        });

        const PARALLEL_BATCH_SIZE: usize = 32;
        // Scanning needs memory in proportion to the units in flight; archives
        // can hand over many large ones at once.
        const PARALLEL_BATCH_BYTES: usize = 64 * 1024 * 1024;
        let scan_root = source.scan_root();
        let cwd = std::env::current_dir().ok();
        let canon_cwd = cwd
            .as_ref()
            .and_then(|d| d.canonicalize().ok())
            .filter(|cd| cwd.as_ref() != Some(cd));
        let mut iter = source.stream()?;
        let mut batch: Vec<ScanUnit> = Vec::with_capacity(PARALLEL_BATCH_SIZE);
        let mut candidate_mask = vec![false; self.rules.len()];
        let mut seen_filename_targets: HashSet<PathBuf> = HashSet::new();
        let mut redacted_segments: HashMap<PathBuf, String> = HashMap::new();

        loop {
            batch.clear();
            let mut batch_bytes = 0usize;
            while batch.len() < PARALLEL_BATCH_SIZE && batch_bytes < PARALLEL_BATCH_BYTES {
                let Some(unit_res) = iter.next() else {
                    break;
                };
                let unit = match unit_res {
                    Ok(u) => u,
                    Err(e) => {
                        eprintln!("scan error: {e}");
                        summary.scan_errors += 1;
                        continue;
                    }
                };
                let unit_location = match &unit {
                    ScanUnit::BinaryArtifact { location, .. }
                    | ScanUnit::Text { location, .. }
                    | ScanUnit::GitMessage { location, .. }
                    | ScanUnit::Correlation { location, .. }
                    | ScanUnit::DiffLines { location, .. }
                    | ScanUnit::Skipped { location, .. } => location,
                };
                let unit_path = &unit_location.path;
                if let Some(ref set) = exclude_set {
                    let excluded = |path: &Path| {
                        if set.is_match(path) || set.is_match(normalize_path_for_glob(path)) {
                            return true;
                        }
                        let norm = lexical_normalize_path(path);
                        if set.is_match(&norm) {
                            return true;
                        }
                        if path.is_relative() {
                            if let Some(ref d) = cwd
                                && set.is_match(lexical_normalize_path(&d.join(path)))
                            {
                                return true;
                            }
                            if let Some(ref cd) = canon_cwd
                                && set.is_match(lexical_normalize_path(&cd.join(path)))
                            {
                                return true;
                            }
                        } else if let (Some(d), Some(cd)) = (cwd.as_ref(), canon_cwd.as_ref())
                            && let Ok(rel) = norm.strip_prefix(d)
                            && set.is_match(cd.join(rel))
                        {
                            return true;
                        }
                        false
                    };
                    if excluded(unit_path)
                        || unit_location.container.as_deref().is_some_and(excluded)
                    {
                        continue;
                    }
                }
                if config.scan_filenames {
                    let real_path = strip_synthetic_container_suffix(unit_path);
                    if !real_path.as_os_str().is_empty() {
                        for (target_path, component) in
                            path_components_to_scan(&real_path, scan_root)
                        {
                            if !seen_filename_targets.insert(target_path.clone()) {
                                continue;
                            }
                            let (mut fn_out, redacted_comp) = self.scan_filename_component(
                                &target_path,
                                &component,
                                unit_location,
                                config,
                                &allowlist,
                                &compiled_path_ignores,
                                &mut candidate_mask,
                            )?;
                            if let Some(comp) = redacted_comp {
                                redacted_segments.insert(target_path.clone(), comp);
                            }
                            if !config.unsafe_unredacted && !redacted_segments.is_empty() {
                                redact_unit_scan_output(&mut fn_out, &redacted_segments, scan_root);
                            }
                            let fn_path = fn_out.unit_path.display().to_string();
                            for (reason, count) in fn_out.path_ignored_by_reason {
                                summary.record_path_ignored(&reason, count);
                            }
                            for mut finding in fn_out.findings {
                                Self::apply_baseline(&mut finding, baseline.as_mut(), &mut summary);
                                if !file_caps.admit(&fn_path, &finding) {
                                    continue;
                                }
                                if finding.verdict == Verdict::HardBlock {
                                    progress.emit(ProgressEvent::FindingDetected {
                                        category: finding.category.clone(),
                                        verdict: Verdict::HardBlock,
                                    });
                                }
                                summary.record_finding(&finding);
                                reporter.write_finding(&finding)?;
                            }
                            for ((rule_id, verdict), (category, count)) in fn_out.omitted {
                                file_caps.add(&fn_path, rule_id, verdict, category, count);
                            }
                            for mut item in fn_out.uncertain {
                                if Self::apply_baseline(
                                    &mut item.finding,
                                    baseline.as_mut(),
                                    &mut summary,
                                ) {
                                    if file_caps.admit(&fn_path, &item.finding) {
                                        summary.record_finding(&item.finding);
                                        reporter.write_finding(&item.finding)?;
                                    }
                                } else if file_caps.admit_undecided(&fn_path, &item.finding) {
                                    uncertain_buffer.push(item);
                                }
                            }
                        }
                    }
                }
                if let ScanUnit::Skipped { reason, .. } = &unit {
                    summary.record_skipped(reason);
                    continue;
                }
                if let ScanUnit::Text { content, .. } | ScanUnit::Correlation { content, .. } =
                    &unit
                {
                    batch_bytes += content.len();
                }
                batch.push(unit);
            }

            if batch.is_empty() {
                break;
            }

            summary.units_scanned += batch.len() as u64;

            let results: Vec<Result<UnitScanOutput, String>> = if batch.len() == 1 {
                vec![self.scan_single_unit(
                    &batch[0],
                    config,
                    &allowlist,
                    &compiled_path_ignores,
                    &mut candidate_mask,
                )]
            } else {
                batch
                    .par_iter()
                    .map_init(
                        || vec![false; self.rules.len()],
                        |local_mask, unit| {
                            self.scan_single_unit(
                                unit,
                                config,
                                &allowlist,
                                &compiled_path_ignores,
                                local_mask,
                            )
                        },
                    )
                    .collect()
            };

            let batch_label = source.progress_label();
            for res in results {
                let mut out =
                    res.map_err(|msg| std::io::Error::new(std::io::ErrorKind::InvalidInput, msg))?;
                if !config.unsafe_unredacted && !redacted_segments.is_empty() {
                    redact_unit_scan_output(&mut out, &redacted_segments, scan_root);
                }
                summary.bytes_scanned += out.bytes_scanned;
                summary.record_commit_trailer_skipped(out.commit_trailers_skipped);
                for (reason, count) in out.path_ignored_by_reason {
                    summary.record_path_ignored(&reason, count);
                }
                let path = out.unit_path.display().to_string();
                progress.emit(ProgressEvent::UnitScanned {
                    current_path: out.unit_path,
                    bytes_delta: out.bytes_scanned,
                    progress_label: batch_label.clone(),
                });
                for mut finding in out.findings {
                    Self::apply_baseline(&mut finding, baseline.as_mut(), &mut summary);
                    if !file_caps.admit(&path, &finding) {
                        continue;
                    }
                    if finding.verdict == Verdict::HardBlock {
                        progress.emit(ProgressEvent::FindingDetected {
                            category: finding.category.clone(),
                            verdict: Verdict::HardBlock,
                        });
                    }
                    summary.record_finding(&finding);
                    reporter.write_finding(&finding)?;
                }
                for ((rule_id, verdict), (category, count)) in out.omitted {
                    file_caps.add(&path, rule_id, verdict, category, count);
                }
                for mut item in out.uncertain {
                    if Self::apply_baseline(&mut item.finding, baseline.as_mut(), &mut summary) {
                        if file_caps.admit(&path, &item.finding) {
                            summary.record_finding(&item.finding);
                            reporter.write_finding(&item.finding)?;
                        }
                    } else if file_caps.admit_undecided(&path, &item.finding) {
                        uncertain_buffer.push(item);
                    }
                }
            }
        }

        // Pass 2: AI Verification (отдельным завершающим этапом над накопленным списком UNCERTAIN)
        if config.ai_enabled && !uncertain_buffer.is_empty() {
            let total = uncertain_buffer.len();
            progress.emit(ProgressEvent::AiPhaseStarted {
                total_uncertain: total,
            });

            for (idx, mut item) in uncertain_buffer.into_iter().enumerate() {
                summary.ai_checked += 1;
                let file_path_str = item.finding.location.path.to_string_lossy().to_string();
                let req = VerificationRequest {
                    rule_id: &item.finding.rule_id,
                    category: &item.finding.category,
                    file_path: &file_path_str,
                    context_window: &item.context_window,
                    context_hash: item.context_hash,
                };
                let verdict = match verifier.verify(&req) {
                    Ok(dec) => {
                        let v = if dec.p_real_pii >= config.block_threshold {
                            summary.ai_confirmed += 1;
                            Verdict::Block
                        } else if dec.p_real_pii <= config.suppress_threshold {
                            Verdict::SuppressedByAi
                        } else {
                            Verdict::Warn
                        };
                        item.finding.ai_decision = Some(dec);
                        v
                    }
                    Err(crate::traits::VerifyError::BudgetExceeded) => {
                        summary.ai_checked = summary.ai_checked.saturating_sub(1);
                        summary.ai_skipped_budget += 1;
                        Verdict::Warn
                    }
                    Err(_) => Verdict::Warn,
                };

                item.finding.verdict = verdict;
                progress.emit(ProgressEvent::AiItemVerified {
                    completed: idx + 1,
                    total,
                    decision: verdict,
                });
                progress.emit(ProgressEvent::FindingDetected {
                    category: item.finding.category.clone(),
                    verdict,
                });
                summary.record_finding(&item.finding);
                reporter.write_finding(&item.finding)?;
            }
        } else {
            for mut item in uncertain_buffer {
                item.finding.verdict = Verdict::Warn;
                progress.emit(ProgressEvent::FindingDetected {
                    category: item.finding.category.clone(),
                    verdict: Verdict::Warn,
                });
                summary.record_finding(&item.finding);
                reporter.write_finding(&item.finding)?;
            }
        }

        file_caps.record(&mut summary);
        source.summarize(&mut summary);
        summary.duration_ms = start.elapsed().as_millis() as u64;
        progress.emit(ProgressEvent::Finished);
        reporter.finish(&summary)?;
        Ok(summary)
    }

    fn apply_baseline(
        finding: &mut Finding,
        baseline: Option<&mut (&Baseline, BaselineFingerprintTracker)>,
        summary: &mut ScanSummary,
    ) -> bool {
        if finding.verdict == Verdict::Ignored {
            return false;
        }
        let Some((baseline, tracker)) = baseline else {
            return false;
        };
        let (fp, _) = tracker.fingerprint_for(finding);
        if baseline.contains(&fp) {
            finding.verdict = Verdict::Ignored;
            finding.suppression_reason = Some("baseline".to_string());
            summary.record_baseline_ignored();
            return true;
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_filename_component(
        &self,
        target_path: &Path,
        component: &str,
        base_location: &Location,
        config: &ScanConfig,
        allowlist: &PreparedAllowlist,
        path_ignores: &[CompiledPathIgnore],
        candidate_mask: &mut [bool],
    ) -> Result<(UnitScanOutput, Option<String>), String> {
        let unit_cap = if config.baseline.is_some() {
            0
        } else {
            config.max_findings_per_file
        };
        let mut out = UnitScanOutput::with_cap(unit_cap);
        out.unit_path = target_path.to_path_buf();
        let line_bytes = normalize_component_for_scan(component);
        if line_bytes.is_empty() {
            return Ok((out, None));
        }
        let loc = Location {
            path: target_path.to_path_buf(),
            line: None,
            column: None,
            commit_oid: base_location.commit_oid.clone(),
            is_binary: false,
            container: base_location.container.clone(),
        };
        let line_slice: &[u8] = &line_bytes;
        let all_lines = [line_slice];
        let mut ignored_email_hashes = HashSet::new();
        self.scan_line_bytes(
            &loc,
            1,
            line_slice,
            None,
            None,
            &all_lines,
            0,
            None,
            false,
            None,
            config,
            allowlist,
            path_ignores,
            &mut ignored_email_hashes,
            candidate_mask,
            &mut out,
        )?;
        let mut spans: Vec<(usize, usize)> = Vec::new();
        if !config.unsafe_unredacted {
            for f in &out.findings {
                if f.verdict != Verdict::Ignored
                    && !f.rule_id.starts_with("composite.")
                    && let Some(col1) = f.location.column
                    && f.redacted.length > 0
                {
                    let start = col1.saturating_sub(1) as usize;
                    let end = start.saturating_add(f.redacted.length);
                    if start < component.len() && end <= component.len() {
                        spans.push((start, end));
                    }
                }
            }
            for item in &out.uncertain {
                if let Some(col1) = item.finding.location.column
                    && item.finding.redacted.length > 0
                {
                    let start = col1.saturating_sub(1) as usize;
                    let end = start.saturating_add(item.finding.redacted.length);
                    if start < component.len() && end <= component.len() {
                        spans.push((start, end));
                    }
                }
            }
        }
        for f in &mut out.findings {
            f.location.line = None;
            f.location.column = None;
        }
        for u in &mut out.uncertain {
            u.finding.location.line = None;
            u.finding.location.column = None;
        }
        let redacted_comp = redact_component(component, &mut spans);
        Ok((out, redacted_comp))
    }

    fn scan_single_unit(
        &self,
        unit: &ScanUnit,
        config: &ScanConfig,
        allowlist: &PreparedAllowlist,
        path_ignores: &[CompiledPathIgnore],
        candidate_mask: &mut [bool],
    ) -> Result<UnitScanOutput, String> {
        let ScanUnit::Correlation { location, content } = unit else {
            return self.scan_unit(unit, config, allowlist, path_ignores, candidate_mask);
        };
        const LINE_RULE: &str = "composite.multi_pii_line";
        let text = ScanUnit::Text {
            location: location.clone(),
            content: content.clone(),
            added_lines: None,
            csv_header: None,
        };
        let mut out = self.scan_unit(&text, config, allowlist, path_ignores, candidate_mask)?;
        out.findings.retain(|f| f.rule_id == LINE_RULE);
        out.uncertain.clear();
        out.omitted.retain(|(rule_id, _), _| rule_id == LINE_RULE);
        // Already counted where the values stand on their own.
        out.path_ignored_by_reason.clear();
        Ok(out)
    }

    fn scan_unit(
        &self,
        unit: &ScanUnit,
        config: &ScanConfig,
        allowlist: &PreparedAllowlist,
        path_ignores: &[CompiledPathIgnore],
        candidate_mask: &mut [bool],
    ) -> Result<UnitScanOutput, String> {
        let unit_cap = if config.baseline.is_some() {
            0
        } else {
            config.max_findings_per_file
        };
        let mut out = UnitScanOutput::with_cap(unit_cap);
        match unit {
            ScanUnit::BinaryArtifact {
                location,
                detected_kind,
                size_bytes,
            } => {
                out.unit_path = location.path.clone();
                out.bytes_scanned = *size_bytes;
                let rule_id = format!("binary.{}", detected_kind.as_str());
                if config.is_binary_rule_enabled(&rule_id) {
                    let raw = SensitiveText::new(format!("binary:{}", detected_kind.as_str()));
                    let kind_str = detected_kind.as_str();
                    out.push_finding(Finding {
                        rule_id,
                        category: CategoryId::BINARY_DUMP,
                        verdict: Verdict::HardBlock,
                        location: location.clone(),
                        redacted: RedactedMatch::from_raw(
                            "binary.artifact",
                            &raw,
                            config.unsafe_unredacted,
                        ),
                        ai_decision: None,
                        suppression_reason: None,
                        inline_allowed: None,
                        git_attribution: None,
                        redacted_line_hash: Some(hash_redacted_line(&format!("binary:{kind_str}"))),
                        rule_description: Some(format!(
                            "Binary data artifact ({kind_str}) that may contain bulk PII/PCI"
                        )),
                        rule_base_verdict: Some(BaseVerdict::HardBlockIfValid),
                    });
                }
            }
            ScanUnit::Text {
                location,
                content,
                added_lines,
                csv_header,
            } => {
                out.unit_path = location.path.clone();
                out.bytes_scanned = content.len() as u64;
                self.scan_text_unit(
                    location,
                    content,
                    added_lines.as_deref(),
                    csv_header.as_deref(),
                    false,
                    config,
                    allowlist,
                    path_ignores,
                    candidate_mask,
                    &mut out,
                )?;
            }
            ScanUnit::Correlation { .. } => unreachable!("handled by scan_single_unit"),
            ScanUnit::GitMessage { location, content } => {
                out.unit_path = location.path.clone();
                out.bytes_scanned = content.len() as u64;
                self.scan_text_unit(
                    location,
                    content,
                    None,
                    None,
                    true,
                    config,
                    allowlist,
                    path_ignores,
                    candidate_mask,
                    &mut out,
                )?;
            }
            ScanUnit::DiffLines { location, lines } => {
                out.unit_path = location.path.clone();
                out.bytes_scanned = lines.iter().map(|(_, l, _)| l.len() as u64 + 1).sum();
                self.scan_diff_lines_unit(
                    location,
                    lines,
                    config,
                    allowlist,
                    path_ignores,
                    candidate_mask,
                    &mut out,
                )?;
            }
            ScanUnit::Skipped { .. } => {}
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_text_unit(
        &self,
        location: &Location,
        content: &[u8],
        added_lines: Option<&[u32]>,
        csv_header: Option<&[u8]>,
        is_git_message: bool,
        config: &ScanConfig,
        allowlist: &PreparedAllowlist,
        path_ignores: &[CompiledPathIgnore],
        candidate_mask: &mut [bool],
        out: &mut UnitScanOutput,
    ) -> Result<(), String> {
        let added_set: Option<HashSet<u32>> =
            added_lines.map(|lines| lines.iter().copied().collect());
        let base_line = location.line.unwrap_or(1).saturating_sub(1);
        let lines: Vec<&[u8]> = content.split(|&b| b == b'\n').collect();
        let skippable_trailers = if !config.scan_commit_trailers && is_git_message {
            let set = compute_skippable_trailer_lines(&lines);
            out.commit_trailers_skipped += set.len();
            set
        } else {
            HashSet::new()
        };
        let mut ignored_email_hashes: HashSet<[u8; 32]> = HashSet::new();
        let header_line = csv_header.or_else(|| {
            (base_line == 0 && lines.len() > 1 && is_csv_or_tsv_header(&location.path, lines[0]))
                .then_some(lines[0])
        });

        if base_line == 0
            && let Some(hdr) = header_line
        {
            let pii_cols = count_pii_header_columns(hdr);
            let (data_rows, report_line) = if let Some(ref set) = added_set {
                let mut cnt = 0usize;
                let mut first_line = None;
                for (z_idx, l) in lines.iter().enumerate().skip(1) {
                    let l_no = base_line + (z_idx as u32) + 1;
                    if set.contains(&l_no) && !l.trim_ascii().is_empty() {
                        cnt += 1;
                        if first_line.is_none() {
                            first_line = Some(l_no);
                        }
                    }
                }
                (cnt, first_line.unwrap_or(1))
            } else {
                let cnt = lines[1..]
                    .iter()
                    .filter(|l| !l.trim_ascii().is_empty())
                    .count();
                (cnt, 1)
            };
            let suppressed = parse_inline_allows(hdr)
                .is_some_and(|a| a.matches_rule("composite.pii_table_dump"));
            if pii_cols >= 3
                && data_rows >= 3
                && !suppressed
                && config.is_composite_rule_enabled("composite.pii_table_dump")
            {
                let meta = SensitiveText::new(format!("pii_cols={pii_cols};rows={data_rows}"));
                let hdr_hash = hash_redacted_line(&self.redact_line_for_fingerprint(hdr, None));
                out.push_finding(Finding {
                    rule_id: "composite.pii_table_dump".to_string(),
                    category: CategoryId::CONTACT,
                    verdict: Verdict::Block,
                    location: make_location(location, report_line, 1),
                    redacted: RedactedMatch::from_raw(
                        "composite.pii_table_dump",
                        &meta,
                        config.unsafe_unredacted,
                    )
                    .with_value(content),
                    ai_decision: None,
                    suppression_reason: None,
                    inline_allowed: None,
                    git_attribution: None,
                    redacted_line_hash: Some(hdr_hash),
                    rule_description: Some(
                        "Tabular dataset (CSV/TSV) containing multiple PII columns".to_string(),
                    ),
                    rule_base_verdict: Some(BaseVerdict::ContextRequired),
                });
            }
        }

        let text = TextLines {
            location,
            lines: &lines,
            base_line,
            added_set: added_set.as_ref(),
            header_line,
            skippable_trailers: &skippable_trailers,
        };
        // A large text is checked in parallel by ranges of lines: each line
        // is checked on its own, with its neighbours as context. The parts
        // are joined in order, and the emails of every part are counted
        // together for `composite.bulk_emails`.
        if content.len() >= PARALLEL_TEXT_BYTES && lines.len() > 1 {
            let ranges = line_ranges(&lines, PARALLEL_PART_BYTES);
            let parts: Vec<Result<TextPart, String>> = ranges
                .into_par_iter()
                .map(|range| {
                    let mut part = UnitScanOutput::with_cap(out.cap);
                    let mut hashes = HashSet::new();
                    let mut mask = vec![false; self.rules.len()];
                    self.scan_text_lines(
                        &text,
                        range,
                        config,
                        allowlist,
                        path_ignores,
                        &mut hashes,
                        &mut mask,
                        &mut part,
                    )?;
                    Ok((part, hashes))
                })
                .collect();
            for part in parts {
                let (part, hashes) = part?;
                ignored_email_hashes.extend(hashes);
                out.absorb(part);
            }
        } else {
            self.scan_text_lines(
                &text,
                0..lines.len(),
                config,
                allowlist,
                path_ignores,
                &mut ignored_email_hashes,
                candidate_mask,
                out,
            )?;
        }
        emit_bulk_emails_if_needed(location, &ignored_email_hashes, config, out);
        Ok(())
    }

    /// Checks the lines `range` of a text (see `scan_text_unit`).
    #[allow(clippy::too_many_arguments)]
    fn scan_text_lines(
        &self,
        text: &TextLines<'_>,
        range: std::ops::Range<usize>,
        config: &ScanConfig,
        allowlist: &PreparedAllowlist,
        path_ignores: &[CompiledPathIgnore],
        ignored_email_hashes: &mut HashSet<[u8; 32]>,
        candidate_mask: &mut [bool],
        out: &mut UnitScanOutput,
    ) -> Result<(), String> {
        let TextLines {
            location,
            lines,
            base_line,
            added_set,
            header_line,
            skippable_trailers,
        } = *text;
        for zero_idx in range {
            let line_bytes = lines[zero_idx];
            let line_no = base_line + (zero_idx as u32) + 1;
            if let Some(set) = added_set
                && !set.contains(&line_no)
            {
                continue;
            }

            let prev_line = zero_idx.checked_sub(1).and_then(|i| lines.get(i).copied());
            let inline_allow = parse_inline_allows(line_bytes).or_else(|| {
                prev_line
                    .filter(|l| is_comment_only_line(l))
                    .and_then(parse_inline_allows)
            });
            if let Some(ref allow) = inline_allow
                && allow.has_unknown_rule(&self.known_rule_ids)
            {
                eprintln!(
                    "WARNING: {}:{} unknown rule in veripii:allow",
                    location.path.display(),
                    line_no,
                );
            }

            let skip_trailer_name_email = skippable_trailers.contains(&zero_idx);

            self.scan_line_bytes(
                location,
                line_no,
                line_bytes,
                prev_line,
                header_line,
                lines,
                zero_idx,
                inline_allow.as_ref(),
                skip_trailer_name_email,
                None,
                config,
                allowlist,
                path_ignores,
                ignored_email_hashes,
                candidate_mask,
                out,
            )?;

            if config.decode_base64 {
                let trimmed = line_bytes.strip_suffix(b"\r").unwrap_or(line_bytes);
                let lossy_line = String::from_utf8_lossy(trimmed);
                let mut base_spans_cache: Option<Vec<(usize, usize)>> = None;
                for b64_match in self.base64_re.find_iter(lossy_line.as_bytes()) {
                    if let Some(decoded) = try_decode_base64_text(b64_match.as_bytes()) {
                        let mut lazy_hash = LazyLineHash::new(
                            self,
                            lossy_line.as_bytes(),
                            Some((b64_match.start(), b64_match.end())),
                            &mut base_spans_cache,
                        );
                        self.scan_line_bytes(
                            location,
                            line_no,
                            &decoded,
                            prev_line,
                            header_line,
                            lines,
                            zero_idx,
                            inline_allow.as_ref(),
                            skip_trailer_name_email,
                            Some(&mut lazy_hash),
                            config,
                            allowlist,
                            path_ignores,
                            ignored_email_hashes,
                            candidate_mask,
                            out,
                        )?;
                    }
                }
            }

            self.scan_jwt_tokens(
                location,
                line_no,
                line_bytes,
                prev_line,
                header_line,
                lines,
                zero_idx,
                inline_allow.as_ref(),
                skip_trailer_name_email,
                config,
                allowlist,
                path_ignores,
                ignored_email_hashes,
                candidate_mask,
                out,
            )?;

            self.scan_url_encoded_tokens(
                location,
                line_no,
                line_bytes,
                prev_line,
                header_line,
                lines,
                zero_idx,
                inline_allow.as_ref(),
                skip_trailer_name_email,
                config,
                allowlist,
                path_ignores,
                ignored_email_hashes,
                candidate_mask,
                out,
            )?;

            self.scan_json_escaped_tokens(
                location,
                line_no,
                line_bytes,
                prev_line,
                header_line,
                lines,
                zero_idx,
                inline_allow.as_ref(),
                skip_trailer_name_email,
                config,
                allowlist,
                path_ignores,
                ignored_email_hashes,
                candidate_mask,
                out,
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_diff_lines_unit(
        &self,
        location: &Location,
        lines: &[(u32, Vec<u8>, bool)],
        config: &ScanConfig,
        allowlist: &PreparedAllowlist,
        path_ignores: &[CompiledPathIgnore],
        candidate_mask: &mut [bool],
        out: &mut UnitScanOutput,
    ) -> Result<(), String> {
        let line_slices: Vec<&[u8]> = lines.iter().map(|(_, l, _)| l.as_slice()).collect();
        let mut ignored_email_hashes: HashSet<[u8; 32]> = HashSet::new();
        for (idx, (line_no, line_bytes, is_added)) in lines.iter().enumerate() {
            if !*is_added {
                continue;
            }
            let prev_line = idx
                .checked_sub(1)
                .and_then(|p| lines.get(p))
                .filter(|(prev_no, _, _)| *prev_no + 1 == *line_no)
                .map(|(_, prev_bytes, _)| prev_bytes.as_slice());
            let inline_allow = parse_inline_allows(line_bytes).or_else(|| {
                prev_line
                    .filter(|l| is_comment_only_line(l))
                    .and_then(parse_inline_allows)
            });
            if let Some(ref allow) = inline_allow
                && allow.has_unknown_rule(&self.known_rule_ids)
            {
                eprintln!(
                    "WARNING: {}:{} unknown rule in veripii:allow",
                    location.path.display(),
                    line_no,
                );
            }

            self.scan_line_bytes(
                location,
                *line_no,
                line_bytes,
                prev_line,
                None,
                &line_slices,
                idx,
                inline_allow.as_ref(),
                false,
                None,
                config,
                allowlist,
                path_ignores,
                &mut ignored_email_hashes,
                candidate_mask,
                out,
            )?;

            if config.decode_base64 {
                let trimmed = line_bytes.strip_suffix(b"\r").unwrap_or(line_bytes);
                let lossy_line = String::from_utf8_lossy(trimmed);
                let mut base_spans_cache: Option<Vec<(usize, usize)>> = None;
                for b64_match in self.base64_re.find_iter(lossy_line.as_bytes()) {
                    if let Some(decoded) = try_decode_base64_text(b64_match.as_bytes()) {
                        let mut lazy_hash = LazyLineHash::new(
                            self,
                            lossy_line.as_bytes(),
                            Some((b64_match.start(), b64_match.end())),
                            &mut base_spans_cache,
                        );
                        self.scan_line_bytes(
                            location,
                            *line_no,
                            &decoded,
                            prev_line,
                            None,
                            &line_slices,
                            idx,
                            inline_allow.as_ref(),
                            false,
                            Some(&mut lazy_hash),
                            config,
                            allowlist,
                            path_ignores,
                            &mut ignored_email_hashes,
                            candidate_mask,
                            out,
                        )?;
                    }
                }
            }

            self.scan_jwt_tokens(
                location,
                *line_no,
                line_bytes,
                prev_line,
                None,
                &line_slices,
                idx,
                inline_allow.as_ref(),
                false,
                config,
                allowlist,
                path_ignores,
                &mut ignored_email_hashes,
                candidate_mask,
                out,
            )?;

            self.scan_url_encoded_tokens(
                location,
                *line_no,
                line_bytes,
                prev_line,
                None,
                &line_slices,
                idx,
                inline_allow.as_ref(),
                false,
                config,
                allowlist,
                path_ignores,
                &mut ignored_email_hashes,
                candidate_mask,
                out,
            )?;

            self.scan_json_escaped_tokens(
                location,
                *line_no,
                line_bytes,
                prev_line,
                None,
                &line_slices,
                idx,
                inline_allow.as_ref(),
                false,
                config,
                allowlist,
                path_ignores,
                &mut ignored_email_hashes,
                candidate_mask,
                out,
            )?;
        }
        emit_bulk_emails_if_needed(location, &ignored_email_hashes, config, out);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_line_bytes(
        &self,
        location: &Location,
        line_no: u32,
        line_bytes: &[u8],
        prev_line: Option<&[u8]>,
        header_line: Option<&[u8]>,
        all_lines: &[&[u8]],
        zero_idx: usize,
        inline_allow: Option<&InlineAllows>,
        skip_trailer_name_email: bool,
        override_line_hash: Option<&mut LazyLineHash<'_, '_>>,
        config: &ScanConfig,
        allowlist: &PreparedAllowlist,
        path_ignores: &[CompiledPathIgnore],
        ignored_email_hashes: &mut HashSet<[u8; 32]>,
        candidate_mask: &mut [bool],
        out: &mut UnitScanOutput,
    ) -> Result<(), String> {
        let mut has_any = self.fill_candidate_mask_with_context(
            line_bytes,
            prev_line.filter(|_| header_line.is_some()),
            header_line,
            candidate_mask,
        );
        if header_line.is_none()
            && let Some((fv_idx, ref fv_ac)) = self.filevault_prev_ac
            && !candidate_mask[fv_idx]
            && may_contain_filevault_key(line_bytes)
            && let Some(prev) = prev_line
            && fv_ac.is_match(prev)
        {
            candidate_mask[fv_idx] = true;
            has_any = true;
        }
        if !has_any {
            return Ok(());
        }

        let mut cached_line_hash = LineHashCache {
            cached: None,
            override_lazy: override_line_hash,
        };
        let ensure_line_hash = |cache: &mut LineHashCache<'_, '_, '_>| -> String {
            if let Some(ref mut lazy) = cache.override_lazy {
                return lazy.get_or_compute();
            }
            cache
                .cached
                .get_or_insert_with(|| {
                    hash_redacted_line(&self.redact_line_for_fingerprint(line_bytes, None))
                })
                .clone()
        };

        let mut uncertain_hits: Vec<(&str, usize, usize)> = Vec::new();
        let mut has_other_hard_pii_on_line = false;

        for (rule_idx, &is_cand) in candidate_mask.iter().enumerate() {
            if !is_cand {
                continue;
            }
            let rule = &self.rules[rule_idx];
            if skip_trailer_name_email && is_name_or_email_rule(&rule.id) {
                continue;
            }
            let kw_tokens = &self.rule_context_tokens[rule_idx];
            let mut search_pos = 0usize;
            while search_pos <= line_bytes.len() {
                let Some(m) = rule.pattern.find_at(line_bytes, search_pos) else {
                    break;
                };
                let next_pos_default = m.end().max(search_pos + 1);
                let next_pos_on_invalid = if rule.id == "contact.person_full_name" {
                    m.as_bytes()
                        .iter()
                        .position(|&b| b == b' ')
                        .map(|sp| m.start() + sp + 1)
                        .unwrap_or(next_pos_default)
                        .max(search_pos + 1)
                } else {
                    next_pos_default
                };

                type SubmatchExtractor = fn(
                    &[u8],
                    usize,
                    usize,
                    &dyn Validator,
                    &ValidationContext<'_>,
                )
                    -> Vec<(usize, usize, ValidationStatus)>;

                let submatch_extractor: Option<(&str, SubmatchExtractor)> =
                    if rule.id == "pci.pan" && rule.validator_id.as_deref() == Some("luhn_pan") {
                        Some(("luhn_pan", extract_pan_submatches))
                    } else if rule.id == "crypto.bip39_mnemonic"
                        && rule.validator_id.as_deref() == Some("bip39_mnemonic")
                    {
                        Some(("bip39_mnemonic", extract_bip39_submatches))
                    } else {
                        None
                    };

                if let Some((validator_id, extract_fn)) = submatch_extractor
                    && let Some(validator) = self.validators.get(validator_id)
                {
                    search_pos = next_pos_default;
                    let ctx = ValidationContext {
                        line_bytes,
                        path: &location.path,
                        has_context_keyword: has_context_keyword_tokens(
                            &rule.id,
                            line_bytes,
                            m.start(),
                            m.end(),
                            kw_tokens,
                            false,
                        ) || header_line.is_some_and(|hdr| {
                            has_context_keyword_tokens(&rule.id, hdr, 0, hdr.len(), kw_tokens, true)
                        }) || prev_line.is_some_and(|prev| {
                            header_line.is_some()
                                && has_context_keyword_tokens(
                                    &rule.id,
                                    prev,
                                    0,
                                    prev.len(),
                                    kw_tokens,
                                    false,
                                )
                        }),
                        match_start: Some(m.start()),
                    };
                    for (sub_start, sub_end, val_status) in
                        extract_fn(line_bytes, m.start(), m.end(), validator.as_ref(), &ctx)
                    {
                        let raw_str =
                            String::from_utf8_lossy(&line_bytes[sub_start..sub_end]).into_owned();
                        let raw_secret = SensitiveText::new(raw_str);
                        let loc = make_location(location, line_no, sub_start + 1);
                        let redacted = RedactedMatch::from_raw(
                            &rule.id,
                            &raw_secret,
                            config.unsafe_unredacted,
                        );

                        if let Some(allow) = inline_allow.and_then(|a| a.for_rule(&rule.id)) {
                            let reason = allow
                                .reason
                                .as_deref()
                                .map(|r| self.sanitize_suppression_reason(r))
                                .or_else(|| Some("inline veripii:allow".to_string()));
                            out.push_finding(make_finding(
                                rule,
                                Verdict::Ignored,
                                loc,
                                redacted,
                                reason,
                                Some(true),
                                Some(ensure_line_hash(&mut cached_line_hash)),
                            ));
                            continue;
                        }

                        if allowlist.contains(raw_secret.as_str()) {
                            out.push_finding(make_finding(
                                rule,
                                Verdict::Ignored,
                                loc,
                                redacted,
                                Some("config_allowlist".to_string()),
                                None,
                                Some(ensure_line_hash(&mut cached_line_hash)),
                            ));
                            continue;
                        }

                        if val_status == ValidationStatus::SyntheticTest {
                            out.push_finding(make_finding(
                                rule,
                                Verdict::Ignored,
                                loc,
                                redacted,
                                Some("synthetic_test_value".to_string()),
                                None,
                                Some(ensure_line_hash(&mut cached_line_hash)),
                            ));
                            continue;
                        }

                        if !config.no_path_ignores
                            && let Some((reason, _)) = match_path_ignore(
                                &location.path,
                                location.container.as_deref(),
                                &rule.id,
                                config.builtin_path_ignores,
                                path_ignores,
                            )
                        {
                            *out.path_ignored_by_reason
                                .entry(reason.to_string())
                                .or_insert(0) += 1;
                            continue;
                        }

                        let sub_has_ctx = if rule.id == "crypto.bip39_mnemonic" {
                            has_context_keyword_tokens(
                                &rule.id, line_bytes, sub_start, sub_end, kw_tokens, false,
                            ) || header_line.is_some_and(|hdr| {
                                has_context_keyword_tokens(
                                    &rule.id,
                                    hdr,
                                    0,
                                    hdr.len(),
                                    kw_tokens,
                                    true,
                                )
                            }) || prev_line.is_some_and(|prev| {
                                header_line.is_some()
                                    && has_context_keyword_tokens(
                                        &rule.id,
                                        prev,
                                        0,
                                        prev.len(),
                                        kw_tokens,
                                        false,
                                    )
                            })
                        } else {
                            ctx.has_context_keyword
                        };

                        let verdict = if rule.id == "crypto.bip39_mnemonic"
                            && !sub_has_ctx
                            && count_ascii_alpha_words(&line_bytes[sub_start..sub_end]) <= 15
                        {
                            Verdict::Warn
                        } else {
                            has_other_hard_pii_on_line = true;
                            Verdict::HardBlock
                        };

                        out.push_finding(make_finding(
                            rule,
                            verdict,
                            loc,
                            redacted,
                            None,
                            None,
                            Some(ensure_line_hash(&mut cached_line_hash)),
                        ));
                    }
                    continue;
                }

                let raw_str = String::from_utf8_lossy(m.as_bytes()).into_owned();
                let raw_secret = SensitiveText::new(raw_str);

                if let Some(allow) = inline_allow.and_then(|a| a.for_rule(&rule.id)) {
                    search_pos = next_pos_default;
                    let loc = make_location(location, line_no, m.start() + 1);
                    let redacted =
                        RedactedMatch::from_raw(&rule.id, &raw_secret, config.unsafe_unredacted);
                    let reason = allow
                        .reason
                        .as_deref()
                        .map(|r| self.sanitize_suppression_reason(r))
                        .or_else(|| Some("inline veripii:allow".to_string()));
                    out.push_finding(make_finding(
                        rule,
                        Verdict::Ignored,
                        loc,
                        redacted,
                        reason,
                        Some(true),
                        Some(ensure_line_hash(&mut cached_line_hash)),
                    ));
                    continue;
                }

                if allowlist.contains(raw_secret.as_str()) {
                    search_pos = next_pos_default;
                    let loc = make_location(location, line_no, m.start() + 1);
                    let redacted =
                        RedactedMatch::from_raw(&rule.id, &raw_secret, config.unsafe_unredacted);
                    out.push_finding(make_finding(
                        rule,
                        Verdict::Ignored,
                        loc,
                        redacted,
                        Some("config_allowlist".to_string()),
                        None,
                        Some(ensure_line_hash(&mut cached_line_hash)),
                    ));
                    continue;
                }

                let has_ctx = !kw_tokens.is_empty()
                    && (has_context_keyword_tokens(
                        &rule.id,
                        line_bytes,
                        m.start(),
                        m.end(),
                        kw_tokens,
                        false,
                    ) || header_line.is_some_and(|hdr| {
                        has_context_keyword_tokens(&rule.id, hdr, 0, hdr.len(), kw_tokens, true)
                    }) || prev_line.is_some_and(|prev| {
                        (header_line.is_some() || rule.id == "recovery.apple_filevault_key")
                            && has_context_keyword_tokens(
                                &rule.id,
                                prev,
                                0,
                                prev.len(),
                                kw_tokens,
                                false,
                            )
                    }));

                let val_status = if let Some(ref vid) = rule.validator_id {
                    let validator = self.validators.get(vid).ok_or_else(|| {
                        format!("rule '{}' references unknown validator '{vid}'", rule.id)
                    })?;
                    let ctx = ValidationContext {
                        line_bytes,
                        path: &location.path,
                        has_context_keyword: has_ctx,
                        match_start: Some(m.start()),
                    };
                    validator.validate(raw_secret.as_str(), &ctx)
                } else {
                    ValidationStatus::Valid
                };

                if val_status == ValidationStatus::Invalid {
                    search_pos = next_pos_on_invalid;
                    continue;
                }
                search_pos = next_pos_default;

                let loc = make_location(location, line_no, m.start() + 1);
                let redacted =
                    RedactedMatch::from_raw(&rule.id, &raw_secret, config.unsafe_unredacted);

                if val_status == ValidationStatus::SyntheticTest {
                    out.push_finding(make_finding(
                        rule,
                        Verdict::Ignored,
                        loc,
                        redacted,
                        Some("synthetic_test_value".to_string()),
                        None,
                        Some(ensure_line_hash(&mut cached_line_hash)),
                    ));
                    continue;
                }

                if !config.no_path_ignores
                    && let Some((reason, track_bulk_email)) = match_path_ignore(
                        &location.path,
                        location.container.as_deref(),
                        &rule.id,
                        config.builtin_path_ignores,
                        path_ignores,
                    )
                {
                    *out.path_ignored_by_reason
                        .entry(reason.to_string())
                        .or_insert(0) += 1;
                    if track_bulk_email && rule.id == "contact.email" {
                        let hash: [u8; 32] =
                            blake3::hash(raw_secret.as_str().to_ascii_lowercase().as_bytes())
                                .into();
                        ignored_email_hashes.insert(hash);
                    }
                    continue;
                }

                let is_hard_block = match rule.base_verdict {
                    BaseVerdict::HardBlockIfValid => true,
                    BaseVerdict::ContextRequired => has_ctx,
                    BaseVerdict::Uncertain => false,
                };

                if is_hard_block {
                    if !is_name_or_email_rule(&rule.id) {
                        has_other_hard_pii_on_line = true;
                    }
                    out.push_finding(make_finding(
                        rule,
                        Verdict::HardBlock,
                        loc,
                        redacted,
                        None,
                        None,
                        Some(ensure_line_hash(&mut cached_line_hash)),
                    ));
                } else {
                    let (ctx_window, ctx_hash) = build_context_window(
                        all_lines,
                        zero_idx,
                        m.start(),
                        m.end(),
                        &rule.id,
                        &location.path,
                    );
                    let finding = make_finding(
                        rule,
                        Verdict::Warn,
                        loc,
                        redacted,
                        None,
                        None,
                        Some(ensure_line_hash(&mut cached_line_hash)),
                    );
                    uncertain_hits.push((rule.id.as_str(), m.start(), m.end()));
                    out.push_uncertain(BufferedUncertain {
                        finding,
                        context_window: ctx_window,
                        context_hash: ctx_hash,
                    });
                }
            }
        }

        if let Some((cluster_count, all_rules)) = cluster_uncertain_hits(&mut uncertain_hits)
            && cluster_count >= 2
            && all_rules.len() >= 2
            && config.is_composite_rule_enabled("composite.multi_pii_line")
            && !inline_allow.is_some_and(|a| a.matches_rule("composite.multi_pii_line"))
        {
            let is_name_email_only =
                !has_other_hard_pii_on_line && all_rules.iter().all(|r| is_name_or_email_rule(r));
            let verdict_opt = if is_name_email_only {
                match config.name_email_line {
                    NameEmailLineMode::Block => Some(Verdict::Block),
                    NameEmailLineMode::Warn => Some(Verdict::Warn),
                    NameEmailLineMode::Off => None,
                }
            } else {
                Some(Verdict::Block)
            };
            if let Some(verdict) = verdict_opt {
                let meta = SensitiveText::new(format!("rules={}", all_rules.len()));
                out.push_finding(Finding {
                    rule_id: "composite.multi_pii_line".to_string(),
                    category: CategoryId::CONTACT,
                    verdict,
                    location: make_location(location, line_no, 1),
                    redacted: RedactedMatch::from_raw(
                        "composite.multi_pii_line",
                        &meta,
                        config.unsafe_unredacted,
                    )
                    .with_value(line_bytes),
                    ai_decision: None,
                    suppression_reason: None,
                    inline_allowed: None,
                    git_attribution: None,
                    redacted_line_hash: Some(ensure_line_hash(&mut cached_line_hash)),
                    rule_description: Some(
                        "Multiple PII/contact indicators on the same line".to_string(),
                    ),
                    rule_base_verdict: Some(BaseVerdict::ContextRequired),
                });
            }
        }
        Ok(())
    }

    #[cfg(test)]
    fn candidate_rule_indices(&self, line_bytes: &[u8]) -> Vec<usize> {
        let mut mask = vec![false; self.rules.len()];
        self.fill_candidate_mask_with_context(line_bytes, None, None, &mut mask);
        mask.iter()
            .enumerate()
            .filter_map(|(i, &hit)| hit.then_some(i))
            .collect()
    }

    fn fill_candidate_mask_with_context(
        &self,
        line_bytes: &[u8],
        prev_line: Option<&[u8]>,
        header_line: Option<&[u8]>,
        mask: &mut [bool],
    ) -> bool {
        mask.fill(false);
        let mut any = false;

        if let Some(ref rs) = self.always_ascii_regex_set {
            for pat_idx in rs.matches(line_bytes).iter() {
                let rule_idx = self.always_ascii_rules[pat_idx];
                mask[rule_idx] = true;
                any = true;
            }
        }

        if let Some(ref rs) = self.always_dashed_regex_set
            && line_bytes.find_byte(b'-').is_some()
        {
            for pat_idx in rs.matches(line_bytes).iter() {
                let rule_idx = self.always_dashed_rules[pat_idx];
                mask[rule_idx] = true;
                any = true;
            }
        }

        if let Some(idx) = self.always_person_full_name_idx
            && may_contain_person_full_name(line_bytes)
        {
            mask[idx] = true;
            any = true;
        }

        if let Some(idx) = self.always_bip39_mnemonic_idx
            && may_contain_bip39_mnemonic(line_bytes)
        {
            mask[idx] = true;
            any = true;
        }

        if let Some(ref rs) = self.always_unicode_regex_set {
            for pat_idx in rs.matches(line_bytes).iter() {
                let rule_idx = self.always_unicode_rules[pat_idx];
                mask[rule_idx] = true;
                any = true;
            }
        }

        if let Some(ref ac) = self.prefilter_ac {
            for slice in [Some(line_bytes), prev_line, header_line]
                .into_iter()
                .flatten()
            {
                for m in ac.find_overlapping_iter(slice) {
                    let rule_idx = self.prefilter_rule_map[m.pattern().as_usize()];
                    mask[rule_idx] = true;
                    any = true;
                }
            }
        }

        if let Some(ref uac) = self.unicode_prefilter_ac {
            for slice in [Some(line_bytes), prev_line, header_line]
                .into_iter()
                .flatten()
            {
                if slice.iter().any(|&b| b >= 0x80) {
                    let lower = String::from_utf8_lossy(slice).to_lowercase();
                    for m in uac.find_overlapping_iter(lower.as_bytes()) {
                        let rule_idx = self.unicode_prefilter_rule_map[m.pattern().as_usize()];
                        mask[rule_idx] = true;
                        any = true;
                    }
                }
            }
        }

        any
    }

    fn sanitize_suppression_reason(&self, raw: &str) -> String {
        let bytes = raw.as_bytes();
        let mut spans = self
            .redaction_prefilter
            .collect_spans(&self.all_rule_patterns, bytes);
        // Also mask any long digit run (>= 4 digits) or email-like token containing '@'
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i].is_ascii_digit() {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                if i - start >= 4 {
                    spans.push((start, i));
                }
            } else {
                i += 1;
            }
        }
        for (tok_start, tok) in split_whitespace_byte_spans(raw) {
            if tok.contains('@') {
                spans.push((tok_start, tok_start + tok.len()));
            }
        }

        let redacted = replace_byte_spans(raw, &mut spans, "[REDACTED]");
        let trimmed = redacted.trim();
        if trimmed.is_empty() {
            return "inline veripii:allow".to_string();
        }
        truncate_utf8(trimmed, 64).to_string()
    }

    fn redact_line_for_fingerprint(
        &self,
        line_bytes: &[u8],
        extra_span: Option<(usize, usize)>,
    ) -> String {
        let mut cache = None;
        self.redact_line_for_fingerprint_cached(line_bytes, extra_span, &mut cache)
    }

    fn redact_line_for_fingerprint_cached(
        &self,
        line_bytes: &[u8],
        extra_span: Option<(usize, usize)>,
        base_spans_cache: &mut Option<Vec<(usize, usize)>>,
    ) -> String {
        let trimmed = line_bytes.strip_suffix(b"\r").unwrap_or(line_bytes);
        let line_str = String::from_utf8_lossy(trimmed);
        let bytes = line_str.as_bytes();
        let base_spans = base_spans_cache.get_or_insert_with(|| {
            self.redaction_prefilter
                .collect_spans(&self.all_rule_patterns, bytes)
        });
        let mut spans = base_spans.clone();
        if let Some((st, en)) = extra_span {
            spans.push((st.min(bytes.len()), en.min(bytes.len())));
        }
        replace_byte_spans(&line_str, &mut spans, "<REDACTED>")
    }
}

struct LazyLineHash<'a, 'b> {
    engine: &'a ScanEngine,
    line_bytes: &'b [u8],
    extra_span: Option<(usize, usize)>,
    base_spans_cache: &'b mut Option<Vec<(usize, usize)>>,
    cached_hash: Option<String>,
}

impl<'a, 'b> LazyLineHash<'a, 'b> {
    fn new(
        engine: &'a ScanEngine,
        line_bytes: &'b [u8],
        extra_span: Option<(usize, usize)>,
        base_spans_cache: &'b mut Option<Vec<(usize, usize)>>,
    ) -> Self {
        Self {
            engine,
            line_bytes,
            extra_span,
            base_spans_cache,
            cached_hash: None,
        }
    }

    fn get_or_compute(&mut self) -> String {
        if let Some(ref h) = self.cached_hash {
            return h.clone();
        }
        let h = hash_redacted_line(&self.engine.redact_line_for_fingerprint_cached(
            self.line_bytes,
            self.extra_span,
            self.base_spans_cache,
        ));
        self.cached_hash = Some(h.clone());
        h
    }
}

struct LineHashCache<'a, 'b, 'c> {
    cached: Option<String>,
    override_lazy: Option<&'c mut LazyLineHash<'a, 'b>>,
}

struct RedactionPrefilter {
    literal_ac: Option<AhoCorasick>,
    literal_rule_map: Vec<usize>,
    unconditional_ascii_rules: Vec<usize>,
    unconditional_ascii_set: Option<RegexSet>,
    dashed_rules: Vec<usize>,
    dashed_set: Option<RegexSet>,
    person_full_name_idx: Option<usize>,
    bip39_mnemonic_idx: Option<usize>,
    fallback_rules: Vec<usize>,
    fallback_set: Option<RegexSet>,
}

impl RedactionPrefilter {
    fn new(rules: &[Rule]) -> Self {
        let mut literals = Vec::new();
        let mut literal_rule_map = Vec::new();
        let mut unconditional_ascii_rules = Vec::new();
        let mut unconditional_ascii_pats = Vec::new();
        let mut dashed_rules = Vec::new();
        let mut dashed_pats = Vec::new();
        let mut person_full_name_idx = None;
        let mut bip39_mnemonic_idx = None;
        let mut fallback_rules = Vec::new();
        let mut fallback_pats = Vec::new();

        for (idx, rule) in rules.iter().enumerate() {
            if !rule.prefilter_literals.is_empty()
                && is_redaction_literal_guaranteed_in_match(&rule.id)
                && rule.prefilter_literals.iter().all(|lit| lit.is_ascii())
            {
                for lit in &rule.prefilter_literals {
                    literals.push(lit.clone());
                    literal_rule_map.push(idx);
                }
            } else if rule.id == "contact.person_full_name" {
                person_full_name_idx = Some(idx);
            } else if rule.id == "crypto.bip39_mnemonic" {
                bip39_mnemonic_idx = Some(idx);
            } else if matches!(
                rule.id.as_str(),
                "us.ssn_dashed"
                    | "us.itin"
                    | "recovery.bitlocker_key"
                    | "recovery.apple_filevault_key"
            ) {
                dashed_rules.push(idx);
                dashed_pats.push(rule.pattern.as_str().to_string());
            } else if is_guaranteed_ascii_superset_pattern(&rule.id, rule.pattern.as_str()) {
                unconditional_ascii_rules.push(idx);
                unconditional_ascii_pats.push(rule.pattern.as_str().to_string());
            } else {
                fallback_rules.push(idx);
                fallback_pats.push(rule.pattern.as_str().to_string());
            }
        }

        let literal_ac = if literals.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .ascii_case_insensitive(true)
                    .match_kind(MatchKind::Standard)
                    .build(&literals)
                    .expect("valid redaction prefilter literals"),
            )
        };

        let unconditional_ascii_set = if unconditional_ascii_pats.is_empty() {
            None
        } else {
            Some(
                RegexSetBuilder::new(&unconditional_ascii_pats)
                    .unicode(false)
                    .build()
                    .expect("valid redaction ascii regexes"),
            )
        };

        let dashed_set = if dashed_pats.is_empty() {
            None
        } else {
            Some(RegexSet::new(&dashed_pats).expect("valid redaction dashed regexes"))
        };

        let fallback_set = if fallback_pats.is_empty() {
            None
        } else {
            Some(RegexSet::new(&fallback_pats).expect("valid redaction fallback regexes"))
        };

        Self {
            literal_ac,
            literal_rule_map,
            unconditional_ascii_rules,
            unconditional_ascii_set,
            dashed_rules,
            dashed_set,
            person_full_name_idx,
            bip39_mnemonic_idx,
            fallback_rules,
            fallback_set,
        }
    }

    fn collect_spans(&self, patterns: &[(String, Regex)], bytes: &[u8]) -> Vec<(usize, usize)> {
        let mut spans = Vec::new();

        if let Some(ref ac) = self.literal_ac {
            let mut seen = vec![false; patterns.len()];
            for m in ac.find_overlapping_iter(bytes) {
                let rule_idx = self.literal_rule_map[m.pattern().as_usize()];
                if !seen[rule_idx] {
                    seen[rule_idx] = true;
                    for rm in patterns[rule_idx].1.find_iter(bytes) {
                        spans.push((rm.start(), rm.end()));
                    }
                }
            }
        }

        if let Some(ref rs) = self.unconditional_ascii_set {
            for pat_idx in rs.matches(bytes).iter() {
                let rule_idx = self.unconditional_ascii_rules[pat_idx];
                for rm in patterns[rule_idx].1.find_iter(bytes) {
                    spans.push((rm.start(), rm.end()));
                }
            }
        }

        if let Some(ref rs) = self.dashed_set
            && bytes.find_byte(b'-').is_some()
        {
            for pat_idx in rs.matches(bytes).iter() {
                let rule_idx = self.dashed_rules[pat_idx];
                for rm in patterns[rule_idx].1.find_iter(bytes) {
                    spans.push((rm.start(), rm.end()));
                }
            }
        }

        if let Some(idx) = self.person_full_name_idx
            && may_contain_person_full_name(bytes)
        {
            let pat = &patterns[idx].1;
            let mut search_pos = 0usize;
            while search_pos <= bytes.len() {
                let Some(m) = pat.find_at(bytes, search_pos) else {
                    break;
                };
                spans.push((m.start(), m.end()));
                let next_pos_default = m.end().max(search_pos + 1);
                search_pos = m
                    .as_bytes()
                    .iter()
                    .position(|&b| b == b' ')
                    .map(|sp| (m.start() + sp + 1).max(search_pos + 1))
                    .unwrap_or(next_pos_default);
            }
        }

        if let Some(idx) = self.bip39_mnemonic_idx
            && may_contain_bip39_mnemonic(bytes)
        {
            for rm in patterns[idx].1.find_iter(bytes) {
                spans.push((rm.start(), rm.end()));
            }
        }

        if let Some(ref rs) = self.fallback_set {
            for pat_idx in rs.matches(bytes).iter() {
                let rule_idx = self.fallback_rules[pat_idx];
                for rm in patterns[rule_idx].1.find_iter(bytes) {
                    spans.push((rm.start(), rm.end()));
                }
            }
        }

        spans
    }
}

#[inline]
fn is_redaction_literal_guaranteed_in_match(rule_id: &str) -> bool {
    matches!(
        rule_id,
        "pci.track1"
            | "pci.track2"
            | "eu.ch_ahv"
            | "eu.nl_btw"
            | "uk.vat"
            | "contact.email"
            | "contact.phone_e164"
            | "crypto.bip32_xprv"
            | "crypto.eth_address"
            | "recovery.onepassword_secret_key"
            | "recovery.age_secret_key"
    )
}

#[inline]
fn is_ascii_prefilter_allowlisted_rule(rule_id: &str) -> bool {
    matches!(
        rule_id,
        // Built-in rules without prefilter_literals (`always_ascii_regex_set` + `unconditional_ascii_set`):
        "pci.pan"
            | "pci.iban"
            | "eu.fr_nir"
            | "eu.it_cf"
            | "id.mrz_td3"
            | "crypto.btc_wif"
            | "crypto.btc_address"
            // Built-in context/non-guaranteed-literal rules (`unconditional_ascii_set` only):
            | "pci.swift_bic"
            | "pci.us_aba"
            | "us.ssn_plain"
            | "eu.de_steuer_id"
            | "eu.de_rvnr"
            | "eu.pl_pesel"
            | "eu.nl_bsn"
            | "eu.uk_nino"
            | "eu.es_dni_nie"
            | "eu.se_personnummer"
            | "id.mrz_td1"
            | "ru.snils"
            | "ru.inn"
            | "ua.rnokpp"
            | "kz.iin"
            | "ca.sin"
            | "br.cpf"
            | "in.aadhaar"
            | "au.tfn"
            | "au.medicare"
            | "in.pan"
            | "sg.nric"
            | "jp.my_number"
            | "uk.nhs"
            | "eu.ehic"
            | "eu.de_kvnr"
            | "eu.es_nuss"
            | "eu.it_piva"
            | "eu.fr_siren"
            | "uk.driving_licence"
            | "uk.utr"
            | "uk.chi"
            | "us.npi"
            | "us.mbi"
            | "us.dea"
            | "br.cns"
            | "br.cnh"
            | "br.pis"
            | "br.cnpj"
            | "br.titulo_eleitor"
            | "contact.imei"
            | "contact.vin"
            | "contact.imsi"
            | "contact.mac_address"
            | "contact.user_ip"
    )
}

#[inline]
fn is_guaranteed_ascii_superset_pattern(rule_id: &str, pat: &str) -> bool {
    // Only apply `unicode(false)` prefiltering to explicitly audited built-in rules.
    // Custom `[[rules]]` from `veripii.toml` and non-allowlisted rules always stay
    // in the `unicode(true)` set so `.` / `[^...]` byte-counting, `\b` near non-ASCII,
    // and `(?i)` Unicode case folding never drop matches or break redaction.
    is_ascii_prefilter_allowlisted_rule(rule_id)
        && !pat.contains("\\d")
        && !pat.contains("\\w")
        && !pat.contains("\\s")
        && !pat.contains("\\p{")
        && !pat.contains("\\P{")
        && RegexSetBuilder::new([pat]).unicode(false).build().is_ok()
}

#[inline]
fn may_contain_person_full_name(bytes: &[u8]) -> bool {
    bytes.len() >= 5
        && bytes.find_byte(b' ').is_some()
        && bytes.iter().any(|&b| b.is_ascii_uppercase() || b >= 0x80)
}

#[inline]
fn may_contain_bip39_mnemonic(bytes: &[u8]) -> bool {
    if bytes.len() < 47 {
        return false;
    }
    let mut seps = 0usize;
    let mut alphas = 0usize;
    for &b in bytes {
        if b.is_ascii_alphabetic() {
            alphas += 1;
        } else if b.is_ascii_whitespace()
            || matches!(b, b',' | b'"' | b'\'' | b'[' | b']' | b'-' | b'.' | b')')
            || b >= 0xC0
        {
            seps += 1;
        }
        if seps >= 11 && alphas >= 36 {
            return true;
        }
    }
    false
}

#[inline]
fn may_contain_filevault_key(bytes: &[u8]) -> bool {
    bytes.len() >= 29 && bytes.iter().filter(|&&b| b == b'-').count() >= 5
}

#[cfg(test)]
fn collect_all_rule_redaction_spans(
    patterns: &[(String, Regex)],
    bytes: &[u8],
) -> Vec<(usize, usize)> {
    collect_all_rule_redaction_spans_counted(patterns, bytes, |_| {})
}

#[cfg(test)]
fn collect_all_rule_redaction_spans_counted(
    patterns: &[(String, Regex)],
    bytes: &[u8],
    mut on_search: impl FnMut(&str),
) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    for (rule_id, pat) in patterns {
        if rule_id == "contact.person_full_name" {
            let mut search_pos = 0usize;
            while search_pos <= bytes.len() {
                on_search(rule_id);
                let Some(m) = pat.find_at(bytes, search_pos) else {
                    break;
                };
                spans.push((m.start(), m.end()));
                let next_pos_default = m.end().max(search_pos + 1);
                search_pos = m
                    .as_bytes()
                    .iter()
                    .position(|&b| b == b' ')
                    .map(|sp| (m.start() + sp + 1).max(search_pos + 1))
                    .unwrap_or(next_pos_default);
            }
        } else {
            on_search(rule_id);
            for m in pat.find_iter(bytes) {
                spans.push((m.start(), m.end()));
            }
        }
    }
    spans
}

fn split_whitespace_byte_spans(s: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut in_word = false;
    let mut start = 0;
    for (idx, ch) in s.char_indices() {
        if ch.is_whitespace() {
            if in_word {
                out.push((start, &s[start..idx]));
                in_word = false;
            }
        } else if !in_word {
            start = idx;
            in_word = true;
        }
    }
    if in_word {
        out.push((start, &s[start..]));
    }
    out
}

fn replace_byte_spans(s: &str, spans: &mut [(usize, usize)], replacement: &str) -> String {
    if spans.is_empty() {
        return s.to_string();
    }
    spans.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for &(st, en) in spans.iter() {
        if st >= en {
            continue;
        }
        if let Some(last) = merged.last_mut()
            && st <= last.1
        {
            last.1 = last.1.max(en);
            continue;
        }
        merged.push((st, en));
    }
    let mut out = String::with_capacity(s.len());
    let mut cursor = 0;
    for (st, en) in merged {
        let mut s_idx = st.min(s.len());
        let mut e_idx = en.min(s.len());
        while s_idx > cursor && !s.is_char_boundary(s_idx) {
            s_idx -= 1;
        }
        while e_idx < s.len() && !s.is_char_boundary(e_idx) {
            e_idx += 1;
        }
        if s_idx > cursor {
            out.push_str(&s[cursor..s_idx]);
        }
        out.push_str(replacement);
        cursor = e_idx;
    }
    if cursor < s.len() {
        out.push_str(&s[cursor..]);
    }
    out
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut idx = max_bytes;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    &s[..idx]
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct InlineAllow {
    rule_id: Option<String>,
    reason: Option<String>,
}

fn has_directive_prefix(before: &str) -> bool {
    let trimmed = before.trim_end();
    trimmed.is_empty()
        || trimmed.ends_with("//")
        || trimmed.ends_with('#')
        || trimmed.ends_with("/*")
        || trimmed.ends_with("<!--")
        || trimmed.ends_with("--")
        || trimmed.ends_with(';')
        || trimmed == "*"
}

struct IndexedAllow {
    index: usize,
    allow: InlineAllow,
}

struct InlineAllows {
    by_rule: HashMap<String, IndexedAllow>,
    wildcard: Option<IndexedAllow>,
}

impl InlineAllows {
    fn from_directives(directives: Vec<InlineAllow>) -> Option<Self> {
        if directives.is_empty() {
            return None;
        }
        let mut by_rule: HashMap<String, IndexedAllow> = HashMap::new();
        let mut wildcard: Option<IndexedAllow> = None;
        for (index, allow) in directives.into_iter().enumerate() {
            match allow.rule_id.as_ref() {
                None => {
                    if wildcard.is_none() {
                        wildcard = Some(IndexedAllow { index, allow });
                    }
                }
                Some(rid) => {
                    by_rule
                        .entry(rid.clone())
                        .or_insert(IndexedAllow { index, allow });
                }
            }
        }
        Some(Self { by_rule, wildcard })
    }

    fn for_rule(&self, id: &str) -> Option<&InlineAllow> {
        match (self.by_rule.get(id), self.wildcard.as_ref()) {
            (Some(r), Some(w)) => {
                if r.index < w.index {
                    Some(&r.allow)
                } else {
                    Some(&w.allow)
                }
            }
            (Some(r), None) => Some(&r.allow),
            (None, Some(w)) => Some(&w.allow),
            (None, None) => None,
        }
    }

    fn matches_rule(&self, id: &str) -> bool {
        self.by_rule.contains_key(id) || self.wildcard.is_some()
    }

    fn has_unknown_rule(&self, known_rule_ids: &HashSet<String>) -> bool {
        self.by_rule.keys().any(|rid| !known_rule_ids.contains(rid))
    }
}

/// Use the scanner's exact rule matching when deciding whether to edit a line.
pub fn line_allows_rule(line: &str, id: &str) -> bool {
    parse_inline_allows(line.as_bytes()).is_some_and(|a| a.matches_rule(id))
}

fn parse_inline_allows(line: &[u8]) -> Option<InlineAllows> {
    let text = line.to_str().ok()?;
    let mut markers = text.match_indices("veripii:allow");
    let (mut prev, _) = markers.next()?;
    let mut directives = Vec::new();
    let mut from = 0;
    let mut in_quotes = false;
    for (next, _) in markers {
        // Only a new comment prefix outside a quoted reason starts another
        // directive. Track quote parity incrementally so skipped markers
        // do not re-scan the prefix (O(n) total).
        let chunk = &text[prev..next];
        if chunk.matches('"').count() % 2 != 0 {
            in_quotes = !in_quotes;
        }
        let prefix = chunk.trim_end();
        let split = prev
            + prefix
                .trim_end_matches(['/', '#', '*', '<', '!', '-', ';'])
                .len();
        prev = next;
        if in_quotes || !has_directive_prefix(prefix) {
            continue;
        }
        if let Some(a) = parse_inline_allow(&text.as_bytes()[from..split]) {
            directives.push(a);
        }
        from = split;
    }
    if let Some(a) = parse_inline_allow(&text.as_bytes()[from..]) {
        directives.push(a);
    }
    InlineAllows::from_directives(directives)
}

fn parse_inline_allow(line: &[u8]) -> Option<InlineAllow> {
    let text = line.to_str().ok()?;
    let idx = text.find("veripii:allow")?;
    let before = &text[..idx];
    let after_marker = &text[idx + "veripii:allow".len()..];
    if !after_marker.is_empty()
        && !after_marker.starts_with(char::is_whitespace)
        && !after_marker.starts_with("*/")
        && !after_marker.starts_with("-->")
    {
        return None;
    }
    let comment_directive = has_directive_prefix(before);
    let rest = after_marker.trim();

    if rest.is_empty() || rest.starts_with("*/") || rest.starts_with("-->") {
        return comment_directive.then_some(InlineAllow {
            rule_id: None,
            reason: None,
        });
    }

    let mut rule_id = None;
    let mut reason = None;
    let mut trailing = "";

    if let Some(r_idx) = rest.find("reason=") {
        let before_reason = rest[..r_idx].trim();
        if let Some(first) = before_reason.split_whitespace().next()
            && !first.is_empty()
        {
            if first.starts_with('[') {
                return None;
            }
            rule_id = Some(first.to_string());
        }
        let after = rest[r_idx + "reason=".len()..].trim();
        let extracted = if let Some(stripped) = after.strip_prefix('"') {
            stripped.split('"').next().unwrap_or_default().to_string()
        } else {
            after.to_string()
        };
        if !extracted.is_empty() {
            reason = Some(extracted);
        }
        trailing = "reason=";
    } else if let Some(first) = rest.split_whitespace().next()
        && !first.starts_with("*/")
        && !first.starts_with("-->")
    {
        if first.starts_with('[') {
            return None;
        }
        rule_id = Some(first.to_string());
        trailing = rest[first.len()..].trim_start();
    }

    if !comment_directive {
        let valid_prose_free = match &rule_id {
            None => reason.is_some(),
            Some(rid) => {
                rid.contains('.')
                    && (trailing.is_empty()
                        || trailing.starts_with("reason=")
                        || trailing.starts_with("*/")
                        || trailing.starts_with("-->"))
            }
        };
        if !valid_prose_free {
            return None;
        }
    }

    Some(InlineAllow { rule_id, reason })
}

fn is_csv_or_tsv_header(path: &Path, first_line: &[u8]) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    matches!(ext.as_deref(), Some("csv" | "tsv"))
        && (first_line.contains(&b',') || first_line.contains(&b'\t') || first_line.contains(&b';'))
}

/// Classifies a CSV/TSV column header name if it represents a known PII/sensitive column.
pub fn pii_header_column_kind(raw_col: &str) -> Option<&'static str> {
    let col = raw_col
        .trim_start_matches('\u{FEFF}')
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\''))
        .trim_start_matches('\u{FEFF}')
        .to_lowercase();
    match col.as_str() {
        "email" | "e_mail" | "mail" => Some("email"),
        "phone" | "phone_number" | "tel" | "mobile" => Some("phone"),
        "ssn" | "social_security" | "social_security_number" => Some("ssn"),
        "dob" | "birth_date" | "date_of_birth" | "birthday" => Some("dob"),
        "address" | "street" | "street_address" | "postal_code" | "zip" => Some("address"),
        "first_name" | "last_name" | "full_name" | "fio" | "cardholder" | "name" => Some("name"),
        "passport" | "passport_number" => Some("passport"),
        "snils" | "снилс" => Some("snils"),
        "inn" | "инн" => Some("inn"),
        "card" | "pan" | "card_number" | "iban" => Some("pci"),
        "maiden_name" | "mothers_maiden_name" => Some("maiden_name"),
        "security_answer" | "secret_answer" => Some("security_answer"),
        "ip_address" | "client_ip" | "user_ip" | "remote_addr" => Some("ip"),
        "mac_address" | "client_mac" | "device_mac" => Some("mac"),
        "imsi" => Some("imsi"),
        "imei" => Some("imei"),
        "vin" | "vehicle_id" => Some("vin"),
        "licence_plate" | "license_plate" => Some("licence_plate"),
        "latitude" | "longitude" | "gps" => Some("geo"),
        "hiv_status" | "diagnosis" | "blood_type" | "medical_condition" => Some("health"),
        "ethnicity" | "race" => Some("ethnicity"),
        "religion" => Some("religion"),
        "sexual_orientation" => Some("sexual_orientation"),
        "political_views" => Some("political_views"),
        "income" | "salary" | "net_worth" | "account_balance" => Some("financial"),
        "marital_status" | "relationship_status" => Some("marital_status"),
        "employer" | "occupation" | "job_title" => Some("employment"),
        "nationality" | "place_of_birth" | "gender" => Some("demographics"),
        _ => None,
    }
}

/// Checks whether `path` matches any glob in `exclude_paths`, using the same
/// normalization rules as [`ScanEngine::run`].
pub fn is_path_excluded(path: &Path, exclude_paths: &[String]) -> Result<bool, String> {
    let Some(set) = build_exclude_globset(exclude_paths).map_err(|e| e.to_string())? else {
        return Ok(false);
    };
    let cwd = std::env::current_dir().ok();
    let canon_cwd = cwd
        .as_ref()
        .and_then(|d| d.canonicalize().ok())
        .filter(|cd| cwd.as_ref() != Some(cd));
    if set.is_match(path) || set.is_match(normalize_path_for_glob(path)) {
        return Ok(true);
    }
    let norm = lexical_normalize_path(path);
    if set.is_match(&norm) {
        return Ok(true);
    }
    if path.is_relative() {
        if let Some(ref d) = cwd
            && set.is_match(lexical_normalize_path(&d.join(path)))
        {
            return Ok(true);
        }
        if let Some(ref cd) = canon_cwd
            && set.is_match(lexical_normalize_path(&cd.join(path)))
        {
            return Ok(true);
        }
    } else if let (Some(d), Some(cd)) = (cwd.as_ref(), canon_cwd.as_ref())
        && let Ok(rel) = norm.strip_prefix(d)
        && set.is_match(cd.join(rel))
    {
        return Ok(true);
    }
    Ok(false)
}

fn count_pii_header_columns(header_line: &[u8]) -> usize {
    let Ok(hdr_str) = header_line.to_str() else {
        return 0;
    };
    let mut seen: HashSet<&'static str> = HashSet::new();
    for raw_col in hdr_str.split([',', '\t', ';']) {
        if let Some(k) = pii_header_column_kind(raw_col) {
            seen.insert(k);
        }
    }
    seen.len()
}

fn is_comment_only_line(line: &[u8]) -> bool {
    let trimmed = line.trim_ascii_start();
    trimmed.starts_with(b"//")
        || trimmed.starts_with(b"#")
        || trimmed.starts_with(b"--")
        || trimmed.starts_with(b"/*")
        || trimmed.starts_with(b"*")
        || trimmed.starts_with(b"<!--")
        || trimmed.starts_with(b";")
        || trimmed.starts_with(b"%")
}

fn tokenize_identifiers(s: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut prev_lower_or_digit = false;
    let mut prev_upper = false;
    let chars: Vec<char> = s.chars().collect();

    for (idx, &ch) in chars.iter().enumerate() {
        if !ch.is_alphanumeric() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            prev_lower_or_digit = false;
            prev_upper = false;
            continue;
        }
        let is_upper = ch.is_uppercase();
        let next_is_lower = chars.get(idx + 1).is_some_and(|n| n.is_lowercase());
        if is_upper && (prev_lower_or_digit || (prev_upper && next_is_lower)) && !cur.is_empty() {
            tokens.push(std::mem::take(&mut cur));
        }
        for lc in ch.to_lowercase() {
            cur.push(lc);
        }
        prev_lower_or_digit = ch.is_lowercase() || ch.is_numeric();
        prev_upper = is_upper;
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn strip_synthetic_container_suffix(path: &Path) -> PathBuf {
    let mut s = path.to_string_lossy().into_owned();
    for tag in [" (deleted)", " (hidden)", " (replaced)", " (ocr)"] {
        if let Some(stripped) = s.strip_suffix(tag) {
            s = stripped.to_string();
            break;
        }
    }
    if let Some((prefix, tail)) = s.rsplit_once("!/") {
        let is_synth = matches!(
            tail,
            "metadata"
                | "ocr"
                | "body"
                | "rows"
                | "(comments)"
                | "(outside entries)"
                | "(old versions)"
                | "(deleted)"
                | "config (env)"
                | "config (labels)"
                | "config (entrypoint)"
                | "config (history)"
        ) || tail.starts_with("page-")
            || tail.ends_with("#formulas");
        if is_synth {
            return PathBuf::from(prefix);
        }
    }
    PathBuf::from(s)
}

/// A file name as it is scanned: `_` separates words, and a file extension is
/// set apart from an e-mail address it follows.
pub fn normalize_component_for_scan(component: &str) -> zeroize::Zeroizing<Vec<u8>> {
    let mut out = component.as_bytes().to_vec();
    for b in &mut out {
        if *b == b'_' {
            *b = b' ';
        }
    }
    // Separate a trailing file extension (e.g. `.pdf`, `.jpg`) from an email/ID unless
    // preceded by Retina `@1x`/`@2x`/`@3x`/`@4x` markers or when the dot is the email domain's TLD itself.
    if let Some(dot) = out.iter().rposition(|&b| b == b'.') {
        let after = &out[dot + 1..];
        let before = &out[..dot];
        let is_ext = !after.is_empty()
            && after.len() <= 8
            && after.iter().all(|b| b.is_ascii_alphanumeric())
            && !before.ends_with(b" ")
            && !before.ends_with(b"@1x")
            && !before.ends_with(b"@2x")
            && !before.ends_with(b"@3x")
            && !before.ends_with(b"@4x");
        if is_ext
            && let Some(at) = before.iter().rposition(|&b| b == b'@')
            && before[at + 1..].contains(&b'.')
        {
            out[dot] = b' ';
        }
    }
    zeroize::Zeroizing::new(out)
}

fn path_components_to_scan(real_path: &Path, scan_root: Option<&Path>) -> Vec<(PathBuf, String)> {
    let raw = real_path.to_string_lossy();
    let mut segs = raw.split("!/");
    let outer_raw = segs.next().unwrap_or("");
    let outer_path = Path::new(outer_raw);
    let mut out = Vec::new();

    if !outer_raw.is_empty() {
        if let Some(root) = scan_root
            && let Ok(rel) = outer_path.strip_prefix(root)
        {
            if rel.as_os_str().is_empty() {
                if let Some(name) = outer_path.file_name() {
                    out.push((
                        outer_path.to_path_buf(),
                        name.to_string_lossy().into_owned(),
                    ));
                }
            } else {
                let mut cur = root.to_path_buf();
                for comp in rel.components() {
                    if let std::path::Component::Normal(os) = comp {
                        cur.push(os);
                        out.push((cur.clone(), os.to_string_lossy().into_owned()));
                    }
                }
            }
        } else if outer_path.is_absolute() {
            // Do not flag ancestor directories outside scan_root (e.g. cloud drive folders).
            if let Some(name) = outer_path.file_name() {
                out.push((
                    outer_path.to_path_buf(),
                    name.to_string_lossy().into_owned(),
                ));
            }
        } else {
            let mut cur = PathBuf::new();
            for comp in outer_path.components() {
                match comp {
                    std::path::Component::Normal(os) => {
                        cur.push(os);
                        out.push((cur.clone(), os.to_string_lossy().into_owned()));
                    }
                    other => cur.push(other.as_os_str()),
                }
            }
        }
    }

    let mut container_prefix = outer_raw.to_string();
    for seg in segs {
        let mut inner_rel = String::new();
        for part in seg.split(['/', '\\']).filter(|p| !p.is_empty()) {
            if !inner_rel.is_empty() {
                inner_rel.push('/');
            }
            inner_rel.push_str(part);
            out.push((
                PathBuf::from(format!("{container_prefix}!/{inner_rel}")),
                part.to_string(),
            ));
        }
        if inner_rel.is_empty() {
            container_prefix = format!("{container_prefix}!/");
        } else {
            container_prefix = format!("{container_prefix}!/{inner_rel}");
        }
    }

    out
}

fn redact_component(component: &str, spans: &mut [(usize, usize)]) -> Option<String> {
    if spans.is_empty() {
        return None;
    }
    spans.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
    for &(mut s, mut e) in spans.iter() {
        s = s.min(component.len());
        e = e.min(component.len());
        while s > 0 && !component.is_char_boundary(s) {
            s -= 1;
        }
        while e < component.len() && !component.is_char_boundary(e) {
            e += 1;
        }
        if s >= e {
            continue;
        }
        if let Some(last) = merged.last_mut()
            && s <= last.1
        {
            last.1 = last.1.max(e);
        } else {
            merged.push((s, e));
        }
    }
    if merged.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(component.len());
    let mut prev = 0usize;
    for (s, e) in merged {
        out.push_str(&component[prev..s]);
        out.push_str("[REDACTED]");
        prev = e;
    }
    out.push_str(&component[prev..]);
    Some(out)
}

fn redact_location_path(
    path: &Path,
    redacted_segments: &HashMap<PathBuf, String>,
    scan_root: Option<&Path>,
) -> PathBuf {
    let raw = path.to_string_lossy();
    let mut segs = raw.split("!/");
    let outer_raw = segs.next().unwrap_or("");
    let outer_path = Path::new(outer_raw);

    let redacted_outer = if !outer_raw.is_empty() {
        if let Some(root) = scan_root
            && let Ok(rel) = outer_path.strip_prefix(root)
        {
            if rel.as_os_str().is_empty() {
                if let Some(rep) = redacted_segments.get(outer_path) {
                    outer_path.with_file_name(rep)
                } else {
                    outer_path.to_path_buf()
                }
            } else {
                let mut cur = root.to_path_buf();
                let mut out_p = root.to_path_buf();
                for comp in rel.components() {
                    if let std::path::Component::Normal(os) = comp {
                        cur.push(os);
                        if let Some(rep) = redacted_segments.get(&cur) {
                            out_p.push(rep);
                        } else {
                            out_p.push(os);
                        }
                    }
                }
                out_p
            }
        } else if outer_path.is_absolute() {
            if let Some(rep) = redacted_segments.get(outer_path) {
                outer_path.with_file_name(rep)
            } else {
                outer_path.to_path_buf()
            }
        } else {
            let mut cur = PathBuf::new();
            let mut out_p = PathBuf::new();
            for comp in outer_path.components() {
                match comp {
                    std::path::Component::Normal(os) => {
                        cur.push(os);
                        if let Some(rep) = redacted_segments.get(&cur) {
                            out_p.push(rep);
                        } else {
                            out_p.push(os);
                        }
                    }
                    other => {
                        cur.push(other.as_os_str());
                        out_p.push(other.as_os_str());
                    }
                }
            }
            out_p
        }
    } else {
        PathBuf::new()
    };

    let rest: Vec<&str> = segs.collect();
    if rest.is_empty() {
        return redacted_outer;
    }

    let mut raw_prefix = outer_raw.to_string();
    let mut out_str = redacted_outer.to_string_lossy().into_owned();
    for seg in rest {
        let mut raw_rel = String::new();
        let mut red_rel = String::new();
        for part in seg.split(['/', '\\']).filter(|p| !p.is_empty()) {
            if !raw_rel.is_empty() {
                raw_rel.push('/');
                red_rel.push('/');
            }
            raw_rel.push_str(part);
            let key = PathBuf::from(format!("{raw_prefix}!/{raw_rel}"));
            if let Some(rep) = redacted_segments.get(&key) {
                red_rel.push_str(rep);
            } else {
                red_rel.push_str(part);
            }
        }
        if raw_rel.is_empty() {
            raw_prefix = format!("{raw_prefix}!/");
            out_str = format!("{out_str}!/{seg}");
        } else {
            raw_prefix = format!("{raw_prefix}!/{raw_rel}");
            out_str = format!("{out_str}!/{red_rel}");
        }
    }
    PathBuf::from(out_str)
}

fn redact_unit_scan_output(
    out: &mut UnitScanOutput,
    redacted_segments: &HashMap<PathBuf, String>,
    scan_root: Option<&Path>,
) {
    out.unit_path = redact_location_path(&out.unit_path, redacted_segments, scan_root);
    for f in &mut out.findings {
        f.location.path = redact_location_path(&f.location.path, redacted_segments, scan_root);
        if let Some(ref mut container) = f.location.container {
            *container = redact_location_path(container, redacted_segments, scan_root);
        }
    }
    for item in &mut out.uncertain {
        item.finding.location.path =
            redact_location_path(&item.finding.location.path, redacted_segments, scan_root);
        if let Some(ref mut container) = item.finding.location.container {
            *container = redact_location_path(container, redacted_segments, scan_root);
        }
    }
}

fn make_location(base: &Location, line_no: u32, col: usize) -> Location {
    Location {
        path: base.path.clone(),
        line: Some(line_no),
        column: Some(col as u32),
        commit_oid: base.commit_oid.clone(),
        is_binary: false,
        container: base.container.clone(),
    }
}

fn make_finding(
    rule: &Rule,
    verdict: Verdict,
    location: Location,
    redacted: RedactedMatch,
    suppression_reason: Option<String>,
    inline_allowed: Option<bool>,
    redacted_line_hash: Option<String>,
) -> Finding {
    Finding {
        rule_id: rule.id.clone(),
        category: rule.category.clone(),
        verdict,
        location,
        redacted,
        ai_decision: None,
        suppression_reason,
        inline_allowed,
        git_attribution: None,
        redacted_line_hash,
        rule_description: Some(rule.description.clone()),
        rule_base_verdict: Some(rule.base_verdict),
    }
}

const AMBIGUOUS_SHORT_KEYWORDS: &[&str] = &["sin", "inn", "tin", "chi", "pis", "sus", "vin", "dea"];

fn has_short_keyword_excluding_fn_call(win_text: &str, kw: &str) -> bool {
    let bytes = win_text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' {
            let id_start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let id_end = i;
            let ident = &win_text[id_start..id_end];
            if !tokenize_identifiers(ident).iter().any(|t| t == kw) {
                continue;
            }
            // Exclude lowercase function calls like `sin(130692544)` or `Math.sin(130692544)`,
            // while keeping `SIN (130692544)`, `my SIN is 130692544`, `DEA AB1234563`, etc.
            if ident == kw && bytes.get(id_end) == Some(&b'(') {
                continue;
            }
            return true;
        } else {
            i += 1;
        }
    }
    false
}

fn has_context_keyword_tokens(
    rule_id: &str,
    line_bytes: &[u8],
    match_start: usize,
    match_end: usize,
    keyword_tokens: &[Vec<String>],
    is_header: bool,
) -> bool {
    if keyword_tokens.is_empty() {
        return false;
    }
    let win_start = match_start.saturating_sub(64);
    let win_end = match_end.saturating_add(64).min(line_bytes.len());
    let win_text = String::from_utf8_lossy(&line_bytes[win_start..win_end]);
    let win_tokens = tokenize_identifiers(&win_text);
    if win_tokens.is_empty() {
        return false;
    }
    keyword_tokens.iter().any(|kw_tokens| {
        if kw_tokens.is_empty() {
            return false;
        }
        if !is_header
            && kw_tokens.len() == 1
            && AMBIGUOUS_SHORT_KEYWORDS.contains(&kw_tokens[0].as_str())
        {
            return has_short_keyword_excluding_fn_call(&win_text, &kw_tokens[0]);
        }
        if kw_tokens.len() == 1 && !kw_tokens[0].is_ascii() {
            let exact_token = win_text
                .split(|c: char| !c.is_alphanumeric())
                .any(|w| w.to_lowercase() == kw_tokens[0]);
            if exact_token {
                return true;
            }
            return !is_header
                && rule_id == "jp.my_number"
                && matches!(kw_tokens[0].as_str(), "個人番号" | "マイナンバー")
                && line_bytes
                    .get(..match_start)
                    .is_some_and(|prefix| prefix.ends_with(kw_tokens[0].as_bytes()));
        }
        win_tokens
            .windows(kw_tokens.len())
            .any(|w| w == kw_tokens.as_slice())
    })
}

fn build_context_window(
    lines: &[&[u8]],
    center_idx: usize,
    match_start: usize,
    match_end: usize,
    rule_id: &str,
    path: &Path,
) -> (SensitiveText, [u8; 32]) {
    let center_line = lines.get(center_idx).copied().unwrap_or(&[]);
    let buf = if center_line.len() > 384 {
        let mid = (match_start + match_end) / 2;
        let mut win_start = mid.saturating_sub(256);
        let win_end = (win_start + 512).min(center_line.len());
        win_start = win_end.saturating_sub(512);
        while win_start < win_end && (center_line[win_start] & 0b1100_0000) == 0b1000_0000 {
            win_start += 1;
        }
        let mut out = String::from_utf8_lossy(&center_line[win_start..win_end]).into_owned();
        if out.len() > 512 {
            let mut idx = 512;
            while idx > 0 && !out.is_char_boundary(idx) {
                idx -= 1;
            }
            out.truncate(idx);
        }
        out
    } else {
        let start = center_idx.saturating_sub(2);
        let end = (center_idx + 3).min(lines.len());
        let mut out = String::new();
        for (i, line) in lines[start..end].iter().enumerate() {
            if i > 0 {
                out.push('\n');
            }
            out.push_str(&String::from_utf8_lossy(line));
        }
        if out.len() > 512 {
            let mut idx = 512;
            while idx > 0 && !out.is_char_boundary(idx) {
                idx -= 1;
            }
            out.truncate(idx);
        }
        out
    };
    let mut hasher = blake3::Hasher::new();
    hasher.update(rule_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(path.to_string_lossy().as_bytes());
    hasher.update(b"\0");
    hasher.update(buf.as_bytes());
    let hash = *hasher.finalize().as_bytes();
    (SensitiveText::new(buf), hash)
}

fn normalize_path_for_glob(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        if comp != std::path::Component::CurDir {
            out.push(comp.as_os_str());
        }
    }
    if out.as_os_str().is_empty() {
        path.to_path_buf()
    } else {
        out
    }
}

fn lexical_normalize_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut comps: Vec<Component<'_>> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(comps.last(), Some(Component::Normal(_))) {
                    comps.pop();
                } else if !matches!(
                    comps.last(),
                    Some(Component::RootDir | Component::Prefix(_))
                ) {
                    comps.push(comp);
                }
            }
            _ => comps.push(comp),
        }
    }
    if comps.is_empty() {
        path.to_path_buf()
    } else {
        comps.iter().collect()
    }
}

fn build_exclude_globset(patterns: &[String]) -> Result<Option<GlobSet>, globset::Error> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        builder.add(Glob::new(pat)?);
    }
    Ok(Some(builder.build()?))
}

fn try_decode_base64_text(raw: &[u8]) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    let decoded = zeroize::Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(raw)
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(raw))
            .ok()?,
    );
    if decoded.is_empty() || decoded.contains(&0) {
        return None;
    }
    Some(decoded)
}

fn decode_base64url_json_object(segment: &[u8]) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(segment)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(segment))
        .ok()?;
    let decoded = zeroize::Zeroizing::new(raw);
    if decoded.is_empty() || decoded.contains(&0) {
        return None;
    }
    let trimmed = decoded.trim_ascii();
    if trimmed.len() < 2 || trimmed.first() != Some(&b'{') || trimmed.last() != Some(&b'}') {
        return None;
    }
    Some(decoded)
}

fn try_decode_jwt_payload(token: &[u8]) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    let mut parts = token.split(|&b| b == b'.');
    let header = parts.next()?;
    let payload = parts.next()?;
    let _sig = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let _header_json = decode_base64url_json_object(header)?;
    decode_base64url_json_object(payload)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_percent_once(raw: &[u8]) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    if !raw.contains(&b'%') {
        return None;
    }
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(raw.len()));
    let mut changed = false;
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%'
            && i + 2 < raw.len()
            && let (Some(hi), Some(lo)) = (hex_val(raw[i + 1]), hex_val(raw[i + 2]))
        {
            let byte = (hi << 4) | lo;
            if byte == 0 {
                // Keep literal `%00` so subsequent percent-escapes in the token still decode.
                out.extend_from_slice(&raw[i..i + 3]);
                i += 3;
                continue;
            }
            out.push(byte);
            i += 3;
            changed = true;
            continue;
        }
        out.push(raw[i]);
        i += 1;
    }
    if changed && !out.is_empty() {
        Some(out)
    } else {
        None
    }
}

fn is_word_letter_byte(b: u8) -> bool {
    b.is_ascii_alphabetic() || b >= 0x80
}

/// Decodes `application/x-www-form-urlencoded` `+` spacers inside `key=value`
/// segments. It must see the text before percent-decoding, so that `%2B` stays
/// a literal plus.
///
/// In a query-like token (it has `?`, `&` or `%`) every `+` is a space, except a
/// value's leading one (a phone prefix) and one in the local part of an address
/// written with a raw `@` (plus-addressing). Elsewhere only a `+` between two
/// letters is a space, which leaves expressions such as `n=12+34` alone.
fn decode_query_plus_spaces(raw: &[u8]) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    if !raw.contains(&b'+') || !raw.contains(&b'=') {
        return None;
    }
    let query_like = raw.iter().any(|&b| matches!(b, b'?' | b'&' | b'%'));
    let mut out = zeroize::Zeroizing::new(raw.to_vec());
    let mut changed = false;
    let mut start = 0usize;
    for segment in raw.split(|&b| matches!(b, b'&' | b'?')) {
        let end = start + segment.len();
        if let Some(eq_pos) = segment.iter().position(|&c| c == b'=') {
            let value_start = start + eq_pos + 1;
            let mut in_local_part = false;
            for i in (value_start..end).rev() {
                let b = raw[i];
                if b == b'@' {
                    in_local_part = true;
                    continue;
                }
                in_local_part &= b.is_ascii_alphanumeric() || b"._+-".contains(&b);
                if b != b'+' || i == value_start || in_local_part {
                    continue;
                }
                if query_like
                    || (i + 1 < end
                        && is_word_letter_byte(raw[i - 1])
                        && is_word_letter_byte(raw[i + 1]))
                {
                    out[i] = b' ';
                    changed = true;
                }
            }
        }
        start = end + 1;
    }
    changed.then_some(out)
}

fn try_decode_url_token(raw: &[u8]) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    let spaced = decode_query_plus_spaces(raw);
    let form = spaced.as_deref().map(Vec::as_slice).unwrap_or(raw);

    let Some(once) = decode_percent_once(form) else {
        return spaced;
    };
    let second = if once.contains(&b'%') {
        decode_percent_once(&once)
    } else {
        None
    };
    let decoded = second.unwrap_or(once);

    // A URL that was encoded inside a parameter has its own `+` spacers.
    let queries = |b: &[u8]| b.iter().filter(|&&c| c == b'?').count();
    if queries(&decoded) > queries(raw)
        && let Some(nested) = decode_query_plus_spaces(&decoded)
    {
        return Some(nested);
    }
    Some(decoded).filter(|buf| !buf.is_empty())
}

fn parse_hex4(bytes: &[u8]) -> Option<u16> {
    if bytes.len() < 4 {
        return None;
    }
    let mut val = 0u16;
    for &b in &bytes[..4] {
        val = (val << 4) | u16::from(hex_val(b)?);
    }
    Some(val)
}

fn try_decode_json_unicode_token(raw: &[u8]) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    if !raw.contains(&b'\\') {
        return None;
    }
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(raw.len()));
    let mut changed = false;
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\\'
            && i + 6 <= raw.len()
            && raw[i + 1] == b'u'
            && let Some(u1) = parse_hex4(&raw[i + 2..i + 6])
        {
            if u1 == 0 {
                // Keep literal `\u0000` so subsequent escapes in the token still decode.
                out.extend_from_slice(&raw[i..i + 6]);
                i += 6;
                continue;
            }
            if (0xD800..=0xDBFF).contains(&u1)
                && i + 12 <= raw.len()
                && raw[i + 6] == b'\\'
                && raw[i + 7] == b'u'
                && let Some(u2) = parse_hex4(&raw[i + 8..i + 12])
                && (0xDC00..=0xDFFF).contains(&u2)
            {
                let cp = 0x10000 + (((u32::from(u1) - 0xD800) << 10) | (u32::from(u2) - 0xDC00));
                if let Some(ch) = char::from_u32(cp) {
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    i += 12;
                    changed = true;
                    continue;
                }
            }
            if let Some(ch) = char::from_u32(u32::from(u1)) {
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                i += 6;
                changed = true;
                continue;
            }
        }
        out.push(raw[i]);
        i += 1;
    }
    if changed && !out.is_empty() {
        Some(out)
    } else {
        None
    }
}

fn is_url_token_sep(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b'<' | b'>')
}

fn is_json_token_sep(b: u8) -> bool {
    matches!(b, b',' | b'{' | b'}' | b'[' | b']' | b'\r' | b'\n')
}

impl ScanEngine {
    #[allow(clippy::too_many_arguments)]
    fn scan_jwt_tokens(
        &self,
        location: &Location,
        line_no: u32,
        line_bytes: &[u8],
        prev_line: Option<&[u8]>,
        header_line: Option<&[u8]>,
        lines: &[&[u8]],
        zero_idx: usize,
        inline_allow: Option<&InlineAllows>,
        skip_trailer_name_email: bool,
        config: &ScanConfig,
        allowlist: &PreparedAllowlist,
        path_ignores: &[CompiledPathIgnore],
        ignored_email_hashes: &mut HashSet<[u8; 32]>,
        candidate_mask: &mut [bool],
        out: &mut UnitScanOutput,
    ) -> Result<(), String> {
        if !line_bytes.windows(3).any(|w| w == b"eyJ") {
            return Ok(());
        }
        let mut seen: Option<HashSet<(String, String)>> = None;
        let mut base_spans_cache: Option<Vec<(usize, usize)>> = None;
        for m in self.jwt_re.find_iter(line_bytes) {
            let Some(payload) = try_decode_jwt_payload(m.as_bytes()) else {
                continue;
            };
            let mut lazy_hash = LazyLineHash::new(
                self,
                line_bytes,
                Some((m.start(), m.end())),
                &mut base_spans_cache,
            );
            let f_start = out.findings.len();
            let u_start = out.uncertain.len();
            self.scan_line_bytes(
                location,
                line_no,
                &payload,
                prev_line,
                header_line,
                lines,
                zero_idx,
                inline_allow,
                skip_trailer_name_email,
                Some(&mut lazy_hash),
                config,
                allowlist,
                path_ignores,
                ignored_email_hashes,
                candidate_mask,
                out,
            )?;
            if let Some(unescaped) = try_decode_json_unicode_token(&payload) {
                self.scan_line_bytes(
                    location,
                    line_no,
                    &unescaped,
                    prev_line,
                    header_line,
                    lines,
                    zero_idx,
                    inline_allow,
                    skip_trailer_name_email,
                    Some(&mut lazy_hash),
                    config,
                    allowlist,
                    path_ignores,
                    ignored_email_hashes,
                    candidate_mask,
                    out,
                )?;
            }
            if out.findings.len() > f_start || out.uncertain.len() > u_start {
                let seen_set = seen.get_or_insert_with(|| {
                    let mut set = HashSet::new();
                    for f in out.findings[..f_start].iter().rev() {
                        if f.location.line != Some(line_no) {
                            break;
                        }
                        set.insert((f.rule_id.clone(), f.redacted.fingerprint.clone()));
                    }
                    for u in out.uncertain[..u_start].iter().rev() {
                        if u.finding.location.line != Some(line_no) {
                            break;
                        }
                        set.insert((
                            u.finding.rule_id.clone(),
                            u.finding.redacted.fingerprint.clone(),
                        ));
                    }
                    set
                });
                let added_findings: Vec<Finding> = out.findings.drain(f_start..).collect();
                for f in added_findings {
                    let key = (f.rule_id.clone(), f.redacted.fingerprint.clone());
                    if seen_set.insert(key) {
                        out.findings.push(f);
                    } else if let Some(n) = out.kept.get_mut(&(f.rule_id, Some(f.verdict))) {
                        *n = n.saturating_sub(1);
                    }
                }
                let added_uncertain: Vec<BufferedUncertain> =
                    out.uncertain.drain(u_start..).collect();
                for u in added_uncertain {
                    let key = (
                        u.finding.rule_id.clone(),
                        u.finding.redacted.fingerprint.clone(),
                    );
                    if seen_set.insert(key) {
                        out.uncertain.push(u);
                    } else if let Some(n) = out.kept.get_mut(&(u.finding.rule_id, None)) {
                        *n = n.saturating_sub(1);
                    }
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_decoded_tokens(
        &self,
        should_scan: bool,
        is_sep: fn(u8) -> bool,
        decode: fn(&[u8]) -> Option<zeroize::Zeroizing<Vec<u8>>>,
        location: &Location,
        line_no: u32,
        line_bytes: &[u8],
        prev_line: Option<&[u8]>,
        header_line: Option<&[u8]>,
        lines: &[&[u8]],
        zero_idx: usize,
        inline_allow: Option<&InlineAllows>,
        skip_trailer_name_email: bool,
        config: &ScanConfig,
        allowlist: &PreparedAllowlist,
        path_ignores: &[CompiledPathIgnore],
        ignored_email_hashes: &mut HashSet<[u8; 32]>,
        candidate_mask: &mut [bool],
        out: &mut UnitScanOutput,
    ) -> Result<(), String> {
        if !should_scan {
            return Ok(());
        }
        let mut seen: Option<HashSet<(String, String)>> = None;
        let mut base_spans_cache: Option<Vec<(usize, usize)>> = None;
        let mut start = 0usize;
        for (idx, &b) in line_bytes.iter().enumerate() {
            let sep = is_sep(b);
            if sep || idx + 1 == line_bytes.len() {
                let end = if sep { idx } else { idx + 1 };
                if end > start {
                    let token = &line_bytes[start..end];
                    if let Some(decoded) = decode(token) {
                        let mut lazy_hash = LazyLineHash::new(
                            self,
                            line_bytes,
                            Some((start, end)),
                            &mut base_spans_cache,
                        );
                        let f_start = out.findings.len();
                        let u_start = out.uncertain.len();
                        self.scan_line_bytes(
                            location,
                            line_no,
                            &decoded,
                            prev_line,
                            header_line,
                            lines,
                            zero_idx,
                            inline_allow,
                            skip_trailer_name_email,
                            Some(&mut lazy_hash),
                            config,
                            allowlist,
                            path_ignores,
                            ignored_email_hashes,
                            candidate_mask,
                            out,
                        )?;
                        self.scan_jwt_tokens(
                            location,
                            line_no,
                            &decoded,
                            prev_line,
                            header_line,
                            lines,
                            zero_idx,
                            inline_allow,
                            skip_trailer_name_email,
                            config,
                            allowlist,
                            path_ignores,
                            ignored_email_hashes,
                            candidate_mask,
                            out,
                        )?;
                        if out.findings.len() > f_start || out.uncertain.len() > u_start {
                            let seen_set = seen.get_or_insert_with(|| {
                                let mut set = HashSet::new();
                                for f in out.findings[..f_start].iter().rev() {
                                    if f.location.line != Some(line_no) {
                                        break;
                                    }
                                    set.insert((f.rule_id.clone(), f.redacted.fingerprint.clone()));
                                }
                                for u in out.uncertain[..u_start].iter().rev() {
                                    if u.finding.location.line != Some(line_no) {
                                        break;
                                    }
                                    set.insert((
                                        u.finding.rule_id.clone(),
                                        u.finding.redacted.fingerprint.clone(),
                                    ));
                                }
                                set
                            });
                            let added_findings: Vec<Finding> =
                                out.findings.drain(f_start..).collect();
                            for f in added_findings {
                                let key = (f.rule_id.clone(), f.redacted.fingerprint.clone());
                                if seen_set.insert(key) {
                                    out.findings.push(f);
                                } else if let Some(n) =
                                    out.kept.get_mut(&(f.rule_id, Some(f.verdict)))
                                {
                                    *n = n.saturating_sub(1);
                                }
                            }
                            let added_uncertain: Vec<BufferedUncertain> =
                                out.uncertain.drain(u_start..).collect();
                            for u in added_uncertain {
                                let key = (
                                    u.finding.rule_id.clone(),
                                    u.finding.redacted.fingerprint.clone(),
                                );
                                if seen_set.insert(key) {
                                    out.uncertain.push(u);
                                } else if let Some(n) = out.kept.get_mut(&(u.finding.rule_id, None))
                                {
                                    *n = n.saturating_sub(1);
                                }
                            }
                        }
                    }
                }
                start = idx + 1;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_url_encoded_tokens(
        &self,
        location: &Location,
        line_no: u32,
        line_bytes: &[u8],
        prev_line: Option<&[u8]>,
        header_line: Option<&[u8]>,
        lines: &[&[u8]],
        zero_idx: usize,
        inline_allow: Option<&InlineAllows>,
        skip_trailer_name_email: bool,
        config: &ScanConfig,
        allowlist: &PreparedAllowlist,
        path_ignores: &[CompiledPathIgnore],
        ignored_email_hashes: &mut HashSet<[u8; 32]>,
        candidate_mask: &mut [bool],
        out: &mut UnitScanOutput,
    ) -> Result<(), String> {
        self.scan_decoded_tokens(
            line_bytes.contains(&b'%')
                || (line_bytes.contains(&b'+') && line_bytes.contains(&b'=')),
            is_url_token_sep,
            try_decode_url_token,
            location,
            line_no,
            line_bytes,
            prev_line,
            header_line,
            lines,
            zero_idx,
            inline_allow,
            skip_trailer_name_email,
            config,
            allowlist,
            path_ignores,
            ignored_email_hashes,
            candidate_mask,
            out,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_json_escaped_tokens(
        &self,
        location: &Location,
        line_no: u32,
        line_bytes: &[u8],
        prev_line: Option<&[u8]>,
        header_line: Option<&[u8]>,
        lines: &[&[u8]],
        zero_idx: usize,
        inline_allow: Option<&InlineAllows>,
        skip_trailer_name_email: bool,
        config: &ScanConfig,
        allowlist: &PreparedAllowlist,
        path_ignores: &[CompiledPathIgnore],
        ignored_email_hashes: &mut HashSet<[u8; 32]>,
        candidate_mask: &mut [bool],
        out: &mut UnitScanOutput,
    ) -> Result<(), String> {
        self.scan_decoded_tokens(
            line_bytes.contains(&b'\\'),
            is_json_token_sep,
            try_decode_json_unicode_token,
            location,
            line_no,
            line_bytes,
            prev_line,
            header_line,
            lines,
            zero_idx,
            inline_allow,
            skip_trailer_name_email,
            config,
            allowlist,
            path_ignores,
            ignored_email_hashes,
            candidate_mask,
            out,
        )
    }
}

struct PreparedAllowlist {
    raw: HashSet<String>,
    normalized: HashSet<String>,
    hashes: HashSet<String>,
    key: Option<BaselineKey>,
}

impl PreparedAllowlist {
    fn new(values: &[String], hashes: &HashSet<String>, key: Option<&BaselineKey>) -> Self {
        let mut raw = HashSet::with_capacity(values.len());
        let mut normalized = HashSet::with_capacity(values.len());
        for item in values {
            raw.insert(item.clone());
            normalized.insert(normalize_allowlist_token(item));
        }
        Self {
            raw,
            normalized,
            hashes: hashes.clone(),
            key: key.cloned(),
        }
    }

    fn contains(&self, candidate: &str) -> bool {
        if !self.raw.is_empty()
            && (self.raw.contains(candidate)
                || self
                    .normalized
                    .contains(&normalize_allowlist_token(candidate)))
        {
            return true;
        }
        if !self.hashes.is_empty()
            && let Some(ref key) = self.key
        {
            return self.hashes.contains(&key.allowlist_value_hash(candidate));
        }
        false
    }
}

fn normalize_allowlist_token(s: &str) -> String {
    s.chars().filter(|c| !matches!(c, ' ' | '-')).collect()
}

/// Splits a `pci.pan` regex match ONLY at spaces/hyphens (never inside a contiguous digit group)
/// and finds non-overlapping valid/synthetic PAN sequences of 13..=19 digits.
fn extract_pan_submatches(
    line_bytes: &[u8],
    match_start: usize,
    match_end: usize,
    validator: &dyn Validator,
    ctx: &ValidationContext<'_>,
) -> Vec<(usize, usize, ValidationStatus)> {
    let slice = &line_bytes[match_start..match_end];
    let mut groups: Vec<(usize, usize)> = Vec::new();
    let mut pos = 0;
    while pos < slice.len() {
        if slice[pos].is_ascii_digit() {
            let g_start = pos;
            while pos < slice.len() && slice[pos].is_ascii_digit() {
                pos += 1;
            }
            groups.push((g_start, pos));
        } else {
            pos += 1;
        }
    }

    let mut results = Vec::new();
    let mut i = 0;
    while i < groups.len() {
        let first_byte = slice[groups[i].0];
        if !(b'2'..=b'6').contains(&first_byte) {
            i += 1;
            continue;
        }
        let mut total_digits = 0usize;
        let mut best: Option<(usize, ValidationStatus)> = None;
        for (j, &(g_start, g_end)) in groups.iter().enumerate().skip(i) {
            let _ = g_start;
            total_digits += g_end - g_start;
            if total_digits > 19 {
                break;
            }
            if total_digits >= 13 {
                let cand_bytes = &slice[groups[i].0..g_end];
                let cand_str = std::str::from_utf8(cand_bytes).unwrap_or("");
                let sub_ctx = ValidationContext {
                    line_bytes: ctx.line_bytes,
                    path: ctx.path,
                    has_context_keyword: ctx.has_context_keyword,
                    match_start: Some(match_start + groups[i].0),
                };
                let status = validator.validate(cand_str, &sub_ctx);
                if matches!(
                    status,
                    ValidationStatus::Valid | ValidationStatus::SyntheticTest
                ) {
                    best = Some((j, status));
                }
            }
        }
        if let Some((best_j, status)) = best {
            results.push((
                match_start + groups[i].0,
                match_start + groups[best_j].1,
                status,
            ));
            i = best_j + 1;
        } else {
            i += 1;
        }
    }
    results
}

fn count_ascii_alpha_words(bytes: &[u8]) -> usize {
    let mut count = 0usize;
    let mut in_word = false;
    for &b in bytes {
        if b.is_ascii_alphabetic() {
            if !in_word {
                count += 1;
                in_word = true;
            }
        } else {
            in_word = false;
        }
    }
    count
}

/// Splits a `crypto.bip39_mnemonic` regex match into contiguous ASCII alphabetic word spans,
/// filters to contiguous runs of dictionary words, and extracts non-overlapping valid/synthetic
/// 24, 21, 18, 15, or 12-word mnemonics.
fn extract_bip39_submatches(
    line_bytes: &[u8],
    match_start: usize,
    match_end: usize,
    validator: &dyn Validator,
    ctx: &ValidationContext<'_>,
) -> Vec<(usize, usize, ValidationStatus)> {
    let slice = &line_bytes[match_start..match_end];
    let mut words: Vec<(usize, usize)> = Vec::new();
    let mut pos = 0usize;
    while pos < slice.len() {
        if slice[pos].is_ascii_alphabetic() {
            let w_start = pos;
            while pos < slice.len() && slice[pos].is_ascii_alphabetic() {
                pos += 1;
            }
            words.push((w_start, pos));
        } else {
            pos += 1;
        }
    }

    if words.len() < 12 {
        return Vec::new();
    }

    let in_dict: Vec<bool> = words
        .iter()
        .map(|&(s, e)| {
            let Some(w) = std::str::from_utf8(&slice[s..e]).ok() else {
                return false;
            };
            validator.is_dictionary_word(w).unwrap_or(true)
        })
        .collect();

    let mut results = Vec::new();
    let mut run_start = 0usize;
    while run_start < words.len() {
        if !in_dict[run_start] {
            run_start += 1;
            continue;
        }
        let mut run_end = run_start + 1;
        while run_end < words.len() && in_dict[run_end] {
            run_end += 1;
        }
        if run_end - run_start >= 12 {
            let mut i = run_start;
            while i + 12 <= run_end {
                let mut matched: Option<(usize, ValidationStatus)> = None;
                for &len in &[24usize, 21, 18, 15, 12] {
                    if i + len > run_end {
                        continue;
                    }
                    let cand_bytes = &slice[words[i].0..words[i + len - 1].1];
                    let cand_str = std::str::from_utf8(cand_bytes).unwrap_or("");
                    let sub_ctx = ValidationContext {
                        line_bytes: ctx.line_bytes,
                        path: ctx.path,
                        has_context_keyword: ctx.has_context_keyword,
                        match_start: Some(match_start + words[i].0),
                    };
                    let status = validator.validate(cand_str, &sub_ctx);
                    if matches!(
                        status,
                        ValidationStatus::Valid | ValidationStatus::SyntheticTest
                    ) {
                        matched = Some((len, status));
                        break;
                    }
                }
                if let Some((len, status)) = matched {
                    results.push((
                        match_start + words[i].0,
                        match_start + words[i + len - 1].1,
                        status,
                    ));
                    i += len;
                } else {
                    i += 1;
                }
            }
        }
        run_start = run_end;
    }
    results
}

fn is_name_or_email_rule(rule_id: &str) -> bool {
    matches!(
        rule_id,
        "contact.email" | "contact.person_full_name" | "contact.person_name_field"
    )
}

fn is_trailer_block_annotation(line: &[u8]) -> bool {
    let trimmed = line.trim_ascii();
    (trimmed.starts_with(b"(cherry picked from ") && trimmed.ends_with(b")"))
        || (trimmed.starts_with(b"[") && trimmed.ends_with(b"]"))
}

fn is_trailer_key_line(line: &[u8]) -> Option<&str> {
    let colon = line.iter().position(|&b| b == b':')?;
    if colon == 0 {
        return None;
    }
    let key_bytes = &line[..colon];
    if !key_bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    {
        return None;
    }
    std::str::from_utf8(key_bytes).ok()
}

fn is_skippable_trailer_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "signed-off-by"
            | "co-authored-by"
            | "reviewed-by"
            | "acked-by"
            | "tested-by"
            | "reported-by"
    )
}

fn strip_trailing_signature_block_end(lines: &[&[u8]], mut end: usize) -> usize {
    loop {
        while end > 0 && lines[end - 1].trim_ascii().is_empty() {
            end -= 1;
        }
        if end == 0 {
            return 0;
        }
        let last_trimmed = lines[end - 1].trim_ascii();
        if last_trimmed.starts_with(b"-----END ") && last_trimmed.ends_with(b"-----") {
            let mut idx = end - 1;
            let mut found_begin = None;
            while idx > 0 {
                idx -= 1;
                let t = lines[idx].trim_ascii();
                if t.starts_with(b"-----BEGIN ") && t.ends_with(b"-----") {
                    found_begin = Some(idx);
                    break;
                }
            }
            if let Some(begin_idx) = found_begin {
                end = begin_idx;
                continue;
            }
        }
        return end;
    }
}

fn compute_skippable_trailer_lines(lines: &[&[u8]]) -> HashSet<usize> {
    let mut result = HashSet::new();
    let end = strip_trailing_signature_block_end(lines, lines.len());
    if end == 0 {
        return result;
    }

    let mut idx = end;
    while idx > 0 {
        let line = lines[idx - 1];
        if line.trim_ascii().is_empty() {
            break;
        }
        if let Some(key) = is_trailer_key_line(line) {
            if is_skippable_trailer_key(key) {
                result.insert(idx - 1);
            }
            idx -= 1;
            continue;
        }
        if line.starts_with(b" ") || line.starts_with(b"\t") || is_trailer_block_annotation(line) {
            idx -= 1;
            continue;
        }
        // Non-trailer line in the last paragraph: stop scanning backwards
        break;
    }
    result
}

fn is_builtin_path_ignore_file(path: &Path) -> Option<bool> {
    let name = path.file_name()?.to_str()?;
    let lower = name.to_ascii_lowercase();
    let bulk_exempt = matches!(
        lower.as_str(),
        "authors" | "contributors" | "maintainers" | ".mailmap"
    );
    if bulk_exempt
        || matches!(
            lower.as_str(),
            "package.json"
                | "composer.json"
                | "cargo.toml"
                | "pyproject.toml"
                | "setup.py"
                | "setup.cfg"
                | "pom.xml"
                | "pubspec.yaml"
                | "codeowners"
                | "license"
                | "license.md"
                | "license.txt"
                | "notice"
                | "notice.md"
                | "notice.txt"
                | "copying"
                | "copying.md"
                | "copying.txt"
                | "citation.cff"
        )
        || (lower.ends_with(".gemspec") && lower.len() > ".gemspec".len())
    {
        return Some(bulk_exempt);
    }
    None
}

/// Folders that installed software fills with its documentation, headers
/// and package lists, full of authors' names and addresses. Only paths
/// inside an archive or image count: in a repository these are the
/// project's own files.
const SYSTEM_FOLDERS: &[&str] = &[
    "/share/doc/",
    "/share/licenses/",
    "/share/common-licenses/",
    "/share/man/",
    "/share/info/",
    "/usr/include/",
    "/usr/local/include/",
    "/lib/gcc/",
    "/libexec/gcc/",
    "/lib/apk/db/",
    "/var/lib/dpkg/",
    "/var/lib/rpm/",
    "/var/lib/pacman/",
    ".dist-info/",
    ".egg-info/",
];

fn is_builtin_system_path(path: &Path) -> bool {
    let text = path.to_string_lossy().replace('\\', "/");
    let Some((_, inside)) = text.split_once("!/") else {
        return false;
    };
    let inside = format!("/{inside}");
    if SYSTEM_FOLDERS.iter().any(|folder| inside.contains(folder)) {
        return true;
    }
    let lower = inside.to_ascii_lowercase();
    if lower.contains("/meta-inf/maven/") {
        return true;
    }
    let Some((dir, file)) = lower.rsplit_once('/') else {
        return false;
    };
    if file.ends_with(".nuspec") && file.len() > ".nuspec".len() {
        return true;
    }
    if dir.ends_with("/meta-inf") {
        return file == "manifest.mf"
            || (file.ends_with(".sf") && file.len() > ".sf".len())
            || (file.ends_with(".rsa") && file.len() > ".rsa".len())
            || (file.ends_with(".dsa") && file.len() > ".dsa".len())
            || (file.ends_with(".ec") && file.len() > ".ec".len());
    }
    false
}

fn build_compiled_path_ignores(
    rules: &[PathIgnoreRule],
) -> Result<Vec<CompiledPathIgnore>, Box<dyn std::error::Error>> {
    let mut compiled = Vec::with_capacity(rules.len());
    for entry in rules {
        let mut builder = GlobSetBuilder::new();
        for pat in &entry.paths {
            builder.add(Glob::new(pat)?);
        }
        let glob_set = builder.build()?;
        let reason = if entry.reason.trim().is_empty() {
            "custom_path_ignore".to_string()
        } else {
            entry.reason.clone()
        };
        compiled.push(CompiledPathIgnore {
            glob_set,
            rules: entry.rules.iter().cloned().collect(),
            reason,
        });
    }
    Ok(compiled)
}

fn match_path_ignore<'a>(
    path: &Path,
    container: Option<&Path>,
    rule_id: &str,
    builtin_enabled: bool,
    custom: &'a [CompiledPathIgnore],
) -> Option<(&'a str, bool)> {
    let norm = normalize_path_for_glob(path);
    let file_name = path.file_name();
    for entry in custom {
        if !entry.rules.contains(rule_id) {
            continue;
        }
        let matched = entry.glob_set.is_match(path)
            || entry.glob_set.is_match(&norm)
            || file_name.is_some_and(|fnm| entry.glob_set.is_match(fnm))
            || container.is_some_and(|o| {
                entry.glob_set.is_match(normalize_path_for_glob(o))
                    || o.file_name().is_some_and(|f| entry.glob_set.is_match(f))
            });
        if matched {
            return Some((entry.reason.as_str(), false));
        }
    }

    if builtin_enabled && is_name_or_email_rule(rule_id) {
        if let Some(bulk_exempt) = is_builtin_path_ignore_file(path) {
            return Some(("builtin_metadata_file", !bulk_exempt));
        }
        if is_builtin_system_path(path) {
            return Some(("builtin_system_file", false));
        }
    }

    None
}

fn sorted_hashes(hashes: &HashSet<[u8; 32]>) -> Vec<u8> {
    let mut sorted: Vec<&[u8; 32]> = hashes.iter().collect();
    sorted.sort_unstable();
    sorted.into_iter().flatten().copied().collect()
}

fn emit_bulk_emails_if_needed(
    location: &Location,
    ignored_email_hashes: &HashSet<[u8; 32]>,
    config: &ScanConfig,
    out: &mut UnitScanOutput,
) {
    if ignored_email_hashes.len() <= 50
        || !config.is_composite_rule_enabled("composite.bulk_emails")
    {
        return;
    }
    let meta = SensitiveText::new(format!("emails={}", ignored_email_hashes.len()));
    out.push_finding(Finding {
        rule_id: "composite.bulk_emails".to_string(),
        category: CategoryId::CONTACT,
        verdict: Verdict::Warn,
        location: make_location(location, 1, 1),
        redacted: RedactedMatch::from_raw("composite.bulk_emails", &meta, config.unsafe_unredacted)
            .with_value(&sorted_hashes(ignored_email_hashes)),
        ai_decision: None,
        suppression_reason: None,
        inline_allowed: None,
        git_attribution: None,
        redacted_line_hash: Some(hash_redacted_line("composite.bulk_emails")),
        rule_description: Some(
            "Excessive number of distinct email addresses in metadata file".to_string(),
        ),
        rule_base_verdict: Some(BaseVerdict::Uncertain),
    });
}

fn cluster_uncertain_hits<'a>(
    hits: &mut Vec<(&'a str, usize, usize)>,
) -> Option<(usize, HashSet<&'a str>)> {
    if hits.is_empty() {
        return None;
    }
    hits.sort_by_key(|&(_, start, end)| (start, end));
    let mut cluster_count = 0usize;
    let mut cur_end = 0usize;
    let mut all_rules = HashSet::new();

    for (idx, &(rule_id, start, end)) in hits.iter().enumerate() {
        all_rules.insert(rule_id);
        if idx == 0 || start >= cur_end {
            cluster_count += 1;
            cur_end = end;
        } else {
            cur_end = cur_end.max(end);
        }
    }
    Some((cluster_count, all_rules))
}

#[cfg(test)]
mod tests {
    #[test]
    fn system_folders_count_only_inside_archives() {
        use super::is_builtin_system_path as system;
        assert!(system(Path::new(
            "a.tar!/0123456789ab/usr/share/doc/x/README"
        )));
        assert!(system(Path::new(
            "a.tar!/l/usr/lib/gcc/x/15/plugin/include/a.h"
        )));
        assert!(system(Path::new(
            "a.tar!/l/usr/lib/python3/site-packages/x-1.dist-info/METADATA"
        )));
        assert!(system(Path::new("a.tar!/usr/include/stdio.h")));
        assert!(system(Path::new("app.jar!/META-INF/MANIFEST.MF")));
        assert!(system(Path::new("app.jar!/META-INF/CERT.SF")));
        assert!(system(Path::new("app.jar!/META-INF/CERT.RSA")));
        assert!(system(Path::new("app.jar!/META-INF/CERT.DSA")));
        assert!(system(Path::new("app.jar!/META-INF/CERT.EC")));
        assert!(system(Path::new(
            "app.jar!/META-INF/maven/com.example/app/pom.xml"
        )));
        assert!(system(Path::new("pkg.whl!/pkg-1.0.egg-info/PKG-INFO")));
        assert!(system(Path::new("pkg.nupkg!/MyPkg.nuspec")));
        assert!(!system(Path::new(
            "app.jar!/META-INF/application.properties"
        )));
        assert!(!system(Path::new("META-INF/MANIFEST.MF")));
        assert!(!system(Path::new("MyPkg.nuspec")));
        assert!(!system(Path::new("a.tar!/l/app/team.txt")));
        assert!(!system(Path::new("usr/share/doc/README")));
        assert!(!system(Path::new("docs/share/doc/README")));
    }

    use std::path::PathBuf;

    use regex::bytes::Regex;

    use super::*;
    use crate::model::{RuleTestCases, ValidationStatus};
    use crate::traits::{NoopVerifier, ReportError, SilentProgressSink, SourceError};

    struct VecSource(Vec<ScanUnit>);

    impl Source for VecSource {
        fn name(&self) -> &'static str {
            "vec"
        }
        fn stream(
            &self,
        ) -> Result<Box<dyn Iterator<Item = Result<ScanUnit, SourceError>> + Send>, SourceError>
        {
            let units: Vec<Result<ScanUnit, SourceError>> = self
                .0
                .iter()
                .map(|u| match u {
                    ScanUnit::Text {
                        location,
                        content,
                        added_lines,
                        csv_header,
                    } => Ok(ScanUnit::Text {
                        location: location.clone(),
                        content: content.clone(),
                        added_lines: added_lines.clone(),
                        csv_header: csv_header.clone(),
                    }),
                    ScanUnit::Correlation { location, content } => Ok(ScanUnit::Correlation {
                        location: location.clone(),
                        content: content.clone(),
                    }),
                    ScanUnit::GitMessage { location, content } => Ok(ScanUnit::GitMessage {
                        location: location.clone(),
                        content: content.clone(),
                    }),
                    ScanUnit::DiffLines { location, lines } => Ok(ScanUnit::DiffLines {
                        location: location.clone(),
                        lines: lines.clone(),
                    }),
                    ScanUnit::BinaryArtifact {
                        location,
                        detected_kind,
                        size_bytes,
                    } => Ok(ScanUnit::BinaryArtifact {
                        location: location.clone(),
                        detected_kind: *detected_kind,
                        size_bytes: *size_bytes,
                    }),
                    ScanUnit::Skipped { location, reason } => Ok(ScanUnit::Skipped {
                        location: location.clone(),
                        reason: reason.clone(),
                    }),
                })
                .collect();
            Ok(Box::new(units.into_iter()))
        }
    }

    #[derive(Default)]
    struct VecReporter(Vec<Finding>);

    impl Reporter for VecReporter {
        fn write_finding(&mut self, finding: &Finding) -> Result<(), ReportError> {
            self.0.push(finding.clone());
            Ok(())
        }
        fn finish(&mut self, _summary: &ScanSummary) -> Result<(), ReportError> {
            Ok(())
        }
    }

    struct AlwaysValidValidator;
    impl Validator for AlwaysValidValidator {
        fn id(&self) -> &'static str {
            "always_valid"
        }
        fn validate(&self, _candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
            ValidationStatus::Valid
        }
    }

    #[test]
    fn parse_inline_allow_variants() {
        assert_eq!(
            parse_inline_allow(b"let x = 1; // veripii:allow"),
            Some(InlineAllow {
                rule_id: None,
                reason: None
            })
        );
        assert_eq!(
            parse_inline_allow(b"# veripii:allow pci.pan.visa reason=\"test fixture\""),
            Some(InlineAllow {
                rule_id: Some("pci.pan.visa".to_string()),
                reason: Some("test fixture".to_string())
            })
        );
        assert_eq!(
            parse_inline_allow(b"// veripii:allow"),
            Some(InlineAllow {
                rule_id: None,
                reason: None
            })
        );
        assert_eq!(
            parse_inline_allow(b"// veripii:allow no.such.rule"),
            Some(InlineAllow {
                rule_id: Some("no.such.rule".to_string()),
                reason: None
            })
        );
        assert_eq!(
            parse_inline_allow(b"// veripii:allow my_custom_rule"),
            Some(InlineAllow {
                rule_id: Some("my_custom_rule".to_string()),
                reason: None
            })
        );
        assert_eq!(
            parse_inline_allow(b"card=4532015112830366 veripii:allow pci.pan reason=\"test\""),
            Some(InlineAllow {
                rule_id: Some("pci.pan".to_string()),
                reason: Some("test".to_string())
            })
        );
        assert_eq!(
            parse_inline_allow(b"/* veripii:allow pci.pan */"),
            Some(InlineAllow {
                rule_id: Some("pci.pan".to_string()),
                reason: None
            })
        );
        for prose in [
            b"  1  HARD_BLOCK or BLOCK findings present (or veripii:allow with --fail-on-inline-allow)"
                .as_slice(),
            b"// Item 4: git and fs parity for veripii:allow on preceding unchanged line",
            b"\"{} inline veripii:allow findings with --fail-on-inline-allow\"",
            b"// Item 13: veripii:allow unknown.rule warns on stderr",
        ] {
            assert_eq!(
                parse_inline_allow(prose),
                None,
                "prose mention must not parse as directive: {}",
                String::from_utf8_lossy(prose)
            );
        }
    }

    #[test]
    fn parse_inline_allows_is_linear_on_many_markers_after_unclosed_quote() {
        let mut line = String::from("MRN-12345 # veripii:allow corp.id reason=\"");
        for _ in 0..25_000 {
            line.push_str("#veripii:allow ");
        }
        let start = std::time::Instant::now();
        let parsed = parse_inline_allows(line.as_bytes()).expect("should parse initial directive");
        let elapsed = start.elapsed();
        assert_eq!(parsed.by_rule.len(), 1);
        assert!(parsed.wildcard.is_none());
        assert!(parsed.matches_rule("corp.id"));
        assert!(!parsed.matches_rule("other.rule"));
        assert!(
            elapsed < std::time::Duration::from_secs(1),
            "parse_inline_allows took too long ({elapsed:?}), expected linear time"
        );
    }

    #[test]
    fn inline_allows_for_rule_prefers_earlier_directive_and_scales_linearly() {
        let mut line = String::new();
        // Put thousands of distinct rules first, then a rule-before-wildcard pair,
        // then a wildcard, then a rule-after-wildcard pair, and a duplicate rule.
        for i in 0..5_000 {
            line.push_str(&format!("# veripii:allow custom.rule_{i} reason=\"r{i}\" "));
        }
        line.push_str("# veripii:allow contact.email reason=\"specific first\" ");
        line.push_str("# veripii:allow reason=\"wildcard\" ");
        line.push_str("# veripii:allow contact.phone_e164 reason=\"specific after wildcard\" ");
        line.push_str("# veripii:allow contact.email reason=\"specific duplicate\" ");

        let parsed = parse_inline_allows(line.as_bytes()).expect("should parse directives");
        assert_eq!(
            parsed
                .for_rule("contact.email")
                .and_then(|a| a.reason.as_deref()),
            Some("specific first")
        );
        assert_eq!(
            parsed
                .for_rule("contact.phone_e164")
                .and_then(|a| a.reason.as_deref()),
            Some("wildcard")
        );
        assert_eq!(
            parsed
                .for_rule("unlisted.rule")
                .and_then(|a| a.reason.as_deref()),
            Some("wildcard")
        );

        let start = std::time::Instant::now();
        for i in 0..5_000 {
            let rid = format!("custom.rule_{i}");
            let found = parsed.for_rule(&rid).expect("custom rule must match");
            assert_eq!(found.reason.as_deref(), Some(format!("r{i}").as_str()));
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(1),
            "InlineAllows::for_rule took too long ({elapsed:?}), expected O(1) lookup"
        );
    }

    #[test]
    fn pipeline_routes_hard_block_context_required_and_inline_allow() {
        let mut validators: HashMap<String, Arc<dyn Validator>> = HashMap::new();
        validators.insert("always_valid".to_string(), Arc::new(AlwaysValidValidator));

        let rules = vec![Rule {
            id: "test.ctx_id".to_string(),
            category: CategoryId::NATIONAL_ID,
            description: "test".to_string(),
            prefilter_literals: vec![],
            pattern: Regex::new(r"ID-[0-9]{4}").unwrap(),
            validator_id: Some("always_valid".to_string()),
            context_keywords: vec!["pesel".to_string()],
            base_verdict: BaseVerdict::ContextRequired,
            test_cases: RuleTestCases {
                positive: vec![],
                negative: vec![],
            },
        }];

        let engine = ScanEngine::new(rules, validators);
        let source = VecSource(vec![ScanUnit::Text {
            location: Location {
                path: PathBuf::from("data.txt"),
                line: None,
                column: None,
                commit_oid: None,
                is_binary: false,
                container: None,
            },
            content: b"pesel ID-1234\nID-5678\npesel ID-9999 // veripii:allow test.ctx_id reason=\"mock\"\n".to_vec(),
            added_lines: None,
            csv_header: None,
        }]);

        let mut reporter = VecReporter::default();
        let summary = engine
            .run(
                &source,
                &NoopVerifier,
                &SilentProgressSink,
                &mut reporter,
                &ScanConfig::default(),
            )
            .unwrap();

        assert_eq!(summary.hard_blocks, 1);
        assert_eq!(summary.warns, 1);
        assert_eq!(summary.ignored, 1);
        assert_eq!(summary.inline_allow_count, 1);
        assert_eq!(reporter.0[0].verdict, Verdict::HardBlock);
        assert_eq!(reporter.0[1].verdict, Verdict::Ignored);
        assert_eq!(reporter.0[2].verdict, Verdict::Warn);
    }

    #[test]
    fn a_large_text_checked_in_parts_keeps_context_across_part_borders() {
        let mut validators: HashMap<String, Arc<dyn Validator>> = HashMap::new();
        validators.insert("always_valid".to_string(), Arc::new(AlwaysValidValidator));
        let rules = vec![Rule {
            id: "test.ctx_id".to_string(),
            category: CategoryId::NATIONAL_ID,
            description: "test".to_string(),
            prefilter_literals: vec![],
            pattern: Regex::new(r"ID-[0-9]{4}").unwrap(),
            validator_id: Some("always_valid".to_string()),
            context_keywords: vec!["pesel".to_string()],
            base_verdict: BaseVerdict::ContextRequired,
            test_cases: RuleTestCases {
                positive: vec![],
                negative: vec![],
            },
        }];
        let engine = ScanEngine::new(rules, validators);

        // Lines of 100 bytes, so replacing one keeps the part borders.
        let pad = |s: &str| format!("{s:<99}");
        let mut lines: Vec<String> = (0..(PARALLEL_TEXT_BYTES * 3 / 2) / 100)
            .map(|_| pad("filler"))
            .collect();
        let as_bytes: Vec<&[u8]> = lines.iter().map(|l| l.as_bytes()).collect();
        let borders: Vec<usize> = line_ranges(&as_bytes, PARALLEL_PART_BYTES)
            .iter()
            .skip(1)
            .map(|r| r.start)
            .collect();
        assert!(borders.len() >= 4, "{borders:?}");
        // The CSV header on line 1 is the context of every part; the line
        // before a border can hide the first line after it.
        lines[0] = pad("id,pesel");
        let mut expected = Vec::new();
        for (i, &b) in borders.iter().enumerate() {
            if i % 2 == 0 {
                expected.push((b as u32 + 1, Verdict::HardBlock));
            } else {
                lines[b - 1] = pad("// veripii:allow test.ctx_id reason=\"fixture\"");
                expected.push((b as u32 + 1, Verdict::Ignored));
            }
            lines[b] = pad("ID-1234");
        }
        let as_bytes: Vec<&[u8]> = lines.iter().map(|l| l.as_bytes()).collect();
        let after: Vec<usize> = line_ranges(&as_bytes, PARALLEL_PART_BYTES)
            .iter()
            .skip(1)
            .map(|r| r.start)
            .collect();
        assert_eq!(after, borders);
        let content = lines.join("\n").into_bytes();
        assert!(content.len() >= PARALLEL_TEXT_BYTES);

        let source = VecSource(vec![ScanUnit::Text {
            location: Location {
                path: PathBuf::from("big.csv"),
                line: None,
                column: None,
                commit_oid: None,
                is_binary: false,
                container: None,
            },
            content,
            added_lines: None,
            csv_header: None,
        }]);
        let mut reporter = VecReporter::default();
        engine
            .run(
                &source,
                &NoopVerifier,
                &SilentProgressSink,
                &mut reporter,
                &ScanConfig::default(),
            )
            .unwrap();
        let mut got: Vec<(u32, Verdict)> = reporter
            .0
            .iter()
            .map(|f| (f.location.line.unwrap(), f.verdict))
            .collect();
        got.sort_by_key(|(line, _)| *line);
        assert_eq!(got, expected);
    }

    #[test]
    fn decode_base64_exclude_paths_and_custom_synthetic_work() {
        let mut validators: HashMap<String, Arc<dyn Validator>> = HashMap::new();
        validators.insert("always_valid".to_string(), Arc::new(AlwaysValidValidator));

        let rules = vec![Rule {
            id: "test.token".to_string(),
            category: CategoryId::PCI,
            description: "test".to_string(),
            prefilter_literals: vec![],
            pattern: Regex::new(r"TOK-[0-9]{4}").unwrap(),
            validator_id: Some("always_valid".to_string()),
            context_keywords: vec![],
            base_verdict: BaseVerdict::HardBlockIfValid,
            test_cases: RuleTestCases {
                positive: vec![],
                negative: vec![],
            },
        }];

        let engine = ScanEngine::new(rules, validators);
        let encoded = base64::engine::general_purpose::STANDARD.encode(b"secret=TOK-1111");
        let source = VecSource(vec![
            ScanUnit::Text {
                location: Location {
                    path: PathBuf::from("src/app.txt"),
                    line: None,
                    column: None,
                    commit_oid: None,
                    is_binary: false,
                    container: None,
                },
                content: format!("b64={encoded}\nTOK-2222\n").into_bytes(),
                added_lines: None,
                csv_header: None,
            },
            ScanUnit::Text {
                location: Location {
                    path: PathBuf::from("tests/fixtures/sample.txt"),
                    line: None,
                    column: None,
                    commit_oid: None,
                    is_binary: false,
                    container: None,
                },
                content: b"TOK-3333\n".to_vec(),
                added_lines: None,
                csv_header: None,
            },
        ]);

        // Без decode_base64: TOK-2222 -> HardBlock, tests/** исключён
        let mut rep_no_b64 = VecReporter::default();
        let cfg_no_b64 = ScanConfig {
            decode_base64: false,
            exclude_paths: vec!["tests/**".to_string()],
            custom_synthetic_values: vec!["TOK-2222".to_string()],
            ..ScanConfig::default()
        };
        let sum_no_b64 = engine
            .run(
                &source,
                &NoopVerifier,
                &SilentProgressSink,
                &mut rep_no_b64,
                &cfg_no_b64,
            )
            .unwrap();
        assert_eq!(sum_no_b64.units_scanned, 1);
        assert_eq!(sum_no_b64.hard_blocks, 0);
        assert_eq!(sum_no_b64.ignored, 1);

        // С decode_base64: TOK-1111 -> HardBlock, TOK-2222 -> Ignored
        let mut rep_b64 = VecReporter::default();
        let cfg_b64 = ScanConfig {
            decode_base64: true,
            ..cfg_no_b64
        };
        let sum_b64 = engine
            .run(
                &source,
                &NoopVerifier,
                &SilentProgressSink,
                &mut rep_b64,
                &cfg_b64,
            )
            .unwrap();
        assert_eq!(sum_b64.hard_blocks, 1);
        assert_eq!(sum_b64.ignored, 1);
    }

    #[cfg(test)]
    fn has_context_keyword(
        line_bytes: &[u8],
        match_start: usize,
        match_end: usize,
        keywords: &[String],
    ) -> bool {
        let kw_tokens: Vec<Vec<String>> = keywords
            .iter()
            .map(|kw| tokenize_identifiers(kw))
            .filter(|t| !t.is_empty())
            .collect();
        has_context_keyword_tokens("", line_bytes, match_start, match_end, &kw_tokens, false)
    }

    #[test]
    fn build_context_window_truncates_multibyte_utf8_safely() {
        let cyrillic = format!("x{}", "а".repeat(300));
        let (ctx_cyr, _) = build_context_window(
            &[cyrillic.as_bytes()],
            0,
            0,
            0,
            "contact.email",
            Path::new("a.rs"),
        );
        assert!(ctx_cyr.len() <= 512);
        assert_eq!(ctx_cyr.len(), 511);

        let emoji = format!("xx{}", "🦀".repeat(150));
        let (ctx_emoji, _) = build_context_window(
            &[emoji.as_bytes()],
            0,
            0,
            0,
            "contact.email",
            Path::new("a.rs"),
        );
        assert!(ctx_emoji.len() <= 512);
        assert_eq!(ctx_emoji.len(), 510);
    }

    #[test]
    fn p1_5_ai_cache_key_includes_file_path() {
        let lines: [&[u8]; 1] = [b"let email = \"alice@acme-corp.io\";"];
        let (_, hash_test) =
            build_context_window(&lines, 0, 0, 0, "contact.email", Path::new("tests/a.rs"));
        let (_, hash_prod) =
            build_context_window(&lines, 0, 0, 0, "contact.email", Path::new("src/prod.rs"));
        assert_ne!(
            hash_test, hash_prod,
            "AI cache key must differ for identical code in test vs prod paths"
        );
    }

    #[test]
    fn context_keyword_only_matches_within_local_window() {
        let padding = "x".repeat(200);
        let line = format!("pesel {padding} 800");
        let kws = vec!["pesel".to_string()];
        let num_start = line.len() - 3;
        assert!(!has_context_keyword(
            line.as_bytes(),
            num_start,
            line.len(),
            &kws
        ));

        let near = "pesel=800";
        assert!(has_context_keyword(near.as_bytes(), 6, 9, &kws));
    }

    #[test]
    fn p0_8_overlapping_and_duplicate_prefilter_literals_activate_all_rules() {
        let mk_rule = |id: &str, lit: &str| Rule {
            id: id.to_string(),
            category: CategoryId::CONTACT,
            description: String::new(),
            prefilter_literals: vec![lit.to_string()],
            pattern: Regex::new("a").unwrap(),
            validator_id: None,
            context_keywords: Vec::new(),
            base_verdict: BaseVerdict::Uncertain,
            test_cases: RuleTestCases {
                positive: Vec::new(),
                negative: Vec::new(),
            },
        };
        let engine = ScanEngine::new(
            vec![
                mk_rule("r1", "@"),
                mk_rule("r2", "@"),
                mk_rule("r3", "abc"),
                mk_rule("r4", "abcdef"),
            ],
            HashMap::new(),
        );

        let same = engine.candidate_rule_indices(b"user@example.com");
        assert!(
            same.contains(&0) && same.contains(&1),
            "duplicate literal '@' must trigger both rules: {same:?}"
        );

        let nested = engine.candidate_rule_indices(b"abcdef");
        assert!(
            nested.contains(&2) && nested.contains(&3),
            "nested literals 'abc' & 'abcdef' must trigger both rules: {nested:?}"
        );
    }

    #[test]
    fn p1_3_exclude_paths_matches_dot_slash_prefixed_paths() {
        let dir_unit = ScanUnit::Text {
            location: Location {
                path: PathBuf::from("./tests/a.rs"),
                line: None,
                column: None,
                commit_oid: None,
                is_binary: false,
                container: None,
            },
            content: b"tok=TOK-1111".to_vec(),
            added_lines: None,
            csv_header: None,
        };
        let src = VecSource(vec![dir_unit]);
        let rule_map = HashMap::new();
        let rule = Rule {
            id: "test.tok".to_string(),
            category: CategoryId::PCI,
            description: String::new(),
            prefilter_literals: vec!["TOK-".to_string()],
            pattern: Regex::new(r"TOK-[0-9]{4}").unwrap(),
            validator_id: None,
            context_keywords: vec![],
            base_verdict: BaseVerdict::HardBlockIfValid,
            test_cases: RuleTestCases {
                positive: Vec::new(),
                negative: Vec::new(),
            },
        };
        let engine = ScanEngine::new(vec![rule], rule_map);
        let mut rep = VecReporter::default();
        let cfg = ScanConfig {
            exclude_paths: vec!["tests/**".to_string()],
            ..ScanConfig::default()
        };
        let sum = engine
            .run(&src, &NoopVerifier, &SilentProgressSink, &mut rep, &cfg)
            .unwrap();
        assert_eq!(
            sum.units_scanned, 0,
            "./tests/a.rs must be excluded by tests/**"
        );
        assert_eq!(sum.hard_blocks, 0);
    }

    #[test]
    fn absolute_exclude_paths_matches_relative_unit_only_in_matching_dir() {
        let cwd = std::env::current_dir().expect("cwd");
        let abs_sub_file = cwd.join("sub").join("file.txt");
        let src = VecSource(vec![
            ScanUnit::Text {
                location: Location {
                    path: PathBuf::from("./sub/file.txt"),
                    line: None,
                    column: None,
                    commit_oid: None,
                    is_binary: false,
                    container: None,
                },
                content: b"tok=TOK-1111".to_vec(),
                added_lines: None,
                csv_header: None,
            },
            ScanUnit::Text {
                location: Location {
                    path: PathBuf::from("./other/file.txt"),
                    line: None,
                    column: None,
                    commit_oid: None,
                    is_binary: false,
                    container: None,
                },
                content: b"tok=TOK-2222".to_vec(),
                added_lines: None,
                csv_header: None,
            },
        ]);
        let rule = Rule {
            id: "test.tok".to_string(),
            category: CategoryId::PCI,
            description: String::new(),
            prefilter_literals: vec!["TOK-".to_string()],
            pattern: Regex::new(r"TOK-[0-9]{4}").unwrap(),
            validator_id: None,
            context_keywords: vec![],
            base_verdict: BaseVerdict::HardBlockIfValid,
            test_cases: RuleTestCases {
                positive: Vec::new(),
                negative: Vec::new(),
            },
        };
        let engine = ScanEngine::new(vec![rule], HashMap::new());
        let mut rep = VecReporter::default();
        let cfg = ScanConfig {
            exclude_paths: vec![abs_sub_file.to_string_lossy().replace('\\', "/")],
            ..ScanConfig::default()
        };
        let sum = engine
            .run(&src, &NoopVerifier, &SilentProgressSink, &mut rep, &cfg)
            .unwrap();
        assert_eq!(sum.units_scanned, 1);
        assert_eq!(sum.hard_blocks, 1);
        assert_eq!(rep.0.len(), 1);
        assert_eq!(rep.0[0].location.path, PathBuf::from("./other/file.txt"));
    }

    #[test]
    fn p1_4_inline_allow_after_code_only_suppresses_that_line() {
        let content = b"let a = \"4532015112830366\"; // veripii:allow\nlet b = \"4532015112830366\";\n// veripii:allow\nlet c = \"4532015112830366\";\n";
        let unit = ScanUnit::Text {
            location: Location {
                path: PathBuf::from("src/app.rs"),
                line: None,
                column: None,
                commit_oid: None,
                is_binary: false,
                container: None,
            },
            content: content.to_vec(),
            added_lines: None,
            csv_header: None,
        };
        let rule = Rule {
            id: "pci.pan".to_string(),
            category: CategoryId::PCI,
            description: String::new(),
            prefilter_literals: vec![],
            pattern: Regex::new(r"4532015112830366").unwrap(),
            validator_id: None,
            context_keywords: vec![],
            base_verdict: BaseVerdict::HardBlockIfValid,
            test_cases: RuleTestCases {
                positive: Vec::new(),
                negative: Vec::new(),
            },
        };
        let engine = ScanEngine::new(vec![rule], HashMap::new());
        let mut rep = VecReporter::default();
        let sum = engine
            .run(
                &VecSource(vec![unit]),
                &NoopVerifier,
                &SilentProgressSink,
                &mut rep,
                &ScanConfig::default(),
            )
            .unwrap();
        // Line 1: Ignored, Line 2: HardBlock, Line 4: Ignored (via comment-only line 3)
        assert_eq!(sum.ignored, 2);
        assert_eq!(sum.hard_blocks, 1);
    }

    #[test]
    fn p1_7_context_keyword_respects_word_and_camel_case_boundaries() {
        assert!(!has_context_keyword(
            b"database_row=121000358",
            13,
            22,
            &["aba".to_string()]
        ));
        assert!(!has_context_keyword(
            b"setting=86095742719",
            8,
            19,
            &["tin".to_string()]
        ));
        assert!(has_context_keyword(
            b"ssn_number=123456780",
            11,
            20,
            &["ssn".to_string()]
        ));
        assert!(has_context_keyword(
            b"userSsn = \"123456780\"",
            11,
            20,
            &["ssn".to_string()]
        ));
        assert!(has_context_keyword(
            br#"{"cvv": "742"}"#,
            9,
            12,
            &["cvv".to_string()]
        ));
        assert!(has_context_keyword(
            b"social_security=123456780",
            16,
            25,
            &["social_security".to_string()]
        ));
    }

    #[test]
    fn p1_12_single_ai_budget_counter_allows_cached_duplicates() {
        use crate::model::{ReasonCode, VerificationDecision};
        use crate::traits::VerifyError;
        use std::sync::Mutex;

        struct FakeBudgetVerifier {
            cache: Mutex<HashMap<[u8; 32], VerificationDecision>>,
            max_calls: usize,
        }
        impl Verifier for FakeBudgetVerifier {
            fn id(&self) -> &'static str {
                "fake-budget"
            }
            fn verify(
                &self,
                req: &VerificationRequest<'_>,
            ) -> Result<VerificationDecision, VerifyError> {
                let mut cache = self.cache.lock().unwrap();
                if let Some(d) = cache.get(&req.context_hash) {
                    return Ok(d.clone());
                }
                if cache.len() >= self.max_calls {
                    return Err(VerifyError::BudgetExceeded);
                }
                let d = VerificationDecision {
                    p_real_pii: 0.95,
                    reason_code: ReasonCode::RealData,
                };
                cache.insert(req.context_hash, d.clone());
                Ok(d)
            }
        }

        // Two identical files (same path & content => same context_hash) + 1 different file
        let make_unit = |path: &str, email: &str| ScanUnit::Text {
            location: Location {
                path: PathBuf::from(path),
                line: None,
                column: None,
                commit_oid: None,
                is_binary: false,
                container: None,
            },
            content: email.as_bytes().to_vec(),
            added_lines: None,
            csv_header: None,
        };
        let src = VecSource(vec![
            make_unit("src/a.rs", "email=alice@acme-corp.io"),
            make_unit("src/a.rs", "email=alice@acme-corp.io"),
            make_unit("src/b.rs", "email=bob@acme-corp.io"),
        ]);
        let rule = Rule {
            id: "contact.email".to_string(),
            category: CategoryId::CONTACT,
            description: String::new(),
            prefilter_literals: vec!["@".to_string()],
            pattern: Regex::new(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}").unwrap(),
            validator_id: None,
            context_keywords: vec![],
            base_verdict: BaseVerdict::Uncertain,
            test_cases: RuleTestCases {
                positive: Vec::new(),
                negative: Vec::new(),
            },
        };
        let engine = ScanEngine::new(vec![rule], HashMap::new());
        let verifier = FakeBudgetVerifier {
            cache: Mutex::new(HashMap::new()),
            max_calls: 1,
        };
        let cfg = ScanConfig {
            ai_enabled: true,
            max_ai_calls: 1,
            ..ScanConfig::default()
        };
        let mut rep = VecReporter::default();
        let sum = engine
            .run(&src, &verifier, &SilentProgressSink, &mut rep, &cfg)
            .unwrap();
        // Both identical findings in src/a.rs must be confirmed; only src/b.rs hits budget!
        assert_eq!(
            sum.ai_confirmed, 2,
            "cached duplicate must still be verified"
        );
        assert_eq!(
            sum.ai_skipped_budget, 1,
            "only unique 2nd hash exceeds budget=1"
        );
    }

    #[test]
    fn p3_7_context_window_centers_on_match_in_long_line() {
        use crate::{ReasonCode, VerificationDecision, VerifyError};
        use std::sync::Mutex;

        struct CaptureVerifier(Mutex<Vec<String>>);
        impl Verifier for CaptureVerifier {
            fn id(&self) -> &'static str {
                "capture"
            }
            fn verify(
                &self,
                req: &VerificationRequest<'_>,
            ) -> Result<VerificationDecision, VerifyError> {
                self.0
                    .lock()
                    .unwrap()
                    .push(req.context_window.as_str().to_string());
                Ok(VerificationDecision {
                    p_real_pii: 0.9,
                    reason_code: ReasonCode::RealData,
                })
            }
        }

        let mut long_line = "x".repeat(900);
        long_line.push_str(" marker_around_match alice@acme-corp.io ");
        long_line.push_str(&"y".repeat(300));

        let src = VecSource(vec![ScanUnit::Text {
            location: Location {
                path: PathBuf::from("src/long.rs"),
                line: None,
                column: None,
                commit_oid: None,
                is_binary: false,
                container: None,
            },
            content: long_line.into_bytes(),
            added_lines: None,
            csv_header: None,
        }]);
        let rule = Rule {
            id: "contact.email".to_string(),
            category: CategoryId::CONTACT,
            description: "email".to_string(),
            prefilter_literals: vec!["@".to_string()],
            pattern: Regex::new(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}").unwrap(),
            validator_id: None,
            context_keywords: vec![],
            base_verdict: BaseVerdict::Uncertain,
            test_cases: RuleTestCases {
                positive: vec![],
                negative: vec![],
            },
        };
        let engine = ScanEngine::new(vec![rule], HashMap::new());
        let verifier = CaptureVerifier(Mutex::new(Vec::new()));
        let cfg = ScanConfig {
            ai_enabled: true,
            ..ScanConfig::default()
        };
        let mut rep = VecReporter::default();
        engine
            .run(&src, &verifier, &SilentProgressSink, &mut rep, &cfg)
            .unwrap();

        let captured = verifier.0.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert!(
            captured[0].contains("marker_around_match")
                && captured[0].contains("alice@acme-corp.io"),
            "512-byte context window must center on match in long lines, got: {}",
            captured[0]
        );
    }

    #[test]
    fn p3_2_parallel_scan_preserves_deterministic_finding_order() {
        let mut units = Vec::new();
        for i in 0..50 {
            units.push(ScanUnit::Text {
                location: Location {
                    path: PathBuf::from(format!("src/file_{i:02}.rs")),
                    line: None,
                    column: None,
                    commit_oid: None,
                    is_binary: false,
                    container: None,
                },
                content: format!("let email_{i} = \"user.{i}@acme-corp.io\";\n").into_bytes(),
                added_lines: None,
                csv_header: None,
            });
        }
        let src = VecSource(units);
        let rule = Rule {
            id: "contact.email".to_string(),
            category: CategoryId::CONTACT,
            description: "email".to_string(),
            prefilter_literals: vec!["@".to_string()],
            pattern: Regex::new(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}").unwrap(),
            validator_id: None,
            context_keywords: vec![],
            base_verdict: BaseVerdict::Uncertain,
            test_cases: RuleTestCases {
                positive: vec![],
                negative: vec![],
            },
        };
        let engine = ScanEngine::new(vec![rule], HashMap::new());
        let cfg = ScanConfig::default();

        let expected: Vec<String> = (0..50).map(|i| format!("src/file_{i:02}.rs")).collect();
        for _ in 0..3 {
            let mut rep = VecReporter::default();
            engine
                .run(&src, &NoopVerifier, &SilentProgressSink, &mut rep, &cfg)
                .unwrap();
            let actual: Vec<String> = rep
                .0
                .iter()
                .map(|f| f.location.path.to_string_lossy().into_owned())
                .collect();
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn composite_multi_pii_line_escalates_to_block() {
        let rules = vec![
            Rule {
                id: "contact.email".to_string(),
                category: CategoryId::CONTACT,
                description: "email".to_string(),
                prefilter_literals: vec!["@".to_string()],
                pattern: Regex::new(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}").unwrap(),
                validator_id: None,
                context_keywords: vec![],
                base_verdict: BaseVerdict::Uncertain,
                test_cases: RuleTestCases {
                    positive: vec![],
                    negative: vec![],
                },
            },
            Rule {
                id: "contact.phone_e164".to_string(),
                category: CategoryId::CONTACT,
                description: "phone".to_string(),
                prefilter_literals: vec!["+".to_string()],
                pattern: Regex::new(r"\+[1-9][0-9]{7,14}\b").unwrap(),
                validator_id: None,
                context_keywords: vec![],
                base_verdict: BaseVerdict::Uncertain,
                test_cases: RuleTestCases {
                    positive: vec![],
                    negative: vec![],
                },
            },
        ];
        let src = VecSource(vec![ScanUnit::Text {
            location: Location {
                path: PathBuf::from("src/leak.txt"),
                line: None,
                column: None,
                commit_oid: None,
                is_binary: false,
                container: None,
            },
            content: b"user=alice@acme-corp.io phone=+491701234567\n".to_vec(),
            added_lines: None,
            csv_header: None,
        }]);
        let engine = ScanEngine::new(rules, HashMap::new());
        let mut rep = VecReporter::default();
        engine
            .run(
                &src,
                &NoopVerifier,
                &SilentProgressSink,
                &mut rep,
                &ScanConfig::default(),
            )
            .unwrap();
        assert!(
            rep.0
                .iter()
                .any(|f| f.rule_id == "composite.multi_pii_line" && f.verdict == Verdict::Block),
            "expected composite.multi_pii_line Block finding, got: {:?}",
            rep.0
        );
    }

    #[test]
    fn composite_csv_pii_table_dump_detected_as_block() {
        let src = VecSource(vec![
            ScanUnit::Text {
                location: Location {
                    path: PathBuf::from("export/users.csv"),
                    line: None,
                    column: None,
                    commit_oid: None,
                    is_binary: false,
                    container: None,
                },
                content: b"email,phone,full_name,dob\na@x.io,+491701112233,Alice,1990-01-01\nb@x.io,+491701112234,Bob,1991-02-02\nc@x.io,+491701112235,Carol,1992-03-03\n".to_vec(),
                added_lines: None,
            csv_header: None,
            },
            ScanUnit::Text {
                location: Location {
                    path: PathBuf::from("export/small.csv"),
                    line: None,
                    column: None,
                    commit_oid: None,
                    is_binary: false,
                    container: None,
                },
                content: b"email,phone\na@x.io,+491701112233\n".to_vec(),
                added_lines: None,
            csv_header: None,
            },
        ]);
        let engine = ScanEngine::new(vec![], HashMap::new());
        let mut rep = VecReporter::default();
        engine
            .run(
                &src,
                &NoopVerifier,
                &SilentProgressSink,
                &mut rep,
                &ScanConfig::default(),
            )
            .unwrap();
        let dumps: Vec<_> = rep
            .0
            .iter()
            .filter(|f| f.rule_id == "composite.pii_table_dump")
            .collect();
        assert_eq!(dumps.len(), 1);
        assert_eq!(dumps[0].verdict, Verdict::Block);
        assert_eq!(dumps[0].location.path, Path::new("export/users.csv"));
    }

    #[test]
    fn hibp_csv_dump_columns_detected_as_block() {
        let src = VecSource(vec![ScanUnit::Text {
            location: Location {
                path: PathBuf::from("export/breach.csv"),
                line: None,
                column: None,
                commit_oid: None,
                is_binary: false,
                container: None,
            },
            content: b"username,income,marital_status,ethnicity,employer\nu1,90000,married,x,Acme\nu2,80000,single,y,Beta\nu3,70000,single,z,Gamma\n".to_vec(),
            added_lines: None,
            csv_header: None,
        }]);
        let engine = ScanEngine::new(vec![], HashMap::new());
        let mut rep = VecReporter::default();
        engine
            .run(
                &src,
                &NoopVerifier,
                &SilentProgressSink,
                &mut rep,
                &ScanConfig::default(),
            )
            .unwrap();
        assert!(
            rep.0
                .iter()
                .any(|f| f.rule_id == "composite.pii_table_dump" && f.verdict == Verdict::Block)
        );
    }

    #[test]
    fn stage0b_item20_signed_tag_signature_block_does_not_break_trailer_skip() {
        let msg = b"Release v1.0\n\nSigned-off-by: Michael Johnson <mj@acme-corp.io>\n-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAg...\n-----END SSH SIGNATURE-----\n";
        let lines: Vec<&[u8]> = msg.split(|&b| b == b'\n').collect();
        let skipped = compute_skippable_trailer_lines(&lines);
        assert!(
            skipped.contains(&2),
            "Signed-off-by before SSH signature block must be detected as trailer: {skipped:?}"
        );
    }

    #[test]
    fn stage1_r3_card_redaction_search_steps_do_not_grow_with_spaces() {
        let (_, rules) = veripii_rules::load_default_rules_and_categories();
        let patterns: Vec<(String, Regex)> = rules
            .iter()
            .filter(|r| r.id == "pci.pan" || r.id == "contact.person_full_name")
            .map(|r| (r.id.clone(), r.pattern.clone()))
            .collect();

        let long_line = format!("card=4532015112830366 {}", "4532 ".repeat(1000));
        let mut pan_searches = 0usize;
        let spans =
            collect_all_rule_redaction_spans_counted(&patterns, long_line.as_bytes(), |rule_id| {
                if rule_id == "pci.pan" {
                    pan_searches += 1;
                }
            });
        assert!(
            !spans.is_empty(),
            "expected at least the card span to be redacted"
        );
        assert_eq!(
            pan_searches, 1,
            "pci.pan must use a single find_iter pass regardless of spaces, got {pan_searches}"
        );

        let name_line = "Contact Michael Johnson";
        let mut name_spans = collect_all_rule_redaction_spans(&patterns, name_line.as_bytes());
        let redacted = replace_byte_spans(name_line, &mut name_spans, "<REDACTED>");
        assert_eq!(redacted, "<REDACTED>");
    }

    #[test]
    fn base64_fingerprint_redacts_token_after_invalid_utf8() {
        let engine = ScanEngine::new(vec![], HashMap::new());
        // Invalid UTF-8 bytes before a base64 token expand to 3 bytes each under lossy conversion.
        let mut line1 = vec![0xFF, 0xFE, b' '];
        line1.extend_from_slice(b"YWxpY2VAYWNtZS5jb20=");
        let mut line2 = vec![0xFF, 0xFE, b' '];
        line2.extend_from_slice(b"Ym9iQGFjbWUuY29t");

        let lossy1 = String::from_utf8_lossy(&line1);
        let m1 = engine.base64_re.find(lossy1.as_bytes()).unwrap();
        let r1 =
            engine.redact_line_for_fingerprint(lossy1.as_bytes(), Some((m1.start(), m1.end())));

        let lossy2 = String::from_utf8_lossy(&line2);
        let m2 = engine.base64_re.find(lossy2.as_bytes()).unwrap();
        let r2 =
            engine.redact_line_for_fingerprint(lossy2.as_bytes(), Some((m2.start(), m2.end())));

        assert_eq!(r1, "\u{FFFD}\u{FFFD} <REDACTED>");
        assert_eq!(r1, r2);
    }

    #[test]
    fn url_encoded_tokens_are_decoded_without_duplicating_plain_pii() {
        let email_rule = Rule {
            id: "contact.email".to_string(),
            category: CategoryId::CONTACT,
            description: String::new(),
            prefilter_literals: vec!["@".to_string()],
            pattern: Regex::new(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}").unwrap(),
            validator_id: None,
            context_keywords: vec![],
            base_verdict: BaseVerdict::HardBlockIfValid,
            test_cases: RuleTestCases {
                positive: Vec::new(),
                negative: Vec::new(),
            },
        };
        let phone_rule = Rule {
            id: "contact.phone_e164".to_string(),
            category: CategoryId::CONTACT,
            description: String::new(),
            prefilter_literals: vec!["+".to_string()],
            pattern: Regex::new(r"\+[1-9][0-9]{7,14}").unwrap(),
            validator_id: None,
            context_keywords: vec![],
            base_verdict: BaseVerdict::HardBlockIfValid,
            test_cases: RuleTestCases {
                positive: Vec::new(),
                negative: Vec::new(),
            },
        };
        let engine = ScanEngine::new(vec![email_rule, phone_rule], HashMap::new());
        let config = ScanConfig::default();

        let unit = ScanUnit::Text {
            location: Location {
                path: PathBuf::from("access.log"),
                line: None,
                column: None,
                commit_oid: None,
                is_binary: false,
                container: None,
            },
            content: b"GET /login?email=alice.smith%40acme.com&phone=%2B14155550199\nuser=bob@acme.com&next=%2Fdashboard\n".to_vec(),
            added_lines: None,
            csv_header: None,
        };

        let mut reporter = VecReporter::default();
        let summary = engine
            .run(
                &VecSource(vec![unit]),
                &NoopVerifier,
                &SilentProgressSink,
                &mut reporter,
                &config,
            )
            .unwrap();
        assert_eq!(summary.hard_blocks, 3);
        assert!(
            reporter
                .0
                .iter()
                .any(|f| f.rule_id == "contact.email" && f.location.line == Some(1))
        );
        assert!(
            reporter
                .0
                .iter()
                .any(|f| f.rule_id == "contact.phone_e164" && f.location.line == Some(1))
        );
        assert_eq!(
            reporter
                .0
                .iter()
                .filter(|f| f.rule_id == "contact.email" && f.location.line == Some(2))
                .count(),
            1
        );
    }

    #[test]
    fn url_encoded_value_keeps_its_key_for_context_rules() {
        let ssn_rule = Rule {
            id: "us.ssn_dashed".to_string(),
            category: CategoryId::NATIONAL_ID,
            description: String::new(),
            prefilter_literals: vec!["ssn".to_string()],
            pattern: Regex::new(r"\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b").unwrap(),
            validator_id: None,
            context_keywords: vec!["ssn".to_string()],
            base_verdict: BaseVerdict::ContextRequired,
            test_cases: RuleTestCases {
                positive: Vec::new(),
                negative: Vec::new(),
            },
        };
        let engine = ScanEngine::new(vec![ssn_rule], HashMap::new());
        let unit = ScanUnit::Text {
            location: Location {
                path: PathBuf::from("access.log"),
                line: None,
                column: None,
                commit_oid: None,
                is_binary: false,
                container: None,
            },
            // The first digits are percent-encoded; only `ssn=` tells what the value is.
            content: b"GET /profile?ssn=%31%32%33-45-6789\n".to_vec(),
            added_lines: None,
            csv_header: None,
        };
        let mut reporter = VecReporter::default();
        let summary = engine
            .run(
                &VecSource(vec![unit]),
                &NoopVerifier,
                &SilentProgressSink,
                &mut reporter,
                &ScanConfig::default(),
            )
            .unwrap();
        assert_eq!(summary.hard_blocks, 1);
    }

    #[test]
    fn json_unicode_escaped_tokens_are_decoded_without_duplicating_plain_pii() {
        let email_rule = Rule {
            id: "contact.email".to_string(),
            category: CategoryId::CONTACT,
            description: String::new(),
            prefilter_literals: vec!["@".to_string()],
            pattern: Regex::new(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}").unwrap(),
            validator_id: None,
            context_keywords: vec![],
            base_verdict: BaseVerdict::HardBlockIfValid,
            test_cases: RuleTestCases {
                positive: Vec::new(),
                negative: Vec::new(),
            },
        };
        let engine = ScanEngine::new(vec![email_rule], HashMap::new());
        let unit = ScanUnit::Text {
            location: Location {
                path: PathBuf::from("payload.json"),
                line: None,
                column: None,
                commit_oid: None,
                is_binary: false,
                container: None,
            },
            content: br#"{"email":"alice\u0040acme.com","plain":"bob@acme.com"}"#.to_vec(),
            added_lines: None,
            csv_header: None,
        };
        let mut reporter = VecReporter::default();
        let summary = engine
            .run(
                &VecSource(vec![unit]),
                &NoopVerifier,
                &SilentProgressSink,
                &mut reporter,
                &ScanConfig::default(),
            )
            .unwrap();
        assert_eq!(summary.hard_blocks, 2);
        assert_eq!(reporter.0.len(), 2);
    }

    #[test]
    fn json_unicode_escaped_token_preserves_context_keyword() {
        let ssn_rule = Rule {
            id: "us.ssn_dashed".to_string(),
            category: CategoryId::NATIONAL_ID,
            description: String::new(),
            prefilter_literals: vec![],
            pattern: Regex::new(r"\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b").unwrap(),
            validator_id: None,
            context_keywords: vec!["ssn".to_string()],
            base_verdict: BaseVerdict::ContextRequired,
            test_cases: RuleTestCases {
                positive: Vec::new(),
                negative: Vec::new(),
            },
        };
        let engine = ScanEngine::new(vec![ssn_rule], HashMap::new());
        let unit = ScanUnit::Text {
            location: Location {
                path: PathBuf::from("payload.json"),
                line: None,
                column: None,
                commit_oid: None,
                is_binary: false,
                container: None,
            },
            content: br#"{"ssn": "\u0031\u0032\u0033-45-6789"}"#.to_vec(),
            added_lines: None,
            csv_header: None,
        };
        let mut reporter = VecReporter::default();
        let summary = engine
            .run(
                &VecSource(vec![unit]),
                &NoopVerifier,
                &SilentProgressSink,
                &mut reporter,
                &ScanConfig::default(),
            )
            .unwrap();
        assert_eq!(summary.hard_blocks, 1);
    }

    #[test]
    fn decoded_token_does_not_duplicate_plain_pii_with_unrelated_escapes() {
        let email_rule = Rule {
            id: "contact.email".to_string(),
            category: CategoryId::CONTACT,
            description: String::new(),
            prefilter_literals: vec!["@".to_string()],
            pattern: Regex::new(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}").unwrap(),
            validator_id: None,
            context_keywords: vec![],
            base_verdict: BaseVerdict::HardBlockIfValid,
            test_cases: RuleTestCases {
                positive: Vec::new(),
                negative: Vec::new(),
            },
        };
        let engine = ScanEngine::new(vec![email_rule], HashMap::new());
        let units = vec![
            ScanUnit::Text {
                location: Location {
                    path: PathBuf::from("dup.json"),
                    line: None,
                    column: None,
                    commit_oid: None,
                    is_binary: false,
                    container: None,
                },
                content: br#"{"note": "contact bob@acme.com caf\u00e9"}"#.to_vec(),
                added_lines: None,
                csv_header: None,
            },
            ScanUnit::Text {
                location: Location {
                    path: PathBuf::from("url.log"),
                    line: None,
                    column: None,
                    commit_oid: None,
                    is_binary: false,
                    container: None,
                },
                content: b"GET /a?user=bob@acme.com%20x\n".to_vec(),
                added_lines: None,
                csv_header: None,
            },
        ];
        let mut reporter = VecReporter::default();
        let summary = engine
            .run(
                &VecSource(units),
                &NoopVerifier,
                &SilentProgressSink,
                &mut reporter,
                &ScanConfig::default(),
            )
            .unwrap();
        assert_eq!(summary.hard_blocks, 2);
        assert_eq!(reporter.0.len(), 2);
    }

    #[test]
    fn nul_escape_does_not_bypass_decoded_token_scan() {
        let email_rule = Rule {
            id: "contact.email".to_string(),
            category: CategoryId::CONTACT,
            description: String::new(),
            prefilter_literals: vec!["@".to_string()],
            pattern: Regex::new(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}").unwrap(),
            validator_id: None,
            context_keywords: vec![],
            base_verdict: BaseVerdict::HardBlockIfValid,
            test_cases: RuleTestCases {
                positive: Vec::new(),
                negative: Vec::new(),
            },
        };
        let engine = ScanEngine::new(vec![email_rule], HashMap::new());
        let units = vec![
            ScanUnit::Text {
                location: Location {
                    path: PathBuf::from("bypass.json"),
                    line: None,
                    column: None,
                    commit_oid: None,
                    is_binary: false,
                    container: None,
                },
                content: br#"{"a\u0000":"alice\u0040acme.com"}"#.to_vec(),
                added_lines: None,
                csv_header: None,
            },
            ScanUnit::Text {
                location: Location {
                    path: PathBuf::from("bypass.log"),
                    line: None,
                    column: None,
                    commit_oid: None,
                    is_binary: false,
                    container: None,
                },
                content: b"q=a%00bob%40acme.com\n".to_vec(),
                added_lines: None,
                csv_header: None,
            },
        ];
        let mut reporter = VecReporter::default();
        let summary = engine
            .run(
                &VecSource(units),
                &NoopVerifier,
                &SilentProgressSink,
                &mut reporter,
                &ScanConfig::default(),
            )
            .unwrap();
        assert_eq!(summary.hard_blocks, 2);
        assert_eq!(reporter.0.len(), 2);
    }

    #[test]
    fn scans_filenames_and_directories_by_default_and_respects_toggle() {
        let email_rule = Rule {
            id: "contact.email".to_string(),
            category: CategoryId::CONTACT,
            description: String::new(),
            prefilter_literals: vec!["@".to_string()],
            pattern: Regex::new(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}").unwrap(),
            validator_id: None,
            context_keywords: vec![],
            base_verdict: BaseVerdict::HardBlockIfValid,
            test_cases: RuleTestCases {
                positive: Vec::new(),
                negative: Vec::new(),
            },
        };
        let engine = ScanEngine::new(vec![email_rule], HashMap::new());
        let units = vec![
            ScanUnit::Skipped {
                location: Location {
                    path: PathBuf::from("client_alice@acme.io/scan.png"),
                    line: None,
                    column: None,
                    commit_oid: None,
                    is_binary: true,
                    container: None,
                },
                reason: "binary".to_string(),
            },
            ScanUnit::Text {
                location: Location {
                    path: PathBuf::from("bob@acme.io.pdf!/page-1 (ocr)"),
                    line: None,
                    column: None,
                    commit_oid: None,
                    is_binary: false,
                    container: Some(PathBuf::from("bob@acme.io.pdf")),
                },
                content: b"clean page\n".to_vec(),
                added_lines: None,
                csv_header: None,
            },
            ScanUnit::Text {
                location: Location {
                    path: PathBuf::from("bob@acme.io.pdf!/page-2 (ocr)"),
                    line: None,
                    column: None,
                    commit_oid: None,
                    is_binary: false,
                    container: Some(PathBuf::from("bob@acme.io.pdf")),
                },
                content: b"clean page 2\n".to_vec(),
                added_lines: None,
                csv_header: None,
            },
        ];

        let mut reporter = VecReporter::default();
        let summary = engine
            .run(
                &VecSource(units),
                &NoopVerifier,
                &SilentProgressSink,
                &mut reporter,
                &ScanConfig::default(),
            )
            .unwrap();
        assert_eq!(summary.hard_blocks, 2, "expected 2 deduplicated path hits");
        assert!(reporter.0.iter().all(|f| f.location.line.is_none()));
        assert!(
            reporter
                .0
                .iter()
                .any(|f| f.location.path == Path::new("client_[REDACTED]"))
        );
        assert!(
            reporter
                .0
                .iter()
                .any(|f| f.location.path == Path::new("[REDACTED].pdf"))
        );
        assert!(
            reporter
                .0
                .iter()
                .all(|f| !f.location.path.to_string_lossy().contains('@'))
        );
    }

    #[test]
    fn jwt_payload_is_decoded_by_default_and_triggers_multi_pii_block() {
        let email_rule = Rule {
            id: "contact.email".to_string(),
            category: CategoryId::CONTACT,
            description: String::new(),
            prefilter_literals: vec!["@".to_string()],
            pattern: Regex::new(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}").unwrap(),
            validator_id: None,
            context_keywords: vec![],
            base_verdict: BaseVerdict::Uncertain,
            test_cases: RuleTestCases {
                positive: Vec::new(),
                negative: Vec::new(),
            },
        };
        let phone_rule = Rule {
            id: "contact.phone_e164".to_string(),
            category: CategoryId::CONTACT,
            description: String::new(),
            prefilter_literals: vec!["+".to_string()],
            pattern: Regex::new(r"\+[1-9][0-9]{7,14}").unwrap(),
            validator_id: None,
            context_keywords: vec![],
            base_verdict: BaseVerdict::Uncertain,
            test_cases: RuleTestCases {
                positive: Vec::new(),
                negative: Vec::new(),
            },
        };
        let engine = ScanEngine::new(vec![email_rule, phone_rule], HashMap::new());
        let config = ScanConfig::default();
        assert!(
            !config.decode_base64,
            "JWT decoding must work without --decode-base64"
        );

        let b64 = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s.as_bytes());
        let jwt_plain = format!(
            "{}.{}.dummysig123",
            b64(r#"{"alg":"HS256","typ":"JWT"}"#),
            b64(r#"{"sub":"42","email":"ivan.petrov@nordic-corp.io","phone":"+491701234567"}"#),
        );
        // alg:none (empty signature) with JSON \uXXXX escaped email (@ = \u0040)
        let jwt_escaped = format!(
            "{}.{}.",
            b64(r#"{"alg":"none","typ":"JWT"}"#),
            b64(r#"{"email":"elena.smirnova\u0040nordic-corp.io","phone":"+491709876543"}"#),
        );
        // Invalid base64url segments starting with eyJ must be ignored silently.
        let not_a_jwt = "eyJnotjson.eyJalsonotjson.sig";

        let content = format!(
            "Authorization: Bearer {jwt_plain}\nX-Test-Token: {jwt_escaped}\nNote: {not_a_jwt}\n"
        );
        let unit = ScanUnit::Text {
            location: Location {
                path: PathBuf::from("requests.http"),
                line: None,
                column: None,
                commit_oid: None,
                is_binary: false,
                container: None,
            },
            content: content.into_bytes(),
            added_lines: None,
            csv_header: None,
        };

        let mut reporter = VecReporter::default();
        let summary = engine
            .run(
                &VecSource(vec![unit]),
                &NoopVerifier,
                &SilentProgressSink,
                &mut reporter,
                &config,
            )
            .unwrap();

        assert_eq!(
            summary.blocks, 2,
            "expected composite BLOCK on both JWT lines"
        );
        assert!(
            reporter
                .0
                .iter()
                .any(|f| f.rule_id == "composite.multi_pii_line" && f.location.line == Some(1))
        );
        assert!(
            reporter
                .0
                .iter()
                .any(|f| f.rule_id == "composite.multi_pii_line" && f.location.line == Some(2))
        );
        assert!(
            reporter.0.iter().all(|f| f.location.line != Some(3)),
            "non-JSON eyJ token must not produce findings"
        );
        for f in &reporter.0 {
            if let Some(preview) = &f.redacted.preview {
                assert!(!preview.contains("ivan.petrov@nordic-corp.io"));
                assert!(!preview.contains("elena.smirnova@nordic-corp.io"));
                assert!(!preview.contains("+491701234567"));
            }
        }
    }

    #[test]
    fn form_decoding_treats_plus_as_space_before_percent_decoding() {
        let decode = |raw: &str| {
            try_decode_url_token(raw.as_bytes()).map(|b| String::from_utf8_lossy(&b).into_owned())
        };
        for (raw, expected) in [
            ("/p?zip=%2B12+345+678", "/p?zip=+12 345 678"),
            ("/p?q=abc%2Bdef", "/p?q=abc+def"),
            (
                "/p?who=Some+Body+%3Cbox%40nordic-corp.io%3E",
                "/p?who=Some Body <box@nordic-corp.io>",
            ),
            ("next=%2Fp%3Fwho%3DSome%2BBody", "next=/p?who=Some Body"),
        ] {
            assert_eq!(decode(raw).as_deref(), Some(expected), "{raw}");
        }
        assert_eq!(decode("n=12+34"), None);
        assert_eq!(decode("to=box+tag@nordic-corp.io&x=1"), None);
    }

    #[test]
    fn access_log_form_plus_and_double_encoded_query_triggers_composite_block() {
        // Direct helper invariants: preserve phone `+` and email `+`, decode `name=Ivan+Petrov`.
        assert_eq!(
            try_decode_url_token(b"name=Ivan+Petrov")
                .as_deref()
                .map(Vec::as_slice),
            Some(b"name=Ivan Petrov".as_slice())
        );
        assert!(try_decode_url_token(b"phone=+491701234567").is_none());
        assert!(try_decode_url_token(b"email=alice+work@nordic-corp.io").is_none());
        assert_eq!(
            try_decode_url_token(b"next=%2Fprofile%3Femail%3Ddouble%2540nordic-corp.io")
                .as_deref()
                .map(Vec::as_slice),
            Some(b"next=/profile?email=double@nordic-corp.io".as_slice())
        );

        let name_rule = Rule {
            id: "person.name".to_string(),
            category: CategoryId::new("person"),
            description: String::new(),
            prefilter_literals: vec!["name".to_string()],
            pattern: Regex::new(r"\b[A-Z][a-z]{2,}\s+[A-Z][a-z]{2,}\b").unwrap(),
            validator_id: None,
            context_keywords: vec!["name".to_string()],
            base_verdict: BaseVerdict::Uncertain,
            test_cases: RuleTestCases {
                positive: Vec::new(),
                negative: Vec::new(),
            },
        };
        let email_rule = Rule {
            id: "contact.email".to_string(),
            category: CategoryId::CONTACT,
            description: String::new(),
            prefilter_literals: vec!["@".to_string()],
            pattern: Regex::new(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}").unwrap(),
            validator_id: None,
            context_keywords: vec![],
            base_verdict: BaseVerdict::Uncertain,
            test_cases: RuleTestCases {
                positive: Vec::new(),
                negative: Vec::new(),
            },
        };
        let phone_rule = Rule {
            id: "contact.phone_e164".to_string(),
            category: CategoryId::CONTACT,
            description: String::new(),
            prefilter_literals: vec!["+".to_string()],
            pattern: Regex::new(r"\+[1-9][0-9]{7,14}\b").unwrap(),
            validator_id: None,
            context_keywords: vec![],
            base_verdict: BaseVerdict::Uncertain,
            test_cases: RuleTestCases {
                positive: Vec::new(),
                negative: Vec::new(),
            },
        };
        let engine = ScanEngine::new(vec![name_rule, email_rule, phone_rule], HashMap::new());
        let unit = ScanUnit::Text {
            location: Location {
                path: PathBuf::from("access.log"),
                line: None,
                column: None,
                commit_oid: None,
                is_binary: false,
                container: None,
            },
            content: concat!(
                "192.0.2.1 - - [13/Dec/2026:10:00:00 +0000] \"GET /profile?name=Ivan+Petrov&email=ivan.petrov%40nordic-corp.io&phone=%2B491701234567 HTTP/1.1\" 200 123\n",
                "192.0.2.1 - - [13/Dec/2026:10:00:01 +0000] \"GET /login?next=%2Faccount%3Femail%3Dredirect.user%2540nordic-corp.io HTTP/1.1\" 302 0\n",
            )
            .as_bytes()
            .to_vec(),
            added_lines: None,
            csv_header: None,
        };

        let mut reporter = VecReporter::default();
        let summary = engine
            .run(
                &VecSource(vec![unit]),
                &NoopVerifier,
                &SilentProgressSink,
                &mut reporter,
                &ScanConfig::default(),
            )
            .unwrap();

        assert_eq!(
            summary.blocks, 1,
            "query string with + name, %40 email and %2B phone should trigger composite.multi_pii_line BLOCK"
        );
        assert!(
            reporter
                .0
                .iter()
                .any(|f| f.rule_id == "composite.multi_pii_line" && f.location.line == Some(1))
        );
        assert!(
            reporter
                .0
                .iter()
                .any(|f| f.rule_id == "contact.email" && f.location.line == Some(2))
        );
    }

    #[test]
    fn baseline_suppresses_hard_block_across_line_shifts_and_catches_new_findings() {
        let email_rule = Rule {
            id: "contact.email".to_string(),
            category: CategoryId::CONTACT,
            description: "Email".to_string(),
            prefilter_literals: vec!["@".to_string()],
            pattern: Regex::new(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}").unwrap(),
            validator_id: None,
            context_keywords: vec![],
            base_verdict: BaseVerdict::HardBlockIfValid,
            test_cases: RuleTestCases {
                positive: Vec::new(),
                negative: Vec::new(),
            },
        };
        let engine = ScanEngine::new(vec![email_rule], HashMap::new());
        let make_unit = |content: &str| ScanUnit::Text {
            location: Location {
                path: PathBuf::from("src/users.txt"),
                line: None,
                column: None,
                commit_oid: None,
                is_binary: false,
                container: None,
            },
            content: content.as_bytes().to_vec(),
            added_lines: None,
            csv_header: None,
        };

        // Initial run without baseline captures the fingerprint.
        let mut initial_rep = VecReporter::default();
        let initial_sum = engine
            .run(
                &VecSource(vec![make_unit("owner=alice@example.org\n")]),
                &NoopVerifier,
                &SilentProgressSink,
                &mut initial_rep,
                &ScanConfig::default(),
            )
            .unwrap();
        assert_eq!(initial_sum.hard_blocks, 1);

        let mut tracker = BaselineFingerprintTracker::new(test_key());
        let entries = initial_rep
            .0
            .iter()
            .map(|f| {
                let (fp, path) = tracker.fingerprint_for(f);
                crate::baseline::BaselineEntry {
                    fingerprint: fp,
                    rule_id: f.rule_id.clone(),
                    path,
                }
            })
            .collect();
        let baseline = Arc::new(test_baseline(entries));
        let cfg = ScanConfig {
            baseline: Some(baseline),
            ..ScanConfig::default()
        };

        // Line shifted down by 3 lines -> still suppressed.
        let mut shifted_rep = VecReporter::default();
        let shifted_sum = engine
            .run(
                &VecSource(vec![make_unit("\n\n\nowner=alice@example.org\n")]),
                &NoopVerifier,
                &SilentProgressSink,
                &mut shifted_rep,
                &cfg,
            )
            .unwrap();
        assert_eq!(shifted_sum.hard_blocks, 0);
        assert_eq!(shifted_sum.baseline_ignored, 1);
        assert_eq!(shifted_sum.ignored, 1);
        assert_eq!(shifted_sum.exit_code(false, false), 0);
        assert_eq!(shifted_rep.0[0].verdict, Verdict::Ignored);
        assert_eq!(
            shifted_rep.0[0].suppression_reason.as_deref(),
            Some("baseline")
        );

        // New finding added -> baselined one stays Ignored, new one triggers HardBlock.
        let mut added_rep = VecReporter::default();
        let added_sum = engine
            .run(
                &VecSource(vec![make_unit(
                    "\n\nowner=alice@example.org\nbackup=bob@example.org\n",
                )]),
                &NoopVerifier,
                &SilentProgressSink,
                &mut added_rep,
                &cfg,
            )
            .unwrap();
        assert_eq!(added_sum.baseline_ignored, 1);
        assert_eq!(added_sum.hard_blocks, 1);
        assert_eq!(added_sum.exit_code(false, false), 1);

        // Another value on an identical line is not the baselined one.
        let mut replaced_rep = VecReporter::default();
        let replaced_sum = engine
            .run(
                &VecSource(vec![make_unit("owner=carol@example.org\n")]),
                &NoopVerifier,
                &SilentProgressSink,
                &mut replaced_rep,
                &cfg,
            )
            .unwrap();
        assert_eq!(replaced_sum.baseline_ignored, 0);
        assert_eq!(replaced_sum.hard_blocks, 1);
    }

    fn test_key() -> crate::baseline::BaselineKey {
        crate::baseline::BaselineKey::from_secret("0123456789abcdef0123456789abcdef").unwrap()
    }

    fn test_baseline(entries: Vec<crate::baseline::BaselineEntry>) -> Baseline {
        let key = test_key();
        let file = crate::baseline::BaselineFile::new(key.key_id(), entries);
        Baseline::from_file(&file, key).unwrap()
    }

    #[test]
    fn baseline_suppresses_uncertain_finding_without_calling_ai_verifier() {
        use crate::model::{ReasonCode, VerificationDecision};
        use crate::traits::VerifyError;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingVerifier(AtomicUsize);
        impl Verifier for CountingVerifier {
            fn id(&self) -> &'static str {
                "counting"
            }
            fn verify(
                &self,
                _req: &VerificationRequest<'_>,
            ) -> Result<VerificationDecision, VerifyError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(VerificationDecision {
                    p_real_pii: 0.99,
                    reason_code: ReasonCode::RealData,
                })
            }
        }

        let rule = Rule {
            id: "contact.email".to_string(),
            category: CategoryId::CONTACT,
            description: "Email".to_string(),
            prefilter_literals: vec!["@".to_string()],
            pattern: Regex::new(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}").unwrap(),
            validator_id: None,
            context_keywords: vec![],
            base_verdict: BaseVerdict::Uncertain,
            test_cases: RuleTestCases {
                positive: Vec::new(),
                negative: Vec::new(),
            },
        };
        let engine = ScanEngine::new(vec![rule], HashMap::new());
        let unit = ScanUnit::Text {
            location: Location {
                path: PathBuf::from("notes.txt"),
                line: None,
                column: None,
                commit_oid: None,
                is_binary: false,
                container: None,
            },
            content: b"contact: alice@example.org\n".to_vec(),
            added_lines: None,
            csv_header: None,
        };

        let mut initial_rep = VecReporter::default();
        let _ = engine
            .run(
                &VecSource(vec![ScanUnit::Text {
                    location: Location {
                        path: PathBuf::from("notes.txt"),
                        line: None,
                        column: None,
                        commit_oid: None,
                        is_binary: false,
                        container: None,
                    },
                    content: b"contact: alice@example.org\n".to_vec(),
                    added_lines: None,
                    csv_header: None,
                }]),
                &NoopVerifier,
                &SilentProgressSink,
                &mut initial_rep,
                &ScanConfig::default(),
            )
            .unwrap();

        let mut tracker = BaselineFingerprintTracker::new(test_key());
        let (fp, path) = tracker.fingerprint_for(&initial_rep.0[0]);
        let baseline = Arc::new(test_baseline(vec![crate::baseline::BaselineEntry {
            fingerprint: fp,
            rule_id: "contact.email".to_string(),
            path,
        }]));

        let verifier = CountingVerifier(AtomicUsize::new(0));
        let cfg = ScanConfig {
            ai_enabled: true,
            baseline: Some(baseline),
            ..ScanConfig::default()
        };
        let mut rep = VecReporter::default();
        let sum = engine
            .run(
                &VecSource(vec![unit]),
                &verifier,
                &SilentProgressSink,
                &mut rep,
                &cfg,
            )
            .unwrap();

        assert_eq!(verifier.0.load(Ordering::SeqCst), 0);
        assert_eq!(sum.ai_checked, 0);
        assert_eq!(sum.baseline_ignored, 1);
        assert_eq!(sum.warns, 0);
        assert_eq!(sum.blocks, 0);
    }

    #[test]
    fn extract_pan_submatches_sets_per_submatch_match_start() {
        use std::sync::Mutex;

        struct RecordingValidator {
            calls: Mutex<Vec<(String, Option<usize>)>>,
        }

        impl Validator for RecordingValidator {
            fn id(&self) -> &'static str {
                "pci_pan_recording"
            }

            fn validate(&self, candidate: &str, ctx: &ValidationContext<'_>) -> ValidationStatus {
                if let Some(offset) = ctx.match_start {
                    assert!(
                        ctx.line_bytes[offset..].starts_with(candidate.as_bytes()),
                        "line_bytes[{offset}..] does not start with candidate (len {})",
                        candidate.len()
                    );
                }
                self.calls
                    .lock()
                    .unwrap()
                    .push((candidate.to_string(), ctx.match_start));
                if candidate == "4111 1111 1111 1111" {
                    ValidationStatus::SyntheticTest
                } else {
                    ValidationStatus::Invalid
                }
            }
        }

        let line = b"prefix 1234 5555 5555 5555 5554 4111 1111 1111 1111";
        let outer_start = "prefix ".len();
        let outer_end = line.len();
        let ctx = ValidationContext {
            line_bytes: line,
            path: Path::new("cards.txt"),
            has_context_keyword: false,
            match_start: Some(outer_start),
        };
        let validator = RecordingValidator {
            calls: Mutex::new(Vec::new()),
        };

        let submatches = extract_pan_submatches(line, outer_start, outer_end, &validator, &ctx);
        let second_start = "prefix 1234 5555 5555 5555 5554 ".len();
        assert_eq!(
            submatches,
            vec![(second_start, line.len(), ValidationStatus::SyntheticTest)]
        );

        let calls = validator.calls.lock().unwrap();
        let first_offset = "prefix 1234 ".len();
        assert!(
            calls
                .iter()
                .any(|(cand, start)| cand == "5555 5555 5555 5554" && *start == Some(first_offset)),
            "expected first shifted candidate at {first_offset} (recorded {} calls)",
            calls.len()
        );
        assert!(
            calls
                .iter()
                .any(|(cand, start)| cand == "4111 1111 1111 1111" && *start == Some(second_start)),
            "expected second shifted candidate at {second_start} (recorded {} calls)",
            calls.len()
        );
    }

    #[test]
    fn extract_bip39_submatches_isolates_mnemonic_from_surrounding_words() {
        struct MockBip39Validator;
        impl Validator for MockBip39Validator {
            fn id(&self) -> &'static str {
                "bip39_mnemonic"
            }

            fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
                let words: Vec<&str> = candidate.split_ascii_whitespace().collect();
                if words.len() == 12 && words[0] == "battle" && words[11] == "awkward" {
                    ValidationStatus::Valid
                } else {
                    ValidationStatus::Invalid
                }
            }
        }

        let mnemonic = [
            "battle", "rubber", "water", "emotion", "member", "job", "duty", "edit", "dust",
            "private", "over", "awkward",
        ]
        .join(" ");
        let line_str = format!("my seed phrase is {mnemonic} keep safe");
        let line = line_str.as_bytes();
        let ctx = ValidationContext {
            line_bytes: line,
            path: Path::new("notes.txt"),
            has_context_keyword: true,
            match_start: Some(0),
        };
        let submatches = extract_bip39_submatches(line, 0, line.len(), &MockBip39Validator, &ctx);
        assert_eq!(submatches.len(), 1);
        let (s, e, status) = submatches[0];
        assert_eq!(status, ValidationStatus::Valid);
        assert_eq!(&line_str[s..e], mnemonic);
    }

    #[test]
    fn extract_bip39_submatches_skips_non_dictionary_words_and_supports_w1_formats() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingBip39Validator {
            calls: AtomicUsize,
        }
        impl Validator for CountingBip39Validator {
            fn id(&self) -> &'static str {
                "bip39_mnemonic"
            }

            fn is_dictionary_word(&self, word: &str) -> Option<bool> {
                let lower = word.to_ascii_lowercase();
                Some(matches!(
                    lower.as_str(),
                    "battle"
                        | "rubber"
                        | "water"
                        | "emotion"
                        | "member"
                        | "job"
                        | "duty"
                        | "edit"
                        | "dust"
                        | "private"
                        | "over"
                        | "awkward"
                ))
            }

            fn validate(&self, candidate: &str, _ctx: &ValidationContext<'_>) -> ValidationStatus {
                self.calls.fetch_add(1, Ordering::Relaxed);
                let words: Vec<String> = candidate
                    .split(|c: char| !c.is_ascii_alphabetic())
                    .filter(|w| !w.is_empty())
                    .map(|w| w.to_ascii_lowercase())
                    .collect();
                if words.len() == 12 && words[0] == "battle" && words[11] == "awkward" {
                    ValidationStatus::Valid
                } else {
                    ValidationStatus::Invalid
                }
            }
        }

        // Long prose with non-dictionary words must trigger zero validate() calls,
        // followed by a JSON-formatted mixed-case 12-word phrase.
        let mut line = "lorem ipsum dolor sit amet ".repeat(200);
        let json_phrase = r#"["Battle", "Rubber", "Water", "Emotion", "Member", "Job", "Duty", "Edit", "Dust", "Private", "Over", "Awkward"]"#;
        line.push_str(json_phrase);
        let bytes = line.as_bytes();
        let ctx = ValidationContext {
            line_bytes: bytes,
            path: Path::new("notes.json"),
            has_context_keyword: false,
            match_start: Some(0),
        };
        let validator = CountingBip39Validator {
            calls: AtomicUsize::new(0),
        };
        let submatches = extract_bip39_submatches(bytes, 0, bytes.len(), &validator, &ctx);
        assert_eq!(submatches.len(), 1);
        let (s, e, status) = submatches[0];
        assert_eq!(status, ValidationStatus::Valid);
        assert_eq!(
            &line[s..e],
            r#"Battle", "Rubber", "Water", "Emotion", "Member", "Job", "Duty", "Edit", "Dust", "Private", "Over", "Awkward"#
        );
        // Only the 12-word dictionary run was validated (1 call, not 5 * 1000+ calls)
        assert_eq!(validator.calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn internal_prefilters_handle_filevault_bip39_names_and_cyrillic_boundaries() {
        let mk_rule = |id: &str, pat: &str, base_verdict: BaseVerdict, prefilter: Vec<&str>| Rule {
            id: id.to_string(),
            category: CategoryId::CONTACT,
            description: String::new(),
            prefilter_literals: prefilter.into_iter().map(str::to_string).collect(),
            pattern: Regex::new(pat).unwrap(),
            validator_id: None,
            context_keywords: Vec::new(),
            base_verdict,
            test_cases: RuleTestCases {
                positive: Vec::new(),
                negative: Vec::new(),
            },
        };
        let fv_rule = mk_rule(
            "recovery.apple_filevault_key",
            r"\b[A-Z0-9]{4}(?:-[A-Z0-9]{4}){5,6}\b",
            BaseVerdict::HardBlockIfValid,
            vec!["recovery", "filevault"],
        );
        let name_rule = mk_rule(
            "contact.person_full_name",
            r"\b\p{Lu}[\p{Ll}\p{Mn}]{1,20} \p{Lu}[\p{Ll}\p{Mn}]{1,22}\b",
            BaseVerdict::ContextRequired,
            vec![],
        );
        let bip39_rule = mk_rule(
            "crypto.bip39_mnemonic",
            r#"\b[A-Za-z]{3,8}(?:(?:[\s,"'\[\]-]|\d{1,2}[.)])+[A-Za-z]{3,8}){11,}\b"#,
            BaseVerdict::HardBlockIfValid,
            vec![],
        );
        let pan_rule = mk_rule(
            "pci.pan",
            r"\b[2-6](?:[- ]?[0-9]){12,}\b",
            BaseVerdict::HardBlockIfValid,
            vec![],
        );

        let engine = ScanEngine::new(
            vec![fv_rule, name_rule, bip39_rule, pan_rule],
            HashMap::new(),
        );

        // Cyrillic around PAN: regex must reject even if ASCII prefilter matches.
        let cyr_pan = "карта4532015112830366тут".as_bytes();
        assert!(engine.rules[3].pattern.find(cyr_pan).is_none());

        // Unicode name with ASCII space.
        let mut mask = vec![false; engine.rules.len()];
        engine.fill_candidate_mask_with_context(
            "Contact Lukas Müller today".as_bytes(),
            None,
            None,
            &mut mask,
        );
        assert!(mask[1]);

        // BIP-39 separator variants.
        for sample in [
            "1.battle2.rubber3.water4.emotion5.member6.job7.duty8.edit9.dust10.private11.over12.awkward",
            "1)battle2)rubber3)water4)emotion5)member6)job7)duty8)edit9)dust10)private11)over12)awkward",
            r#"["battle","rubber","water","emotion","member","job","duty","edit","dust","private","over","awkward"]"#,
            "battle-rubber-water-emotion-member-job-duty-edit-dust-private-over-awkward",
        ] {
            engine.fill_candidate_mask_with_context(sample.as_bytes(), None, None, &mut mask);
            assert!(mask[2], "bip39 precheck missed: {sample}");
            assert!(engine.rules[2].pattern.is_match(sample.as_bytes()));
        }

        // FileVault prev_line lazy AC.
        assert!(may_contain_filevault_key(b"ABCD-EFGH-IJKL-MNOP-QRST-UVWX"));
        assert!(!may_contain_filevault_key(b"normal line without dashes"));
        assert!(
            engine.filevault_prev_ac.as_ref().is_some_and(
                |(idx, ac)| *idx == 0 && ac.is_match(b"# Apple FileVault recovery key:")
            )
        );
    }
}
