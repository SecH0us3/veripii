use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use base64::Engine as _;
use bstr::ByteSlice;
use globset::{Glob, GlobSet, GlobSetBuilder};
use regex::bytes::Regex;

use crate::category::CategoryId;
use crate::model::{
    BaseVerdict, Finding, Location, Rule, ScanSummary, ScanUnit, ValidationContext,
    ValidationStatus, Verdict, VerificationRequest,
};
use crate::sensitive::{RedactedMatch, SensitiveText};
use crate::traits::{
    ProgressEvent, ProgressSink, Reporter, Source, SourceError, Validator, Verifier,
};

#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub ai_enabled: bool,
    pub unsafe_unredacted: bool,
    pub decode_base64: bool,
    pub exclude_paths: Vec<String>,
    pub custom_synthetic_values: Vec<String>,
    pub block_threshold: f32,
    pub suppress_threshold: f32,
    pub max_ai_calls: usize,
    pub scan_binaries: bool,
    pub effective_flags_summary: Option<String>,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            ai_enabled: false,
            unsafe_unredacted: false,
            decode_base64: false,
            exclude_paths: Vec::new(),
            custom_synthetic_values: Vec::new(),
            block_threshold: 0.85,
            suppress_threshold: 0.10,
            max_ai_calls: 500,
            scan_binaries: true,
            effective_flags_summary: None,
        }
    }
}

struct BufferedUncertain {
    finding: Finding,
    context_window: SensitiveText,
    context_hash: [u8; 32],
}

pub struct ScanEngine {
    rules: Vec<Rule>,
    validators: HashMap<String, Arc<dyn Validator>>,
    prefilter_ac: Option<AhoCorasick>,
    /// Для каждого паттерна в prefilter_ac — индекс правила.
    prefilter_rule_map: Vec<usize>,
    /// Индексы правил, у которых нет prefilter_literals (проверяются всегда).
    always_check_rules: Vec<usize>,
    base64_re: Regex,
}

impl ScanEngine {
    pub fn new(rules: Vec<Rule>, validators: HashMap<String, Arc<dyn Validator>>) -> Self {
        let mut literals = Vec::new();
        let mut rule_map = Vec::new();
        let mut always_check = Vec::new();

        for (idx, rule) in rules.iter().enumerate() {
            if rule.prefilter_literals.is_empty() {
                always_check.push(idx);
            } else {
                for lit in &rule.prefilter_literals {
                    literals.push(lit.as_str());
                    rule_map.push(idx);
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

        Self {
            rules,
            validators,
            prefilter_ac,
            prefilter_rule_map: rule_map,
            always_check_rules: always_check,
            base64_re: Regex::new(r"[A-Za-z0-9+/]{16,4096}={0,2}").expect("valid base64 regex"),
        }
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
        let exclude_set = build_exclude_globset(&config.exclude_paths)?;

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

        let iter = source.stream()?;
        for unit_res in iter {
            let unit = match unit_res {
                Ok(u) => u,
                Err(e) => {
                    eprintln!("scan error: {e}");
                    summary.scan_errors += 1;
                    continue;
                }
            };
            let unit_path = match &unit {
                ScanUnit::BinaryArtifact { location, .. } => &location.path,
                ScanUnit::Text { location, .. } => &location.path,
                ScanUnit::Skipped { location, .. } => &location.path,
            };
            if let Some(ref set) = exclude_set {
                let norm = normalize_path_for_glob(unit_path);
                if set.is_match(unit_path) || set.is_match(&norm) {
                    continue;
                }
            }
            if matches!(unit, ScanUnit::Skipped { .. }) {
                if let ScanUnit::Skipped { reason, .. } = &unit {
                    summary.record_skipped(reason);
                }
                continue;
            }
            summary.units_scanned += 1;

            match &unit {
                ScanUnit::BinaryArtifact {
                    location,
                    detected_kind,
                    size_bytes,
                } => {
                    summary.bytes_scanned += *size_bytes;
                    progress.emit(ProgressEvent::UnitScanned {
                        current_path: location.path.clone(),
                        bytes_delta: *size_bytes,
                    });
                    if !config.scan_binaries {
                        continue;
                    }
                    let raw = SensitiveText::new(format!("binary:{}", detected_kind.as_str()));
                    let finding = Finding {
                        rule_id: format!("binary.{}", detected_kind.as_str()),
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
                    };
                    progress.emit(ProgressEvent::FindingDetected {
                        category: finding.category.clone(),
                        verdict: finding.verdict,
                    });
                    summary.record_finding(&finding);
                    reporter.write_finding(&finding)?;
                }
                ScanUnit::Text {
                    location,
                    content,
                    added_lines,
                } => {
                    let bytes_len = content.len() as u64;
                    summary.bytes_scanned += bytes_len;
                    progress.emit(ProgressEvent::UnitScanned {
                        current_path: location.path.clone(),
                        bytes_delta: bytes_len,
                    });

                    self.scan_text_unit(
                        location,
                        content,
                        added_lines.as_deref(),
                        config,
                        progress,
                        reporter,
                        &mut summary,
                        &mut uncertain_buffer,
                    )?;
                }
                ScanUnit::Skipped { .. } => {}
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

        summary.duration_ms = start.elapsed().as_millis() as u64;
        progress.emit(ProgressEvent::Finished);
        reporter.finish(&summary)?;
        Ok(summary)
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_text_unit(
        &self,
        location: &Location,
        content: &[u8],
        added_lines: Option<&[u32]>,
        config: &ScanConfig,
        progress: &dyn ProgressSink,
        reporter: &mut dyn Reporter,
        summary: &mut ScanSummary,
        uncertain_buffer: &mut Vec<BufferedUncertain>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let added_set: Option<HashSet<u32>> =
            added_lines.map(|lines| lines.iter().copied().collect());
        let base_line = location.line.unwrap_or(1).saturating_sub(1);
        let lines: Vec<&[u8]> = content.split(|&b| b == b'\n').collect();
        let header_line =
            (lines.len() > 1 && is_csv_or_tsv_header(&location.path, lines[0])).then_some(lines[0]);

        for (zero_idx, &line_bytes) in lines.iter().enumerate() {
            let line_no = base_line + (zero_idx as u32) + 1;
            if let Some(ref set) = added_set
                && !set.contains(&line_no)
            {
                continue;
            }

            let prev_line = zero_idx.checked_sub(1).and_then(|i| lines.get(i).copied());
            let inline_allow = parse_inline_allow(line_bytes).or_else(|| {
                prev_line
                    .filter(|l| is_comment_only_line(l))
                    .and_then(parse_inline_allow)
            });

            self.scan_line_bytes(
                location,
                line_no,
                line_bytes,
                prev_line,
                header_line,
                &lines,
                zero_idx,
                inline_allow.as_ref(),
                config,
                progress,
                reporter,
                summary,
                uncertain_buffer,
            )?;

            if config.decode_base64 {
                for b64_match in self.base64_re.find_iter(line_bytes) {
                    if let Some(decoded) = try_decode_base64_text(b64_match.as_bytes()) {
                        self.scan_line_bytes(
                            location,
                            line_no,
                            &decoded,
                            prev_line,
                            header_line,
                            &lines,
                            zero_idx,
                            inline_allow.as_ref(),
                            config,
                            progress,
                            reporter,
                            summary,
                            uncertain_buffer,
                        )?;
                    }
                }
            }
        }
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
        inline_allow: Option<&InlineAllow>,
        config: &ScanConfig,
        progress: &dyn ProgressSink,
        reporter: &mut dyn Reporter,
        summary: &mut ScanSummary,
        uncertain_buffer: &mut Vec<BufferedUncertain>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let candidate_rules = self.candidate_rule_indices_with_context(
            line_bytes,
            prev_line.filter(|_| header_line.is_some()),
            header_line,
        );
        if candidate_rules.is_empty() {
            return Ok(());
        }

        for rule_idx in candidate_rules {
            let rule = &self.rules[rule_idx];
            for m in rule.pattern.find_iter(line_bytes) {
                let raw_str = String::from_utf8_lossy(m.as_bytes()).into_owned();
                let raw_secret = SensitiveText::new(raw_str);
                let has_ctx =
                    has_context_keyword(line_bytes, m.start(), m.end(), &rule.context_keywords)
                        || header_line.is_some_and(|hdr| {
                            has_context_keyword(hdr, 0, hdr.len(), &rule.context_keywords)
                        })
                        || prev_line.is_some_and(|prev| {
                            header_line.is_some()
                                && has_context_keyword(prev, 0, prev.len(), &rule.context_keywords)
                        });

                if let Some(allow) = inline_allow
                    && allow.matches_rule(&rule.id)
                {
                    let finding = Finding {
                        rule_id: rule.id.clone(),
                        category: rule.category.clone(),
                        verdict: Verdict::Ignored,
                        location: Location {
                            path: location.path.clone(),
                            line: Some(line_no),
                            column: Some((m.start() + 1) as u32),
                            commit_oid: location.commit_oid.clone(),
                            is_binary: false,
                        },
                        redacted: RedactedMatch::from_raw(
                            &rule.id,
                            &raw_secret,
                            config.unsafe_unredacted,
                        ),
                        ai_decision: None,
                        suppression_reason: allow
                            .reason
                            .as_deref()
                            .map(|r| self.sanitize_suppression_reason(r))
                            .or_else(|| Some("inline veripii:allow".to_string())),
                        inline_allowed: Some(true),
                    };
                    summary.record_finding(&finding);
                    reporter.write_finding(&finding)?;
                    continue;
                }

                if is_custom_synthetic(raw_secret.as_str(), &config.custom_synthetic_values) {
                    let finding = Finding {
                        rule_id: rule.id.clone(),
                        category: rule.category.clone(),
                        verdict: Verdict::Ignored,
                        location: Location {
                            path: location.path.clone(),
                            line: Some(line_no),
                            column: Some((m.start() + 1) as u32),
                            commit_oid: location.commit_oid.clone(),
                            is_binary: false,
                        },
                        redacted: RedactedMatch::from_raw(
                            &rule.id,
                            &raw_secret,
                            config.unsafe_unredacted,
                        ),
                        ai_decision: None,
                        suppression_reason: Some("config_allowlist".to_string()),
                        inline_allowed: None,
                    };
                    summary.record_finding(&finding);
                    reporter.write_finding(&finding)?;
                    continue;
                }

                let val_status = if let Some(ref vid) = rule.validator_id {
                    let validator = self.validators.get(vid).ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!("rule '{}' references unknown validator '{vid}'", rule.id),
                        )
                    })?;
                    let ctx = ValidationContext {
                        line_bytes,
                        path: &location.path,
                        has_context_keyword: has_ctx,
                    };
                    validator.validate(raw_secret.as_str(), &ctx)
                } else {
                    ValidationStatus::Valid
                };

                if val_status == ValidationStatus::Invalid {
                    continue;
                }

                let loc = Location {
                    path: location.path.clone(),
                    line: Some(line_no),
                    column: Some((m.start() + 1) as u32),
                    commit_oid: location.commit_oid.clone(),
                    is_binary: false,
                };
                let redacted =
                    RedactedMatch::from_raw(&rule.id, &raw_secret, config.unsafe_unredacted);

                if val_status == ValidationStatus::SyntheticTest {
                    let finding = Finding {
                        rule_id: rule.id.clone(),
                        category: rule.category.clone(),
                        verdict: Verdict::Ignored,
                        location: loc,
                        redacted,
                        ai_decision: None,
                        suppression_reason: Some("synthetic_test_value".to_string()),
                        inline_allowed: None,
                    };
                    summary.record_finding(&finding);
                    reporter.write_finding(&finding)?;
                    continue;
                }

                let is_hard_block = match rule.base_verdict {
                    BaseVerdict::HardBlockIfValid => true,
                    BaseVerdict::ContextRequired => has_ctx,
                    BaseVerdict::Uncertain => false,
                };

                if is_hard_block {
                    let finding = Finding {
                        rule_id: rule.id.clone(),
                        category: rule.category.clone(),
                        verdict: Verdict::HardBlock,
                        location: loc,
                        redacted,
                        ai_decision: None,
                        suppression_reason: None,
                        inline_allowed: None,
                    };
                    progress.emit(ProgressEvent::FindingDetected {
                        category: finding.category.clone(),
                        verdict: Verdict::HardBlock,
                    });
                    summary.record_finding(&finding);
                    reporter.write_finding(&finding)?;
                } else {
                    let (ctx_window, ctx_hash) =
                        build_context_window(all_lines, zero_idx, &rule.id, &location.path);
                    let finding = Finding {
                        rule_id: rule.id.clone(),
                        category: rule.category.clone(),
                        verdict: Verdict::Warn,
                        location: loc,
                        redacted,
                        ai_decision: None,
                        suppression_reason: None,
                        inline_allowed: None,
                    };
                    uncertain_buffer.push(BufferedUncertain {
                        finding,
                        context_window: ctx_window,
                        context_hash: ctx_hash,
                    });
                }
            }
        }
        Ok(())
    }

    #[cfg(test)]
    fn candidate_rule_indices(&self, line_bytes: &[u8]) -> Vec<usize> {
        self.candidate_rule_indices_with_context(line_bytes, None, None)
    }

    fn candidate_rule_indices_with_context(
        &self,
        line_bytes: &[u8],
        prev_line: Option<&[u8]>,
        header_line: Option<&[u8]>,
    ) -> Vec<usize> {
        let mut seen = HashSet::new();
        let mut indices = Vec::new();

        for &idx in &self.always_check_rules {
            if seen.insert(idx) {
                indices.push(idx);
            }
        }

        if let Some(ref ac) = self.prefilter_ac {
            for slice in [Some(line_bytes), prev_line, header_line]
                .into_iter()
                .flatten()
            {
                for m in ac.find_overlapping_iter(slice) {
                    let rule_idx = self.prefilter_rule_map[m.pattern().as_usize()];
                    if seen.insert(rule_idx) {
                        indices.push(rule_idx);
                    }
                }
            }
        }

        indices
    }

    fn sanitize_suppression_reason(&self, raw: &str) -> String {
        let mut spans: Vec<(usize, usize)> = Vec::new();
        let bytes = raw.as_bytes();
        for rule in &self.rules {
            for m in rule.pattern.find_iter(bytes) {
                spans.push((m.start(), m.end()));
            }
        }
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

impl InlineAllow {
    fn matches_rule(&self, id: &str) -> bool {
        match &self.rule_id {
            None => true,
            Some(target) => target == id,
        }
    }
}

fn parse_inline_allow(line: &[u8]) -> Option<InlineAllow> {
    let text = line.to_str().ok()?;
    let idx = text.find("veripii:allow")?;
    let rest = text[idx + "veripii:allow".len()..].trim();

    if rest.is_empty() {
        return Some(InlineAllow {
            rule_id: None,
            reason: None,
        });
    }

    let mut rule_id = None;
    let mut reason = None;

    if let Some(r_idx) = rest.find("reason=") {
        let before = rest[..r_idx].trim();
        if let Some(first) = before.split_whitespace().next()
            && !first.is_empty()
        {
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
    } else if let Some(first) = rest.split_whitespace().next()
        && !first.starts_with("*/")
        && !first.starts_with("-->")
    {
        rule_id = Some(first.to_string());
    }

    Some(InlineAllow { rule_id, reason })
}

fn is_csv_or_tsv_header(path: &Path, first_line: &[u8]) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    matches!(ext.as_deref(), Some("csv" | "tsv"))
        && (first_line.contains(&b',') || first_line.contains(&b'\t'))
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
        if !ch.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            prev_lower_or_digit = false;
            prev_upper = false;
            continue;
        }
        let is_upper = ch.is_ascii_uppercase();
        let next_is_lower = chars.get(idx + 1).is_some_and(|n| n.is_ascii_lowercase());
        if is_upper && (prev_lower_or_digit || (prev_upper && next_is_lower)) && !cur.is_empty() {
            tokens.push(std::mem::take(&mut cur));
        }
        cur.push(ch.to_ascii_lowercase());
        prev_lower_or_digit = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        prev_upper = is_upper;
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn has_context_keyword(
    line_bytes: &[u8],
    match_start: usize,
    match_end: usize,
    keywords: &[String],
) -> bool {
    if keywords.is_empty() {
        return false;
    }
    let win_start = match_start.saturating_sub(64);
    let win_end = match_end.saturating_add(64).min(line_bytes.len());
    let win_text = String::from_utf8_lossy(&line_bytes[win_start..win_end]);
    let win_tokens = tokenize_identifiers(&win_text);
    if win_tokens.is_empty() {
        return false;
    }
    keywords.iter().any(|kw| {
        let kw_tokens = tokenize_identifiers(kw);
        !kw_tokens.is_empty()
            && win_tokens
                .windows(kw_tokens.len())
                .any(|w| w == kw_tokens.as_slice())
    })
}

fn build_context_window(
    lines: &[&[u8]],
    center_idx: usize,
    rule_id: &str,
    path: &Path,
) -> (SensitiveText, [u8; 32]) {
    let start = center_idx.saturating_sub(2);
    let end = (center_idx + 3).min(lines.len());
    let mut buf = String::new();
    for (i, line) in lines[start..end].iter().enumerate() {
        if i > 0 {
            buf.push('\n');
        }
        buf.push_str(&String::from_utf8_lossy(line));
    }
    if buf.len() > 512 {
        let mut idx = 512;
        while idx > 0 && !buf.is_char_boundary(idx) {
            idx -= 1;
        }
        buf.truncate(idx);
    }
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

fn is_custom_synthetic(candidate: &str, allowlist: &[String]) -> bool {
    if allowlist.is_empty() {
        return false;
    }
    let norm = candidate
        .chars()
        .filter(|c| !matches!(c, ' ' | '-'))
        .collect::<String>();
    allowlist.iter().any(|item| {
        let item_norm = item
            .chars()
            .filter(|c| !matches!(c, ' ' | '-'))
            .collect::<String>();
        candidate == item || norm == item_norm
    })
}

pub fn check_source_err(e: SourceError) -> SourceError {
    e
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use regex::bytes::Regex;

    use super::*;
    use crate::model::{RuleTestCases, ValidationStatus};
    use crate::traits::{NoopVerifier, ReportError, SilentProgressSink};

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
                    } => Ok(ScanUnit::Text {
                        location: location.clone(),
                        content: content.clone(),
                        added_lines: added_lines.clone(),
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
            },
            content: b"pesel ID-1234\nID-5678\npesel ID-9999 // veripii:allow test.ctx_id reason=\"mock\"\n".to_vec(),
            added_lines: None,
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
                },
                content: format!("b64={encoded}\nTOK-2222\n").into_bytes(),
                added_lines: None,
            },
            ScanUnit::Text {
                location: Location {
                    path: PathBuf::from("tests/fixtures/sample.txt"),
                    line: None,
                    column: None,
                    commit_oid: None,
                    is_binary: false,
                },
                content: b"TOK-3333\n".to_vec(),
                added_lines: None,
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

    #[test]
    fn build_context_window_truncates_multibyte_utf8_safely() {
        let cyrillic = format!("x{}", "а".repeat(300));
        let (ctx_cyr, _) = build_context_window(
            &[cyrillic.as_bytes()],
            0,
            "contact.email",
            Path::new("a.rs"),
        );
        assert!(ctx_cyr.len() <= 512);
        assert_eq!(ctx_cyr.len(), 511);

        let emoji = format!("xx{}", "🦀".repeat(150));
        let (ctx_emoji, _) =
            build_context_window(&[emoji.as_bytes()], 0, "contact.email", Path::new("a.rs"));
        assert!(ctx_emoji.len() <= 512);
        assert_eq!(ctx_emoji.len(), 510);
    }

    #[test]
    fn p1_5_ai_cache_key_includes_file_path() {
        let lines: [&[u8]; 1] = [b"let email = \"alice@acme-corp.io\";"];
        let (_, hash_test) =
            build_context_window(&lines, 0, "contact.email", Path::new("tests/a.rs"));
        let (_, hash_prod) =
            build_context_window(&lines, 0, "contact.email", Path::new("src/prod.rs"));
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
            },
            content: b"tok=TOK-1111".to_vec(),
            added_lines: None,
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
    fn p1_4_inline_allow_after_code_only_suppresses_that_line() {
        let content = b"let a = \"4532015112830366\"; // veripii:allow\nlet b = \"4532015112830366\";\n// veripii:allow\nlet c = \"4532015112830366\";\n";
        let unit = ScanUnit::Text {
            location: Location {
                path: PathBuf::from("src/app.rs"),
                line: None,
                column: None,
                commit_oid: None,
                is_binary: false,
            },
            content: content.to_vec(),
            added_lines: None,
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
            },
            content: email.as_bytes().to_vec(),
            added_lines: None,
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
}
