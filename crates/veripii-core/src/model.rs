use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::category::CategoryId;
use crate::sensitive::{RedactedMatch, SensitiveText};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Location {
    pub path: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit_oid: Option<String>,
    pub is_binary: bool,
    /// For an entry inside an archive or document (`a.zip!/b.txt`), the file
    /// that exists on disk or in Git (`a.zip`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BinaryKind {
    SqliteDb,
    PgDump,
    Excel,
    Parquet,
    Archive,
    DatabaseBackup,
}

impl BinaryKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SqliteDb => "sqlite_db",
            Self::PgDump => "pg_dump",
            Self::Excel => "excel",
            Self::Parquet => "parquet",
            Self::Archive => "archive",
            Self::DatabaseBackup => "database_backup",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitDiffMode {
    /// По умолчанию: патч и сообщение каждого коммита в `base..head` (как Gitleaks/Betterleaks)
    PerCommit,
    /// Итоговый дифф `merge-base(base, head)..head` (как Semgrep)
    NetDiff,
    /// Только staged-изменения в индексе (для pre-commit)
    Staged,
}

pub enum ScanUnit {
    /// Lines put together from fields that are also scanned where they stand:
    /// only rules that need a whole line report from this unit.
    Correlation {
        location: Location,
        content: Vec<u8>,
    },
    Text {
        location: Location,
        /// Сырые байты (может быть невалидный UTF-8)
        content: Vec<u8>,
        /// Номера реально добавленных строк (1-based; None = весь файл)
        added_lines: Option<Vec<u32>>,
        /// Заголовок CSV/TSV (передаётся во все чанки большого файла)
        csv_header: Option<Vec<u8>>,
    },
    GitMessage {
        location: Location,
        content: Vec<u8>,
    },
    DiffLines {
        location: Location,
        /// (1-based line_no, line_bytes, is_added)
        lines: Vec<(u32, Vec<u8>, bool)>,
    },
    BinaryArtifact {
        location: Location,
        detected_kind: BinaryKind,
        size_bytes: u64,
    },
    Skipped {
        location: Location,
        reason: String,
    },
}

impl Drop for ScanUnit {
    fn drop(&mut self) {
        match self {
            ScanUnit::Text {
                content,
                csv_header,
                ..
            } => {
                zeroize::Zeroize::zeroize(content);
                if let Some(h) = csv_header {
                    zeroize::Zeroize::zeroize(h);
                }
            }
            ScanUnit::GitMessage { content, .. } | ScanUnit::Correlation { content, .. } => {
                zeroize::Zeroize::zeroize(content);
            }
            ScanUnit::DiffLines { lines, .. } => {
                for (_, line, _) in lines {
                    zeroize::Zeroize::zeroize(line);
                }
            }
            ScanUnit::BinaryArtifact { .. } | ScanUnit::Skipped { .. } => {}
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationStatus {
    Valid,
    SyntheticTest,
    Invalid,
}

pub struct ValidationContext<'a> {
    pub line_bytes: &'a [u8],
    pub path: &'a Path,
    pub has_context_keyword: bool,
    /// Byte offset of the candidate being validated within `line_bytes`,
    /// or `None` when not applicable.
    pub match_start: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaseVerdict {
    HardBlockIfValid,
    ContextRequired,
    Uncertain,
}

#[derive(Debug, Clone)]
pub struct RuleTestCases {
    pub positive: Vec<String>,
    pub negative: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub id: String,
    pub category: CategoryId,
    pub description: String,
    pub prefilter_literals: Vec<String>,
    pub pattern: regex::bytes::Regex,
    pub validator_id: Option<String>,
    pub context_keywords: Vec<String>,
    pub base_verdict: BaseVerdict,
    pub test_cases: RuleTestCases,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Verdict {
    HardBlock,
    Block,
    Warn,
    SuppressedByAi,
    Ignored,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReasonCode {
    RealData,
    TestFixture,
    CodeIdentifier,
    Documentation,
    MockConfig,
    FallbackTimeout,
}

pub struct VerificationRequest<'a> {
    pub rule_id: &'a str,
    pub category: &'a CategoryId,
    pub file_path: &'a str,
    pub context_window: &'a SensitiveText,
    pub context_hash: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationDecision {
    pub p_real_pii: f32,
    pub reason_code: ReasonCode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitPresence {
    InHead,
    HistoryOnly,
    Staged,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitAttribution {
    pub presence: GitPresence,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub introducing_commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub rule_id: String,
    pub category: CategoryId,
    pub verdict: Verdict,
    pub location: Location,
    pub redacted: RedactedMatch,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ai_decision: Option<VerificationDecision>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suppression_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inline_allowed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_attribution: Option<GitAttribution>,
    #[serde(skip)]
    pub redacted_line_hash: Option<String>,
    #[serde(skip)]
    pub rule_description: Option<String>,
    #[serde(skip)]
    pub rule_base_verdict: Option<BaseVerdict>,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct ScanSummary {
    pub units_scanned: u64,
    pub bytes_scanned: u64,
    pub duration_ms: u64,
    pub hard_blocks: usize,
    pub blocks: usize,
    pub warns: usize,
    pub suppressed_by_ai: usize,
    pub ai_checked: usize,
    pub ai_confirmed: usize,
    pub ai_skipped_budget: usize,
    pub ignored: usize,
    pub inline_allow_count: usize,
    pub skipped: usize,
    pub skipped_by_reason: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub commit_trailers_skipped: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub path_ignored: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub path_ignored_by_reason: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub baseline_ignored: usize,
    pub scan_errors: usize,
    pub by_category: BTreeMap<String, usize>,
    /// `scan image --base-image` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_image: Option<BaseImageSummary>,
    /// Findings counted but not listed, past `max_findings_per_file`
    /// findings of one rule and verdict in one file.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub omitted_findings: usize,
    /// The same, by file, rule and verdict.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub omitted: Vec<OmittedFindings>,
}

/// Findings of one rule and verdict in one file that are counted in the
/// summary and the exit code but not listed in the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OmittedFindings {
    pub path: String,
    pub rule_id: String,
    pub verdict: Verdict,
    pub count: usize,
}

/// Layers of a scanned container image left out because a base image has
/// them. Only what the image added on top of its base is scanned.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct BaseImageSummary {
    /// Layers of the image (of every image read, when the file holds several).
    pub layers: usize,
    /// Layers found in a base image and not scanned.
    pub skipped_layers: usize,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

impl ScanSummary {
    pub fn record_skipped(&mut self, reason: &str) {
        self.skipped += 1;
        *self
            .skipped_by_reason
            .entry(reason.to_string())
            .or_insert(0) += 1;
    }

    pub fn record_commit_trailer_skipped(&mut self, count: usize) {
        self.commit_trailers_skipped += count;
    }

    pub fn record_path_ignored(&mut self, reason: &str, count: usize) {
        self.path_ignored += count;
        *self
            .path_ignored_by_reason
            .entry(reason.to_string())
            .or_insert(0) += count;
    }

    pub fn record_baseline_ignored(&mut self) {
        self.baseline_ignored += 1;
    }

    /// Counts findings that are not listed, as `record_finding` would.
    pub fn record_omitted(&mut self, omitted: OmittedFindings, category: &CategoryId) {
        let count = omitted.count;
        match omitted.verdict {
            Verdict::HardBlock => self.hard_blocks += count,
            Verdict::Block => self.blocks += count,
            Verdict::Warn => self.warns += count,
            Verdict::SuppressedByAi => self.suppressed_by_ai += count,
            Verdict::Ignored => self.ignored += count,
        }
        if !matches!(omitted.verdict, Verdict::Ignored | Verdict::SuppressedByAi) {
            *self
                .by_category
                .entry(category.as_str().to_string())
                .or_insert(0) += count;
        }
        self.omitted_findings += count;
        self.omitted.push(omitted);
    }

    pub fn record_finding(&mut self, finding: &Finding) {
        match finding.verdict {
            Verdict::HardBlock => self.hard_blocks += 1,
            Verdict::Block => self.blocks += 1,
            Verdict::Warn => self.warns += 1,
            Verdict::SuppressedByAi => self.suppressed_by_ai += 1,
            Verdict::Ignored => self.ignored += 1,
        }
        if finding.inline_allowed == Some(true) {
            self.inline_allow_count += 1;
        }
        if !matches!(finding.verdict, Verdict::Ignored | Verdict::SuppressedByAi) {
            *self
                .by_category
                .entry(finding.category.as_str().to_string())
                .or_insert(0) += 1;
        }
    }

    /// Коды возврата:
    /// 0 — чисто (или только WARN без --warn-exit-code)
    /// 1 — есть BLOCK/HARD_BLOCK (или inline-allow при --fail-on-inline-allow)
    /// 3 — есть WARN при --warn-exit-code
    pub fn exit_code(&self, warn_exit_code: bool, fail_on_inline_allow: bool) -> i32 {
        if self.hard_blocks > 0 || self.blocks > 0 {
            return 1;
        }
        if fail_on_inline_allow && self.inline_allow_count > 0 {
            return 1;
        }
        if warn_exit_code && self.warns > 0 {
            return 3;
        }
        0
    }

    pub fn effective_exit_code(
        &self,
        warn_exit_code: bool,
        fail_on_inline_allow: bool,
        fail_on_skipped: bool,
    ) -> i32 {
        if self.scan_errors > 0 || (fail_on_skipped && self.skipped > 0) {
            return 2;
        }
        self.exit_code(warn_exit_code, fail_on_inline_allow)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_finding(verdict: Verdict, inline_allowed: bool) -> Finding {
        let secret = SensitiveText::new("dummy");
        Finding {
            rule_id: "pci.pan.visa".to_string(),
            category: CategoryId::PCI,
            verdict,
            location: Location {
                path: PathBuf::from("test.txt"),
                line: Some(1),
                column: Some(1),
                commit_oid: None,
                is_binary: false,
                container: None,
            },
            redacted: RedactedMatch::from_raw("pci.pan.visa", &secret, false),
            ai_decision: None,
            suppression_reason: None,
            inline_allowed: if inline_allowed { Some(true) } else { None },
            git_attribution: None,
            redacted_line_hash: None,
            rule_description: None,
            rule_base_verdict: None,
        }
    }

    #[test]
    fn exit_codes_follow_spec() {
        let clean = ScanSummary::default();
        assert_eq!(clean.exit_code(false, false), 0);

        let mut with_warn = ScanSummary::default();
        with_warn.record_finding(&dummy_finding(Verdict::Warn, false));
        assert_eq!(with_warn.exit_code(false, false), 0);
        assert_eq!(with_warn.exit_code(true, false), 3);

        let mut with_block = ScanSummary::default();
        with_block.record_finding(&dummy_finding(Verdict::HardBlock, false));
        assert_eq!(with_block.exit_code(true, false), 1);

        let mut with_inline = ScanSummary::default();
        with_inline.record_finding(&dummy_finding(Verdict::Ignored, true));
        assert_eq!(with_inline.exit_code(false, false), 0);
        assert_eq!(with_inline.exit_code(false, true), 1);
    }
}
