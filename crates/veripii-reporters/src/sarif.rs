use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::path::Path;

use serde::Serialize;
use veripii_core::{
    BaseVerdict, Finding, ReportError, Reporter, ScanSummary, Verdict, hash_redacted_line,
    stable_sarif_fingerprint,
};

pub struct SarifReporter<W: Write> {
    writer: W,
    findings: Vec<Finding>,
}

impl<W: Write> SarifReporter<W> {
    pub fn new(writer: W) -> Self {
        Self {
            writer,
            findings: Vec::new(),
        }
    }
}

#[derive(Serialize)]
struct SarifLog<'a> {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<SarifRun<'a>>,
}

#[derive(Serialize)]
struct SarifRun<'a> {
    tool: SarifTool<'a>,
    results: Vec<SarifResult<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    properties: Option<SarifRunProperties<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRunProperties<'a> {
    #[serde(skip_serializing_if = "is_zero_usize")]
    commit_trailers_skipped: usize,
    #[serde(skip_serializing_if = "is_zero_usize")]
    path_ignored: usize,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    path_ignored_by_reason: &'a BTreeMap<String, usize>,
    #[serde(skip_serializing_if = "is_zero_usize")]
    baseline_ignored: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    base_image: Option<SarifBaseImage>,
    /// Findings counted but not listed: over `--max-findings-per-file`,
    /// and over the result limit of code scanning.
    #[serde(skip_serializing_if = "is_zero_usize")]
    omitted_findings: usize,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    omitted: &'a [veripii_core::OmittedFindings],
    #[serde(skip_serializing_if = "is_zero_usize")]
    omitted_results: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifBaseImage {
    layers: usize,
    skipped_layers: usize,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

#[derive(Serialize)]
struct SarifTool<'a> {
    driver: SarifDriver<'a>,
}

#[derive(Serialize)]
struct SarifDriver<'a> {
    name: &'static str,
    version: &'static str,
    rules: Vec<SarifRule<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRule<'a> {
    id: &'a str,
    short_description: SarifMessage,
    default_configuration: SarifRuleConfiguration,
    properties: SarifRuleProperties,
}

#[derive(Serialize)]
struct SarifRuleConfiguration {
    level: &'static str,
}

#[derive(Serialize)]
struct SarifRuleProperties {
    #[serde(rename = "security-severity")]
    security_severity: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult<'a> {
    rule_id: &'a str,
    level: &'static str,
    message: SarifMessage,
    locations: Vec<SarifLocation>,
    partial_fingerprints: BTreeMap<&'static str, String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    suppressions: Vec<SarifSuppression>,
    #[serde(skip_serializing_if = "Option::is_none")]
    properties: Option<SarifProperties>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifProperties {
    #[serde(skip_serializing_if = "Option::is_none")]
    commit_oid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    git_attribution: Option<veripii_core::GitAttribution>,
}

#[derive(Serialize)]
struct SarifMessage {
    text: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLocation {
    physical_location: SarifPhysicalLocation,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifPhysicalLocation {
    artifact_location: SarifArtifactLocation,
    #[serde(skip_serializing_if = "Option::is_none")]
    region: Option<SarifRegion>,
}

#[derive(Serialize)]
struct SarifArtifactLocation {
    uri: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRegion {
    start_line: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    start_column: Option<u32>,
}

#[derive(Serialize)]
struct SarifSuppression {
    kind: &'static str,
    justification: String,
}

fn normalize_sarif_path(path: &Path) -> String {
    let stripped = crate::strip_cwd_prefix(path);
    let path = Path::new(stripped.as_ref());
    let mut has_root = false;
    let mut cleaned = Vec::new();
    for comp in path.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::RootDir => has_root = true,
            other => cleaned.push(other.as_os_str().to_string_lossy().into_owned()),
        }
    }
    let joined = if cleaned.is_empty() {
        if has_root {
            "/".to_string()
        } else {
            stripped.into_owned()
        }
    } else if has_root {
        format!("/{}", cleaned.join("/"))
    } else {
        cleaned.join("/")
    };
    joined.replace('\\', "/")
}

fn encode_sarif_uri(path: &Path) -> String {
    let joined = normalize_sarif_path(path);

    let mut encoded = String::with_capacity(joined.len());
    for byte in joined.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                encoded.push(byte as char)
            }
            other => encoded.push_str(&format!("%{other:02X}")),
        }
    }
    encoded
}

fn verdict_to_sarif_level(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::HardBlock | Verdict::Block => "error",
        Verdict::Warn => "warning",
        Verdict::SuppressedByAi | Verdict::Ignored => "note",
    }
}

fn verdict_to_security_severity(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::HardBlock => "9.0",
        Verdict::Block => "7.0",
        Verdict::Warn => "4.0",
        Verdict::SuppressedByAi | Verdict::Ignored => "1.0",
    }
}

fn base_verdict_to_sarif_level(bv: BaseVerdict) -> &'static str {
    match bv {
        BaseVerdict::HardBlockIfValid | BaseVerdict::ContextRequired => "error",
        BaseVerdict::Uncertain => "warning",
    }
}

fn base_verdict_to_security_severity(bv: BaseVerdict) -> &'static str {
    match bv {
        BaseVerdict::HardBlockIfValid => "9.0",
        BaseVerdict::ContextRequired => "7.0",
        BaseVerdict::Uncertain => "4.0",
    }
}

/// GitHub code scanning reads at most 25,000 results of a run.
const MAX_SARIF_RESULTS: usize = 25_000;

fn severity_rank(verdict: Verdict) -> u8 {
    match verdict {
        Verdict::HardBlock => 0,
        Verdict::Block => 1,
        Verdict::Warn => 2,
        Verdict::SuppressedByAi => 3,
        Verdict::Ignored => 4,
    }
}

/// Keeps the `MAX_SARIF_RESULTS` most severe findings, in their order;
/// returns how many were dropped.
fn keep_most_severe(findings: &mut Vec<Finding>) -> usize {
    let total = findings.len();
    if total <= MAX_SARIF_RESULTS {
        return 0;
    }
    let mut order: Vec<usize> = (0..total).collect();
    order.sort_by_key(|&i| severity_rank(findings[i].verdict));
    let mut keep = vec![false; total];
    for &i in &order[..MAX_SARIF_RESULTS] {
        keep[i] = true;
    }
    let mut index = 0;
    findings.retain(|_| {
        index += 1;
        keep[index - 1]
    });
    total - MAX_SARIF_RESULTS
}

impl<W: Write> Reporter for SarifReporter<W> {
    fn write_finding(&mut self, finding: &Finding) -> Result<(), ReportError> {
        self.findings.push(finding.clone());
        Ok(())
    }

    fn finish(&mut self, summary: &ScanSummary) -> Result<(), ReportError> {
        let omitted_results = keep_most_severe(&mut self.findings);
        struct SarifRuleMeta {
            best_verdict: Verdict,
            base_verdict: Option<BaseVerdict>,
            category: String,
            description: Option<String>,
        }

        let mut rule_meta: BTreeMap<&str, SarifRuleMeta> = BTreeMap::new();
        for f in &self.findings {
            let desc = f
                .rule_description
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            rule_meta
                .entry(f.rule_id.as_str())
                .and_modify(|meta| {
                    if f.verdict < meta.best_verdict {
                        meta.best_verdict = f.verdict;
                    }
                    if meta.base_verdict.is_none() {
                        meta.base_verdict = f.rule_base_verdict;
                    }
                    if meta.description.is_none() {
                        meta.description = desc.clone();
                    }
                })
                .or_insert_with(|| SarifRuleMeta {
                    best_verdict: f.verdict,
                    base_verdict: f.rule_base_verdict,
                    category: f.category.to_string(),
                    description: desc,
                });
        }

        let rules = rule_meta
            .into_iter()
            .map(|(id, meta)| {
                let (level, security_severity) = match meta.base_verdict {
                    Some(bv) => (
                        base_verdict_to_sarif_level(bv),
                        base_verdict_to_security_severity(bv),
                    ),
                    None => (
                        verdict_to_sarif_level(meta.best_verdict),
                        verdict_to_security_severity(meta.best_verdict),
                    ),
                };
                SarifRule {
                    id,
                    short_description: SarifMessage {
                        text: meta
                            .description
                            .unwrap_or_else(|| format!("VeriPII rule {id} ({})", meta.category)),
                    },
                    default_configuration: SarifRuleConfiguration { level },
                    properties: SarifRuleProperties { security_severity },
                }
            })
            .collect();

        let mut occ_counts: HashMap<(&str, String, String), usize> = HashMap::new();
        let results = self
            .findings
            .iter()
            .map(|f| {
                let level = verdict_to_sarif_level(f.verdict);
                let suppressions = match f.verdict {
                    Verdict::Ignored | Verdict::SuppressedByAi => vec![SarifSuppression {
                        kind: if f.inline_allowed == Some(true) {
                            "inSource"
                        } else {
                            "external"
                        },
                        justification: f
                            .suppression_reason
                            .clone()
                            .unwrap_or_else(|| "suppressed".to_string()),
                    }],
                    _ => vec![],
                };
                // An entry of an archive: point at the archive, name the entry.
                let container = f.location.container.clone();
                let region = f
                    .location
                    .line
                    .filter(|_| container.is_none())
                    .map(|l| SarifRegion {
                        start_line: l.max(1),
                        start_column: f.location.column.map(|c| c.max(1)),
                    });
                let norm_path = normalize_sarif_path(&f.location.path);
                let line_hash = f
                    .redacted_line_hash
                    .clone()
                    .unwrap_or_else(|| hash_redacted_line(&f.rule_id));
                let occ_entry = occ_counts
                    .entry((f.rule_id.as_str(), norm_path.clone(), line_hash.clone()))
                    .or_insert(0);
                let occ_idx = *occ_entry;
                *occ_entry += 1;
                let mut partial_fingerprints = BTreeMap::new();
                partial_fingerprints.insert(
                    "veripii/v1",
                    stable_sarif_fingerprint(&f.rule_id, &norm_path, occ_idx, &line_hash),
                );
                let properties = (f.location.commit_oid.is_some() || f.git_attribution.is_some())
                    .then(|| SarifProperties {
                        commit_oid: f.location.commit_oid.clone(),
                        git_attribution: f.git_attribution.clone(),
                    });
                SarifResult {
                    rule_id: &f.rule_id,
                    level,
                    message: SarifMessage {
                        text: match (&container, f.location.line) {
                            (Some(_), line) => format!(
                                "Potential {} finding ({}) in {}{}",
                                f.category,
                                f.rule_id,
                                normalize_sarif_path(&f.location.path),
                                line.map(|l| format!(":{l}")).unwrap_or_default()
                            ),
                            (None, _) => {
                                format!("Potential {} finding ({})", f.category, f.rule_id)
                            }
                        },
                    },
                    locations: vec![SarifLocation {
                        physical_location: SarifPhysicalLocation {
                            artifact_location: SarifArtifactLocation {
                                uri: encode_sarif_uri(
                                    container.as_deref().unwrap_or(&f.location.path),
                                ),
                            },
                            region,
                        },
                    }],
                    partial_fingerprints,
                    suppressions,
                    properties,
                }
            })
            .collect();

        let run_properties = if summary.commit_trailers_skipped > 0
            || summary.path_ignored > 0
            || summary.baseline_ignored > 0
            || summary.base_image.is_some()
            || summary.omitted_findings > 0
            || omitted_results > 0
        {
            Some(SarifRunProperties {
                commit_trailers_skipped: summary.commit_trailers_skipped,
                path_ignored: summary.path_ignored,
                path_ignored_by_reason: &summary.path_ignored_by_reason,
                baseline_ignored: summary.baseline_ignored,
                base_image: summary.base_image.map(|b| SarifBaseImage {
                    layers: b.layers,
                    skipped_layers: b.skipped_layers,
                }),
                omitted_findings: summary.omitted_findings,
                omitted: &summary.omitted,
                omitted_results,
            })
        } else {
            None
        };

        let log = SarifLog {
            schema: "https://json.schemastore.org/sarif-2.1.0.json",
            version: "2.1.0",
            runs: vec![SarifRun {
                tool: SarifTool {
                    driver: SarifDriver {
                        name: "veripii",
                        version: env!("CARGO_PKG_VERSION"),
                        rules,
                    },
                },
                results,
                properties: run_properties,
            }],
        };

        serde_json::to_writer_pretty(&mut self.writer, &log)?;
        writeln!(self.writer)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use veripii_core::{CategoryId, Location, RedactedMatch, SensitiveText};

    use super::*;
    use crate::{HumanReporter, JsonlReporter};

    fn sample_finding(raw_value: &str) -> Finding {
        let secret = SensitiveText::new(raw_value);
        Finding {
            rule_id: "pci.pan".to_string(),
            category: CategoryId::PCI,
            verdict: Verdict::HardBlock,
            location: Location {
                path: PathBuf::from("src/pay.rs"),
                line: Some(12),
                column: Some(5),
                commit_oid: None,
                is_binary: false,
                container: None,
            },
            redacted: RedactedMatch::from_raw("pci.pan", &secret, false),
            ai_decision: None,
            suppression_reason: None,
            inline_allowed: None,
            git_attribution: None,
            redacted_line_hash: Some(hash_redacted_line("card=<REDACTED>")),
            rule_description: Some(
                "Payment card Primary Account Number (PAN) validated with Luhn".to_string(),
            ),
            rule_base_verdict: Some(BaseVerdict::HardBlockIfValid),
        }
    }

    #[test]
    fn sarif_keeps_the_most_severe_results_up_to_the_code_scanning_limit() {
        let mut findings = Vec::new();
        for i in 0..MAX_SARIF_RESULTS + 10 {
            let mut f = sample_finding("value");
            f.verdict = Verdict::Warn;
            f.location.line = Some(i as u32 + 1);
            findings.push(f);
        }
        // The most severe come last; they must all stay, in their order.
        for f in findings.iter_mut().rev().take(10) {
            f.verdict = Verdict::HardBlock;
        }
        let dropped = keep_most_severe(&mut findings);
        assert_eq!(dropped, 10);
        assert_eq!(findings.len(), MAX_SARIF_RESULTS);
        let hard: Vec<_> = findings
            .iter()
            .filter(|f| f.verdict == Verdict::HardBlock)
            .collect();
        assert_eq!(hard.len(), 10);
        assert!(
            findings
                .windows(2)
                .all(|w| w[0].location.line < w[1].location.line)
        );
        let mut few = vec![sample_finding("value")];
        assert_eq!(keep_most_severe(&mut few), 0);
    }

    #[test]
    fn zero_leak_across_all_reporters() {
        let raw = "4532015112830366";
        let f = sample_finding(raw);
        let mut summary = ScanSummary::default();
        summary.record_finding(&f);

        let mut human_buf = Vec::new();
        {
            let mut r = HumanReporter::new(&mut human_buf, false);
            r.write_finding(&f).unwrap();
            r.finish(&summary).unwrap();
        }
        assert!(!String::from_utf8(human_buf).unwrap().contains(raw));

        let mut jsonl_buf = Vec::new();
        {
            let mut r = JsonlReporter::new(&mut jsonl_buf);
            r.write_finding(&f).unwrap();
            r.finish(&summary).unwrap();
        }
        assert!(!String::from_utf8(jsonl_buf).unwrap().contains(raw));

        let mut sarif_buf = Vec::new();
        {
            let mut r = SarifReporter::new(&mut sarif_buf);
            r.write_finding(&f).unwrap();
            r.finish(&summary).unwrap();
        }
        let sarif_str = String::from_utf8(sarif_buf).unwrap();
        assert!(!sarif_str.contains(raw));
        let parsed: serde_json::Value = serde_json::from_str(&sarif_str).unwrap();
        assert_eq!(parsed["version"], "2.1.0");
        assert_eq!(parsed["runs"][0]["results"][0]["level"], "error");
    }

    #[test]
    fn p1_13_sarif_encodes_uri_sets_external_suppression_commit_and_partial_fingerprints() {
        let secret = SensitiveText::new("alice@acme-corp.io");
        let f = Finding {
            rule_id: "contact.email".to_string(),
            category: CategoryId::CONTACT,
            verdict: Verdict::SuppressedByAi,
            location: Location {
                path: PathBuf::from("./src/my file#1.rs"),
                line: Some(7),
                column: Some(2),
                commit_oid: Some("abc123".to_string()),
                is_binary: false,
                container: None,
            },
            redacted: RedactedMatch::from_raw("contact.email", &secret, false),
            ai_decision: None,
            suppression_reason: Some("test_fixture".to_string()),
            inline_allowed: None,
            git_attribution: None,
            redacted_line_hash: Some(hash_redacted_line("email=<REDACTED>")),
            rule_description: Some("Email address".to_string()),
            rule_base_verdict: Some(BaseVerdict::Uncertain),
        };
        let mut summary = ScanSummary::default();
        summary.record_finding(&f);
        let mut buf = Vec::new();
        {
            let mut r = SarifReporter::new(&mut buf);
            r.write_finding(&f).unwrap();
            r.finish(&summary).unwrap();
        }
        let buf_str = String::from_utf8(buf).unwrap();
        assert!(!buf_str.contains("fp="));
        assert!(!buf_str.contains("primaryLocationLineHash"));
        let parsed: serde_json::Value = serde_json::from_str(&buf_str).unwrap();
        let res = &parsed["runs"][0]["results"][0];
        assert_eq!(res["suppressions"][0]["kind"], "external");
        assert_eq!(
            res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "src/my%20file%231.rs"
        );
        assert_eq!(res["properties"]["commitOid"], "abc123");
        let expected_fp = stable_sarif_fingerprint(
            "contact.email",
            "src/my file#1.rs",
            0,
            f.redacted_line_hash.as_deref().unwrap(),
        );
        assert_eq!(res["partialFingerprints"]["veripii/v1"], expected_fp);
    }

    #[test]
    fn stage0_review_item6_reports_show_path_ignored_and_trailers_skipped() {
        let mut summary = ScanSummary::default();
        summary.record_commit_trailer_skipped(2);
        summary.record_path_ignored("builtin_metadata_file", 3);

        let mut sarif_buf = Vec::new();
        {
            let mut r = SarifReporter::new(&mut sarif_buf);
            r.finish(&summary).unwrap();
        }
        let sarif_json: serde_json::Value =
            serde_json::from_str(&String::from_utf8(sarif_buf).unwrap()).unwrap();
        assert_eq!(
            sarif_json["runs"][0]["properties"]["commitTrailersSkipped"],
            2
        );
        assert_eq!(sarif_json["runs"][0]["properties"]["pathIgnored"], 3);
        assert_eq!(
            sarif_json["runs"][0]["properties"]["pathIgnoredByReason"]["builtin_metadata_file"],
            3
        );

        let mut md_buf = Vec::new();
        {
            let mut r = crate::MarkdownReporter::new(&mut md_buf, false, false, false, false);
            r.finish(&summary).unwrap();
        }
        let md_str = String::from_utf8(md_buf).unwrap();
        assert!(md_str.contains("2"), "markdown must show trailers_skipped");
        assert!(
            md_str.contains("builtin_metadata_file=3"),
            "markdown must show path_ignored: {md_str}"
        );

        let mut html_buf = Vec::new();
        {
            let mut r = crate::HtmlReporter::new(&mut html_buf, false, false, false, false);
            r.finish(&summary).unwrap();
        }
        let html_str = String::from_utf8(html_buf).unwrap();
        assert!(
            html_str.contains("builtin_metadata_file=3"),
            "html must show path_ignored: {html_str}"
        );
        assert!(
            html_str.contains("Commit trailers skipped: <strong>2</strong>"),
            "html must show commit_trailers_skipped: {html_str}"
        );
    }

    /// Every report with a summary says how many layers `--base-image` left out.
    #[test]
    fn reports_show_the_layers_left_out_for_the_base_image() {
        let mut summary = ScanSummary {
            base_image: Some(veripii_core::BaseImageSummary {
                layers: 7,
                skipped_layers: 5,
            }),
            ..ScanSummary::default()
        };
        let human = finish_to_string(&summary, |w| Box::new(crate::HumanReporter::new(w, false)));
        assert!(
            human.contains("base_image: 5 of 7 layers skipped\n"),
            "{human}"
        );
        let markdown = finish_to_string(&summary, |w| {
            Box::new(crate::MarkdownReporter::new(w, false, false, false, false))
        });
        assert!(
            markdown.contains("- **Base image:** 5 of 7 layers skipped\n"),
            "{markdown}"
        );
        let html = finish_to_string(&summary, |w| {
            Box::new(crate::HtmlReporter::new(w, false, false, false, false))
        });
        assert!(
            html.contains(" | Base image: <strong>5 of 7 layers skipped</strong>"),
            "{html}"
        );
        let json: serde_json::Value = serde_json::from_str(&finish_to_string(&summary, |w| {
            Box::new(crate::JsonReporter::new(w))
        }))
        .unwrap();
        assert_eq!(
            json["summary"]["base_image"],
            serde_json::json!({"layers": 7, "skipped_layers": 5})
        );
        let jsonl = finish_to_string(&summary, |w| Box::new(crate::JsonlReporter::new(w)));
        assert!(
            jsonl.contains(r#""base_image":{"layers":7,"skipped_layers":5}"#),
            "{jsonl}"
        );
        let sarif: serde_json::Value = serde_json::from_str(&finish_to_string(&summary, |w| {
            Box::new(SarifReporter::new(w))
        }))
        .unwrap();
        assert_eq!(
            sarif["runs"][0]["properties"]["baseImage"],
            serde_json::json!({"layers": 7, "skippedLayers": 5})
        );

        // Nothing matched: the line says so.
        summary.base_image = Some(veripii_core::BaseImageSummary {
            layers: 3,
            skipped_layers: 0,
        });
        let human = finish_to_string(&summary, |w| Box::new(crate::HumanReporter::new(w, false)));
        assert!(
            human.contains(
                "base_image: 0 of 3 layers skipped (no layer matched --base-image; all were scanned)\n"
            ),
            "{human}"
        );

        // Without --base-image the reports stay as they were.
        summary.base_image = None;
        let human = finish_to_string(&summary, |w| Box::new(crate::HumanReporter::new(w, false)));
        assert!(!human.contains("base_image"), "{human}");
        let json = finish_to_string(&summary, |w| Box::new(crate::JsonReporter::new(w)));
        assert!(!json.contains("base_image"), "{json}");
        let sarif = finish_to_string(&summary, |w| Box::new(SarifReporter::new(w)));
        assert!(!sarif.contains("properties"), "{sarif}");
    }

    #[test]
    fn absolute_path_has_single_leading_slash_and_column_is_clamped() {
        let abs = Path::new("/nonexistent_sarif_root/dir/file.rs");
        assert_eq!(
            super::normalize_sarif_path(abs),
            "/nonexistent_sarif_root/dir/file.rs"
        );
        assert_eq!(
            super::encode_sarif_uri(abs),
            "/nonexistent_sarif_root/dir/file.rs"
        );

        let mut buf = Vec::new();
        {
            let mut reporter = SarifReporter::new(&mut buf);
            let mut finding = sample_finding("example");
            finding.location.path = abs.to_path_buf();
            finding.location.line = Some(1);
            finding.location.column = Some(0);
            reporter.write_finding(&finding).unwrap();
            reporter.finish(&ScanSummary::default()).unwrap();
        }
        let sarif: serde_json::Value = serde_json::from_slice(&buf).unwrap();
        let loc = &sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"];
        assert_eq!(
            loc["artifactLocation"]["uri"],
            "/nonexistent_sarif_root/dir/file.rs"
        );
        assert_eq!(loc["region"]["startColumn"], 1);
    }

    fn finish_to_string(
        summary: &ScanSummary,
        make: impl FnOnce(&mut Vec<u8>) -> Box<dyn Reporter + '_>,
    ) -> String {
        let mut buffer = Vec::new();
        {
            let mut reporter = make(&mut buffer);
            reporter.finish(summary).unwrap();
        }
        String::from_utf8(buffer).unwrap()
    }
}
