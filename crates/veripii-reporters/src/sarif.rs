use std::collections::BTreeSet;
use std::io::Write;

use serde::Serialize;
use veripii_core::{Finding, ReportError, Reporter, ScanSummary, Verdict};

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
struct SarifRule<'a> {
    id: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult<'a> {
    rule_id: &'a str,
    level: &'static str,
    message: SarifMessage,
    locations: Vec<SarifLocation>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    suppressions: Vec<SarifSuppression>,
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

impl<W: Write> Reporter for SarifReporter<W> {
    fn write_finding(&mut self, finding: &Finding) -> Result<(), ReportError> {
        self.findings.push(finding.clone());
        Ok(())
    }

    fn finish(&mut self, _summary: &ScanSummary) -> Result<(), ReportError> {
        let mut rule_ids = BTreeSet::new();
        for f in &self.findings {
            rule_ids.insert(f.rule_id.as_str());
        }

        let rules = rule_ids.into_iter().map(|id| SarifRule { id }).collect();

        let results = self
            .findings
            .iter()
            .map(|f| {
                let level = match f.verdict {
                    Verdict::HardBlock | Verdict::Block => "error",
                    Verdict::Warn => "warning",
                    Verdict::SuppressedByAi | Verdict::Ignored => "note",
                };
                let suppressions = match f.verdict {
                    Verdict::Ignored | Verdict::SuppressedByAi => vec![SarifSuppression {
                        kind: "inSource",
                        justification: f
                            .suppression_reason
                            .clone()
                            .unwrap_or_else(|| "suppressed".to_string()),
                    }],
                    _ => vec![],
                };
                let region = f.location.line.map(|l| SarifRegion {
                    start_line: l.max(1),
                    start_column: f.location.column,
                });
                SarifResult {
                    rule_id: &f.rule_id,
                    level,
                    message: SarifMessage {
                        text: format!(
                            "Potential {} finding [len={}, fp={}]",
                            f.category, f.redacted.length, f.redacted.fingerprint
                        ),
                    },
                    locations: vec![SarifLocation {
                        physical_location: SarifPhysicalLocation {
                            artifact_location: SarifArtifactLocation {
                                uri: f.location.path.to_string_lossy().into_owned(),
                            },
                            region,
                        },
                    }],
                    suppressions,
                }
            })
            .collect();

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
            },
            redacted: RedactedMatch::from_raw("pci.pan", &secret, false),
            ai_decision: None,
            suppression_reason: None,
            inline_allowed: None,
        }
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
}
