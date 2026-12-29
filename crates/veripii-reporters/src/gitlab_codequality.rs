use std::collections::{HashMap, HashSet};
use std::io::Write;

use serde::Serialize;
use veripii_core::{
    Finding, ReportError, Reporter, ScanSummary, Verdict, hash_redacted_line,
    stable_sarif_fingerprint,
};

use crate::normalize_relative_path;

/// Emits a GitLab Code Quality JSON array (`[]` when clean) containing active findings.
///
/// Severities follow GitLab's specification (`HARD_BLOCK` -> `blocker`, `BLOCK` -> `critical`,
/// `WARN` -> `minor`). Fingerprints derive from the redacted-line `veripii/v1` construction so
/// they remain deterministic, unique per report, and irreversible without raw values.
pub struct GitlabCodeQualityReporter<W: Write> {
    writer: W,
    findings: Vec<Finding>,
}

impl<W: Write> GitlabCodeQualityReporter<W> {
    /// Creates a GitLab Code Quality reporter writing to `writer`.
    pub fn new(writer: W) -> Self {
        Self {
            writer,
            findings: Vec::new(),
        }
    }
}

#[derive(Serialize)]
struct CodeQualityIssue<'a> {
    description: String,
    check_name: &'a str,
    fingerprint: String,
    severity: &'static str,
    location: CodeQualityLocation,
}

#[derive(Serialize)]
struct CodeQualityLocation {
    path: String,
    lines: CodeQualityLines,
}

#[derive(Serialize)]
struct CodeQualityLines {
    begin: u32,
}

fn verdict_to_gitlab_severity(verdict: Verdict) -> Option<(&'static str, &'static str)> {
    match verdict {
        Verdict::HardBlock => Some(("blocker", "HARD_BLOCK")),
        Verdict::Block => Some(("critical", "BLOCK")),
        Verdict::Warn => Some(("minor", "WARN")),
        Verdict::SuppressedByAi | Verdict::Ignored => None,
    }
}

impl<W: Write> Reporter for GitlabCodeQualityReporter<W> {
    fn write_finding(&mut self, finding: &Finding) -> Result<(), ReportError> {
        if verdict_to_gitlab_severity(finding.verdict).is_some() {
            self.findings.push(finding.clone());
        }
        Ok(())
    }

    fn finish(&mut self, _summary: &ScanSummary) -> Result<(), ReportError> {
        let mut sorted: Vec<(&Finding, String, &str, &str)> = self
            .findings
            .iter()
            .filter_map(|f| {
                let (sev, label) = verdict_to_gitlab_severity(f.verdict)?;
                let norm_path = normalize_relative_path(&f.location.path);
                Some((f, norm_path, sev, label))
            })
            .collect();

        sorted.sort_by_key(|(f, path, _, _)| {
            (
                f.verdict,
                path.clone(),
                f.location.line.unwrap_or(1).max(1),
                f.location.column.unwrap_or(0),
                f.rule_id.clone(),
            )
        });

        let mut occ_counts: HashMap<(&str, String, String), usize> = HashMap::new();
        let mut seen_fps: HashSet<String> = HashSet::new();
        let mut issues = Vec::with_capacity(sorted.len());

        for (f, norm_path, severity, label) in sorted {
            let container = f.location.container.clone();
            let line = match container {
                Some(_) => 1,
                None => f.location.line.map(|l| l.max(1)).unwrap_or(1),
            };
            let line_hash = f
                .redacted_line_hash
                .clone()
                .unwrap_or_else(|| hash_redacted_line(&f.rule_id));

            let occ_entry = occ_counts
                .entry((f.rule_id.as_str(), norm_path.clone(), line_hash.clone()))
                .or_insert(0);
            let mut occ_idx = *occ_entry;
            let mut fingerprint =
                stable_sarif_fingerprint(&f.rule_id, &norm_path, occ_idx, &line_hash);
            while !seen_fps.insert(fingerprint.clone()) {
                occ_idx += 1;
                fingerprint = stable_sarif_fingerprint(&f.rule_id, &norm_path, occ_idx, &line_hash);
            }
            *occ_entry = occ_idx + 1;

            let loc_suffix = match f.location.line {
                Some(l) => format!("{norm_path}:{}", l.max(1)),
                None => norm_path.clone(),
            };
            issues.push(CodeQualityIssue {
                description: format!("[{label}] {} ({loc_suffix})", f.rule_id),
                check_name: &f.rule_id,
                fingerprint,
                severity,
                location: CodeQualityLocation {
                    path: container
                        .as_deref()
                        .map_or(norm_path, normalize_relative_path),
                    lines: CodeQualityLines { begin: line },
                },
            });
        }

        serde_json::to_writer_pretty(&mut self.writer, &issues)?;
        writeln!(self.writer)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use veripii_core::{CategoryId, Location, RedactedMatch, SensitiveText};

    use super::*;

    fn mk_finding(
        path: &str,
        verdict: Verdict,
        line: Option<u32>,
        rule_id: &str,
        raw: &str,
        unsafe_unredacted: bool,
    ) -> Finding {
        let secret = SensitiveText::new(raw);
        Finding {
            rule_id: rule_id.to_string(),
            category: CategoryId::PCI,
            verdict,
            location: Location {
                path: PathBuf::from(path),
                line,
                column: line.map(|_| 4),
                commit_oid: None,
                is_binary: line.is_none(),
                container: None,
            },
            redacted: RedactedMatch::from_raw(rule_id, &secret, unsafe_unredacted),
            ai_decision: None,
            suppression_reason: None,
            inline_allowed: None,
            git_attribution: None,
            redacted_line_hash: Some(hash_redacted_line("card=<REDACTED>")),
            rule_description: None,
            rule_base_verdict: None,
        }
    }

    #[test]
    fn gitlab_codequality_empty_output_is_empty_json_array() {
        let mut buf = Vec::new();
        {
            let mut r = GitlabCodeQualityReporter::new(&mut buf);
            r.write_finding(&mk_finding(
                "a.txt",
                Verdict::Ignored,
                Some(1),
                "pci.pan",
                ["45320151", "12830366"].concat().as_str(),
                false,
            ))
            .unwrap();
            r.finish(&ScanSummary::default()).unwrap();
        }
        assert_eq!(String::from_utf8(buf).unwrap().trim(), "[]");
    }

    #[test]
    fn gitlab_codequality_maps_severities_paths_lines_and_unique_fingerprints() {
        let raw_pan = ["45320151", "12830366"].concat();
        let raw_pan = raw_pan.as_str();
        let findings = vec![
            mk_finding(
                r"./sub\one.txt",
                Verdict::HardBlock,
                Some(12),
                "pci.pan",
                raw_pan,
                true,
            ),
            mk_finding(
                "./sub/one.txt",
                Verdict::HardBlock,
                Some(12),
                "pci.pan",
                raw_pan,
                true,
            ),
            mk_finding(
                "./db/users.sqlite",
                Verdict::Block,
                None,
                "binary.sqlite_db",
                "alice@acme-corp.io",
                true,
            ),
            mk_finding(
                "src/contact.rs",
                Verdict::Warn,
                Some(3),
                "contact.email",
                "Michael Johnson",
                true,
            ),
        ];

        let run = || -> String {
            let mut buf = Vec::new();
            let mut r = GitlabCodeQualityReporter::new(&mut buf);
            for f in &findings {
                r.write_finding(f).unwrap();
            }
            r.finish(&ScanSummary::default()).unwrap();
            String::from_utf8(buf).unwrap()
        };

        let out1 = run();
        let out2 = run();
        assert_eq!(out1, out2, "fingerprints and output must be deterministic");
        assert!(!out1.contains(raw_pan));
        assert!(!out1.contains("alice@acme-corp.io"));
        assert!(!out1.contains("Michael Johnson"));

        let arr: serde_json::Value = serde_json::from_str(&out1).unwrap();
        let items = arr.as_array().unwrap();
        assert_eq!(items.len(), 4);

        let fps: HashSet<&str> = items
            .iter()
            .map(|i| i["fingerprint"].as_str().unwrap())
            .collect();
        assert_eq!(fps.len(), 4, "every fingerprint must be unique in report");

        // Changing only the raw secret value with the same redacted line must produce
        // the exact same fingerprint, proving raw data cannot be recovered from it.
        let mut alt_buf = Vec::new();
        {
            let mut r = GitlabCodeQualityReporter::new(&mut alt_buf);
            r.write_finding(&mk_finding(
                "./sub/one.txt",
                Verdict::HardBlock,
                Some(12),
                "pci.pan",
                ["41111111", "11111111"].concat().as_str(),
                false,
            ))
            .unwrap();
            r.finish(&ScanSummary::default()).unwrap();
        }
        let alt_items: serde_json::Value = serde_json::from_slice(&alt_buf).unwrap();
        assert_eq!(alt_items[0]["fingerprint"], items[0]["fingerprint"]);

        for item in items {
            let p = item["location"]["path"].as_str().unwrap();
            assert!(!p.starts_with("./"));
            assert!(!p.starts_with('/'));
            #[cfg(windows)]
            assert!(!p.contains('\\'));
            assert!(item["location"]["lines"]["begin"].as_u64().unwrap() >= 1);
            assert!(item["description"].is_string());
            assert!(item["check_name"].is_string());
        }

        assert_eq!(items[0]["severity"], "blocker");
        assert_eq!(items[1]["severity"], "blocker");
        assert_eq!(items[2]["severity"], "critical");
        assert_eq!(items[2]["location"]["path"], "db/users.sqlite");
        assert_eq!(items[2]["location"]["lines"]["begin"], 1);
        assert_eq!(items[3]["severity"], "minor");
    }

    #[cfg(unix)]
    #[test]
    fn gitlab_codequality_preserves_backslash_on_unix() {
        let mut buf = Vec::new();
        {
            let mut r = GitlabCodeQualityReporter::new(&mut buf);
            r.write_finding(&mk_finding(
                r"./dir/a\b.txt",
                Verdict::Warn,
                Some(2),
                "contact.email",
                "alice@acme-corp.io",
                false,
            ))
            .unwrap();
            r.finish(&ScanSummary::default()).unwrap();
        }
        let arr: serde_json::Value = serde_json::from_slice(&buf).unwrap();
        assert_eq!(arr[0]["location"]["path"], r"dir/a\b.txt");
    }
}
