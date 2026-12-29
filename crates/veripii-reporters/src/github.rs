use std::io::Write;

use veripii_core::{Finding, ReportError, Reporter, ScanSummary, Verdict};

use crate::normalize_display_path;

const MAX_ERRORS: usize = 10;
const MAX_WARNINGS: usize = 10;

/// Emits GitHub Actions workflow annotations (`::error` and `::warning`) for active findings.
///
/// At most 10 errors (`HARD_BLOCK` prioritized over `BLOCK`) and 10 warnings (`WARN`) are
/// written so annotations stay within GitHub Actions step limits. Raw secret values, lengths,
/// and fingerprints are never emitted even when `--unsafe-unredacted` is enabled.
pub struct GithubReporter<W: Write> {
    writer: W,
    findings: Vec<Finding>,
}

impl<W: Write> GithubReporter<W> {
    /// Creates a GitHub workflow-command annotation reporter writing to `writer`.
    pub fn new(writer: W) -> Self {
        Self {
            writer,
            findings: Vec::new(),
        }
    }
}

/// Escapes GitHub workflow command message data (`%`, `\r`, `\n`).
pub(crate) fn escape_github_data(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\r' => out.push_str("%0D"),
            '\n' => out.push_str("%0A"),
            _ => out.push(ch),
        }
    }
    out
}

/// Escapes GitHub workflow command property values (`%`, `\r`, `\n`, `:`, `,`).
pub(crate) fn escape_github_property(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\r' => out.push_str("%0D"),
            '\n' => out.push_str("%0A"),
            ':' => out.push_str("%3A"),
            ',' => out.push_str("%2C"),
            _ => out.push(ch),
        }
    }
    out
}

fn format_annotation(finding: &Finding, display_path: &str) -> String {
    let (cmd, severity_label) = match finding.verdict {
        Verdict::HardBlock => ("error", "HARD_BLOCK"),
        Verdict::Block => ("error", "BLOCK"),
        Verdict::Warn => ("warning", "WARN"),
        Verdict::SuppressedByAi | Verdict::Ignored => {
            unreachable!("filtered out before formatting")
        }
    };

    // An entry of an archive has no file or line in the repository to mark.
    let container = finding.location.container.clone();
    let file = container
        .as_deref()
        .map_or_else(|| display_path.to_string(), normalize_display_path);
    let mut props = format!("file={}", escape_github_property(&file));
    if container.is_none()
        && let Some(line) = finding.location.line
    {
        let line_num = line.max(1);
        props.push_str(&format!(",line={line_num}"));
        if let Some(col) = finding.location.column {
            props.push_str(&format!(",col={}", col.max(1)));
        }
    }
    let title = format!("veripii: {}", finding.rule_id);
    props.push_str(&format!(",title={}", escape_github_property(&title)));

    let loc_text = match finding.location.line {
        Some(line) => format!("{display_path}:{}", line.max(1)),
        None => display_path.to_string(),
    };
    let message = format!("[{severity_label}] {} in {loc_text}", finding.rule_id);
    format!("::{cmd} {props}::{}", escape_github_data(&message))
}

impl<W: Write> Reporter for GithubReporter<W> {
    fn write_finding(&mut self, finding: &Finding) -> Result<(), ReportError> {
        if matches!(
            finding.verdict,
            Verdict::HardBlock | Verdict::Block | Verdict::Warn
        ) {
            self.findings.push(finding.clone());
        }
        Ok(())
    }

    fn finish(&mut self, _summary: &ScanSummary) -> Result<(), ReportError> {
        let mut errors: Vec<(&Finding, String)> = Vec::new();
        let mut warnings: Vec<(&Finding, String)> = Vec::new();

        for finding in &self.findings {
            let path = normalize_display_path(&finding.location.path);
            match finding.verdict {
                Verdict::HardBlock | Verdict::Block => errors.push((finding, path)),
                Verdict::Warn => warnings.push((finding, path)),
                Verdict::SuppressedByAi | Verdict::Ignored => {}
            }
        }

        let sort_key = |item: &(&Finding, String)| {
            (
                item.0.verdict,
                item.1.clone(),
                item.0.location.line.unwrap_or(0),
                item.0.location.column.unwrap_or(0),
                item.0.rule_id.clone(),
            )
        };
        errors.sort_by_key(sort_key);
        warnings.sort_by_key(sort_key);

        for (finding, path) in errors.iter().take(MAX_ERRORS) {
            writeln!(self.writer, "{}", format_annotation(finding, path))?;
        }
        for (finding, path) in warnings.iter().take(MAX_WARNINGS) {
            writeln!(self.writer, "{}", format_annotation(finding, path))?;
        }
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
                column: line.map(|_| 1),
                commit_oid: None,
                is_binary: line.is_none(),
                container: None,
            },
            redacted: RedactedMatch::from_raw(rule_id, &secret, unsafe_unredacted),
            ai_decision: None,
            suppression_reason: None,
            inline_allowed: None,
            git_attribution: None,
            redacted_line_hash: None,
            rule_description: None,
            rule_base_verdict: None,
        }
    }

    #[test]
    fn github_reporter_caps_at_10_errors_and_10_warnings_with_priority() {
        let mut buf = Vec::new();
        {
            let mut r = GithubReporter::new(&mut buf);
            for i in 1..=12 {
                r.write_finding(&mk_finding(
                    &format!("src/b_{i:02}.rs"),
                    Verdict::Block,
                    Some(i),
                    "composite.multi_pii_line",
                    "alice@acme-corp.io",
                    false,
                ))
                .unwrap();
            }
            r.write_finding(&mk_finding(
                "src/z_last.rs",
                Verdict::HardBlock,
                Some(99),
                "pci.pan",
                ["45320151", "12830366"].concat().as_str(),
                false,
            ))
            .unwrap();
            for i in 1..=12 {
                r.write_finding(&mk_finding(
                    &format!("src/w_{i:02}.rs"),
                    Verdict::Warn,
                    Some(i),
                    "contact.email",
                    "alice@acme-corp.io",
                    false,
                ))
                .unwrap();
            }
            r.write_finding(&mk_finding(
                "src/ignored.rs",
                Verdict::Ignored,
                Some(1),
                "pci.pan",
                ["45320151", "12830366"].concat().as_str(),
                false,
            ))
            .unwrap();
            r.finish(&ScanSummary::default()).unwrap();
        }
        let out = String::from_utf8(buf).unwrap();
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 20);
        let err_count = lines.iter().filter(|l| l.starts_with("::error ")).count();
        let warn_count = lines.iter().filter(|l| l.starts_with("::warning ")).count();
        assert_eq!(err_count, 10);
        assert_eq!(warn_count, 10);
        assert!(
            lines[0].contains("[HARD_BLOCK]") && lines[0].contains("src/z_last.rs"),
            "HardBlock must be prioritized before Block: {:?}",
            lines[0]
        );
    }

    #[test]
    fn github_reporter_escapes_malicious_paths_handles_missing_line_and_never_leaks() {
        let raw_pan_str = ["45320151", "12830366"].concat();
        let raw_pan = raw_pan_str.as_str();
        let raw_email = "alice@acme-corp.io";
        let malicious = "dir/%100%:bad,name\n::error::inject\r<b>foo</b> `md`.txt";

        let mut buf = Vec::new();
        {
            let mut r = GithubReporter::new(&mut buf);
            r.write_finding(&mk_finding(
                malicious,
                Verdict::HardBlock,
                Some(5),
                "pci.pan",
                raw_pan,
                true,
            ))
            .unwrap();
            r.write_finding(&mk_finding(
                "./db/users.sqlite",
                Verdict::HardBlock,
                None,
                "binary.sqlite_db",
                raw_email,
                true,
            ))
            .unwrap();
            r.finish(&ScanSummary::default()).unwrap();
        }
        let out = String::from_utf8(buf).unwrap();
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2, "must stay strictly 1 line per annotation");
        assert!(!out.contains(raw_pan));
        assert!(!out.contains(raw_email));

        let mal_line = lines
            .iter()
            .find(|l| l.contains("%3A%3Aerror%3A%3Ainject"))
            .expect("malicious filename must be property-escaped");
        assert!(mal_line.contains("%25100%25"));
        assert!(mal_line.contains("%2C"));
        assert!(mal_line.contains("%0A"));
        assert!(mal_line.contains("%0D"));
        assert!(mal_line.starts_with("::error file="));
        assert!(mal_line.contains("::[HARD_BLOCK] pci.pan in "));

        let bin_line = lines
            .iter()
            .find(|l| l.contains("db/users.sqlite"))
            .expect("finding without line must still be emitted");
        assert!(!bin_line.contains("line="));
        assert!(!bin_line.contains("./db"));
    }
}
