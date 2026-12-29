use std::io::Write;

use veripii_core::{Finding, GitPresence, ReportError, Reporter, ScanSummary, Verdict};

use crate::heatmap::clean;

pub struct MarkdownReporter<W: Write> {
    writer: W,
    warn_exit_code: bool,
    fail_on_inline_allow: bool,
    fail_on_skipped: bool,
    ai_enabled: bool,
    show_ai_unconfirmed: bool,
    findings: Vec<Finding>,
}

impl<W: Write> MarkdownReporter<W> {
    pub fn new(
        writer: W,
        warn_exit_code: bool,
        fail_on_inline_allow: bool,
        ai_enabled: bool,
        show_ai_unconfirmed: bool,
    ) -> Self {
        Self {
            writer,
            warn_exit_code,
            fail_on_inline_allow,
            fail_on_skipped: false,
            ai_enabled,
            show_ai_unconfirmed,
            findings: Vec::new(),
        }
    }

    pub fn with_fail_on_skipped(mut self, fail_on_skipped: bool) -> Self {
        self.fail_on_skipped = fail_on_skipped;
        self
    }
}

fn escape_md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace(['\r', '\n'], " ")
}

/// Wraps `s` in a Markdown code span safe inside a GFM table cell, even when
/// `s` itself contains backticks.
fn md_code_span(s: &str) -> String {
    let cleaned = escape_md_cell(s);
    let mut max_run = 0usize;
    let mut run = 0usize;
    for b in cleaned.bytes() {
        if b == b'`' {
            run += 1;
            max_run = max_run.max(run);
        } else {
            run = 0;
        }
    }
    let fence = "`".repeat(max_run + 1);
    if cleaned.starts_with('`') || cleaned.ends_with('`') {
        format!("{fence} {cleaned} {fence}")
    } else {
        format!("{fence}{cleaned}{fence}")
    }
}

impl<W: Write> Reporter for MarkdownReporter<W> {
    fn write_finding(&mut self, finding: &Finding) -> Result<(), ReportError> {
        if crate::should_display_finding(finding.verdict, self.ai_enabled, self.show_ai_unconfirmed)
        {
            self.findings.push(finding.clone());
        }
        Ok(())
    }

    fn finish(&mut self, summary: &ScanSummary) -> Result<(), ReportError> {
        let code = summary.effective_exit_code(
            self.warn_exit_code,
            self.fail_on_inline_allow,
            self.fail_on_skipped,
        );
        writeln!(self.writer, "# veripii Scan Report\n")?;
        writeln!(
            self.writer,
            "- **Outcome:** `exit={code}`\n- **Units scanned:** {}\n- **Bytes scanned:** {}\n- **Hard Blocks:** {} | **Blocks:** {} | **Warns:** {} | **AI Checked:** {} | **AI Confirmed:** {} | **Suppressed by AI:** {} | **Ignored:** {}",
            summary.units_scanned,
            summary.bytes_scanned,
            summary.hard_blocks,
            summary.blocks,
            summary.warns,
            summary.ai_checked,
            summary.ai_confirmed,
            summary.suppressed_by_ai,
            summary.ignored,
        )?;
        if summary.commit_trailers_skipped > 0 {
            writeln!(
                self.writer,
                "- **Commit trailers skipped:** {}",
                summary.commit_trailers_skipped
            )?;
        }
        if summary.path_ignored > 0 {
            let reasons: Vec<String> = summary
                .path_ignored_by_reason
                .iter()
                .map(|(k, v)| format!("{}={v}", escape_md_cell(k)))
                .collect();
            writeln!(
                self.writer,
                "- **Path-ignored findings:** {} ({})",
                summary.path_ignored,
                reasons.join(", ")
            )?;
        }
        if let Some(line) = crate::base_image_line(summary) {
            writeln!(self.writer, "- **Base image:** {line}")?;
        }
        let (omitted_total, omitted) = crate::omitted_lines(summary);
        if !omitted.is_empty() {
            writeln!(
                self.writer,
                "- **Not listed:** {omitted_total} findings over the per-file limit, counted above:"
            )?;
            for line in omitted {
                writeln!(self.writer, "  - {}", escape_md_cell(&line))?;
            }
        }
        if summary.skipped > 0 {
            let reasons: Vec<String> = summary
                .skipped_by_reason
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            writeln!(
                self.writer,
                "- **Not scanned:** {} ({})",
                summary.skipped,
                reasons.join(", ")
            )?;
        }
        writeln!(self.writer)?;

        if self.findings.is_empty() {
            if omitted_total > 0 {
                writeln!(
                    self.writer,
                    "_No individual findings listed ({omitted_total} finding(s) omitted over the per-file limit)._"
                )?;
            } else if self.ai_enabled && !self.show_ai_unconfirmed && summary.warns > 0 {
                writeln!(
                    self.writer,
                    "_No AI-confirmed blocking findings listed ({} unconfirmed warning(s) hidden; pass `--show-ai-unconfirmed` to list them)._",
                    summary.warns
                )?;
            } else if summary.skipped > 0 {
                writeln!(
                    self.writer,
                    "_No findings in scanned files, but {} file(s) were not scanned._",
                    summary.skipped
                )?;
            } else {
                writeln!(self.writer, "_No blocking or warning findings detected._")?;
            }
            return Ok(());
        }

        let has_attribution = self.findings.iter().any(|f| f.git_attribution.is_some());
        if has_attribution {
            writeln!(
                self.writer,
                "| Verdict | Rule | Category | Location | Details | Attribution |"
            )?;
            writeln!(self.writer, "| :--- | :--- | :--- | :--- | :--- | :--- |")?;
        } else {
            writeln!(
                self.writer,
                "| Verdict | Rule | Category | Location | Details |"
            )?;
            writeln!(self.writer, "| :--- | :--- | :--- | :--- | :--- |")?;
        }
        for f in &self.findings {
            let verdict = match f.verdict {
                Verdict::HardBlock => "`HARD_BLOCK`",
                Verdict::Block => "`BLOCK`",
                Verdict::Warn => "`WARN`",
                Verdict::SuppressedByAi => "`SUPPRESSED_BY_AI`",
                Verdict::Ignored => "`IGNORED`",
            };
            let line = f.location.line.map(|l| format!(":{l}")).unwrap_or_default();
            let loc = format!("{}{}", f.location.path.display(), line);
            let mut details = format!("len={}, fp=`{}`", f.redacted.length, f.redacted.fingerprint);
            if let Some(ref preview) = f.redacted.preview {
                details.push_str(&format!(", {}", md_code_span(preview)));
            }
            if has_attribution {
                let attr_cell = match &f.git_attribution {
                    Some(attr) => {
                        let presence_label = match attr.presence {
                            GitPresence::InHead => "IN_HEAD",
                            GitPresence::HistoryOnly => "HISTORY_ONLY",
                            GitPresence::Staged => "STAGED",
                        };
                        let commit_part = attr
                            .introducing_commit
                            .as_deref()
                            .map(|c| format!(" {}", clean(&c[..c.len().min(8)])))
                            .unwrap_or_default();
                        let meta_part = match (attr.author.as_deref(), attr.date.as_deref()) {
                            (Some(a), Some(d)) => format!(" ({}, {})", clean(a), clean(d)),
                            (Some(a), None) => format!(" ({})", clean(a)),
                            (None, Some(d)) => format!(" ({})", clean(d)),
                            (None, None) => String::new(),
                        };
                        let rem = clean(&attr.remediation);
                        escape_md_cell(&format!(
                            "`{presence_label}`{commit_part}{meta_part} — {rem}"
                        ))
                        .replace('[', "\\[")
                        .replace(']', "\\]")
                        .replace('(', "\\(")
                        .replace(')', "\\)")
                        .replace('@', "&#64;")
                    }
                    None => "—".to_string(),
                };
                writeln!(
                    self.writer,
                    "| {verdict} | {} | {} | {} | {details} | {attr_cell} |",
                    md_code_span(&f.rule_id),
                    md_code_span(f.category.as_str()),
                    md_code_span(&loc),
                )?;
            } else {
                writeln!(
                    self.writer,
                    "| {verdict} | {} | {} | {} | {details} |",
                    md_code_span(&f.rule_id),
                    md_code_span(f.category.as_str()),
                    md_code_span(&loc),
                )?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use veripii_core::{OmittedFindings, ScanSummary, Verdict};

    use super::*;

    #[test]
    fn omitted_findings_are_listed_with_the_path_escaped() {
        let mut summary = ScanSummary::default();
        summary.record_omitted(
            OmittedFindings {
                path: "a\nb|c.csv".to_string(),
                rule_id: "contact.email".to_string(),
                verdict: Verdict::Warn,
                count: 7,
            },
            &veripii_core::CategoryId::CONTACT,
        );
        let mut buf = Vec::new();
        MarkdownReporter::new(&mut buf, false, false, false, false)
            .finish(&summary)
            .unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.contains("- **Not listed:** 7 findings"), "{text}");
        assert!(
            text.contains("  - 7 more contact.email (WARN) in a b\\|c.csv\n"),
            "{text}"
        );
    }

    #[test]
    fn backticks_in_paths_are_safely_fenced() {
        assert_eq!(md_code_span("a`b.csv"), "``a`b.csv``");
        assert_eq!(md_code_span("`leading.csv`"), "`` `leading.csv` ``");
        assert_eq!(md_code_span("plain.csv"), "`plain.csv`");
    }

    #[test]
    fn omitted_header_matches_displayed_verdicts() {
        let mut summary = ScanSummary::default();
        summary.record_omitted(
            OmittedFindings {
                path: "a.csv".to_string(),
                rule_id: "contact.email".to_string(),
                verdict: Verdict::Warn,
                count: 5,
            },
            &veripii_core::CategoryId::CONTACT,
        );
        summary.record_omitted(
            OmittedFindings {
                path: "a.csv".to_string(),
                rule_id: "contact.email".to_string(),
                verdict: Verdict::Ignored,
                count: 400,
            },
            &veripii_core::CategoryId::CONTACT,
        );
        let mut buf = Vec::new();
        MarkdownReporter::new(&mut buf, false, false, false, false)
            .finish(&summary)
            .unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.contains("- **Not listed:** 5 findings"), "{text}");

        // With AI enabled and show_ai_unconfirmed = false, omitted WARN groups
        // were never checked by AI and must remain visible in "Not listed".
        let mut ai_buf = Vec::new();
        MarkdownReporter::new(&mut ai_buf, false, false, true, false)
            .finish(&summary)
            .unwrap();
        let ai_text = String::from_utf8(ai_buf).unwrap();
        assert!(
            ai_text.contains("- **Not listed:** 5 findings"),
            "{ai_text}"
        );
        assert!(
            ai_text.contains("5 more contact.email (WARN) in a.csv"),
            "{ai_text}"
        );
        assert!(
            !ai_text.contains("No blocking or warning findings detected"),
            "must not claim no warnings were detected when Not listed has warnings: {ai_text}"
        );
    }
}
