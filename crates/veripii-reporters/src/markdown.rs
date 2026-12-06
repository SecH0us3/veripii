use std::io::Write;

use veripii_core::{Finding, ReportError, Reporter, ScanSummary, Verdict};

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
                .map(|(k, v)| format!("{k}={v}"))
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
        let omitted = crate::omitted_lines(summary);
        if !omitted.is_empty() {
            writeln!(
                self.writer,
                "- **Not listed:** {} findings over the per-file limit, counted above:",
                summary.omitted_findings
            )?;
            for line in omitted {
                writeln!(self.writer, "  - {line}")?;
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
            if summary.skipped > 0 {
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

        writeln!(
            self.writer,
            "| Verdict | Rule | Category | Location | Details |"
        )?;
        writeln!(self.writer, "| :--- | :--- | :--- | :--- | :--- |")?;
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
                details.push_str(&format!(", `{}`", escape_md_cell(preview)));
            }
            writeln!(
                self.writer,
                "| {verdict} | `{}` | `{}` | `{}` | {details} |",
                escape_md_cell(&f.rule_id),
                escape_md_cell(f.category.as_str()),
                escape_md_cell(&loc),
            )?;
        }
        Ok(())
    }
}
