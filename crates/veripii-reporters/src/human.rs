use std::io::{IsTerminal, Write};
use std::path::PathBuf;

use owo_colors::OwoColorize;
use veripii_core::{Finding, ReportError, Reporter, ScanSummary, Verdict};

use crate::display_relative_path;
use crate::heatmap::{Heatmap, Palette, clean};

pub struct HumanReporter<W: Write> {
    writer: W,
    use_color: bool,
    warn_exit_code: bool,
    fail_on_inline_allow: bool,
    fail_on_skipped: bool,
    ai_enabled: bool,
    show_ai_unconfirmed: bool,
    findings: Vec<Finding>,
    heatmap: Option<Heatmap>,
    display_root: Option<PathBuf>,
}

impl<W: Write> HumanReporter<W> {
    pub fn new(writer: W, use_color: bool) -> Self {
        Self::new_with_opts(writer, use_color, false, false, false, false)
    }

    pub fn new_with_opts(
        writer: W,
        use_color: bool,
        warn_exit_code: bool,
        fail_on_inline_allow: bool,
        ai_enabled: bool,
        show_ai_unconfirmed: bool,
    ) -> Self {
        Self {
            writer,
            use_color,
            warn_exit_code,
            fail_on_inline_allow,
            fail_on_skipped: false,
            ai_enabled,
            show_ai_unconfirmed,
            findings: Vec::new(),
            heatmap: None,
            display_root: None,
        }
    }

    pub fn with_fail_on_skipped(mut self, fail_on_skipped: bool) -> Self {
        self.fail_on_skipped = fail_on_skipped;
        self
    }

    /// Ends the report with a chart of findings by category and file.
    pub fn with_chart(mut self, chart: bool) -> Self {
        self.heatmap = chart.then(Heatmap::default);
        self
    }

    /// Strips `root` from displayed finding and heatmap paths when present.
    pub fn with_display_root(mut self, root: Option<PathBuf>) -> Self {
        self.display_root = root;
        self
    }

    fn print_finding(&mut self, finding: &Finding) -> Result<(), ReportError> {
        let label = match finding.verdict {
            Verdict::HardBlock => "HARD_BLOCK",
            Verdict::Block => "BLOCK",
            Verdict::Warn => "WARN",
            Verdict::SuppressedByAi => "SUPPRESSED_BY_AI",
            Verdict::Ignored => "IGNORED",
        };
        let line_part = finding
            .location
            .line
            .map(|l| format!(":{l}"))
            .unwrap_or_default();
        let commit_part = finding
            .location
            .commit_oid
            .as_deref()
            .map(|c| format!(" @{}", &c[..c.len().min(8)]))
            .unwrap_or_default();

        // A file name must not be able to drive the terminal.
        let path = clean(&display_relative_path(
            &finding.location.path,
            self.display_root.as_deref(),
        ));

        if self.use_color {
            let styled_label = match finding.verdict {
                Verdict::HardBlock | Verdict::Block => label.red().bold().to_string(),
                Verdict::Warn => label.yellow().bold().to_string(),
                _ => label.dimmed().to_string(),
            };
            let styled_rule = finding.rule_id.cyan().bold().to_string();
            let styled_cat = format!("({})", finding.category).blue().to_string();
            let styled_loc = format!("{path}{line_part}{commit_part}")
                .bright_white()
                .bold()
                .to_string();
            let ai_part = finding
                .ai_decision
                .as_ref()
                .map(|d| format!(", ai_p={:.2}", d.p_real_pii))
                .unwrap_or_default();
            let styled_meta = format!(
                "len={}, fp={}{ai_part}",
                finding.redacted.length, finding.redacted.fingerprint
            )
            .dimmed()
            .to_string();
            let styled_preview = finding
                .redacted
                .preview
                .as_deref()
                .map(|p| format!(", {}", format!("{p:?}").bright_magenta().bold()))
                .unwrap_or_default();

            writeln!(
                self.writer,
                "[{styled_label}] {styled_rule} {styled_cat} {styled_loc} [{styled_meta}{styled_preview}]"
            )?;
        } else {
            let ai_part = finding
                .ai_decision
                .as_ref()
                .map(|d| format!(", ai_p={:.2}", d.p_real_pii))
                .unwrap_or_default();
            let preview_part = finding
                .redacted
                .preview
                .as_deref()
                .map(|p| format!(", {p:?}"))
                .unwrap_or_default();
            writeln!(
                self.writer,
                "[{label}] {rule} ({cat}) {path}{line}{commit} [len={len}, fp={fp}{ai_part}{preview}]",
                rule = finding.rule_id,
                cat = finding.category,
                line = line_part,
                commit = commit_part,
                len = finding.redacted.length,
                fp = finding.redacted.fingerprint,
                ai_part = ai_part,
                preview = preview_part,
            )?;
        }
        if let Some(ref attr) = finding.git_attribution {
            let presence_label = match attr.presence {
                veripii_core::GitPresence::InHead => "IN_HEAD",
                veripii_core::GitPresence::HistoryOnly => "HISTORY_ONLY",
                veripii_core::GitPresence::Staged => "STAGED",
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
            let line = format!("  ↳ blame: [{presence_label}]{commit_part}{meta_part} — {rem}");
            if self.use_color {
                writeln!(self.writer, "{}", line.dimmed())?;
            } else {
                writeln!(self.writer, "{line}")?;
            }
        }
        Ok(())
    }
}

impl<W: Write> Reporter for HumanReporter<W> {
    fn write_finding(&mut self, finding: &Finding) -> Result<(), ReportError> {
        if let Some(heatmap) = &mut self.heatmap {
            heatmap.learn(finding);
        }
        if crate::should_display_finding(finding.verdict, self.ai_enabled, self.show_ai_unconfirmed)
        {
            self.findings.push(finding.clone());
        }
        Ok(())
    }

    fn finish(&mut self, summary: &ScanSummary) -> Result<(), ReportError> {
        let buffered = std::mem::take(&mut self.findings);
        for finding in &buffered {
            self.print_finding(finding)?;
        }

        let budget_note = if summary.ai_skipped_budget > 0 {
            format!(
                " ai_skipped_budget={} (pass --max-ai-calls 0 for unlimited)",
                summary.ai_skipped_budget
            )
        } else {
            String::new()
        };
        let skipped_note = if summary.skipped > 0 {
            format!(" skipped={}", summary.skipped)
        } else {
            String::new()
        };
        let trailers_note = if summary.commit_trailers_skipped > 0 {
            format!(" trailers_skipped={}", summary.commit_trailers_skipped)
        } else {
            String::new()
        };
        let path_ignored_note = if summary.path_ignored > 0 {
            let reasons: Vec<String> = summary
                .path_ignored_by_reason
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            format!(
                " path_ignored={} ({})",
                summary.path_ignored,
                reasons.join(",")
            )
        } else {
            String::new()
        };
        let errors_note = if summary.scan_errors > 0 {
            format!(" errors={}", summary.scan_errors)
        } else {
            String::new()
        };
        let baseline_note = if summary.baseline_ignored > 0 {
            format!(" baseline_ignored={}", summary.baseline_ignored)
        } else {
            String::new()
        };

        let (_, omitted) = crate::omitted_lines_with_root(summary, self.display_root.as_deref());
        if !omitted.is_empty() {
            writeln!(
                self.writer,
                "Not listed (over --max-findings-per-file, counted below):"
            )?;
            for line in omitted {
                writeln!(self.writer, "  {}", clean(&line))?;
            }
        }
        if let Some(mut heatmap) = self.heatmap.take() {
            let (ai, unconfirmed) = (self.ai_enabled, self.show_ai_unconfirmed);
            heatmap.collect(
                &buffered,
                summary,
                self.display_root.as_deref(),
                |verdict| crate::should_display_finding(verdict, ai, unconfirmed),
            );
            let width = if std::io::stdout().is_terminal() {
                usize::from(console::Term::stdout().size().1).clamp(80, 220)
            } else {
                crate::heatmap::WIDTH
            };
            heatmap.render(&mut self.writer, Palette::detect(self.use_color), width)?;
        }
        if let Some(line) = crate::base_image_line(summary) {
            writeln!(self.writer, "base_image: {line}")?;
        }
        writeln!(
            self.writer,
            "Summary: units={} bytes={} hard_block={} block={} warn={} ai_checked={} ai_confirmed={} suppressed_ai={} ignored={} inline_allow={}{}{}{}{}{}{} duration={}ms",
            summary.units_scanned,
            summary.bytes_scanned,
            summary.hard_blocks,
            summary.blocks,
            summary.warns,
            summary.ai_checked,
            summary.ai_confirmed,
            summary.suppressed_by_ai,
            summary.ignored,
            summary.inline_allow_count,
            skipped_note,
            trailers_note,
            path_ignored_note,
            baseline_note,
            errors_note,
            budget_note,
            summary.duration_ms
        )?;

        let code = summary.effective_exit_code(
            self.warn_exit_code,
            self.fail_on_inline_allow,
            self.fail_on_skipped,
        );
        let reason = if summary.scan_errors > 0 {
            format!("{} scan error(s)", summary.scan_errors)
        } else if self.fail_on_skipped && summary.skipped > 0 {
            format!("{} skipped file(s) with --fail-on-skipped", summary.skipped)
        } else if summary.hard_blocks > 0 || summary.blocks > 0 {
            format!(
                "{} hard_block + {} block findings",
                summary.hard_blocks, summary.blocks
            )
        } else if self.fail_on_inline_allow && summary.inline_allow_count > 0 {
            format!(
                "{} inline veripii:allow findings with --fail-on-inline-allow",
                summary.inline_allow_count
            )
        } else if self.warn_exit_code && summary.warns > 0 {
            format!("{} warn findings with --warn-exit-code", summary.warns)
        } else if summary.warns > 0 {
            if self.ai_enabled {
                format!(
                    "{} warn findings in grey zone (pass --warn-exit-code to fail with exit 3)",
                    summary.warns
                )
            } else {
                format!(
                    "{} warn findings (pass --warn-exit-code to exit 3, or --ai to verify uncertain)",
                    summary.warns
                )
            }
        } else if summary.skipped > 0 {
            format!(
                "no findings, but {} file(s) not scanned (pass --fail-on-skipped to exit 2)",
                summary.skipped
            )
        } else {
            "clean".to_string()
        };
        // Unscanned files must stay visible even when findings set the reason.
        let reason = if summary.skipped > 0
            && !self.fail_on_skipped
            && summary.scan_errors == 0
            && !reason.starts_with("no findings")
        {
            format!("{reason}; {} file(s) not scanned", summary.skipped)
        } else {
            reason
        };

        let hidden_ai_note = if self.ai_enabled
            && !self.show_ai_unconfirmed
            && (summary.warns > 0 || summary.suppressed_by_ai > 0)
        {
            format!(
                "; {} AI-unconfirmed hidden (use --show-ai-unconfirmed to view)",
                summary.warns + summary.suppressed_by_ai
            )
        } else {
            String::new()
        };

        if self.use_color {
            let outcome_line = format!("Outcome: exit={code} (reason: {reason}{hidden_ai_note})");
            let styled = match code {
                0 => outcome_line.green().bold().to_string(),
                3 => outcome_line.yellow().bold().to_string(),
                _ => outcome_line.red().bold().to_string(),
            };
            writeln!(self.writer, "{styled}")?;
        } else {
            writeln!(
                self.writer,
                "Outcome: exit={code} (reason: {reason}{hidden_ai_note})"
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use veripii_core::{
        CategoryId, Finding, Location, OmittedFindings, RedactedMatch, SensitiveText, Verdict,
    };

    use super::*;

    #[test]
    fn control_characters_in_omitted_paths_are_replaced() {
        let mut summary = ScanSummary::default();
        summary.record_omitted(
            OmittedFindings {
                path: "a\x1b[2J.csv".to_string(),
                rule_id: "contact.email".to_string(),
                verdict: Verdict::Warn,
                count: 1,
            },
            &CategoryId::CONTACT,
        );
        let mut buf = Vec::new();
        HumanReporter::new(&mut buf, false)
            .finish(&summary)
            .unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.contains("in a?[2J.csv"), "{text}");
        assert!(!text.contains('\x1b'), "{text}");
    }

    #[test]
    fn with_display_root_strips_prefix_in_findings_omitted_and_heatmap() {
        let root = PathBuf::from("/workspace/project");
        let secret = SensitiveText::new("a@example.com");
        let finding = Finding {
            rule_id: "contact.email".to_string(),
            category: CategoryId::CONTACT,
            verdict: Verdict::Block,
            location: Location {
                path: PathBuf::from("/workspace/project/sub/secret.txt"),
                line: Some(3),
                column: Some(1),
                container: None,
                commit_oid: None,
                is_binary: false,
            },
            redacted: RedactedMatch::from_raw("contact.email", &secret, false),
            ai_decision: None,
            suppression_reason: None,
            inline_allowed: None,
            git_attribution: None,
            redacted_line_hash: None,
            rule_description: None,
            rule_base_verdict: None,
        };
        let mut summary = ScanSummary {
            blocks: 1,
            ..Default::default()
        };
        summary.record_omitted(
            OmittedFindings {
                path: "/workspace/project/sub/dump.zip!/users.csv".to_string(),
                rule_id: "contact.email".to_string(),
                verdict: Verdict::Block,
                count: 4,
            },
            &CategoryId::CONTACT,
        );

        let mut buf = Vec::new();
        let mut rep = HumanReporter::new(&mut buf, false)
            .with_chart(true)
            .with_display_root(Some(root));
        rep.write_finding(&finding).unwrap();
        rep.finish(&summary).unwrap();

        let text = String::from_utf8(buf).unwrap();
        assert!(text.contains("sub/secret.txt:3"), "{text}");
        assert!(text.contains("in sub/dump.zip!/users.csv"), "{text}");
        assert!(!text.contains("/workspace/project/"), "{text}");
    }
}
