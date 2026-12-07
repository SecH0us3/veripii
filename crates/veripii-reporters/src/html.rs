use std::io::Write;

use veripii_core::{Finding, ReportError, Reporter, ScanSummary, Verdict};

pub struct HtmlReporter<W: Write> {
    writer: W,
    warn_exit_code: bool,
    fail_on_inline_allow: bool,
    fail_on_skipped: bool,
    ai_enabled: bool,
    show_ai_unconfirmed: bool,
    findings: Vec<Finding>,
}

impl<W: Write> HtmlReporter<W> {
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

pub(crate) fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

impl<W: Write> Reporter for HtmlReporter<W> {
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
        let badge_class = match code {
            0 => "ok",
            3 => "warn",
            _ => "block",
        };

        let trailers_html = if summary.commit_trailers_skipped > 0 {
            format!(
                " | Commit trailers skipped: <strong>{}</strong>",
                summary.commit_trailers_skipped
            )
        } else {
            String::new()
        };
        let path_ignored_html = if summary.path_ignored > 0 {
            let reasons: Vec<String> = summary
                .path_ignored_by_reason
                .iter()
                .map(|(k, v)| format!("{}={v}", escape_html(k)))
                .collect();
            format!(
                " | Path-ignored: <strong>{}</strong> ({})",
                summary.path_ignored,
                reasons.join(", ")
            )
        } else {
            String::new()
        };

        let mut extra_html = crate::base_image_line(summary)
            .map(|line| format!(" | Base image: <strong>{}</strong>", escape_html(&line)))
            .unwrap_or_default();
        let (omitted_total, omitted) = crate::omitted_lines(summary);
        if !omitted.is_empty() {
            let items: Vec<String> = omitted.iter().map(|l| escape_html(l)).collect();
            extra_html.push_str(&format!(
                " | Not listed: <strong>{omitted_total}</strong> ({})",
                items.join("; ")
            ));
        }

        let not_scanned_html = if summary.skipped > 0 {
            let reasons: Vec<String> = summary
                .skipped_by_reason
                .iter()
                .map(|(k, v)| format!("{}={v}", escape_html(k)))
                .collect();
            format!(
                " | Not scanned: <strong>{}</strong> ({})",
                summary.skipped,
                reasons.join(", ")
            )
        } else {
            String::new()
        };

        writeln!(
            self.writer,
            r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>veripii Scan Report</title>
<style>
  :root {{ color-scheme: light dark; font-family: ui-sans-serif, system-ui, sans-serif; }}
  body {{ max-width: 1100px; margin: 2rem auto; padding: 0 1rem; line-height: 1.5; }}
  .badge {{ display: inline-block; padding: 0.15rem 0.5rem; border-radius: 4px; font-weight: 600; font-size: 0.85rem; }}
  .block {{ background: #fee2e2; color: #991b1b; }}
  .warn {{ background: #fef3c7; color: #92400e; }}
  .ok {{ background: #dcfce7; color: #166534; }}
  .preview {{ background: #fae8ff; color: #86198f; padding: 0.1rem 0.35rem; border-radius: 3px; font-family: monospace; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 1rem; }}
  th, td {{ text-align: left; padding: 0.55rem; border-bottom: 1px solid #cbd5e1; }}
  code {{ font-family: ui-monospace, monospace; font-size: 0.9em; }}
</style>
</head>
<body>
<h1>veripii Scan Report <span class="badge {badge_class}">exit={code}</span></h1>
<p>Units: <strong>{}</strong> | Bytes: <strong>{}</strong> | Hard Block: <strong>{}</strong> | Block: <strong>{}</strong> | Warn: <strong>{}</strong> | AI Checked: <strong>{}</strong> | AI Confirmed: <strong>{}</strong> | Suppressed by AI: <strong>{}</strong> | Ignored: <strong>{}</strong>{trailers_html}{path_ignored_html}{extra_html}{not_scanned_html}</p>"#,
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

        if self.findings.is_empty() {
            if omitted_total > 0 {
                writeln!(
                    self.writer,
                    "<p>No individual findings listed ({omitted_total} finding(s) omitted over the per-file limit).</p>"
                )?;
            } else if self.ai_enabled && !self.show_ai_unconfirmed && summary.warns > 0 {
                writeln!(
                    self.writer,
                    "<p>No AI-confirmed blocking findings listed ({} unconfirmed warning(s) hidden; pass <code>--show-ai-unconfirmed</code> to list them).</p>",
                    summary.warns
                )?;
            } else if summary.skipped > 0 {
                writeln!(
                    self.writer,
                    "<p>No findings in scanned files, but {} file(s) were not scanned.</p>",
                    summary.skipped
                )?;
            } else {
                writeln!(
                    self.writer,
                    "<p>No blocking or warning findings detected.</p>"
                )?;
            }
        } else {
            writeln!(
                self.writer,
                "<table><thead><tr><th>Verdict</th><th>Rule</th><th>Category</th><th>Location</th><th>Details</th></tr></thead><tbody>"
            )?;
            for f in &self.findings {
                let (v_label, v_cls) = match f.verdict {
                    Verdict::HardBlock => ("HARD_BLOCK", "block"),
                    Verdict::Block => ("BLOCK", "block"),
                    Verdict::Warn => ("WARN", "warn"),
                    Verdict::SuppressedByAi => ("SUPPRESSED_BY_AI", "ok"),
                    Verdict::Ignored => ("IGNORED", "ok"),
                };
                let line = f.location.line.map(|l| format!(":{l}")).unwrap_or_default();
                let loc = escape_html(&format!("{}{}", f.location.path.display(), line));
                let rule = escape_html(&f.rule_id);
                let cat = escape_html(f.category.as_str());
                let fp = escape_html(&f.redacted.fingerprint);
                let preview_html = f
                    .redacted
                    .preview
                    .as_deref()
                    .map(|p| format!(" <span class=\"preview\">{}</span>", escape_html(p)))
                    .unwrap_or_default();

                writeln!(
                    self.writer,
                    "<tr><td><span class=\"badge {v_cls}\">{v_label}</span></td><td><code>{rule}</code></td><td><code>{cat}</code></td><td><code>{loc}</code></td><td>len={}, fp=<code>{fp}</code>{preview_html}</td></tr>",
                    f.redacted.length,
                )?;
            }
            writeln!(self.writer, "</tbody></table>")?;
        }

        writeln!(self.writer, "</body></html>")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use veripii_core::OmittedFindings;

    #[test]
    fn html_does_not_claim_no_findings_when_omitted_warnings_exist_with_ai() {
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
        let mut buf = Vec::new();
        HtmlReporter::new(&mut buf, false, false, true, false)
            .finish(&summary)
            .unwrap();
        let html = String::from_utf8(buf).unwrap();
        assert!(html.contains("Not listed: <strong>5</strong>"), "{html}");
        assert!(
            !html.contains("No blocking or warning findings detected"),
            "must not claim no warnings were detected when Not listed has warnings: {html}"
        );
        assert!(
            html.contains("5 finding(s) omitted over the per-file limit"),
            "{html}"
        );
    }
}
