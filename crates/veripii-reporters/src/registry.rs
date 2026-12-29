use std::collections::HashMap;
use std::io::Write;

use veripii_core::{ReportError, Reporter, ReporterFactory, ReporterOptions, ReporterRegistry};

use crate::{
    GithubReporter, GitlabCodeQualityReporter, HtmlReporter, HumanReporter, JsonReporter,
    JsonlReporter, MarkdownReporter, SarifReporter,
};

pub struct HumanReporterFactory;
impl ReporterFactory for HumanReporterFactory {
    fn format_id(&self) -> &'static str {
        "human"
    }
    fn description(&self) -> &'static str {
        "Human-readable terminal output with color highlighting"
    }
    fn build<'a>(
        &self,
        writer: Box<dyn Write + 'a>,
        opts: &ReporterOptions,
    ) -> Box<dyn Reporter + 'a> {
        Box::new(
            HumanReporter::new_with_opts(
                writer,
                opts.use_color,
                opts.warn_exit_code,
                opts.fail_on_inline_allow,
                opts.ai_enabled,
                opts.show_ai_unconfirmed,
            )
            .with_fail_on_skipped(opts.fail_on_skipped)
            .with_chart(opts.chart)
            .with_display_root(opts.display_root.clone()),
        )
    }
}

pub struct JsonlReporterFactory;
impl ReporterFactory for JsonlReporterFactory {
    fn format_id(&self) -> &'static str {
        "jsonl"
    }
    fn description(&self) -> &'static str {
        "Newline-delimited JSON stream (findings + summary)"
    }
    fn build<'a>(
        &self,
        writer: Box<dyn Write + 'a>,
        _opts: &ReporterOptions,
    ) -> Box<dyn Reporter + 'a> {
        Box::new(JsonlReporter::new(writer))
    }
}

pub struct JsonReporterFactory;
impl ReporterFactory for JsonReporterFactory {
    fn format_id(&self) -> &'static str {
        "json"
    }
    fn description(&self) -> &'static str {
        "Single pretty-printed JSON report"
    }
    fn build<'a>(
        &self,
        writer: Box<dyn Write + 'a>,
        _opts: &ReporterOptions,
    ) -> Box<dyn Reporter + 'a> {
        Box::new(JsonReporter::new(writer))
    }
}

pub struct SarifReporterFactory;
impl ReporterFactory for SarifReporterFactory {
    fn format_id(&self) -> &'static str {
        "sarif"
    }
    fn description(&self) -> &'static str {
        "SARIF 2.1.0 for GitHub Code Scanning / GitLab Security"
    }
    fn build<'a>(
        &self,
        writer: Box<dyn Write + 'a>,
        _opts: &ReporterOptions,
    ) -> Box<dyn Reporter + 'a> {
        Box::new(SarifReporter::new(writer))
    }
}

pub struct MarkdownReporterFactory;
impl ReporterFactory for MarkdownReporterFactory {
    fn format_id(&self) -> &'static str {
        "markdown"
    }
    fn aliases(&self) -> &'static [&'static str] {
        &["md"]
    }
    fn description(&self) -> &'static str {
        "GitHub-Flavored Markdown report"
    }
    fn build<'a>(
        &self,
        writer: Box<dyn Write + 'a>,
        opts: &ReporterOptions,
    ) -> Box<dyn Reporter + 'a> {
        Box::new(
            MarkdownReporter::new(
                writer,
                opts.warn_exit_code,
                opts.fail_on_inline_allow,
                opts.ai_enabled,
                opts.show_ai_unconfirmed,
            )
            .with_fail_on_skipped(opts.fail_on_skipped),
        )
    }
}

pub struct HtmlReporterFactory;
impl ReporterFactory for HtmlReporterFactory {
    fn format_id(&self) -> &'static str {
        "html"
    }
    fn description(&self) -> &'static str {
        "Self-contained HTML5 report"
    }
    fn build<'a>(
        &self,
        writer: Box<dyn Write + 'a>,
        opts: &ReporterOptions,
    ) -> Box<dyn Reporter + 'a> {
        Box::new(
            HtmlReporter::new(
                writer,
                opts.warn_exit_code,
                opts.fail_on_inline_allow,
                opts.ai_enabled,
                opts.show_ai_unconfirmed,
            )
            .with_fail_on_skipped(opts.fail_on_skipped),
        )
    }
}

pub struct GithubReporterFactory;
impl ReporterFactory for GithubReporterFactory {
    fn format_id(&self) -> &'static str {
        "github"
    }
    fn description(&self) -> &'static str {
        "GitHub Actions workflow annotations (::error / ::warning)"
    }
    fn build<'a>(
        &self,
        writer: Box<dyn Write + 'a>,
        _opts: &ReporterOptions,
    ) -> Box<dyn Reporter + 'a> {
        Box::new(GithubReporter::new(writer))
    }
}

pub struct GitlabCodeQualityReporterFactory;
impl ReporterFactory for GitlabCodeQualityReporterFactory {
    fn format_id(&self) -> &'static str {
        "gitlab-codequality"
    }
    fn description(&self) -> &'static str {
        "GitLab Code Quality JSON array report"
    }
    fn build<'a>(
        &self,
        writer: Box<dyn Write + 'a>,
        _opts: &ReporterOptions,
    ) -> Box<dyn Reporter + 'a> {
        Box::new(GitlabCodeQualityReporter::new(writer))
    }
}

pub struct DefaultReporterRegistry {
    factories: Vec<Box<dyn ReporterFactory>>,
    lookup: HashMap<String, usize>,
}

impl Default for DefaultReporterRegistry {
    fn default() -> Self {
        let mut reg = Self {
            factories: Vec::new(),
            lookup: HashMap::new(),
        };
        reg.register(Box::new(HumanReporterFactory));
        reg.register(Box::new(JsonlReporterFactory));
        reg.register(Box::new(JsonReporterFactory));
        reg.register(Box::new(SarifReporterFactory));
        reg.register(Box::new(MarkdownReporterFactory));
        reg.register(Box::new(HtmlReporterFactory));
        reg.register(Box::new(GithubReporterFactory));
        reg.register(Box::new(GitlabCodeQualityReporterFactory));
        reg
    }
}

impl ReporterRegistry for DefaultReporterRegistry {
    fn register(&mut self, factory: Box<dyn ReporterFactory>) {
        let idx = self.factories.len();
        self.lookup
            .insert(factory.format_id().to_ascii_lowercase(), idx);
        for &alias in factory.aliases() {
            self.lookup.insert(alias.to_ascii_lowercase(), idx);
        }
        self.factories.push(factory);
    }

    fn create<'a>(
        &self,
        format: &str,
        writer: Box<dyn Write + 'a>,
        opts: &ReporterOptions,
    ) -> Result<Box<dyn Reporter + 'a>, ReportError> {
        let key = format.to_ascii_lowercase();
        let Some(&idx) = self.lookup.get(&key) else {
            return Err(ReportError::UnknownFormat(format.to_string()));
        };
        Ok(self.factories[idx].build(writer, opts))
    }

    fn formats(&self) -> Vec<&'static str> {
        self.factories.iter().map(|f| f.format_id()).collect()
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use veripii_core::{
        CategoryId, Finding, Location, RedactedMatch, ScanSummary, SensitiveText, Verdict,
    };

    use super::*;

    fn sample_finding(path: &str, raw_value: &str, unsafe_unredacted: bool) -> Finding {
        let secret = SensitiveText::new(raw_value);
        Finding {
            rule_id: "pci.pan".to_string(),
            category: CategoryId::PCI,
            verdict: Verdict::HardBlock,
            location: Location {
                path: PathBuf::from(path),
                line: Some(7),
                column: Some(1),
                commit_oid: None,
                is_binary: false,
                container: None,
            },
            redacted: RedactedMatch::from_raw("pci.pan", &secret, unsafe_unredacted),
            ai_decision: None,
            suppression_reason: None,
            inline_allowed: None,
            git_attribution: None,
            redacted_line_hash: Some(veripii_core::hash_redacted_line("card=<REDACTED>")),
            rule_description: Some(
                "Payment card Primary Account Number (PAN) validated with Luhn".to_string(),
            ),
            rule_base_verdict: Some(veripii_core::BaseVerdict::HardBlockIfValid),
        }
    }

    #[test]
    fn registry_supports_all_formats_aliases_and_zero_leak() {
        let reg = DefaultReporterRegistry::default();
        assert_eq!(
            reg.formats(),
            vec![
                "human",
                "jsonl",
                "json",
                "sarif",
                "markdown",
                "html",
                "github",
                "gitlab-codequality"
            ]
        );

        let raw = "4532015112830366";
        let f = sample_finding("src/pay.rs", raw, false);
        let mut summary = ScanSummary::default();
        summary.record_finding(&f);

        for fmt in [
            "human",
            "jsonl",
            "json",
            "sarif",
            "markdown",
            "md",
            "html",
            "github",
            "gitlab-codequality",
        ] {
            let mut buf: Vec<u8> = Vec::new();
            {
                let mut rep = reg
                    .create(fmt, Box::new(&mut buf), &ReporterOptions::default())
                    .unwrap();
                rep.write_finding(&f).unwrap();
                rep.finish(&summary).unwrap();
            }
            let out = String::from_utf8(buf).unwrap();
            assert!(!out.contains(raw), "raw PII leaked in format {fmt}");
        }

        assert!(matches!(
            reg.create("xml", Box::new(Vec::new()), &ReporterOptions::default()),
            Err(ReportError::UnknownFormat(_))
        ));
    }

    #[test]
    fn html_reporter_escapes_xss_in_paths() {
        let reg = DefaultReporterRegistry::default();
        let f = sample_finding("<script>alert(1)</script>.txt", "4532015112830366", false);
        let mut summary = ScanSummary::default();
        summary.record_finding(&f);

        let mut buf: Vec<u8> = Vec::new();
        {
            let mut rep = reg
                .create("html", Box::new(&mut buf), &ReporterOptions::default())
                .unwrap();
            rep.write_finding(&f).unwrap();
            rep.finish(&summary).unwrap();
        }
        let html = String::from_utf8(buf).unwrap();
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    }

    #[test]
    fn human_reporter_colors_and_plain_mode() {
        let f = sample_finding("a.txt", "4532015112830366", true);
        let mut summary = ScanSummary::default();
        summary.record_finding(&f);

        let mut colored_buf = Vec::new();
        {
            let mut r = HumanReporter::new(&mut colored_buf, true);
            r.write_finding(&f).unwrap();
            r.finish(&summary).unwrap();
        }
        let colored = String::from_utf8(colored_buf).unwrap();
        assert!(colored.contains('\x1b'));
        assert!(colored.contains("4532015112830366"));

        let mut plain_buf = Vec::new();
        {
            let mut r = HumanReporter::new(&mut plain_buf, false);
            r.write_finding(&f).unwrap();
            r.finish(&summary).unwrap();
        }
        let plain = String::from_utf8(plain_buf).unwrap();
        assert!(!plain.contains('\x1b'));
        assert!(!plain.contains("UNSAFE_PREVIEW"));
        assert!(plain.contains("\"4532015112830366\""));
    }
}
