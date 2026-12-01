use std::io::Write;

use serde::Serialize;
use veripii_core::{Finding, ReportError, Reporter, ScanSummary};

pub struct JsonReporter<W: Write> {
    writer: W,
    findings: Vec<Finding>,
}

impl<W: Write> JsonReporter<W> {
    pub fn new(writer: W) -> Self {
        Self {
            writer,
            findings: Vec::new(),
        }
    }
}

#[derive(Serialize)]
struct JsonReport<'a> {
    tool: JsonTool,
    summary: &'a ScanSummary,
    findings: &'a [Finding],
}

#[derive(Serialize)]
struct JsonTool {
    name: &'static str,
    version: &'static str,
}

impl<W: Write> Reporter for JsonReporter<W> {
    fn write_finding(&mut self, finding: &Finding) -> Result<(), ReportError> {
        self.findings.push(finding.clone());
        Ok(())
    }

    fn finish(&mut self, summary: &ScanSummary) -> Result<(), ReportError> {
        let report = JsonReport {
            tool: JsonTool {
                name: "veripii",
                version: env!("CARGO_PKG_VERSION"),
            },
            summary,
            findings: &self.findings,
        };
        serde_json::to_writer_pretty(&mut self.writer, &report)?;
        writeln!(self.writer)?;
        Ok(())
    }
}
