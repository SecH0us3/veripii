use std::io::Write;

use serde::Serialize;
use veripii_core::{Finding, ReportError, Reporter, ScanSummary};

pub struct JsonlReporter<W: Write> {
    writer: W,
}

impl<W: Write> JsonlReporter<W> {
    pub fn new(writer: W) -> Self {
        Self { writer }
    }
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum JsonlRecord<'a> {
    Finding { finding: &'a Finding },
    Summary { summary: &'a ScanSummary },
}

impl<W: Write> Reporter for JsonlReporter<W> {
    fn write_finding(&mut self, finding: &Finding) -> Result<(), ReportError> {
        serde_json::to_writer(&mut self.writer, &JsonlRecord::Finding { finding })?;
        writeln!(self.writer)?;
        Ok(())
    }

    fn finish(&mut self, summary: &ScanSummary) -> Result<(), ReportError> {
        serde_json::to_writer(&mut self.writer, &JsonlRecord::Summary { summary })?;
        writeln!(self.writer)?;
        Ok(())
    }
}
