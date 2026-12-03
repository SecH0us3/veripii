use veripii_core::{Finding, ReportError, Reporter, ScanSummary};

/// Fans out a single scan's findings and summary to multiple reporters simultaneously.
pub struct MultiReporter<'a> {
    reporters: Vec<Box<dyn Reporter + 'a>>,
}

impl<'a> MultiReporter<'a> {
    /// Creates a multi-target reporter forwarding every event to all inner reporters.
    pub fn new(reporters: Vec<Box<dyn Reporter + 'a>>) -> Self {
        Self { reporters }
    }
}

impl Reporter for MultiReporter<'_> {
    fn write_finding(&mut self, finding: &Finding) -> Result<(), ReportError> {
        for reporter in &mut self.reporters {
            reporter.write_finding(finding)?;
        }
        Ok(())
    }

    fn finish(&mut self, summary: &ScanSummary) -> Result<(), ReportError> {
        for reporter in &mut self.reporters {
            reporter.finish(summary)?;
        }
        Ok(())
    }
}
