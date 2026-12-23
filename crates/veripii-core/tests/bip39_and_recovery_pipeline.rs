use std::path::PathBuf;
use std::sync::Mutex;

use veripii_core::{
    Finding, Location, NoopVerifier, ProgressEvent, ProgressSink, ReportError, Reporter,
    ScanConfig, ScanEngine, ScanSummary, ScanUnit, Source, SourceError, Verdict,
};

struct VecSource(Mutex<Vec<ScanUnit>>);

impl Source for VecSource {
    fn name(&self) -> &'static str {
        "vec"
    }

    fn stream(
        &self,
    ) -> Result<Box<dyn Iterator<Item = Result<ScanUnit, SourceError>> + Send>, SourceError> {
        let units = std::mem::take(&mut *self.0.lock().unwrap());
        Ok(Box::new(units.into_iter().map(Ok)))
    }
}

#[derive(Default)]
struct VecReporter(Vec<Finding>);

impl Reporter for VecReporter {
    fn write_finding(&mut self, finding: &Finding) -> Result<(), ReportError> {
        self.0.push(finding.clone());
        Ok(())
    }

    fn finish(&mut self, _summary: &ScanSummary) -> Result<(), ReportError> {
        Ok(())
    }
}

struct SilentProgressSink;

impl ProgressSink for SilentProgressSink {
    fn emit(&self, _event: ProgressEvent) {}
}

#[test]
fn pipeline_bip39_formats_context_verdict_and_recovery_boundaries() {
    let (_, rules) = veripii_rules::load_default_rules_and_categories();
    let validators = veripii_validators::default_validators();
    let engine = ScanEngine::new(rules, validators);

    // Valid 12-word BIP-39 phrase (checksum-valid, non-synthetic)
    let w12 = [
        "battle", "rubber", "water", "emotion", "member", "job", "duty", "edit", "dust", "private",
        "over", "awkward",
    ];
    let space_12 = w12.join(" ");
    let json_12 = format!(
        "[{}]",
        w12.iter()
            .map(|w| format!("\"{w}\""))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let numbered_12 = w12
        .iter()
        .enumerate()
        .map(|(i, w)| format!("{}. {w}", i + 1))
        .collect::<Vec<_>>()
        .join(" ");
    let hyphen_12 = w12.join("-");
    let upper_12 = w12
        .iter()
        .map(|w| w.to_ascii_uppercase())
        .collect::<Vec<_>>()
        .join(" ");
    let space_24 = [
        "basic", "pass", "easily", "comfort", "light", "minimum", "hockey", "lonely", "bulk",
        "weekend", "analyst", "dust", "crane", "barely", "obtain", "topic", "circle", "eyebrow",
        "slam", "fog", "title", "object", "shadow", "fiction",
    ]
    .join(" ");

    let fv_key = ["X8K2", "P9M4", "Q3R7", "V5W9", "Z2N6", "B4T8"].join("-");
    let fv_8_groups = format!("FileVault recovery key: {fv_key}-C1D2-E3F4");
    let bl_9_groups = [
        "000011", "000022", "000033", "000044", "000055", "000066", "000077", "720885", "000088",
    ]
    .join("-");

    let content = format!(
        "seed={space_12}\n\
         {json_12}\n\
         mnemonic: {numbered_12}\n\
         {hyphen_12}\n\
         recovery phrase: {upper_12}\n\
         {space_24}\n\
         Apple FileVault recovery key:\n\
         {fv_key}\n\
         {fv_8_groups}\n\
         {bl_9_groups}\n"
    );

    let source = VecSource(Mutex::new(vec![ScanUnit::Text {
        location: Location {
            path: PathBuf::from("wallet.txt"),
            line: None,
            column: None,
            commit_oid: None,
            is_binary: false,
            container: None,
        },
        content: content.into_bytes(),
        added_lines: None,
        csv_header: None,
    }]));

    let mut reporter = VecReporter::default();
    let summary = engine
        .run(
            &source,
            &NoopVerifier,
            &SilentProgressSink,
            &mut reporter,
            &ScanConfig::default(),
        )
        .unwrap();

    let bip39_findings: Vec<&Finding> = reporter
        .0
        .iter()
        .filter(|f| f.rule_id == "crypto.bip39_mnemonic")
        .collect();
    assert_eq!(
        bip39_findings.len(),
        6,
        "expected all 6 BIP-39 phrases to be detected, got: {bip39_findings:#?}"
    );
    // Lines 1, 3, 5 have context -> HardBlock; lines 2, 4 lack context -> Warn;
    // line 6 (24 words without context) -> HardBlock
    assert_eq!(bip39_findings[0].verdict, Verdict::HardBlock);
    assert_eq!(bip39_findings[1].verdict, Verdict::Warn);
    assert_eq!(bip39_findings[2].verdict, Verdict::HardBlock);
    assert_eq!(bip39_findings[3].verdict, Verdict::Warn);
    assert_eq!(bip39_findings[4].verdict, Verdict::HardBlock);
    assert_eq!(bip39_findings[5].verdict, Verdict::HardBlock);

    // FileVault with context on prev_line -> HardBlock; 8-group FileVault & 9-group BitLocker -> 0
    let fv_findings: Vec<&Finding> = reporter
        .0
        .iter()
        .filter(|f| f.rule_id == "recovery.apple_filevault_key")
        .collect();
    assert_eq!(fv_findings.len(), 1);
    assert_eq!(fv_findings[0].verdict, Verdict::HardBlock);
    assert_eq!(fv_findings[0].location.line, Some(8));

    let bl_findings: Vec<&Finding> = reporter
        .0
        .iter()
        .filter(|f| f.rule_id == "recovery.bitlocker_key")
        .collect();
    assert!(bl_findings.is_empty());
    assert_eq!(summary.hard_blocks, 5);
    assert_eq!(summary.warns, 2);
}
