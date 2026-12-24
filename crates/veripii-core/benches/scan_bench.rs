#![forbid(unsafe_code)]

use std::path::PathBuf;

use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use veripii_core::{
    Finding, Location, NoopVerifier, ProgressEvent, ProgressSink, ReportError, Reporter,
    ScanConfig, ScanEngine, ScanSummary, ScanUnit, Source, SourceError,
};

struct NullProgress;
impl ProgressSink for NullProgress {
    fn emit(&self, _event: ProgressEvent) {}
}

struct NullReporter;
impl Reporter for NullReporter {
    fn write_finding(&mut self, _finding: &Finding) -> Result<(), ReportError> {
        Ok(())
    }
    fn finish(&mut self, _summary: &ScanSummary) -> Result<(), ReportError> {
        Ok(())
    }
}

struct MemSource(Vec<(PathBuf, Vec<u8>)>);
impl Source for MemSource {
    fn name(&self) -> &'static str {
        "bench"
    }
    fn stream(
        &self,
    ) -> Result<Box<dyn Iterator<Item = Result<ScanUnit, SourceError>> + Send>, SourceError> {
        let iter = self.0.clone().into_iter().map(|(path, content)| {
            Ok(ScanUnit::Text {
                location: Location {
                    path,
                    line: None,
                    column: None,
                    commit_oid: None,
                    is_binary: false,
                    container: None,
                },
                content,
                added_lines: None,
                csv_header: None,
            })
        });
        Ok(Box::new(iter))
    }
}

fn bench_scan(c: &mut Criterion) {
    let (_cats, rules) = veripii_rules::load_default_rules_and_categories();
    let validators = veripii_validators::default_validators();
    let engine = ScanEngine::new(rules, validators);

    let clean_content: Vec<u8> = (0..1000)
        .map(|i| format!("let value_{i} = compute_hash(input_buf, {i});\n"))
        .collect::<String>()
        .into_bytes();
    let clean_src = MemSource(vec![(PathBuf::from("src/clean.rs"), clean_content)]);

    let mixed_content: Vec<u8> = (0..1000)
        .map(|i| match i % 10 {
            0 => format!("customer_email_{i} = \"alice.{i}@acme-corp.io\";\n"),
            // veripii:allow pci.pan reason="synthetic benchmark vector"
            1 => format!("card_pan_{i} = \"4532015112830366\"; // visa\n"),
            2 => format!("pesel={i:02}010112349\n"),
            _ => format!("let normal_line_{i} = process_item({i});\n"),
        })
        .collect::<String>()
        .into_bytes();
    let mixed_src = MemSource(vec![(PathBuf::from("src/mixed.rs"), mixed_content)]);
    let mixed_cfg = ScanConfig {
        custom_synthetic_values: (0..50).map(|i| format!("SYNTHETIC-VAL-{i:04}")).collect(),
        ..ScanConfig::default()
    };

    let unit_50_lines: Vec<u8> = (0..50)
        .map(|i| format!("fn step_{i}(x: u64) -> u64 {{ x.wrapping_add({i}) }}\n"))
        .collect::<String>()
        .into_bytes();
    let multi_src = MemSource(
        (0..200)
            .map(|i| {
                (
                    PathBuf::from(format!("src/mod_{i}.rs")),
                    unit_50_lines.clone(),
                )
            })
            .collect(),
    );

    let default_cfg = ScanConfig::default();
    let verifier = NoopVerifier;
    let progress = NullProgress;

    c.bench_function("scan_1000_clean_lines", |b| {
        b.iter(|| {
            let mut rep = NullReporter;
            let s = engine
                .run(
                    black_box(&clean_src),
                    &verifier,
                    &progress,
                    &mut rep,
                    &default_cfg,
                )
                .unwrap();
            black_box(s);
        })
    });

    c.bench_function("scan_1000_mixed_pii_lines", |b| {
        b.iter(|| {
            let mut rep = NullReporter;
            let s = engine
                .run(
                    black_box(&mixed_src),
                    &verifier,
                    &progress,
                    &mut rep,
                    &mixed_cfg,
                )
                .unwrap();
            black_box(s);
        })
    });

    c.bench_function("scan_200_units", |b| {
        b.iter(|| {
            let mut rep = NullReporter;
            let s = engine
                .run(
                    black_box(&multi_src),
                    &verifier,
                    &progress,
                    &mut rep,
                    &default_cfg,
                )
                .unwrap();
            black_box(s);
        })
    });

    let mut minified_js = String::with_capacity(260_000);
    for i in 0..4000 {
        minified_js.push_str(&format!("&p{i}=hello%20world%2Fpath%3Fv%3D{i}"));
    }
    let minified_js_src = MemSource(vec![(
        PathBuf::from("dist/app.min.js"),
        minified_js.into_bytes(),
    )]);
    c.bench_function("scan_minified_js_url_tokens_clean", |b| {
        b.iter(|| {
            let mut rep = NullReporter;
            let s = engine
                .run(
                    black_box(&minified_js_src),
                    &verifier,
                    &progress,
                    &mut rep,
                    &default_cfg,
                )
                .unwrap();
            black_box(s);
        })
    });
}

criterion_group!(benches, bench_scan);
criterion_main!(benches);
