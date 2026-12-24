#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::time::Instant;

use base64::Engine as _;
use veripii_core::sensitive::hash_redacted_line;
use veripii_core::{
    Finding, Location, NoopVerifier, ProgressEvent, ProgressSink, ReportError, Reporter, Rule,
    ScanConfig, ScanEngine, ScanSummary, ScanUnit, Source, SourceError,
};

struct NullProgress;
impl ProgressSink for NullProgress {
    fn emit(&self, _event: ProgressEvent) {}
}

struct VecSource(Vec<(PathBuf, Vec<u8>)>);
impl Source for VecSource {
    fn name(&self) -> &'static str {
        "test"
    }
    fn stream(
        &self,
    ) -> Result<Box<dyn Iterator<Item = Result<ScanUnit, SourceError>> + Send>, SourceError> {
        let items = self.0.clone().into_iter().map(|(path, content)| {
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
        Ok(Box::new(items))
    }
}

struct CollectRep(Vec<Finding>);
impl Reporter for CollectRep {
    fn write_finding(&mut self, finding: &Finding) -> Result<(), ReportError> {
        self.0.push(finding.clone());
        Ok(())
    }
    fn finish(&mut self, _summary: &ScanSummary) -> Result<(), ReportError> {
        Ok(())
    }
}

#[test]
fn lazy_decoded_token_redaction_hash_matches_and_long_clean_url_line_is_fast() {
    let (_, rules) = veripii_rules::load_default_rules_and_categories();
    let validators = veripii_validators::default_validators();
    let engine = ScanEngine::new(rules, validators);

    // 1. Real finding via URL-encoded token, JWT, and Base64 must match hash_redacted_line.
    let url_line = b"redirect=https%3A%2F%2Fexample.com%2F%3Femail%3Dalice%40acme-corp.io&ok=1";
    let jwt_payload =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"email":"bob@acme-corp.io"}"#);
    let jwt_hdr = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#);
    let jwt_tok = format!("{jwt_hdr}.{jwt_payload}.sig");
    let jwt_line = format!("auth=Bearer {jwt_tok} user=test");
    let b64_tok = base64::engine::general_purpose::STANDARD.encode(b"email=carol@acme-corp.io");
    let b64_line = format!("blob={b64_tok}");

    let src = VecSource(vec![
        (PathBuf::from("url.txt"), url_line.to_vec()),
        (PathBuf::from("jwt.txt"), jwt_line.as_bytes().to_vec()),
    ]);
    let mut rep = CollectRep(Vec::new());
    engine
        .run(
            &src,
            &NoopVerifier,
            &NullProgress,
            &mut rep,
            &ScanConfig::default(),
        )
        .unwrap();

    let b64_src = VecSource(vec![(
        PathBuf::from("b64.txt"),
        b64_line.as_bytes().to_vec(),
    )]);
    let b64_cfg = ScanConfig {
        decode_base64: true,
        ..ScanConfig::default()
    };
    engine
        .run(&b64_src, &NoopVerifier, &NullProgress, &mut rep, &b64_cfg)
        .unwrap();

    let url_f = rep
        .0
        .iter()
        .find(|f| f.location.path == Path::new("url.txt") && f.rule_id == "contact.email")
        .expect("url finding");
    assert_eq!(
        url_f.redacted_line_hash.as_deref(),
        Some(hash_redacted_line("<REDACTED>").as_str())
    );

    let jwt_f = rep
        .0
        .iter()
        .find(|f| f.location.path == Path::new("jwt.txt") && f.rule_id == "contact.email")
        .expect("jwt finding");
    assert_eq!(
        jwt_f.redacted_line_hash.as_deref(),
        Some(hash_redacted_line("auth=Bearer <REDACTED> user=test").as_str())
    );

    let b64_f = rep
        .0
        .iter()
        .find(|f| f.location.path == Path::new("b64.txt") && f.rule_id == "contact.email")
        .expect("b64 finding");
    assert_eq!(
        b64_f.redacted_line_hash.as_deref(),
        Some(hash_redacted_line("blob=<REDACTED>").as_str())
    );

    // 2. ~250 KB line with thousands of URL-encoded tokens and 0 findings must complete < 100ms.
    let mut big_js = String::with_capacity(260_000);
    for i in 0..4000 {
        big_js.push_str(&format!("&k{i}=hello%20world%2Fpath%3Fv%3D{i}"));
    }
    let big_src = VecSource(vec![(PathBuf::from("bundle.min.js"), big_js.into_bytes())]);
    let mut big_rep = CollectRep(Vec::new());
    let t0 = Instant::now();
    engine
        .run(
            &big_src,
            &NoopVerifier,
            &NullProgress,
            &mut big_rep,
            &ScanConfig::default(),
        )
        .unwrap();
    let elapsed = t0.elapsed();
    assert!(big_rep.0.is_empty());
    assert!(
        elapsed.as_millis() < 100,
        "expected < 100ms for 250KB URL-encoded clean line, took {elapsed:?}"
    );
}

#[test]
fn redaction_with_only_email_still_masks_other_rules_including_context_prefilters() {
    let (_, all_rules) = veripii_rules::load_default_rules_and_categories();
    let only_email: Vec<Rule> = all_rules
        .iter()
        .filter(|r| r.id == "contact.email")
        .cloned()
        .collect();
    let engine = ScanEngine::new(only_email, veripii_validators::default_validators())
        .with_all_rules_context(&all_rules);

    // Line contains email + PAN + FileVault-shaped key (without "recovery" keyword on this line).
    // veripii:allow pci.pan reason="synthetic test vector"
    let line = b"user=alice@acme-corp.io card=4532015112830366 key=ABCD-EFGH-IJKL-MNOP-QRST-UVWX";
    let src = VecSource(vec![(PathBuf::from("mixed.txt"), line.to_vec())]);
    let mut rep = CollectRep(Vec::new());
    engine
        .run(
            &src,
            &NoopVerifier,
            &NullProgress,
            &mut rep,
            &ScanConfig::default(),
        )
        .unwrap();

    let email_f = rep
        .0
        .iter()
        .find(|f| f.rule_id == "contact.email")
        .expect("email finding");
    assert_eq!(
        email_f.redacted_line_hash.as_deref(),
        Some(hash_redacted_line("user=<REDACTED> card=<REDACTED> key=<REDACTED>").as_str())
    );
}
