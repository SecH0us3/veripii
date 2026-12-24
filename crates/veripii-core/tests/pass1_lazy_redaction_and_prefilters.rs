#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::time::Instant;

use base64::Engine as _;
use regex::bytes::Regex;
use veripii_core::sensitive::hash_redacted_line;
use veripii_core::{
    BaseVerdict, CategoryId, Finding, Location, NoopVerifier, ProgressEvent, ProgressSink,
    ReportError, Reporter, Rule, RuleTestCases, ScanConfig, ScanEngine, ScanSummary, ScanUnit,
    Source, SourceError,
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

fn custom_rule(id: &str, pattern: &str) -> Rule {
    Rule {
        id: id.to_string(),
        category: CategoryId::CONTACT,
        description: format!("custom test rule {id}"),
        prefilter_literals: Vec::new(),
        pattern: Regex::new(pattern).expect("valid custom regex"),
        validator_id: None,
        context_keywords: Vec::new(),
        base_verdict: BaseVerdict::HardBlockIfValid,
        test_cases: RuleTestCases {
            positive: Vec::new(),
            negative: Vec::new(),
        },
    }
}

#[test]
fn custom_rules_with_cyrillic_stay_in_unicode_set_and_redact_properly() {
    let (_, mut rules) = veripii_rules::load_default_rules_and_categories();
    rules.push(custom_rule("custom.mrn", r"MRN.{1,3}[0-9]{5}\b"));
    rules.push(custom_rule("custom.pid", r"PID[^0-9]{1,2}[0-9]{6}\b"));
    rules.push(custom_rule("custom.hash_id", r"\b#[0-9]{7}\b"));

    let engine = ScanEngine::new(rules.clone(), veripii_validators::default_validators())
        .with_all_rules_context(&rules);

    let src = VecSource(vec![
        (
            PathBuf::from("mrn.txt"),
            "номер MRNжжж12345".as_bytes().to_vec(),
        ),
        (
            PathBuf::from("pid.txt"),
            "карта PIDжж654321".as_bytes().to_vec(),
        ),
        (
            PathBuf::from("hash.txt"),
            "заказж#7654321".as_bytes().to_vec(),
        ),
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

    assert!(
        rep.0
            .iter()
            .any(|f| f.rule_id == "custom.mrn" && f.location.path == Path::new("mrn.txt")),
        "expected custom.mrn to match on Cyrillic UTF-8 chars: {:?}",
        rep.0
    );
    assert!(
        rep.0
            .iter()
            .any(|f| f.rule_id == "custom.pid" && f.location.path == Path::new("pid.txt")),
        "expected custom.pid to match on Cyrillic UTF-8 chars: {:?}",
        rep.0
    );
    assert!(
        rep.0
            .iter()
            .any(|f| f.rule_id == "custom.hash_id" && f.location.path == Path::new("hash.txt")),
        "expected custom.hash_id to match with \\b before # after Cyrillic: {:?}",
        rep.0
    );
}

#[test]
fn custom_rule_with_cyrillic_redacts_contact_email_line_hash_and_fingerprint() {
    let (_, mut all_rules) = veripii_rules::load_default_rules_and_categories();
    all_rules.push(custom_rule("custom.mrn", r"MRN.{1,3}[0-9]{5}\b"));

    let line = "contact admin@corp.io ref MRNжжж12345".as_bytes().to_vec();
    let expected_hash = hash_redacted_line("contact <REDACTED> ref <REDACTED>");

    // Baseline: only email rule + custom rule both active.
    let engine_all = ScanEngine::new(all_rules.clone(), veripii_validators::default_validators())
        .with_all_rules_context(&all_rules);
    let mut rep_all = CollectRep(Vec::new());
    engine_all
        .run(
            &VecSource(vec![(PathBuf::from("line.txt"), line.clone())]),
            &NoopVerifier,
            &NullProgress,
            &mut rep_all,
            &ScanConfig::default(),
        )
        .unwrap();
    let email_all = rep_all
        .0
        .iter()
        .find(|f| f.rule_id == "contact.email")
        .expect("baseline contact.email finding");
    assert_eq!(
        email_all.redacted_line_hash.as_deref(),
        Some(expected_hash.as_str())
    );

    // --only contact.email with all_rules context (including custom.mrn in RedactionPrefilter).
    let only_email: Vec<Rule> = all_rules
        .iter()
        .filter(|r| r.id == "contact.email")
        .cloned()
        .collect();
    let engine_only_email = ScanEngine::new(only_email, veripii_validators::default_validators())
        .with_all_rules_context(&all_rules);
    let mut rep_only = CollectRep(Vec::new());
    engine_only_email
        .run(
            &VecSource(vec![(PathBuf::from("line.txt"), line)]),
            &NoopVerifier,
            &NullProgress,
            &mut rep_only,
            &ScanConfig::default(),
        )
        .unwrap();
    let email_only = rep_only
        .0
        .iter()
        .find(|f| f.rule_id == "contact.email")
        .expect("only-email contact.email finding");

    assert_eq!(
        email_only.redacted_line_hash.as_deref(),
        Some(expected_hash.as_str())
    );
    assert_eq!(
        email_only.redacted.fingerprint,
        email_all.redacted.fingerprint
    );
}
