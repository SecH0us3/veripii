//! PDF text is read in a child process.
//!
//! Here the child is this test binary: `pdf_worker_entry` turns it into the
//! reader when the environment asks for it. Fixtures are made by
//! `fixtures/generate_pdf.py` with reportlab and pypdf; hostile files are
//! written by hand below.

use std::io::Read;
use std::path::PathBuf;

use base64::Engine as _;
use veripii_core::ScanUnit;
use veripii_sources::StdinSource;

// Split so the self-scan does not report the test card.
#[cfg(feature = "pdf")]
const PAN: &str = concat!("45320151", "12830366");

#[cfg(feature = "pdf")]
const WORKER_ENV: &str = "VERIPII_TEST_PDF_WORKER";

/// The reader, when this binary is started as one.
#[cfg(feature = "pdf")]
#[test]
fn pdf_worker_entry() {
    if std::env::var_os(WORKER_ENV).is_none() {
        return;
    }
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).unwrap();
    // Stands for a reader killed by the memory limit or a stack overflow.
    if input.windows(12).any(|w| w == b"%crash-here%") {
        std::process::abort();
    }
    let code = veripii_sources::run_pdf_worker_with(input.as_slice(), std::io::stdout().lock());
    std::process::exit(code);
}

#[cfg(feature = "pdf")]
fn use_this_binary() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        veripii_sources::set_pdf_worker(veripii_sources::PdfWorker {
            program: std::env::current_exe().unwrap(),
            args: ["pdf_worker_entry", "--exact", "--quiet", "--test-threads=1"]
                .map(Into::into)
                .to_vec(),
            envs: vec![(WORKER_ENV.into(), "1".into())],
            timeout: std::time::Duration::from_secs(5),
        });
    });
}

fn fixture(encoded: &str) -> Vec<u8> {
    let packed = base64::engine::general_purpose::STANDARD
        .decode(encoded.split_whitespace().collect::<String>())
        .unwrap();
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(packed.as_slice())
        .read_to_end(&mut out)
        .unwrap();
    out
}

fn people() -> Vec<u8> {
    fixture(include_str!("fixtures/people.pdf.gz.b64"))
}

fn units(name: &str, bytes: &[u8]) -> Vec<ScanUnit> {
    #[cfg(feature = "pdf")]
    use_this_binary();
    StdinSource::from_reader(bytes, PathBuf::from(name)).unwrap()
}

/// Address, first line and text of every text unit.
#[cfg(feature = "pdf")]
fn texts(units: &[ScanUnit]) -> Vec<(String, String)> {
    units
        .iter()
        .filter_map(|u| match u {
            ScanUnit::Text {
                location, content, ..
            } => Some((
                location.path.display().to_string(),
                String::from_utf8_lossy(content).into_owned(),
            )),
            _ => None,
        })
        .collect()
}

fn skipped(units: &[ScanUnit]) -> Vec<(String, String)> {
    units
        .iter()
        .filter_map(|u| match u {
            ScanUnit::Skipped { location, reason } => {
                Some((location.path.display().to_string(), reason.clone()))
            }
            _ => None,
        })
        .collect()
}

#[cfg(feature = "pdf")]
#[test]
fn every_page_is_read_with_words_and_lines_in_place() {
    let found = units("doc.pdf", &people());
    let expected = [
        (
            "doc.pdf!/metadata",
            "title: Customer export\nauthor: Jane Roe\nsubject: unspecified\ncreator: anonymous\n"
                .to_string(),
        ),
        ("doc.pdf!/page-1", "Page one: nothing here\n".to_string()),
        // Words drawn apart, with no space character between them.
        (
            "doc.pdf!/page-2",
            format!("Customer: John Smith\nCard: {PAN}\nStraße Müller\n"),
        ),
        // Text in a form XObject, and invisible text as in a scan's OCR layer.
        ("doc.pdf!/page-3", format!("Stamp {PAN}\nScanned {PAN}\n")),
        // The value of a form field.
        ("doc.pdf!/page-4", format!("Payment form\n{PAN}\n")),
    ];
    let expected: Vec<(String, String)> = expected
        .into_iter()
        .map(|(a, t)| (a.to_string(), t))
        .collect();
    assert_eq!(texts(&found), expected);
    assert!(skipped(&found).is_empty());

    // Encrypted with an empty password to open it: read like any other.
    let owner_only = fixture(include_str!("fixtures/owner_only.pdf.gz.b64"));
    let found = units("o.pdf", &owner_only);
    let page_2 = texts(&found)
        .into_iter()
        .find(|(a, _)| a == "o.pdf!/page-2");
    assert_eq!(page_2.unwrap().1, expected[2].1);
}

#[cfg(feature = "pdf")]
#[test]
fn what_cannot_be_read_is_reported() {
    let reasons = |name: &str, bytes: &[u8]| -> Vec<String> {
        skipped(&units(name, bytes))
            .into_iter()
            .map(|(_, r)| r)
            .collect()
    };
    let password = fixture(include_str!("fixtures/password.pdf.gz.b64"));
    assert_eq!(reasons("p.pdf", &password), ["encrypted"]);
    let scan = fixture(include_str!("fixtures/scan.pdf.gz.b64"));
    assert_eq!(reasons("s.pdf", &scan), ["no_text"]);
    assert_eq!(reasons("g.pdf", b"%PDF-1.7\nnot really\n"), ["corrupt"]);
    // The reader dies (memory limit, stack overflow): only this file is lost.
    assert_eq!(
        reasons("c.pdf", b"%PDF-1.7\n%crash-here%\n"),
        ["parser_crash"]
    );
}

/// A PDF with one page that draws `content` and the given extra objects
/// (numbered from 6).
#[cfg(feature = "pdf")]
fn handmade(content: &[u8], resources: &str, extra: &[Vec<u8>]) -> Vec<u8> {
    let mut objects: Vec<Vec<u8>> = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 800] /Contents 4 0 R \
             /Resources << /Font << /F1 5 0 R >> {resources} >> >>"
        )
        .into_bytes(),
        stream("", content),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
    ];
    objects.extend(extra.iter().cloned());
    let mut file = b"%PDF-1.7\n".to_vec();
    let mut offsets = Vec::new();
    for (i, object) in objects.iter().enumerate() {
        offsets.push(file.len());
        file.extend(format!("{} 0 obj\n", i + 1).as_bytes());
        file.extend(object);
        file.extend(b"\nendobj\n");
    }
    let xref = file.len();
    file.extend(format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes());
    for offset in offsets {
        file.extend(format!("{offset:010} 00000 n \n").as_bytes());
    }
    file.extend(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    file
}

#[cfg(feature = "pdf")]
fn stream(dictionary: &str, content: &[u8]) -> Vec<u8> {
    let mut out = format!("<< {dictionary} /Length {} >>\nstream\n", content.len()).into_bytes();
    out.extend(content);
    out.extend(b"\nendstream");
    out
}

#[cfg(feature = "pdf")]
#[test]
fn hostile_files_lose_only_themselves() {
    let card = format!("BT /F1 12 Tf 72 700 Td ({PAN}) Tj ET");
    let form = |content: &str, next: usize| {
        stream(
            &format!(
                "/Type /XObject /Subtype /Form /BBox [0 0 600 800] \
                 /Resources << /Font << /F1 5 0 R >> /XObject << /N {next} 0 R >> >>"
            ),
            content.as_bytes(),
        )
    };

    // A form that draws itself: the library stops at a nesting depth.
    let looped = handmade(
        format!("{card} /N Do").as_bytes(),
        "/XObject << /N 6 0 R >>",
        &[form("/N Do", 6)],
    );
    let found = units("loop.pdf", &looped);
    assert!(texts(&found)[0].1.contains(PAN));
    assert!(skipped(&found).is_empty());

    // Each form draws the next one twice: 2^40 drawings. The reader is stopped.
    let forms: Vec<Vec<u8>> = (0..40)
        .map(|k| form("/N Do /N Do", 6 + k + 1))
        .chain([form(&card, 6)])
        .collect();
    let fan_out = handmade(
        format!("{card} /N Do").as_bytes(),
        "/XObject << /N 6 0 R >>",
        &forms,
    );
    let started = std::time::Instant::now();
    let found = units("fan.pdf", &fan_out);
    assert_eq!(
        skipped(&found),
        [("fan.pdf".to_string(), "limit_time".to_string())]
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(30));

    // A file cut short.
    let file = people();
    let cut = &file[..file.len() / 3];
    let found = units("cut.pdf", cut);
    assert!(!skipped(&found).is_empty() || !texts(&found).is_empty());
}

#[test]
fn text_that_mentions_the_pdf_header_is_still_text() {
    let card = concat!("45320151", "12830366");
    let notes = format!("A PDF starts with %PDF-1.7 in its header.\ncard {card}\n");
    let found = units("notes.md", notes.as_bytes());
    assert!(skipped(&found).is_empty(), "{:?}", skipped(&found));
    assert!(found.iter().any(|u| matches!(
        u,
        ScanUnit::Text { content, .. } if content == notes.as_bytes()
    )));
}

#[cfg(not(feature = "pdf"))]
#[test]
fn without_the_pdf_feature_files_are_skipped() {
    let found = units("doc.pdf", &people());
    assert_eq!(
        skipped(&found),
        [("doc.pdf".to_string(), "unsupported".to_string())]
    );
}
