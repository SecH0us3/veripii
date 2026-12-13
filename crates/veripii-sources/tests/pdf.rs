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

#[cfg(feature = "pdf")]
#[test]
fn extracts_embedded_files_from_pdf_catalog_and_annotations() {
    let csv = format!("name,card\nAlice,{PAN}\n");
    let annot_txt = "email: bob@acme.com\n";
    let objects: Vec<Vec<u8>> = vec![
        b"<< /Type /Catalog /Pages 2 0 R /Names 6 0 R >>".to_vec(), // 1
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),     // 2
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 800] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> /Annots [10 0 R] >>".to_vec(), // 3
        stream("", b"BT /F1 12 Tf 72 700 Td (Cover page) Tj ET"),   // 4
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(), // 5
        b"<< /EmbeddedFiles 7 0 R >>".to_vec(),                      // 6
        b"<< /Names [(secret.csv) 8 0 R] >>".to_vec(),               // 7
        b"<< /Type /Filespec /F (secret.csv) /UF (secret.csv) /EF << /F 9 0 R /UF 9 0 R >> >>".to_vec(), // 8
        stream("/Type /EmbeddedFile", csv.as_bytes()),               // 9
        b"<< /Type /Annot /Subtype /FileAttachment /Rect [0 0 10 10] /FS 11 0 R >>".to_vec(), // 10
        b"<< /Type /Filespec /F (note.txt) /EF << /F 12 0 R >> >>".to_vec(), // 11
        stream("/Type /EmbeddedFile", annot_txt.as_bytes()),         // 12
    ];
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

    let found = units("bundle.pdf", &file);
    let all_texts = texts(&found);
    assert!(
        all_texts
            .iter()
            .any(|(p, t)| p == "bundle.pdf!/secret.csv" && t.contains(PAN)),
        "expected secret.csv attachment, got: {all_texts:?}"
    );
    assert!(
        all_texts
            .iter()
            .any(|(p, t)| p == "bundle.pdf!/note.txt" && t.contains("bob@acme.com")),
        "expected note.txt attachment, got: {all_texts:?}"
    );
    assert!(skipped(&found).is_empty(), "skipped={:?}", skipped(&found));
}

#[cfg(feature = "pdf")]
#[test]
fn ocr_reads_scanned_pdf_page_without_text_layer() {
    fn glyph(ch: char) -> [u8; 7] {
        match ch {
            '0' => [
                0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110,
            ],
            '1' => [
                0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
            ],
            '2' => [
                0b01110, 0b10001, 0b00001, 0b00110, 0b01000, 0b10000, 0b11111,
            ],
            '3' => [
                0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110,
            ],
            '4' => [
                0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010,
            ],
            '5' => [
                0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110,
            ],
            '6' => [
                0b01110, 0b10000, 0b11110, 0b10001, 0b10001, 0b10001, 0b01110,
            ],
            '8' => [
                0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110,
            ],
            _ => [0; 7],
        }
    }

    // Draw digits as filled rectangles only (no text operators -> no text layer).
    let mut ops = String::from("0 0 0 rg\n");
    let cell = 4.0f32;
    let start_x = 40.0f32;
    let base_y = 400.0f32;
    for (idx, ch) in PAN.chars().enumerate() {
        let bits = glyph(ch);
        let ox = start_x + (idx as f32) * 28.0;
        for (row, &mask) in bits.iter().enumerate() {
            for col in 0..5 {
                if (mask >> (4 - col)) & 1 == 1 {
                    let x = ox + (col as f32) * cell;
                    let y = base_y + ((6 - row) as f32) * cell;
                    ops.push_str(&format!("{x} {y} {cell} {cell} re f\n"));
                }
            }
        }
    }
    let pdf = handmade(ops.as_bytes(), "", &[]);
    let found = units("scan_card.pdf", &pdf);
    if skipped(&found).iter().any(|(_, r)| r == "no_text") {
        // Only possible when no OCR backend is available in the environment.
        if cfg!(target_os = "macos") && std::env::var_os("VERIPII_TESSERACT_BIN").is_none() {
            panic!("macOS should OCR the scanned PDF page");
        }
        return;
    }
    let all_texts = texts(&found);
    let ocr_text = all_texts
        .iter()
        .find_map(|(p, t)| (p == "scan_card.pdf!/page-1 (ocr)").then_some(t.as_str()))
        .expect("expected page-1 (ocr) text unit");
    let digits: String = ocr_text.chars().filter(char::is_ascii_digit).collect();
    assert!(
        digits.contains(PAN),
        "expected scanned PDF OCR digits to contain {PAN}, got {ocr_text:?}"
    );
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

#[cfg(feature = "pdf")]
#[test]
fn corrupted_pdf_attachment_and_ocr_page_limit_are_reported_as_skipped() {
    // 1. PDF with a broken /Filter /FlateDecode attachment stream must emit Skipped("corrupt").
    let objects: Vec<Vec<u8>> = vec![
        b"<< /Type /Catalog /Pages 2 0 R /Names 6 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 800] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>".to_vec(),
        stream("", b"BT /F1 12 Tf 72 700 Td (Cover page) Tj ET"),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
        b"<< /EmbeddedFiles 7 0 R >>".to_vec(),
        b"<< /Names [(broken.bin) 8 0 R] >>".to_vec(),
        b"<< /Type /Filespec /F (broken.bin) /EF << /F 9 0 R >> >>".to_vec(),
        stream("/Type /EmbeddedFile /Filter /ASCIIHexDecode", b"not-valid-hex!!"),
    ];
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

    let found = units("broken_attach.pdf", &file);
    assert!(
        skipped(&found)
            .iter()
            .any(|(p, r)| p == "broken_attach.pdf!/broken.bin" && r == "corrupt"),
        "expected skipped corrupt attachment, got skipped={:?}",
        skipped(&found)
    );

    // 2. A 21-page scanned PDF (without text layers) must emit PAGE_SKIPPED("limit_entries")
    // from the worker beyond MAX_OCR_PDF_PAGES (20) so it never silently looks fully checked.
    let mut page_objs: Vec<Vec<u8>> = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        Vec::new(), // placeholder for /Pages
        stream("", b"0 0 0 rg 10 10 20 20 re f"),
    ];
    let mut kids = String::new();
    for i in 0..21 {
        let obj_id = 4 + i;
        kids.push_str(&format!("{obj_id} 0 R "));
        page_objs.push(
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Contents 3 0 R >>".to_vec(),
        );
    }
    page_objs[1] = format!("<< /Type /Pages /Kids [{kids}] /Count 21 >>").into_bytes();

    let mut scan_pdf = b"%PDF-1.7\n".to_vec();
    let mut scan_offsets = Vec::new();
    for (i, object) in page_objs.iter().enumerate() {
        scan_offsets.push(scan_pdf.len());
        scan_pdf.extend(format!("{} 0 obj\n", i + 1).as_bytes());
        scan_pdf.extend(object);
        scan_pdf.extend(b"\nendobj\n");
    }
    let scan_xref = scan_pdf.len();
    scan_pdf.extend(format!("xref\n0 {}\n0000000000 65535 f \n", page_objs.len() + 1).as_bytes());
    for offset in scan_offsets {
        scan_pdf.extend(format!("{offset:010} 00000 n \n").as_bytes());
    }
    scan_pdf.extend(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{scan_xref}\n%%EOF\n",
            page_objs.len() + 1
        )
        .as_bytes(),
    );

    let mut worker_in = Vec::with_capacity(8 + scan_pdf.len());
    worker_in.extend_from_slice(&(64 * 1024 * 1024u64).to_le_bytes());
    worker_in.extend_from_slice(&scan_pdf);
    let mut worker_out = Vec::new();
    let exit_code = veripii_sources::run_pdf_worker_with(worker_in.as_slice(), &mut worker_out);
    assert_eq!(exit_code, 0);
    assert!(
        worker_out
            .windows(b"limit_entries".len())
            .any(|w| w == b"limit_entries"),
        "expected limit_entries frame in 21-page scanned PDF worker output"
    );
}

#[cfg(feature = "pdf")]
#[test]
fn pdf_with_text_page_and_blank_page_does_not_mark_blank_page_skipped() {
    let objects: Vec<Vec<u8>> = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 800] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>".to_vec(),
        stream("", b"BT /F1 12 Tf 72 700 Td (Cover page) Tj ET"),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
        // Second page has a blank white box (no text layer, OCR yields Empty).
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 7 0 R >>".to_vec(),
        stream("", b"1 1 1 rg 0 0 200 200 re f"),
    ];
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

    let found = units("with_blank.pdf", &file);
    assert!(
        texts(&found)
            .iter()
            .any(|(p, t)| p == "with_blank.pdf!/page-1" && t.contains("Cover page")),
        "expected page-1 text, got {:?}",
        texts(&found)
    );
    let sk = skipped(&found);
    if sk.iter().any(|(_, r)| r == "ocr_unavailable") {
        return;
    }
    assert!(
        sk.is_empty(),
        "blank page inspected cleanly by OCR must not be marked skipped: {sk:?}"
    );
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
