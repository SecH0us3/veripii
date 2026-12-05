//! Text a PDF keeps out of view: earlier versions left by incremental
//! updates, and text that a filled box drawn later covers.
#![cfg(feature = "pdf")]

use std::io::Read;
use std::path::PathBuf;

use veripii_core::ScanUnit;
use veripii_sources::StdinSource;

const WORKER_ENV: &str = "VERIPII_TEST_PDF_WORKER";

/// The reader, when this binary is started as one.
#[test]
fn pdf_worker_entry() {
    if std::env::var_os(WORKER_ENV).is_none() {
        return;
    }
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).unwrap();
    let code = veripii_sources::run_pdf_worker_with(input.as_slice(), std::io::stdout().lock());
    std::process::exit(code);
}

fn units(name: &str, bytes: &[u8]) -> Vec<ScanUnit> {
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
    StdinSource::from_reader(bytes, PathBuf::from(name)).unwrap()
}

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

/// Addresses of text units that hold `value`.
fn holding(units: &[ScanUnit], value: &str) -> Vec<String> {
    texts(units)
        .into_iter()
        .filter(|(_, text)| text.contains(value))
        .map(|(address, _)| address)
        .collect()
}

fn text_of(units: &[ScanUnit], address: &str) -> String {
    texts(units)
        .into_iter()
        .find(|(a, _)| a == address)
        .map(|(_, t)| t)
        .unwrap_or_default()
}

fn hidden_addresses(units: &[ScanUnit]) -> Vec<String> {
    texts(units)
        .into_iter()
        .map(|(a, _)| a)
        .chain(skipped(units).into_iter().map(|(a, _)| a))
        .filter(|a| a.contains("(deleted)") || a.contains("(hidden)") || a.contains("(old "))
        .collect()
}

/// A synthetic card: 4, fourteen digits of `n`, Luhn check digit.
fn card(n: u64) -> String {
    let digits = format!("4{n:014}");
    let total: u32 = digits
        .chars()
        .rev()
        .enumerate()
        .map(|(i, c)| {
            let v = c.to_digit(10).unwrap();
            if i % 2 == 0 {
                let d = v * 2;
                if d > 9 { d - 9 } else { d }
            } else {
                v
            }
        })
        .sum();
    format!("{digits}{}", (10 - total % 10) % 10)
}

/// A PDF written by hand, with updates appended as a program saving
/// quickly does: changed objects, a new `xref` section pointing back to
/// the previous one, a new `%%EOF`.
struct Pdf {
    file: Vec<u8>,
    offsets: Vec<(usize, usize)>,
    size: usize,
    last_xref: Option<usize>,
}

impl Pdf {
    fn new() -> Self {
        Pdf {
            file: b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n".to_vec(),
            offsets: Vec::new(),
            size: 1,
            last_xref: None,
        }
    }

    fn object(&mut self, number: usize, body: &[u8]) -> &mut Self {
        self.offsets.push((number, self.file.len()));
        self.file.extend(format!("{number} 0 obj\n").as_bytes());
        self.file.extend(body);
        self.file.extend(b"\nendobj\n");
        self.size = self.size.max(number + 1);
        self
    }

    fn stream(&mut self, number: usize, content: &[u8]) -> &mut Self {
        let mut body = format!("<< /Length {} >>\nstream\n", content.len()).into_bytes();
        body.extend(content);
        body.extend(b"\nendstream");
        self.object(number, &body)
    }

    /// One page drawing object 4, with the font in object 5.
    fn one_page(&mut self, content: &[u8], info: Option<&str>) -> &mut Self {
        self.object(1, b"<< /Type /Catalog /Pages 2 0 R >>")
            .object(2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
            .object(
                3,
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R \
                  /Resources << /Font << /F1 5 0 R >> >> >>",
            )
            .stream(4, content)
            .object(
                5,
                b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
            );
        if let Some(title) = info {
            self.object(6, format!("<< /Title ({title}) >>").as_bytes());
        }
        self
    }

    /// Ends this version of the file.
    fn save(&mut self) -> &mut Self {
        let start = self.file.len();
        self.file.extend(b"xref\n");
        if self.last_xref.is_none() {
            self.file.extend(b"0 1\n0000000000 65535 f \n");
        }
        let mut offsets = std::mem::take(&mut self.offsets);
        offsets.sort();
        for (number, offset) in offsets {
            self.file
                .extend(format!("{number} 1\n{offset:010} 00000 n \n").as_bytes());
        }
        let prev = self
            .last_xref
            .map(|p| format!(" /Prev {p}"))
            .unwrap_or_default();
        let info = if self.size > 6 { " /Info 6 0 R" } else { "" };
        self.file.extend(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R{info}{prev} >>\nstartxref\n{start}\n%%EOF\n",
                self.size
            )
            .as_bytes(),
        );
        self.last_xref = Some(start);
        self
    }

    fn bytes(&self) -> Vec<u8> {
        self.file.clone()
    }
}

fn line(text: &str, y: u32) -> Vec<u8> {
    format!("BT /F1 12 Tf 72 {y} Td ({text}) Tj ET\n").into_bytes()
}

#[test]
fn a_page_replaced_by_an_update_is_read() {
    let mut before = line("Invoice 17", 700);
    before.extend(line(&format!("Card {}", card(1)), 680));
    let mut after = line("Invoice 17", 700);
    after.extend(line("Card removed", 680));
    let file = Pdf::new()
        .one_page(&before, None)
        .save()
        .stream(4, &after)
        .save()
        .bytes();
    let found = units("x.pdf", &file);
    assert_eq!(holding(&found, &card(1)), ["x.pdf!/page-1 (deleted)"]);
    assert_eq!(
        text_of(&found, "x.pdf!/page-1"),
        "Invoice 17\nCard removed\n"
    );
    // Lines still in the current version are not repeated.
    assert_eq!(
        text_of(&found, "x.pdf!/page-1 (deleted)"),
        format!("Card {}\n", card(1))
    );
    assert!(skipped(&found).is_empty(), "{:?}", skipped(&found));
}

#[test]
fn an_object_no_longer_used_is_read() {
    let mut pdf = Pdf::new();
    pdf.one_page(&line(&format!("Old {}", card(2)), 700), None)
        .save();
    pdf.stream(7, &line("New page", 700)).object(
        3,
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 7 0 R \
          /Resources << /Font << /F1 5 0 R >> >> >>",
    );
    let found = units("x.pdf", &pdf.save().bytes());
    assert_eq!(holding(&found, &card(2)), ["x.pdf!/page-1 (deleted)"]);
    assert_eq!(text_of(&found, "x.pdf!/page-1"), "New page\n");
}

#[test]
fn a_changed_title_is_read() {
    let mut pdf = Pdf::new();
    pdf.one_page(&line("Body", 700), Some(&format!("Report {}", card(3))))
        .save();
    pdf.object(6, b"<< /Title (Report) >>");
    let found = units("x.pdf", &pdf.save().bytes());
    assert_eq!(holding(&found, &card(3)), ["x.pdf!/metadata (deleted)"]);
    assert_eq!(text_of(&found, "x.pdf!/metadata"), "title: Report\n");
}

#[test]
fn a_file_without_updates_has_nothing_hidden() {
    let mut content = b"0.9 0.9 0.9 rg 60 600 300 200 re f\n".to_vec();
    content.extend(line(&format!("On a shaded box {}", card(4)), 700));
    let file = Pdf::new().one_page(&content, Some("Plain")).save().bytes();
    let found = units("x.pdf", &file);
    assert!(hidden_addresses(&found).is_empty(), "{:?}", texts(&found));
    assert_eq!(holding(&found, &card(4)), ["x.pdf!/page-1"]);

    // An update that changes nothing that is read.
    let mut pdf = Pdf::new();
    pdf.one_page(&line("Same", 700), Some("T")).save();
    pdf.object(6, b"<< /Title (T) >>");
    let found = units("y.pdf", &pdf.save().bytes());
    assert!(hidden_addresses(&found).is_empty(), "{:?}", texts(&found));
}

#[test]
fn text_under_a_black_box_is_kept_apart() {
    let mut content = line(&format!("Name Ann card {}", card(5)), 700);
    content.extend(line("Visible line", 650));
    // Covers the card only, drawn after it.
    content.extend(b"0 0 0 rg 150 695 200 16 re f\n");
    let found = units("r.pdf", &Pdf::new().one_page(&content, None).save().bytes());
    assert_eq!(holding(&found, &card(5)), ["r.pdf!/page-1 (hidden)"]);
    assert_eq!(
        text_of(&found, "r.pdf!/page-1 (hidden)"),
        format!("{}\n", card(5))
    );
    let visible = text_of(&found, "r.pdf!/page-1");
    assert!(visible.starts_with("Name Ann card "), "{visible}");
    assert!(visible.ends_with("\nVisible line\n"), "{visible}");
}

#[test]
fn boxes_that_hide_nothing_leave_text_in_place() {
    for (name, cover) in [
        // A dark background drawn first.
        ("under", "0 0 0 rg 60 690 400 30 re f\n1 1 1 rg\n"),
        // Half of the value covered.
        ("half", ""),
        // A light or see-through box drawn over text, as notes and highlights are.
        ("light", ""),
        ("clear", ""),
    ] {
        let mut content = cover.as_bytes().to_vec();
        content.extend(line(&format!("Card {}", card(6)), 700));
        match name {
            "half" => content.extend(b"0 0 0 rg 100 695 50 16 re f\n"),
            "light" => content.extend(b"1 1 0.6 rg 60 690 400 30 re f\n"),
            "clear" => content.extend(b"/GS1 gs 0 0 0 rg 60 690 400 30 re f\n"),
            _ => {}
        }
        let mut pdf = Pdf::new();
        pdf.one_page(&content, None);
        if name == "clear" {
            pdf.object(
                3,
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R \
                  /Resources << /Font << /F1 5 0 R >> /ExtGState << /GS1 7 0 R >> >> >>",
            )
            .object(7, b"<< /ca 0.3 >>");
        }
        let found = units(&format!("{name}.pdf"), &pdf.save().bytes());
        assert_eq!(
            holding(&found, &card(6)),
            [format!("{name}.pdf!/page-1")],
            "{name}: {:?}",
            texts(&found)
        );
    }
}

#[test]
fn hostile_versions_end() {
    let page = Pdf::new().one_page(&line("Body", 700), None).save().bytes();

    // Thousands of end markers.
    let mut many = page.clone();
    many.extend(b"%%EOF\n".repeat(20_000));
    many.extend(b"%\n");
    let started = std::time::Instant::now();
    let found = units("many.pdf", &many);
    assert_eq!(text_of(&found, "many.pdf!/page-1"), "Body\n");
    assert!(started.elapsed() < std::time::Duration::from_secs(10));

    // A marker inside a stream, and versions cut in the middle.
    let mut inside = Pdf::new();
    inside.one_page(&line("Body %%EOF here", 700), None).save();
    inside.stream(4, &line("Changed", 700));
    let mut file = inside.save().bytes();
    file.extend(b"garbage 1 0 obj << %%EOF\n");
    let found = units("in.pdf", &file);
    assert_eq!(text_of(&found, "in.pdf!/page-1"), "Changed\n");
    assert!(skipped(&found).is_empty(), "{:?}", skipped(&found));
}

#[test]
fn old_versions_that_take_too_long_do_not_lose_the_current_one() {
    // The first version draws a form that draws the next one twice, 2^40 times.
    let mut pdf = Pdf::new();
    pdf.one_page(b"/N Do\n", None);
    pdf.object(
        3,
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R \
          /Resources << /Font << /F1 5 0 R >> /XObject << /N 10 0 R >> >> >>",
    );
    for k in 0..40 {
        let content = b"/N Do /N Do";
        pdf.object(
            10 + k,
            &[
                format!(
                    "<< /Type /XObject /Subtype /Form /BBox [0 0 600 800] \
                     /Resources << /XObject << /N {} 0 R >> >> /Length {} >>\nstream\n",
                    11 + k,
                    content.len()
                )
                .as_bytes(),
                content,
                b"\nendstream",
            ]
            .concat(),
        );
    }
    pdf.stream(50, b"");
    pdf.save();
    pdf.stream(4, &line(&format!("Now {}", card(7)), 700));
    pdf.object(
        3,
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R \
          /Resources << /Font << /F1 5 0 R >> >> >>",
    );
    let found = units("slow.pdf", &pdf.save().bytes());
    assert_eq!(holding(&found, &card(7)), ["slow.pdf!/page-1"]);
    assert_eq!(
        skipped(&found),
        [(
            "slow.pdf!/(old versions)".to_string(),
            "old_versions".to_string()
        )]
    );
}

#[test]
fn old_versions_over_the_budget_do_not_lose_the_current_one() {
    let mut before = line("Invoice 17", 700);
    before.extend(line(&format!("Card {}", card(8)), 680));
    let file = Pdf::new()
        .one_page(&before, None)
        .save()
        .stream(4, &line("Invoice 17", 700))
        .save()
        .bytes();
    // Room for the current page (number and "Invoice 17\n") only.
    let budget: u64 = 4 + 11;
    let mut input = budget.to_le_bytes().to_vec();
    input.extend(&file);
    let mut output = Vec::new();
    assert_eq!(
        veripii_sources::run_pdf_worker_with(input.as_slice(), &mut output),
        0
    );
    let text = String::from_utf8_lossy(&output);
    assert!(text.contains("Invoice 17"), "{text}");
    assert!(!text.contains(&card(8)));
    assert!(text.ends_with("old_versions"), "{text}");
}
