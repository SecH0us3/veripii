//! Text of office files that a reader does not see: deleted revisions,
//! hidden runs and sheets, alternative text, defined names, embedded objects.

use std::io::{Cursor, Write};
use std::path::PathBuf;

use veripii_core::ScanUnit;
use veripii_sources::StdinSource;
use zip::write::SimpleFileOptions;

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

fn zip_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in entries {
        writer
            .start_file(*name, SimpleFileOptions::default())
            .unwrap();
        writer.write_all(data).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

fn units(name: &str, bytes: &[u8]) -> Vec<ScanUnit> {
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

const W: &str = r#"xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing""#;

fn docx(body: &str, extra: &[(&str, &[u8])]) -> Vec<u8> {
    let document =
        format!(r#"<?xml version="1.0"?><w:document {W}><w:body>{body}</w:body></w:document>"#);
    let mut entries: Vec<(&str, &[u8])> = vec![("word/document.xml", document.as_bytes())];
    entries.extend_from_slice(extra);
    zip_of(&entries)
}

#[test]
fn deleted_and_hidden_word_text_is_kept_apart() {
    let body = format!(
        r#"<w:p><w:r><w:t>Visible </w:t></w:r><w:del w:id="1" w:author="Ann"><w:r><w:delText>gone {}</w:delText></w:r></w:del><w:r><w:t>end</w:t></w:r></w:p>
<w:p><w:r><w:rPr><w:vanish/></w:rPr><w:t>secret {}</w:t></w:r><w:r><w:t>shown</w:t></w:r></w:p>
<w:p><w:r><w:rPr><w:vanish w:val="false"/></w:rPr><w:t>not hidden</w:t></w:r></w:p>
<w:p><w:moveFrom w:id="2"><w:r><w:t>moved {}</w:t></w:r></w:moveFrom></w:p>"#,
        card(1),
        card(2),
        card(3)
    );
    let found = units("a.docx", &docx(&body, &[]));
    assert_eq!(
        holding(&found, &card(1)),
        ["a.docx!/word/document.xml (deleted)"]
    );
    assert_eq!(
        holding(&found, &card(2)),
        ["a.docx!/word/document.xml (hidden)"]
    );
    assert_eq!(
        holding(&found, &card(3)),
        ["a.docx!/word/document.xml (deleted)"]
    );
    let visible = &texts(&found)
        .into_iter()
        .find(|(a, _)| a == "a.docx!/word/document.xml")
        .unwrap()
        .1;
    assert_eq!(visible, "Visible Ann end\nshown\nnot hidden\n");
}

#[test]
fn alternative_text_of_pictures_is_read() {
    let body = format!(
        r#"<w:p><w:r><w:drawing><wp:inline><wp:docPr id="1" name="Picture 1" descr="alt {}" title="title {}"/></wp:inline></w:drawing></w:r></w:p>"#,
        card(4),
        card(5)
    );
    let found = units("a.docx", &docx(&body, &[]));
    assert_eq!(holding(&found, &card(4)), ["a.docx!/word/document.xml"]);
    assert_eq!(holding(&found, &card(5)), ["a.docx!/word/document.xml"]);
}

const X: &str = r#"xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships""#;

#[test]
fn hidden_sheets_and_defined_names_are_read() {
    let workbook = format!(
        r#"<?xml version="1.0"?><workbook {X}><sheets><sheet name="Shown" sheetId="1" r:id="rId1"/><sheet name="Hid" sheetId="2" state="hidden" r:id="rId2"/><sheet name="Gone" sheetId="3" state="veryHidden" r:id="rId3"/></sheets><definedNames><definedName name="secret" hidden="1">"{}"</definedName></definedNames></workbook>"#,
        card(6)
    );
    let rels = r#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="ws" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="ws" Target="worksheets/sheet2.xml"/><Relationship Id="rId3" Type="ws" Target="worksheets/sheet3.xml"/></Relationships>"#;
    let sheet = |value: &str| {
        format!(
            r#"<?xml version="1.0"?><worksheet {X}><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>{value}</t></is></c></row></sheetData></worksheet>"#
        )
    };
    let (one, two, three) = (sheet("plain"), sheet(&card(7)), sheet(&card(8)));
    let book = zip_of(&[
        ("xl/workbook.xml", workbook.as_bytes()),
        ("xl/_rels/workbook.xml.rels", rels.as_bytes()),
        ("xl/worksheets/sheet1.xml", one.as_bytes()),
        ("xl/worksheets/sheet2.xml", two.as_bytes()),
        ("xl/worksheets/sheet3.xml", three.as_bytes()),
    ]);
    let found = units("b.xlsx", &book);
    assert_eq!(holding(&found, &card(6)), ["b.xlsx!/xl/workbook.xml"]);
    assert_eq!(holding(&found, &card(7)), ["b.xlsx!/Hid (hidden)"]);
    assert_eq!(holding(&found, &card(8)), ["b.xlsx!/Gone (hidden)"]);
    assert_eq!(holding(&found, "plain"), ["b.xlsx!/Shown"]);
}

#[test]
fn deleted_opendocument_changes_are_kept_apart() {
    let content = format!(
        r#"<?xml version="1.0"?><office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"><office:body><office:text><text:tracked-changes><text:changed-region text:id="c1"><text:deletion><text:p>removed {}</text:p></text:deletion></text:changed-region></text:tracked-changes><text:p>kept</text:p></office:text></office:body></office:document-content>"#,
        card(9)
    );
    let odt = zip_of(&[
        ("mimetype", b"application/vnd.oasis.opendocument.text"),
        ("content.xml", content.as_bytes()),
    ]);
    let found = units("c.odt", &odt);
    assert_eq!(holding(&found, &card(9)), ["c.odt!/content.xml (deleted)"]);
    assert_eq!(holding(&found, "kept"), ["c.odt!/content.xml"]);
}

fn compound(streams: &[(&str, &[u8])]) -> Vec<u8> {
    let mut file = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
    for (name, data) in streams {
        let mut stream = file.create_stream(format!("/{name}")).unwrap();
        stream.write_all(data).unwrap();
    }
    file.flush().unwrap();
    file.into_inner().into_inner()
}

/// An `\x01Ole10Native` stream as Word writes it for an inserted file.
fn native(path: &str, data: &[u8]) -> Vec<u8> {
    let mut body = 2u16.to_le_bytes().to_vec();
    body.extend(b"Label\0");
    body.extend(path.as_bytes());
    body.push(0);
    body.extend([0, 0, 3, 0]);
    body.extend(4u32.to_le_bytes());
    body.extend(b"tmp\0");
    body.extend((data.len() as u32).to_le_bytes());
    body.extend(data);
    let mut stream = (body.len() as u32).to_le_bytes().to_vec();
    stream.extend(body);
    stream
}

#[test]
fn files_inside_embedded_objects_are_read() {
    let csv = format!("name,card\nAnn,{}\n", card(10));
    let inserted = compound(&[
        ("\u{1}CompObj", b"metadata"),
        (
            "\u{1}Ole10Native",
            &native("C:\\Users\\a\\people.csv", csv.as_bytes()),
        ),
    ]);
    let inner_sheet = zip_of(&[("notes.txt", card(11).as_bytes())]);
    let package = compound(&[("Package", &inner_sheet)]);
    let old_book = compound(&[("Workbook", b"\x09\x08 BIFF records")]);
    let document = docx(
        "<w:p><w:r><w:t>text</w:t></w:r></w:p>",
        &[
            ("word/embeddings/oleObject1.bin", &inserted),
            ("word/embeddings/oleObject2.bin", &package),
            ("word/embeddings/oleObject3.bin", &old_book),
        ],
    );
    let found = units("d.docx", &document);
    assert_eq!(
        holding(&found, &card(10)),
        ["d.docx!/word/embeddings/oleObject1.bin!/people.csv"]
    );
    assert_eq!(
        holding(&found, &card(11)),
        ["d.docx!/word/embeddings/oleObject2.bin!/Package!/notes.txt"]
    );
    // An old workbook is not read, as before.
    assert_eq!(
        skipped(&found),
        [(
            "d.docx!/word/embeddings/oleObject3.bin".to_string(),
            "binary".to_string()
        )]
    );
}

#[test]
fn a_compound_file_on_its_own_is_not_opened() {
    let old_book = compound(&[("Workbook", b"\x09\x08 BIFF records")]);
    let found = units("old.xls", &old_book);
    assert!(texts(&found).is_empty());
    assert!(!skipped(&found).iter().any(|(a, _)| a.contains('!')));
}

#[test]
fn damaged_embedded_objects_end() {
    let csv = b"name\nAnn\n";
    let good = compound(&[("\u{1}Ole10Native", &native("p.csv", csv))]);
    for cut in [8, 100, 512, 1000, good.len() - 1] {
        let document = docx("", &[("word/embeddings/oleObject1.bin", &good[..cut])]);
        let found = units("e.docx", &document);
        assert!(
            skipped(&found)
                .iter()
                .all(|(_, r)| r == "corrupt" || r == "binary"),
            "{:?}",
            skipped(&found)
        );
    }
    let mut lying = native("p.csv", csv);
    let at = lying.len() - csv.len() - 4;
    lying[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    let object = compound(&[("\u{1}Ole10Native", &lying)]);
    let found = units(
        "f.docx",
        &docx("", &[("word/embeddings/oleObject1.bin", &object)]),
    );
    assert_eq!(
        skipped(&found),
        [(
            "f.docx!/word/embeddings/oleObject1.bin!/\u{1}Ole10Native".replace('\u{1}', "?"),
            "binary".to_string()
        )]
    );
}
