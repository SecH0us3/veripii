//! Archives and office files are opened and their contents become scan units.

use std::io::{Cursor, Write};
use std::path::PathBuf;

use veripii_core::{ScanUnit, Source};
use veripii_sources::{FsSource, StdinSource};
use zip::write::SimpleFileOptions;

// Split so the self-scan does not report the test card.
const PAN: &str = concat!("45320151", "12830366");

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

fn tar_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (name, data) in entries {
        let mut header = tar::Header::new_ustar();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, name, *data).unwrap();
    }
    builder.into_inner().unwrap()
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn units(name: &str, bytes: &[u8]) -> Vec<ScanUnit> {
    StdinSource::from_reader(bytes, PathBuf::from(name)).unwrap()
}

/// (address, content) of every text unit.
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

fn text_at(units: &[ScanUnit], address: &str) -> String {
    let all = texts(units);
    all.iter()
        .find(|(a, _)| a == address)
        .unwrap_or_else(|| panic!("no unit at {address}: {all:?}"))
        .1
        .clone()
}

#[test]
fn zip_tar_gzip_and_nesting_are_opened() {
    let data = format!("card {PAN}\n");
    let inner = zip_of(&[("deep/data.txt", data.as_bytes())]);
    let found = units("a.zip", &zip_of(&[("inner.zip", &inner)]));
    assert_eq!(text_at(&found, "a.zip!/inner.zip!/deep/data.txt"), data);
    // The `binary.*` rule still sees the archive itself.
    assert!(
        found
            .iter()
            .any(|u| matches!(u, ScanUnit::BinaryArtifact { .. }))
    );

    let tar = tar_of(&[("dir/data.txt", data.as_bytes())]);
    assert_eq!(text_at(&units("a.tar", &tar), "a.tar!/dir/data.txt"), data);
    assert_eq!(
        text_at(&units("a.tar.gz", &gzip(&tar)), "a.tar.gz!/dir/data.txt"),
        data
    );
    assert_eq!(
        text_at(
            &units("log.csv.gz", &gzip(data.as_bytes())),
            "log.csv.gz!/log.csv"
        ),
        data
    );
}

#[test]
fn fs_source_opens_containers_unless_turned_off() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.zip"), zip_of(&[("data.txt", b"hello")])).unwrap();
    let collect = |source: FsSource| -> Vec<ScanUnit> {
        source.stream().unwrap().map(Result::unwrap).collect()
    };
    let on = collect(FsSource::new(dir.path(), None));
    assert_eq!(texts(&on).len(), 1);
    let off = collect(FsSource::new(dir.path(), None).extract_containers(false));
    assert!(texts(&off).is_empty());
    assert_eq!(off.len(), 1);
}

#[test]
fn code_packages_are_not_opened() {
    let found = units("lib.jar", &zip_of(&[("data.txt", b"hello")]));
    assert!(texts(&found).is_empty());
}

#[test]
fn word_and_slides_paragraphs_become_lines() {
    let document = format!(
        "<w:document><w:body><w:p><w:r><w:t>Title</w:t></w:r></w:p><w:p/>\
         <w:p><w:r><w:t xml:space=\"preserve\">card </w:t></w:r>\
         <w:r><w:t>{}</w:t></w:r><w:r><w:t>&#{};{}</w:t></w:r></w:p></w:body></w:document>",
        &PAN[..8],
        u32::from(PAN.as_bytes()[8]),
        &PAN[9..]
    );
    let core = "<cp:coreProperties><dc:creator>Jane Roe</dc:creator>\
                <cp:lastModifiedBy>Sam Poe</cp:lastModifiedBy></cp:coreProperties>";
    let rels = "<Relationships><Relationship Id=\"r1\" TargetMode=\"External\" \
                Target=\"mailto:jane@corp.io\"/></Relationships>";
    let docx = zip_of(&[
        ("word/document.xml", document.as_bytes()),
        ("docProps/core.xml", core.as_bytes()),
        ("word/_rels/document.xml.rels", rels.as_bytes()),
        ("word/media/image1.png", b"\x89PNG\0\0"),
    ]);
    let found = units("r.docx", &docx);
    assert_eq!(
        text_at(&found, "r.docx!/word/document.xml"),
        format!("Title\n\ncard {PAN}\n")
    );
    assert_eq!(
        text_at(&found, "r.docx!/docProps/core.xml"),
        "Jane Roe\nSam Poe\n"
    );
    assert!(text_at(&found, "r.docx!/word/_rels/document.xml.rels").contains("jane@corp.io"));
    assert_eq!(
        skipped(&found),
        vec![(
            "r.docx!/word/media/image1.png".to_string(),
            "binary".to_string()
        )]
    );

    let slide = format!("<p:sld><a:p><a:r><a:t>{PAN}</a:t></a:r></a:p></p:sld>");
    let pptx = zip_of(&[
        ("ppt/presentation.xml", b"<p:presentation/>"),
        ("ppt/slides/slide1.xml", slide.as_bytes()),
    ]);
    assert_eq!(
        text_at(&units("s.pptx", &pptx), "s.pptx!/ppt/slides/slide1.xml"),
        format!("{PAN}\n")
    );
}

#[test]
fn excel_sheets_keep_row_numbers_columns_and_header() {
    let workbook = "<workbook><sheets><sheet name=\"Clients\" sheetId=\"1\" r:id=\"rId1\"/></sheets></workbook>";
    let rels = "<Relationships><Relationship Id=\"rId1\" Target=\"worksheets/sheet1.xml\"/></Relationships>";
    let shared = format!(
        "<sst><si><t>name</t></si><si><t>card</t></si><si><r><t>{}</t></r><r><t>{}</t></r></si>\
         <si><t>left over {PAN}</t></si></sst>",
        &PAN[..8],
        &PAN[8..]
    );
    let sheet = format!(
        "<worksheet><sheetData>\
        <row r=\"1\"><c r=\"A1\" t=\"s\"><v>0</v></c><c r=\"C1\" t=\"s\"><v>1</v></c></row>\
        <row r=\"3\"><c r=\"C3\" t=\"s\"><v>2</v></c></row>\
        <row r=\"4\"><c r=\"A4\" t=\"inlineStr\"><is><t>Bob</t></is></c><c r=\"C4\"><v>4.5320151{}E15</v></c></row>\
        </sheetData></worksheet>",
        &PAN[8..]
    );
    let xlsx = zip_of(&[
        ("xl/workbook.xml", workbook.as_bytes()),
        ("xl/_rels/workbook.xml.rels", rels.as_bytes()),
        ("xl/sharedStrings.xml", shared.as_bytes()),
        ("xl/worksheets/sheet1.xml", sheet.as_bytes()),
    ]);
    let found = units("d.xlsx", &xlsx);
    assert_eq!(
        text_at(&found, "d.xlsx!/Clients"),
        format!("name\t\tcard\n\n\t\t{PAN}\nBob\t\t{PAN}\n")
    );
    let header = found.iter().find_map(|u| match u {
        ScanUnit::Text {
            location,
            csv_header,
            ..
        } if location.path.ends_with("Clients") => csv_header.clone(),
        _ => None,
    });
    assert_eq!(header.as_deref(), Some(b"name\t\tcard".as_slice()));
    // Strings no cell points to are still in the file.
    assert!(text_at(&found, "d.xlsx!/xl/sharedStrings.xml").contains("left over"));
}

#[test]
fn opendocument_sheets_are_read_row_by_row() {
    let content = format!(
        "<office:document-content><office:body><office:spreadsheet><table:table table:name=\"S1\">\
         <table:table-row><table:table-cell><text:p>name</text:p></table:table-cell>\
         <table:table-cell><text:p>card</text:p></table:table-cell></table:table-row>\
         <table:table-row table:number-rows-repeated=\"2\"><table:table-cell/></table:table-row>\
         <table:table-row><table:table-cell><text:p>Bob</text:p></table:table-cell>\
         <table:table-cell office:value-type=\"float\" office:value=\"{PAN}\"><text:p>4.53E+15</text:p>\
         </table:table-cell></table:table-row>\
         <table:table-row table:number-rows-repeated=\"1048000\"><table:table-cell/></table:table-row>\
         </table:table></office:spreadsheet></office:body></office:document-content>"
    );
    let ods = zip_of(&[
        (
            "mimetype",
            b"application/vnd.oasis.opendocument.spreadsheet",
        ),
        ("content.xml", content.as_bytes()),
    ]);
    assert_eq!(
        text_at(&units("d.ods", &ods), "d.ods!/S1"),
        format!("name\tcard\n\n\nBob\t{PAN}\n")
    );
}

#[test]
fn hostile_containers_are_reported_as_skipped() {
    let reasons = |found: &[ScanUnit]| -> Vec<String> {
        skipped(found).into_iter().map(|(_, r)| r).collect()
    };

    // 64 MB of zeros packed into a few kilobytes.
    let bomb = zip_of(&[("zeros.txt", &vec![0u8; 64 * 1024 * 1024])]);
    assert!(bomb.len() < 100 * 1024);
    assert_eq!(reasons(&units("bomb.zip", &bomb)), ["limit_ratio"]);
    let bomb = gzip(&vec![b'a'; 64 * 1024 * 1024]);
    assert_eq!(reasons(&units("bomb.txt.gz", &bomb)), ["limit_ratio"]);

    let mut nested = zip_of(&[("data.txt", b"hello")]);
    for _ in 0..3 {
        nested = zip_of(&[("n.zip", &nested)]);
    }
    assert_eq!(reasons(&units("deep.zip", &nested)), ["limit_depth"]);

    let names: Vec<String> = (0..10_050).map(|i| format!("f{i}.txt")).collect();
    let many: Vec<(&str, &[u8])> = names
        .iter()
        .map(|n| (n.as_str(), b"x".as_slice()))
        .collect();
    let found = units("many.zip", &zip_of(&many));
    assert_eq!(texts(&found).len(), 10_000);
    assert_eq!(reasons(&found), ["limit_entries"]);

    let good = zip_of(&[("data.txt", b"hello hello hello")]);
    assert_eq!(
        reasons(&units("cut.zip", &good[..good.len() / 2])),
        ["corrupt"]
    );
    let cut = gzip(b"hello hello hello");
    assert_eq!(
        reasons(&units("cut.gz", &cut[..cut.len() - 6])),
        ["corrupt"]
    );

    // Set the "encrypted" bit in the local and central headers.
    let mut locked = zip_of(&[("secret.txt", b"hello")]);
    let central = locked.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    locked[6] |= 1;
    locked[central + 8] |= 1;
    let found = units("locked.zip", &locked);
    assert_eq!(reasons(&found), ["encrypted"]);
    assert!(texts(&found).is_empty());
}

#[test]
fn entry_names_are_only_an_address() {
    let found = units("a.zip", &zip_of(&[("/../..\u{1b}[31m/x.txt", b"hello")]));
    assert_eq!(texts(&found)[0].0, "a.zip!/../..?[31m/x.txt");
}

/// Text that office files keep in attributes rather than in elements.
#[test]
fn values_kept_in_attributes_and_cell_notes_are_read() {
    let pivot = zip_of(&[
        ("xl/workbook.xml", b"<workbook/>"),
        (
            "xl/pivotCache/pivotCacheRecords1.xml",
            format!("<pivotCacheRecords><r><s v=\"{PAN}\"/><n v=\"7\"/></r></pivotCacheRecords>")
                .as_bytes(),
        ),
    ]);
    let found = units("p.xlsx", &pivot);
    assert!(
        text_at(&found, "p.xlsx!/xl/pivotCache/pivotCacheRecords1.xml").contains(PAN),
        "{:?}",
        texts(&found)
    );

    let form = format!(
        "<w:document><w:p><w:ffData><w:textInput><w:default w:val=\"card {PAN}\"/>\
         </w:textInput></w:ffData></w:p><w:p><w:pPr><w:pStyle w:val=\"Heading1\"/></w:pPr></w:p>\
         </w:document>"
    );
    let found = units("f.docx", &zip_of(&[("word/document.xml", form.as_bytes())]));
    let text = text_at(&found, "f.docx!/word/document.xml");
    assert!(text.contains(PAN), "{text:?}");
    assert!(
        !text.contains("Heading1"),
        "style names are not data: {text:?}"
    );

    let content = format!(
        "<office:spreadsheet><table:table table:name=\"S\"><table:table-row>\
         <table:table-cell office:value-type=\"float\" office:value=\"1\"><office:annotation>\
         <text:p>card {PAN}</text:p></office:annotation><text:p>1</text:p></table:table-cell>\
         </table:table-row></table:table></office:spreadsheet>"
    );
    let ods = zip_of(&[("mimetype", b"x"), ("content.xml", content.as_bytes())]);
    let found = units("n.ods", &ods);
    assert!(
        text_at(&found, "n.ods!/S").contains(PAN),
        "{:?}",
        texts(&found)
    );
}

#[test]
fn entries_know_the_file_they_came_from() {
    let found = units("a.zip", &zip_of(&[("b.zip", &zip_of(&[("c.txt", b"hi")]))]));
    let location = found
        .iter()
        .find_map(|u| match u {
            ScanUnit::Text { location, .. } => Some(location.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        location.container.as_deref(),
        Some(std::path::Path::new("a.zip"))
    );

    // A real directory whose name ends with "!" is not an archive.
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("odd!")).unwrap();
    std::fs::write(dir.path().join("odd!").join("x.txt"), "hi\n").unwrap();
    let found: Vec<ScanUnit> = FsSource::new(dir.path(), None)
        .stream()
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert!(found.iter().all(|u| match u {
        ScanUnit::Text { location, .. } => location.container.is_none(),
        _ => true,
    }));
}
