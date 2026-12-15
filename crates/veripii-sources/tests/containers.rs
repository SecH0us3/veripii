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

/// OpenJDK JMOD archive: 4-byte `JM\x01\x00` header followed by a standard ZIP stream.
fn jmod_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = b"JM\x01\x00".to_vec();
    out.extend_from_slice(&zip_of(entries));
    out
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
fn code_packages_are_opened_and_skip_compiled_binaries() {
    let jar_card = format!("db.password=secret\ncard={PAN}\n");
    let nested_cfg = zip_of(&[("prod.env", format!("PAN={PAN}\n").as_bytes())]);
    let jar = zip_of(&[
        ("com/example/App.class", b"\xCA\xFE\xBA\xBE\x00\x00\x00\x3D"),
        ("lib/native.so", b"\x7FELF\x02\x01\x01\x00"),
        ("assets/font.woff2", b"wOF2\x00\x01\x00\x00"),
        (
            "META-INF/MANIFEST.MF",
            b"Manifest-Version: 1.0\nBuilt-By: Jane Doe\n",
        ),
        ("application.properties", jar_card.as_bytes()),
        ("nested.zip", &nested_cfg),
    ]);
    let found = units("app.jar", &jar);
    assert_eq!(text_at(&found, "app.jar!/application.properties"), jar_card);
    assert_eq!(
        text_at(&found, "app.jar!/nested.zip!/prod.env"),
        format!("PAN={PAN}\n")
    );
    assert!(
        text_at(&found, "app.jar!/META-INF/MANIFEST.MF").contains("Manifest-Version"),
        "manifest metadata should still be emitted as text for card/secret scanning"
    );
    assert!(
        skipped(&found).is_empty(),
        "compiled bytecode, native libs, and fonts must be silently skipped: {:?}",
        skipped(&found)
    );

    let whl = zip_of(&[
        ("pkg/mod.pyc", b"\x61\x0d\x0d\x0a\x00\x00\x00\x00"),
        (
            "pkg/config.json",
            format!("{{\"pan\":\"{PAN}\"}}").as_bytes(),
        ),
        (
            "pkg-1.0.dist-info/METADATA",
            b"Author-email: dev@example.com\n",
        ),
    ]);
    let whl_units = units("pkg-1.0-py3-none-any.whl", &whl);
    assert!(text_at(&whl_units, "pkg-1.0-py3-none-any.whl!/pkg/config.json").contains(PAN));
    assert!(skipped(&whl_units).is_empty());

    let apk = zip_of(&[
        ("classes.dex", b"dex\n035\x00"),
        ("lib/arm64-v8a/libfoo.so", b"\x7FELF\x02\x01\x01\x00"),
        ("assets/config.yaml", format!("card: {PAN}\n").as_bytes()),
    ]);
    let apk_units = units("app.apk", &apk);
    assert!(text_at(&apk_units, "app.apk!/assets/config.yaml").contains(PAN));
    assert!(skipped(&apk_units).is_empty());
}

#[test]
fn jmod_code_packages_strip_header_and_scan_text_resources() {
    let props = format!("db.password=secret\ncard={PAN}\n");
    let nested_cfg = zip_of(&[("prod.env", format!("PAN={PAN}\n").as_bytes())]);
    let jmod = jmod_of(&[
        (
            "classes/module-info.class",
            b"\xCA\xFE\xBA\xBE\x00\x00\x00\x3D",
        ),
        ("lib/libnative.so", b"\x7FELF\x02\x01\x01\x00"),
        ("conf/application.properties", props.as_bytes()),
        ("nested.zip", &nested_cfg),
    ]);
    assert!(jmod.starts_with(b"JM\x01\x00PK\x03\x04"));

    let found = units("java.base.jmod", &jmod);
    assert_eq!(
        text_at(&found, "java.base.jmod!/conf/application.properties"),
        props
    );
    assert_eq!(
        text_at(&found, "java.base.jmod!/nested.zip!/prod.env"),
        format!("PAN={PAN}\n")
    );
    assert!(
        skipped(&found).is_empty(),
        "compiled bytecode and native libs in JMOD must be silently skipped: {:?}",
        skipped(&found)
    );

    // Uppercase extension is also handled.
    let upper = units("APP.JMOD", &jmod);
    assert_eq!(
        text_at(&upper, "APP.JMOD!/conf/application.properties"),
        props
    );
    assert!(skipped(&upper).is_empty());

    // Empty real JMOD (`JM\x01\x00` followed by EOCD `PK\x05\x06`).
    let empty_jmod = jmod_of(&[]);
    assert!(empty_jmod.starts_with(b"JM\x01\x00PK\x05\x06"));
    let empty = units("empty.jmod", &empty_jmod);
    assert!(texts(&empty).is_empty());
    assert!(skipped(&empty).is_empty());

    // Corrupt JMOD starting with `JM\x01\x00` reports `corrupt` rather than opaque `binary`.
    let corrupt = units("broken.jmod", b"JM\x01\x00not-a-valid-zip");
    assert_eq!(
        skipped(&corrupt),
        vec![("broken.jmod".to_string(), "corrupt".to_string())]
    );
    assert!(texts(&corrupt).is_empty());

    // Plain text named `.jmod` is still scanned as plain text.
    let plain = units("notes.jmod", b"just plain text\n");
    assert_eq!(text_at(&plain, "notes.jmod"), "just plain text\n");
    assert!(skipped(&plain).is_empty());
}

#[test]
fn code_packages_report_encrypted_and_corrupt_entries() {
    let mut locked = zip_of(&[("config.properties", b"secret=123\n")]);
    let central = locked.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    locked[6] |= 1;
    locked[central + 8] |= 1;
    let encrypted_units = units("locked.jar", &locked);
    assert_eq!(
        skipped(&encrypted_units),
        vec![(
            "locked.jar!/config.properties".to_string(),
            "encrypted".to_string()
        )]
    );
    assert!(texts(&encrypted_units).is_empty());

    let corrupt_units = units("broken.whl", b"PK\x03\x04not-a-valid-zip");
    assert_eq!(
        skipped(&corrupt_units),
        vec![("broken.whl".to_string(), "corrupt".to_string())]
    );
    assert!(texts(&corrupt_units).is_empty());

    // Non-ZIP files with a code-package extension are not opened as CodePackage.
    let plain_units = units("notes.jar", b"just plain text\n");
    assert_eq!(text_at(&plain_units, "notes.jar"), "just plain text\n");
    assert!(skipped(&plain_units).is_empty());
}

#[test]
fn code_package_with_over_10k_class_files_still_scans_trailing_env() {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for i in 0..10_050 {
        writer
            .start_file(format!("com/example/Class{i}.class"), opts)
            .unwrap();
        writer.write_all(b"\xCA\xFE\xBA\xBE").unwrap();
    }
    let env_payload = format!("PAN={PAN}\n");
    writer.start_file(".env", opts).unwrap();
    writer.write_all(env_payload.as_bytes()).unwrap();
    let jar = writer.finish().unwrap().into_inner();

    let found = units("many-classes.jar", &jar);
    assert_eq!(text_at(&found, "many-classes.jar!/.env"), env_payload);
    assert!(
        skipped(&found).is_empty(),
        "expected no limit_entries skip: {:?}",
        skipped(&found)
    );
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
