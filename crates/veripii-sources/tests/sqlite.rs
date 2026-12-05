//! SQLite databases are read table by table.
//!
//! Fixtures are made by `fixtures/generate.sh` with the `sqlite3` program.

use std::io::{Cursor, Read, Write};
use std::path::PathBuf;

use base64::Engine as _;
use veripii_core::{BinaryKind, ScanUnit};
use veripii_sources::StdinSource;

// Split so the self-scan does not report the test card.
const PAN: &str = concat!("45320151", "12830366");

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

fn main_db() -> Vec<u8> {
    fixture(include_str!("fixtures/main.db.gz.b64"))
}

fn units(name: &str, bytes: &[u8]) -> Vec<ScanUnit> {
    StdinSource::from_reader(bytes, PathBuf::from(name)).unwrap()
}

fn text_at(units: &[ScanUnit], address: &str) -> (String, Option<String>) {
    units
        .iter()
        .find_map(|u| match u {
            ScanUnit::Text {
                location,
                content,
                csv_header,
                ..
            } if location.path.to_str() == Some(address) => Some((
                String::from_utf8_lossy(content).into_owned(),
                csv_header
                    .as_ref()
                    .map(|h| String::from_utf8_lossy(h).into_owned()),
            )),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no unit at {address}"))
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

#[test]
fn tables_become_rows_under_their_column_names() {
    let found = units("app.db", &main_db());
    assert!(found.iter().any(|u| matches!(
        u,
        ScanUnit::BinaryArtifact {
            detected_kind: BinaryKind::SqliteDb,
            ..
        }
    )));

    // Several pages; the virtual column is not stored; rowid stands in for `id`.
    let (users, header) = text_at(&found, "app.db!/users");
    assert_eq!(header.as_deref(), Some("id\tfull_name\tcard\te mail\tnote"));
    let lines: Vec<&str> = users.lines().collect();
    assert_eq!(lines[0], "id\tfull_name\tcard\te mail\tnote");
    assert_eq!(lines[1], "1\tuser 1\tnone\tx\tnone");
    assert_eq!(lines[41], format!("41\tuser 41\t{PAN}\tx\tnone"));
    // A value that continues on overflow pages.
    assert!(
        lines[61].ends_with(&format!(" card {PAN}")),
        "{}",
        lines[61]
    );
    assert_eq!(lines.len(), 62);

    // WITHOUT ROWID stores the key first.
    assert_eq!(
        text_at(&found, "app.db!/kv").0,
        format!("k\tv\nfirst\t{PAN}\n")
    );
    assert_eq!(text_at(&found, "app.db!/ids").0, format!("number\n{PAN}\n"));
    assert_eq!(
        text_at(&found, "app.db!/files").0,
        format!("label\tdata\ntext\tcard {PAN}\nbinary\t\n")
    );
    // Defaults and views are text in the schema.
    assert!(
        text_at(&found, "app.db!/sqlite_schema")
            .0
            .contains("view literal")
    );
    assert_eq!(
        skipped(&found),
        [("app.db!/files".to_string(), "binary".to_string())]
    );
}

#[test]
fn utf16_databases_and_databases_inside_archives_are_read() {
    let utf16 = fixture(include_str!("fixtures/utf16.db.gz.b64"));
    assert_eq!(
        text_at(&units("u.db", &utf16), "u.db!/t").0,
        format!("card\n{PAN}\n")
    );

    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    writer
        .start_file("data/app.sqlite", zip::write::SimpleFileOptions::default())
        .unwrap();
    writer.write_all(&utf16).unwrap();
    let zip = writer.finish().unwrap().into_inner();
    assert_eq!(
        text_at(&units("a.zip", &zip), "a.zip!/data/app.sqlite!/t").0,
        format!("card\n{PAN}\n")
    );
}

#[test]
fn what_cannot_be_read_is_reported() {
    let reasons = |found: &[ScanUnit]| -> Vec<String> {
        skipped(found).into_iter().map(|(_, r)| r).collect()
    };

    // Deleted rows stay in free pages, which are not read.
    let freed = fixture(include_str!("fixtures/freed.db.gz.b64"));
    let found = units("f.db", &freed);
    assert_eq!(reasons(&found), ["deleted_rows"]);
    assert_eq!(text_at(&found, "f.db!/t").0, "x\nkept\n");

    let db = main_db();
    assert!(reasons(&units("cut.db", &db[..600])).contains(&"corrupt".to_string()));

    // An encrypted database has no SQLite header.
    let mut noise = vec![0u8; 2048];
    for (i, b) in noise.iter_mut().enumerate() {
        *b = (i * 31 % 251) as u8;
    }
    assert_eq!(reasons(&units("enc.sqlite", &noise)), ["unsupported"]);
}

#[test]
fn page_cycles_end() {
    let db = main_db();
    let page_size = usize::from(u16::from_be_bytes([db[16], db[17]]));
    // Point every interior page's right-most child back at the page itself.
    let mut looped = db.clone();
    let mut changed = 0;
    for number in 2..=db.len() / page_size {
        let start = (number - 1) * page_size;
        if looped[start] == 5 {
            looped[start + 8..start + 12].copy_from_slice(&(number as u32).to_be_bytes());
            changed += 1;
        }
    }
    assert!(changed > 0, "the fixture needs an interior page");
    assert!(
        skipped(&units("loop.db", &looped))
            .iter()
            .any(|(_, r)| r == "corrupt")
    );
}
