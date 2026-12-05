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

    // The rows of a dropped table are read back from the free pages.
    let freed = fixture(include_str!("fixtures/freed.db.gz.b64"));
    let found = units("f.db", &freed);
    assert!(reasons(&found).is_empty(), "{:?}", reasons(&found));
    assert_eq!(text_at(&found, "f.db!/t").0, "x\nkept\n");
    // The dropped table had the same shape as `t`, so its rows are listed there.
    assert!(text_at(&found, "f.db!/t (deleted)").0.contains("\n0000"));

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

/// The synthetic card of `generate_sqlite.py`: 4, fourteen digits of `n`, Luhn check digit.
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

/// All text under addresses that contain `part`, joined.
fn texts_with(units: &[ScanUnit], part: &str) -> String {
    units
        .iter()
        .filter_map(|u| match u {
            ScanUnit::Text {
                location, content, ..
            } if location.path.to_string_lossy().contains(part) => {
                Some(String::from_utf8_lossy(content).into_owned())
            }
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("")
}

#[test]
fn deleted_rows_are_read_back_once() {
    let db = fixture(include_str!("fixtures/deleted.db.gz.b64"));
    let found = units("app.db", &db);
    let deleted = text_at(&found, "app.db!/people (deleted)");
    assert_eq!(
        deleted.1.as_deref(),
        Some("id\tname\temail\tcard\tnote"),
        "column names of the table"
    );
    // SQLite reuses some of the freed space at once: count only the deleted
    // cards whose bytes are still in the file.
    let left: Vec<u64> = (10..=100)
        .step_by(10)
        .chain(200..240)
        .filter(|&n| db.windows(16).any(|w| w == card(n).as_bytes()))
        .collect();
    assert!(
        left.len() >= 30,
        "the fixture lost too much: {}",
        left.len()
    );
    let back = left
        .iter()
        .filter(|&&n| deleted.0.contains(&card(n)))
        .count();
    assert!(
        back * 10 >= left.len() * 9,
        "only {back} of {} deleted cards found",
        left.len()
    );
    // Live values are not repeated, and nothing else is made up.
    let live = text_at(&found, "app.db!/people").0;
    for line in deleted.0.lines().skip(1) {
        for value in line.split('\t').filter(|v| v.len() == 16) {
            assert!(!live.contains(value), "live value repeated: {line}");
            let n: u64 = value[1..15].parse().unwrap();
            assert_eq!(value, card(n), "made-up card: {line}");
        }
    }
    assert!(skipped(&found).is_empty(), "{:?}", skipped(&found));
}

#[test]
fn a_database_without_deletes_has_no_deleted_rows() {
    let db = fixture(include_str!("fixtures/inserts.db.gz.b64"));
    let found = units("app.db", &db);
    assert!(texts_with(&found, "(deleted)").is_empty());
    assert_eq!(text_at(&found, "app.db!/people").0.lines().count(), 501);
}

#[test]
fn old_pages_in_wal_and_journal_files_are_read() {
    let wal = fixture(include_str!("fixtures/wal.db-wal.gz.b64"));
    let found = units("app.db-wal", &wal);
    let rows = text_at(&found, "app.db-wal!/rows").0;
    assert!(rows.contains(&card(999)), "{rows}");
    // Each row once, though its page is in the log several times.
    assert_eq!(rows.matches(&card(999)).count(), 1);
    // The database itself never had row 999 written to it.
    let db = fixture(include_str!("fixtures/wal.db.gz.b64"));
    assert!(!texts_with(&units("app.db", &db), "app.db").contains(&card(999)));

    let journal = fixture(include_str!("fixtures/persist.db-journal.gz.b64"));
    let found = units("app.db-journal", &journal);
    assert!(
        text_at(&found, "app.db-journal!/rows")
            .0
            .contains(&card(777))
    );
    // Another file with a zeroed start is not taken for a journal.
    assert!(texts_with(&units("notes.bin", &journal), "!/rows").is_empty());
}

#[test]
fn damaged_wal_and_journal_files_end() {
    let wal = fixture(include_str!("fixtures/wal.db-wal.gz.b64"));
    for cut in [0, 16, 40, 600, wal.len() - 1] {
        let _ = units("app.db-wal", &wal[..cut.min(wal.len())]);
    }
    let mut noisy = wal.clone();
    for (i, b) in noisy.iter_mut().enumerate().skip(32) {
        *b ^= (i * 131 % 251) as u8;
    }
    let _ = units("app.db-wal", &noisy);
    let journal = fixture(include_str!("fixtures/persist.db-journal.gz.b64"));
    for cut in [0, 100, 512, 700] {
        let _ = units("app.db-journal", &journal[..cut.min(journal.len())]);
    }
}
