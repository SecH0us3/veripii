//! Data that a ZIP file keeps outside the entries its directory lists.

use std::io::{Cursor, Read, Write};
use std::path::PathBuf;

use base64::Engine;
use veripii_core::ScanUnit;
use veripii_sources::StdinSource;
use zip::write::SimpleFileOptions;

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

/// The synthetic card of `generate_zip.py`: 4, fourteen digits of `n`, Luhn check digit.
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

/// Addresses of text units that hold `value`.
fn holding(units: &[ScanUnit], value: &str) -> Vec<String> {
    texts(units)
        .into_iter()
        .filter(|(_, text)| text.contains(value))
        .map(|(address, _)| address)
        .collect()
}

fn hidden_addresses(units: &[ScanUnit]) -> Vec<String> {
    units
        .iter()
        .map(|u| match u {
            ScanUnit::Text { location, .. }
            | ScanUnit::GitMessage { location, .. }
            | ScanUnit::Correlation { location, .. }
            | ScanUnit::DiffLines { location, .. }
            | ScanUnit::BinaryArtifact { location, .. }
            | ScanUnit::Skipped { location, .. } => location.path.display().to_string(),
        })
        .filter(|a| {
            a.contains("(deleted)") || a.contains("(outside entries)") || a.contains("(comments)")
        })
        .collect()
}

#[test]
fn an_older_copy_with_the_same_name_is_read() {
    let found = units("dup.zip", &fixture(include_str!("fixtures/dup.zip.gz.b64")));
    assert_eq!(
        holding(&found, &card(1)),
        ["dup.zip!/people.csv (deleted)"],
        "{:?}",
        texts(&found)
    );
    // The live copy is read as before.
    assert!(texts(&found).contains(&(
        "dup.zip!/people.csv".to_string(),
        "name,card\nAnn,none\n".to_string()
    )));
    assert!(skipped(&found).is_empty(), "{:?}", skipped(&found));
}

#[test]
fn an_entry_missing_from_the_directory_is_read() {
    let found = units(
        "orphan.zip",
        &fixture(include_str!("fixtures/orphan.zip.gz.b64")),
    );
    assert_eq!(
        holding(&found, &card(2)),
        ["orphan.zip!/people.csv (deleted)"]
    );
}

#[test]
fn bytes_after_the_archive_are_read() {
    let found = units(
        "tail.zip",
        &fixture(include_str!("fixtures/tail.zip.gz.b64")),
    );
    assert_eq!(holding(&found, &card(3)), ["tail.zip!/(outside entries)"]);

    // A second archive appended to the first: its entries are read.
    let found = units(
        "two.zip",
        &fixture(include_str!("fixtures/appended.zip.gz.b64")),
    );
    assert_eq!(holding(&found, &card(4)).len(), 1, "{:?}", texts(&found));
    assert!(holding(&found, "hi\n").len() == 1, "{:?}", texts(&found));
}

#[test]
fn comments_are_read() {
    let found = units(
        "comment.zip",
        &fixture(include_str!("fixtures/comment.zip.gz.b64")),
    );
    let comments = &texts(&found)
        .into_iter()
        .find(|(a, _)| a == "comment.zip!/(comments)")
        .unwrap()
        .1;
    assert!(comments.contains(&card(5)), "{comments}");
    assert!(comments.contains(&format!("readme.txt: card {}", card(6))));
}

#[test]
fn ordinary_archives_have_nothing_hidden() {
    for (name, bytes) in [
        (
            "clean.zip",
            fixture(include_str!("fixtures/clean.zip.gz.b64")),
        ),
        (
            "descriptor.zip",
            fixture(include_str!("fixtures/descriptor.zip.gz.b64")),
        ),
    ] {
        let found = units(name, &bytes);
        assert!(
            hidden_addresses(&found).is_empty(),
            "{name}: {:?}",
            hidden_addresses(&found)
        );
        assert!(skipped(&found).is_empty(), "{name}: {:?}", skipped(&found));
        assert!(!texts(&found).is_empty());
    }

    // Archives made by the `zip` crate, with options other than Python's.
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (i, method) in [
        zip::CompressionMethod::Stored,
        zip::CompressionMethod::Deflated,
    ]
    .into_iter()
    .enumerate()
    {
        let options = SimpleFileOptions::default()
            .compression_method(method)
            .with_alignment(64);
        writer.start_file(format!("f{i}.txt"), options).unwrap();
        writer.write_all(b"plain text\n").unwrap();
    }
    writer
        .add_directory("dir/", SimpleFileOptions::default())
        .unwrap();
    let bytes = writer.finish().unwrap().into_inner();
    let found = units("made.zip", &bytes);
    assert!(
        hidden_addresses(&found).is_empty(),
        "{:?}",
        hidden_addresses(&found)
    );
}

#[test]
fn hostile_hidden_data_ends() {
    let plain = fixture(include_str!("fixtures/clean.zip.gz.b64"));

    // Thousands of entry signatures after the archive.
    let mut many = plain.clone();
    many.extend(b"PK\x03\x04".repeat(50_000));
    let found = units("many.zip", &many);
    assert!(
        skipped(&found)
            .iter()
            .all(|(_, r)| r == "limit_entries" || r == "corrupt"),
        "{:?}",
        skipped(&found)
    );

    // A local header that claims more bytes than the file has, and a long name.
    let mut header = b"PK\x03\x04\x14\x00\x00\x00\x08\x00".to_vec();
    header.extend([0; 4]); // time and date
    header.extend([0; 4]); // crc
    header.extend(u32::MAX.to_le_bytes()); // packed size
    header.extend(u32::MAX.to_le_bytes()); // size
    header.extend(u16::MAX.to_le_bytes()); // name length
    header.extend(0u16.to_le_bytes());
    header.extend(vec![b'a'; 100]);
    let mut long = plain.clone();
    long.extend(&header);
    let _ = units("long.zip", &long);

    // A deflate bomb after the archive stops at the ratio limit.
    let mut bomb = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
    bomb.write_all(&vec![b'0'; 64 << 20]).unwrap();
    let bomb = bomb.finish().unwrap();
    let mut entry = b"PK\x03\x04\x14\x00\x00\x00\x08\x00".to_vec();
    entry.extend([0; 8]);
    entry.extend((bomb.len() as u32).to_le_bytes());
    entry.extend((64u32 << 20).to_le_bytes());
    entry.extend(4u16.to_le_bytes());
    entry.extend(0u16.to_le_bytes());
    entry.extend(b"b.gz");
    entry.extend(&bomb);
    let mut bombed = plain;
    bombed.extend(&entry);
    let found = units("bomb.zip", &bombed);
    assert!(
        skipped(&found).iter().any(|(_, r)| r == "limit_ratio"),
        "{:?}",
        skipped(&found)
    );
}
