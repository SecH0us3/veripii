//! Parquet files are read row by row.
//!
//! Fixtures are made by `fixtures/generate_parquet.py` with pyarrow and polars.

use std::io::Read;
#[cfg(feature = "parquet")]
use std::io::{Cursor, Write};
use std::path::PathBuf;

use base64::Engine as _;
use veripii_core::{BinaryKind, ScanUnit};
use veripii_sources::StdinSource;

// Split so the self-scan does not report the test card.
#[cfg(feature = "parquet")]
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

fn people() -> Vec<u8> {
    fixture(include_str!("fixtures/people.parquet.gz.b64"))
}

fn units(name: &str, bytes: &[u8]) -> Vec<ScanUnit> {
    StdinSource::from_reader(bytes, PathBuf::from(name)).unwrap()
}

#[cfg(feature = "parquet")]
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

#[cfg(feature = "parquet")]
#[test]
fn rows_of_every_row_group_are_read_under_column_names() {
    let found = units("people.parquet", &people());
    assert!(found.iter().any(|u| matches!(
        u,
        ScanUnit::BinaryArtifact {
            detected_kind: BinaryKind::Parquet,
            ..
        }
    )));

    let (rows, header) = text_at(&found, "people.parquet!/rows");
    let names = "id\tname\tcard\tamount\ttags\taddress\tattrs\traw";
    assert_eq!(header.as_deref(), Some(names));
    let lines: Vec<&str> = rows.lines().collect();
    assert_eq!(lines[0], names);
    // Lists, structs and maps are written on the row's line.
    assert_eq!(
        lines[1],
        "1\tuser 1\tnone\t1.5\t[t1, x]\t{city: Riga, zip: LV-0001}\t{k: v}\tblob 1"
    );
    // Row 41 is in the third row group (16 rows each).
    assert!(
        lines[41].starts_with(&format!("41\tuser 41\t{PAN}\t61.5\t")),
        "{}",
        lines[41]
    );
    assert_eq!(lines.len(), 51);
    // A binary value is not text: the column is marked as not fully read.
    assert_eq!(
        skipped(&found),
        [("people.parquet!/rows".to_string(), "binary".to_string())]
    );
}

#[cfg(feature = "parquet")]
#[test]
fn zstd_files_and_files_inside_archives_are_read() {
    let polars = fixture(include_str!("fixtures/polars.parquet.gz.b64"));
    let expected = format!("card\nnone\n{PAN}\n");
    assert_eq!(
        text_at(&units("p.parquet", &polars), "p.parquet!/rows").0,
        expected
    );

    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    writer
        .start_file("export/p.parquet", zip::write::SimpleFileOptions::default())
        .unwrap();
    writer.write_all(&polars).unwrap();
    let zip = writer.finish().unwrap().into_inner();
    assert_eq!(
        text_at(&units("a.zip", &zip), "a.zip!/export/p.parquet!/rows").0,
        expected
    );
}

/// A footer whose schema nests `depth` groups, written by hand.
#[cfg(feature = "parquet")]
fn footer_only(depth: usize, encrypted: bool) -> Vec<u8> {
    fn varint(mut n: u64, out: &mut Vec<u8>) {
        loop {
            let byte = (n & 0x7f) as u8;
            n >>= 7;
            if n == 0 {
                out.push(byte);
                return;
            }
            out.push(byte | 0x80);
        }
    }
    let mut meta = vec![0x15, 0x02]; // version 1
    meta.extend([0x19, 0xfc]); // schema: list of structs, size follows
    varint(depth as u64 + 1, &mut meta);
    // The root: name "g" (field 4), one child (field 5).
    meta.extend([0x48, 0x01, b'g', 0x15, 0x02, 0x00]);
    for _ in 1..depth {
        // An optional group (field 3), name "g", one child.
        meta.extend([0x35, 0x02, 0x18, 0x01, b'g', 0x15, 0x02, 0x00]);
    }
    // A leaf: INT32 (field 1), optional (field 3), name "x" (field 4).
    meta.extend([0x15, 0x02, 0x25, 0x02, 0x18, 0x01, b'x', 0x00]);
    meta.extend([0x16, 0x00]); // num_rows 0
    meta.extend([0x19, 0x0c]); // no row groups
    if encrypted {
        // How the columns are encrypted (field 8), the footer being plain.
        meta.extend([0x4c, 0x00]);
    }
    meta.push(0x00);
    let mut file = b"PAR1".to_vec();
    file.extend(&meta);
    file.extend((meta.len() as u32).to_le_bytes());
    file.extend(b"PAR1");
    file
}

#[cfg(feature = "parquet")]
#[test]
fn what_cannot_be_read_is_reported() {
    let reasons = |found: &[ScanUnit]| -> Vec<String> {
        skipped(found).into_iter().map(|(_, r)| r).collect()
    };

    // 20 MB that pack into a few hundred bytes: refused before unpacking.
    let bomb = fixture(include_str!("fixtures/bomb.parquet.gz.b64"));
    assert_eq!(reasons(&units("b.parquet", &bomb)), ["limit_ratio"]);

    let file = people();
    assert_eq!(
        reasons(&units("cut.parquet", &file[..file.len() - 10])),
        ["corrupt"]
    );

    let mut encrypted = file.clone();
    let end = encrypted.len();
    encrypted[end - 4..].copy_from_slice(b"PARE");
    assert_eq!(reasons(&units("e.parquet", &encrypted)), ["encrypted"]);

    // The library builds the schema recursively: a deep one would overflow
    // the stack, so it never gets there.
    assert!(reasons(&units("ok.parquet", &footer_only(10, false))).is_empty());
    assert_eq!(
        reasons(&units("deep.parquet", &footer_only(100_000, false))),
        ["unsupported"]
    );
    // Encrypted columns behind a plain footer.
    assert_eq!(
        reasons(&units("e2.parquet", &footer_only(1, true))),
        ["encrypted"]
    );

    // The library takes several times the footer's size: a huge one is refused.
    let mut huge = b"PAR1".to_vec();
    huge.extend((70u32 << 20).to_le_bytes());
    huge.extend(b"PAR1");
    assert_eq!(reasons(&units("h.parquet", &huge)), ["limit_size"]);
}

#[cfg(feature = "parquet")]
fn texts(units: &[ScanUnit]) -> Vec<(String, Option<u32>, String)> {
    units
        .iter()
        .filter_map(|u| match u {
            ScanUnit::Text {
                location, content, ..
            } => Some((
                location.path.display().to_string(),
                location.line,
                String::from_utf8_lossy(content).into_owned(),
            )),
            _ => None,
        })
        .collect()
}

#[cfg(feature = "parquet")]
#[test]
fn a_damaged_row_group_loses_only_its_rows() {
    // The library refuses the rest of the first row group at a value that is
    // not UTF-8; the second row group is still read, on its own lines.
    let damaged = fixture(include_str!("fixtures/damaged.parquet.gz.b64"));
    let found = units("d.parquet", &damaged);
    assert_eq!(
        texts(&found),
        [
            (
                "d.parquet!/rows".to_string(),
                None,
                "note\nok\n".to_string()
            ),
            (
                "d.parquet!/rows".to_string(),
                Some(4),
                format!("fine\n{PAN}\n")
            ),
        ]
    );
    assert_eq!(
        skipped(&found),
        [("d.parquet!/rows".to_string(), "corrupt".to_string())]
    );
}

#[cfg(feature = "parquet")]
#[test]
fn wide_files_are_read_a_thousand_columns_at_a_time() {
    let wide = fixture(include_str!("fixtures/wide.parquet.gz.b64"));
    let found = units("w.parquet", &wide);
    let (first, header) = text_at(&found, "w.parquet!/rows, columns 1-1000");
    assert!(header.unwrap().ends_with("\tc999\tid"));
    // UUIDs are written in their usual form.
    let lines: Vec<&str> = first.lines().collect();
    assert!(lines[1].ends_with("\t1\t00010203-0405-0607-0809-0a0b0c0d0e0f"));
    assert_eq!(lines.len(), 3);
    assert_eq!(
        text_at(&found, "w.parquet!/rows, columns 1001-1001").0,
        format!("card\nnone\n{PAN}\n")
    );
    assert!(skipped(&found).is_empty());
}

#[cfg(feature = "parquet")]
#[test]
fn encrypted_footer_pare_parquet_is_reported_as_encrypted() {
    let bytes = b"PARE\x00\x00\x00\x00PARE";
    let found = units("secret.parquet", bytes);
    assert_eq!(
        skipped(&found),
        [("secret.parquet".to_string(), "encrypted".to_string())]
    );
}

#[cfg(feature = "parquet")]
#[test]
fn gzip_parquet_v2_compressed_nested_dictionary_pages_are_read_cleanly() {
    use parquet::basic::{Compression, GzipLevel};
    use parquet::data_type::ByteArray;
    use parquet::file::properties::{WriterProperties, WriterVersion};
    use parquet::file::writer::SerializedFileWriter;
    use parquet::schema::parser::parse_message_type;
    use std::sync::Arc;

    // Repeated nested group + optional leaf ensures non-zero repetition and definition
    // levels; dictionary encoding + 400 rows ensures genuine gzip compression.
    let schema = Arc::new(
        parse_message_type(
            "message schema { REPEATED GROUP items { OPTIONAL BINARY note (UTF8); } }",
        )
        .unwrap(),
    );
    let props = Arc::new(
        WriterProperties::builder()
            .set_writer_version(WriterVersion::PARQUET_2_0)
            .set_dictionary_enabled(true)
            .set_compression(Compression::GZIP(GzipLevel::default()))
            .build(),
    );
    let mut buf = Vec::new();
    let mut writer = SerializedFileWriter::new(&mut buf, schema, props).unwrap();
    let mut rg = writer.next_row_group().unwrap();
    let mut col = rg.next_column().unwrap().unwrap();
    let long_a = format!("repeated-payload-alpha-{}", "x".repeat(120));
    let long_b = format!("repeated-payload-beta-{}", "y".repeat(120));
    let mut values = Vec::new();
    let mut def_levels = Vec::new();
    let mut rep_levels = Vec::new();
    for i in 0..400 {
        rep_levels.push(0i16);
        if i % 10 == 0 {
            def_levels.push(1i16);
        } else {
            def_levels.push(2i16);
            values.push(ByteArray::from(if i == 399 {
                PAN
            } else if i % 2 == 0 {
                long_a.as_str()
            } else {
                long_b.as_str()
            }));
        }
        rep_levels.push(1i16);
        def_levels.push(2i16);
        values.push(ByteArray::from(long_a.as_str()));
    }
    col.typed::<parquet::data_type::ByteArrayType>()
        .write_batch(&values, Some(&def_levels), Some(&rep_levels))
        .unwrap();
    col.close().unwrap();
    rg.close().unwrap();
    writer.close().unwrap();

    assert!(
        buf.len() < 10_000,
        "expected compressed V2 page, got {} bytes",
        buf.len()
    );
    let found = units("v2_gzip_nested.parquet", &buf);
    assert!(skipped(&found).is_empty(), "skipped: {:?}", skipped(&found));
    assert!(
        text_at(&found, "v2_gzip_nested.parquet!/rows")
            .0
            .contains(PAN)
    );
}

#[cfg(feature = "parquet")]
#[test]
fn attachment_entry_cap_does_not_stop_scanning_text_columns() {
    use parquet::data_type::ByteArray;
    use parquet::file::properties::WriterProperties;
    use parquet::file::writer::SerializedFileWriter;
    use parquet::schema::parser::parse_message_type;
    use std::sync::Arc;

    // A tiny valid gzip blob so format_of() classifies it as a container attachment.
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    std::io::Write::write_all(&mut gz, b"hi").unwrap();
    let gz_blob = gz.finish().unwrap();

    let schema = Arc::new(
        parse_message_type("message schema { REQUIRED BINARY blob; REQUIRED BINARY note (UTF8); }")
            .unwrap(),
    );
    let props = Arc::new(WriterProperties::builder().build());
    let mut buf = Vec::new();
    let mut writer = SerializedFileWriter::new(&mut buf, schema, props).unwrap();
    let mut rg = writer.next_row_group().unwrap();
    // 10_005 rows > MAX_ENTRIES (10_000), with the PAN on the very last row's text column.
    let n = 10_005usize;
    let blobs = vec![ByteArray::from(gz_blob); n];
    let mut col0 = rg.next_column().unwrap().unwrap();
    col0.typed::<parquet::data_type::ByteArrayType>()
        .write_batch(&blobs, None, None)
        .unwrap();
    col0.close().unwrap();

    let mut notes = vec![ByteArray::from("ok"); n];
    notes[n - 1] = ByteArray::from(PAN);
    let mut col1 = rg.next_column().unwrap().unwrap();
    col1.typed::<parquet::data_type::ByteArrayType>()
        .write_batch(&notes, None, None)
        .unwrap();
    col1.close().unwrap();
    rg.close().unwrap();
    writer.close().unwrap();

    let found = units("many_blobs.parquet", &buf);
    let all_text: String = found
        .iter()
        .filter_map(|u| match u {
            ScanUnit::Text {
                location, content, ..
            } if location.path == std::path::Path::new("many_blobs.parquet!/rows") => {
                Some(String::from_utf8_lossy(content).into_owned())
            }
            _ => None,
        })
        .collect();
    assert!(
        all_text.contains(PAN),
        "text column on last row must still be scanned after attachment cap is hit"
    );
    assert!(
        skipped(&found)
            .iter()
            .any(|(_, reason)| reason == "limit_entries"),
        "hitting attachment cap must emit a limit_entries skip notice"
    );
}

#[cfg(not(feature = "parquet"))]
#[test]
fn without_the_parquet_feature_files_are_skipped() {
    let found = units("people.parquet", &people());
    assert!(found.iter().any(|u| matches!(
        u,
        ScanUnit::BinaryArtifact {
            detected_kind: BinaryKind::Parquet,
            ..
        }
    )));
    assert_eq!(
        skipped(&found),
        [("people.parquet".to_string(), "unsupported".to_string())]
    );
}
