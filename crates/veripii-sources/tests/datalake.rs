//! Pure-Rust synthetic tests for Apache Avro, Apache ORC, and Apache Arrow IPC / Feather.
//! All fixtures are generated in memory with zero network access or external tools.

use std::io::Write as _;
use std::path::PathBuf;

use veripii_core::{BinaryKind, ScanUnit};
use veripii_sources::StdinSource;

// Split so the self-scan does not flag the synthetic card.
const PAN: &str = concat!("45320151", "12830366");
const EMAIL: &str = concat!("alice", "@example.org");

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
        .unwrap_or_else(|| panic!("no text unit at {address}; {} units returned", units.len()))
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

// --- Avro builder helpers ---

fn avro_zigzag(n: i64, out: &mut Vec<u8>) {
    let mut z = ((n << 1) ^ (n >> 63)) as u64;
    loop {
        let mut b = (z & 0x7f) as u8;
        z >>= 7;
        if z != 0 {
            b |= 0x80;
        }
        out.push(b);
        if z == 0 {
            break;
        }
    }
}

fn avro_bytes(data: &[u8], out: &mut Vec<u8>) {
    avro_zigzag(data.len() as i64, out);
    out.extend_from_slice(data);
}

fn avro_str(s: &str, out: &mut Vec<u8>) {
    avro_bytes(s.as_bytes(), out);
}

fn build_avro(schema_json: &str, codec: &str, block_payload: &[u8], obj_count: i64) -> Vec<u8> {
    let sync = [0xA1u8; 16];
    let mut file = Vec::new();
    file.extend_from_slice(b"Obj\x01");
    // Metadata map (2 entries: avro.schema, avro.codec)
    avro_zigzag(2, &mut file);
    avro_str("avro.schema", &mut file);
    avro_str(schema_json, &mut file);
    avro_str("avro.codec", &mut file);
    avro_str(codec, &mut file);
    avro_zigzag(0, &mut file);
    file.extend_from_slice(&sync);

    let compressed = match codec {
        "null" => block_payload.to_vec(),
        "deflate" => {
            let mut enc =
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
            enc.write_all(block_payload).unwrap();
            enc.finish().unwrap()
        }
        "snappy" => {
            let mut buf = snap::raw::Encoder::new()
                .compress_vec(block_payload)
                .unwrap();
            let mut crc = flate2::Crc::new();
            crc.update(block_payload);
            buf.extend_from_slice(&crc.sum().to_be_bytes());
            buf
        }
        "bzip2" => {
            let mut enc = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::fast());
            enc.write_all(block_payload).unwrap();
            enc.finish().unwrap()
        }
        "xz" => {
            let opts = lzma_rust2::XzOptions::with_preset(1);
            let mut enc = lzma_rust2::XzWriter::new(Vec::new(), opts).unwrap();
            enc.write_all(block_payload).unwrap();
            enc.finish().unwrap()
        }
        _ => panic!("unsupported test codec {codec}"),
    };

    avro_zigzag(obj_count, &mut file);
    avro_bytes(&compressed, &mut file);
    file.extend_from_slice(&sync);
    file
}

#[test]
fn avro_all_codecs_and_types() {
    let schema = r#"{
        "type": "record",
        "name": "User",
        "namespace": "com.example",
        "fields": [
            {"name": "id", "type": "int"},
            {"name": "email", "type": ["null", "string"]},
            {"name": "card", "type": "string"},
            {"name": "day", "type": {"type": "int", "logicalType": "date"}},
            {"name": "tags", "type": {"type": "array", "items": "string"}}
        ]
    }"#;
    let mut payload = Vec::new();
    avro_zigzag(7, &mut payload);
    avro_zigzag(1, &mut payload); // union index 1 -> string
    avro_str(EMAIL, &mut payload);
    avro_str(PAN, &mut payload);
    avro_zigzag(19_000, &mut payload); // 2022-01-08
    avro_zigzag(1, &mut payload);
    avro_str("vip", &mut payload);
    avro_zigzag(0, &mut payload);

    for codec in ["null", "deflate", "snappy", "bzip2", "xz"] {
        let avro = build_avro(schema, codec, &payload, 1);
        let found = units("export.avro", &avro);
        assert!(
            found.iter().any(|u| matches!(
                u,
                ScanUnit::BinaryArtifact {
                    detected_kind: BinaryKind::DatabaseBackup,
                    ..
                }
            )),
            "missing binary artifact for codec {codec}"
        );
        let (rows, header) = text_at(&found, "export.avro!/rows");
        assert_eq!(header.as_deref(), Some("id\temail\tcard\tday\ttags"));
        assert!(rows.contains(EMAIL), "codec {codec}: {rows}");
        assert!(rows.contains(PAN), "codec {codec}: {rows}");
        assert!(rows.contains("2022-01-08"), "codec {codec}: {rows}");
        assert!(rows.contains("[vip]"), "codec {codec}: {rows}");
    }
}

#[test]
fn avro_rejects_recursive_schema_and_bad_snappy_crc() {
    let recursive = r#"{
        "type": "record",
        "name": "Node",
        "fields": [
            {"name": "val", "type": "string"},
            {"name": "next", "type": ["null", "Node"]}
        ]
    }"#;
    let avro = build_avro(recursive, "null", &[], 0);
    let sk = skipped(&units("cycle.avro", &avro));
    assert!(sk.iter().any(|(_, r)| r == "unsupported"), "{sk:?}");

    let schema = r#"{"type":"record","name":"R","fields":[{"name":"s","type":"string"}]}"#;
    let mut payload = Vec::new();
    avro_str("hello", &mut payload);
    let mut bad_snappy = build_avro(schema, "snappy", &payload, 1);
    // Flip last CRC byte.
    let last = bad_snappy.len() - 1;
    bad_snappy[last] ^= 0xFF;
    let sk = skipped(&units("badcrc.avro", &bad_snappy));
    assert!(sk.iter().any(|(_, r)| r == "corrupt"), "{sk:?}");
}

#[test]
fn avro_nested_zip_attachment_is_opened() {
    let mut zip_buf = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut zip_buf);
        zw.start_file("secret.txt", zip::write::SimpleFileOptions::default())
            .unwrap();
        zw.write_all(format!("card={PAN}\n").as_bytes()).unwrap();
        zw.finish().unwrap();
    }
    let zip_bytes = zip_buf.into_inner();
    let schema = r#"{"type":"record","name":"R","fields":[{"name":"blob","type":"bytes"}]}"#;
    let mut payload = Vec::new();
    avro_bytes(&zip_bytes, &mut payload);
    let avro = build_avro(schema, "null", &payload, 1);
    let found = units("att.avro", &avro);
    let has_nested = found.iter().any(|u| match u {
        ScanUnit::Text {
            location, content, ..
        } => {
            location.path.display().to_string().contains("secret.txt")
                && String::from_utf8_lossy(content).contains(PAN)
        }
        _ => false,
    });
    assert!(
        has_nested,
        "nested zip not extracted ({} units)",
        found.len()
    );
}

// --- ORC builder helpers ---

fn pb_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn pb_tag(field: u64, wire: u64, out: &mut Vec<u8>) {
    pb_varint((field << 3) | wire, out);
}

fn pb_bytes(field: u64, data: &[u8], out: &mut Vec<u8>) {
    pb_tag(field, 2, out);
    pb_varint(data.len() as u64, out);
    out.extend_from_slice(data);
}

fn pb_u64(field: u64, val: u64, out: &mut Vec<u8>) {
    pb_tag(field, 0, out);
    pb_varint(val, out);
}

fn orc_chunk_uncompressed(data: &[u8]) -> Vec<u8> {
    let hdr = ((data.len() as u32) << 1) | 1;
    let mut out = vec![
        (hdr & 0xff) as u8,
        ((hdr >> 8) & 0xff) as u8,
        ((hdr >> 16) & 0xff) as u8,
    ];
    out.extend_from_slice(data);
    out
}

fn build_orc_with_strings(col_name: &str, values: &[&str], compression: u64) -> Vec<u8> {
    let mut data_raw = Vec::new();
    let mut len_raw = Vec::new();
    // Use RLEv1 literal run for lengths
    len_raw.push((-(values.len() as i8)) as u8);
    for v in values {
        data_raw.extend_from_slice(v.as_bytes());
        pb_varint(v.len() as u64, &mut len_raw);
    }
    let encode_stream = |raw: &[u8]| -> Vec<u8> {
        match compression {
            0 => raw.to_vec(),
            1 => {
                let mut enc =
                    flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
                enc.write_all(raw).unwrap();
                let c = enc.finish().unwrap();
                let hdr = (c.len() as u32) << 1;
                let mut out = vec![
                    (hdr & 0xff) as u8,
                    ((hdr >> 8) & 0xff) as u8,
                    ((hdr >> 16) & 0xff) as u8,
                ];
                out.extend_from_slice(&c);
                out
            }
            2 => {
                let c = snap::raw::Encoder::new().compress_vec(raw).unwrap();
                let hdr = (c.len() as u32) << 1;
                let mut out = vec![
                    (hdr & 0xff) as u8,
                    ((hdr >> 8) & 0xff) as u8,
                    ((hdr >> 16) & 0xff) as u8,
                ];
                out.extend_from_slice(&c);
                out
            }
            4 => {
                let c = lz4_flex::block::compress(raw);
                let hdr = (c.len() as u32) << 1;
                let mut out = vec![
                    (hdr & 0xff) as u8,
                    ((hdr >> 8) & 0xff) as u8,
                    ((hdr >> 16) & 0xff) as u8,
                ];
                out.extend_from_slice(&c);
                out
            }
            _ => orc_chunk_uncompressed(raw),
        }
    };

    let s_data = encode_stream(&data_raw);
    let s_len = encode_stream(&len_raw);

    let mut sf = Vec::new();
    let mut st1 = Vec::new();
    pb_u64(1, 1, &mut st1); // DATA
    pb_u64(2, 1, &mut st1); // col 1
    pb_u64(3, s_data.len() as u64, &mut st1);
    pb_bytes(1, &st1, &mut sf);
    let mut st2 = Vec::new();
    pb_u64(1, 2, &mut st2); // LENGTH
    pb_u64(2, 1, &mut st2); // col 1
    pb_u64(3, s_len.len() as u64, &mut st2);
    pb_bytes(1, &st2, &mut sf);
    let mut ce0 = Vec::new();
    pb_u64(1, 0, &mut ce0); // DIRECT
    pb_bytes(2, &ce0, &mut sf);
    let mut ce1 = Vec::new();
    pb_u64(1, 0, &mut ce1); // DIRECT (RLEv1)
    pb_bytes(2, &ce1, &mut sf);
    let sf_enc = encode_stream(&sf);

    let mut file = Vec::new();
    file.extend_from_slice(b"ORC\0");
    let stripe_offset = file.len() as u64;
    file.extend_from_slice(&s_data);
    file.extend_from_slice(&s_len);
    let data_len = (s_data.len() + s_len.len()) as u64;
    file.extend_from_slice(&sf_enc);

    let mut stripe = Vec::new();
    pb_u64(1, stripe_offset, &mut stripe);
    pb_u64(2, 0, &mut stripe);
    pb_u64(3, data_len, &mut stripe);
    pb_u64(4, sf_enc.len() as u64, &mut stripe);
    pb_u64(5, values.len() as u64, &mut stripe);

    let mut t0 = Vec::new();
    pb_u64(1, 12, &mut t0); // STRUCT
    pb_u64(2, 1, &mut t0); // subtype 1
    pb_bytes(3, col_name.as_bytes(), &mut t0);
    let mut t1 = Vec::new();
    pb_u64(1, 7, &mut t1); // STRING

    let mut footer = Vec::new();
    pb_u64(2, values.len() as u64, &mut footer);
    pb_bytes(3, &stripe, &mut footer);
    pb_bytes(4, &t0, &mut footer);
    pb_bytes(4, &t1, &mut footer);
    let footer_enc = encode_stream(&footer);
    file.extend_from_slice(&footer_enc);

    let mut ps = Vec::new();
    pb_u64(1, footer_enc.len() as u64, &mut ps);
    pb_u64(2, compression, &mut ps);
    pb_u64(3, 64 * 1024, &mut ps);
    pb_bytes(8000, b"ORC", &mut ps);
    file.extend_from_slice(&ps);
    file.push(ps.len() as u8);
    file
}

#[test]
fn orc_codecs_none_zlib_snappy_lz4() {
    for compression in [0u64, 1, 2, 4] {
        let orc = build_orc_with_strings("card", &[PAN, EMAIL], compression);
        let found = units("export.orc", &orc);
        assert!(
            found.iter().any(|u| matches!(
                u,
                ScanUnit::BinaryArtifact {
                    detected_kind: BinaryKind::DatabaseBackup,
                    ..
                }
            )),
            "missing binary artifact for ORC compression {compression}"
        );
        let (rows, header) = text_at(&found, "export.orc!/rows");
        assert_eq!(header.as_deref(), Some("card"));
        assert!(rows.contains(PAN), "compression {compression}: {rows}");
        assert!(rows.contains(EMAIL), "compression {compression}: {rows}");
    }
}

#[test]
fn orc_rejects_cyclic_types_and_ignores_plain_text() {
    // Plain text starting with ORC must NOT be detected as ORC.
    for text in ["ORACLE database\n", "ORCHESTRA music\n"] {
        let found = units("notes.txt", text.as_bytes());
        assert!(found.iter().all(|u| matches!(u, ScanUnit::Text { .. })));
    }
    let found = units("notes.orc", b"plain text notes\n");
    assert!(found.iter().all(|u| matches!(u, ScanUnit::Text { .. })));

    // Cyclic ORC type graph: type 0 references type 0.
    let mut t0 = Vec::new();
    pb_u64(1, 12, &mut t0);
    pb_u64(2, 0, &mut t0);
    pb_bytes(3, b"self", &mut t0);
    let mut footer = Vec::new();
    pb_bytes(4, &t0, &mut footer);
    let mut ps = Vec::new();
    pb_u64(1, footer.len() as u64, &mut ps);
    pb_u64(2, 0, &mut ps);
    pb_bytes(8000, b"ORC", &mut ps);
    let mut file = b"ORC\0".to_vec();
    file.extend_from_slice(&footer);
    file.extend_from_slice(&ps);
    file.push(ps.len() as u8);
    let sk = skipped(&units("cycle.orc", &file));
    assert!(sk.iter().any(|(_, r)| r == "unsupported"), "{sk:?}");
}

// --- Minimal FlatBuffers builder for Arrow IPC & Feather v1 tests ---
// In FlatBuffers, offsets are forward (target > field_pos), so parent tables
// sit at lower addresses than the strings/vectors/tables they reference.

struct FbBuild {
    buf: Vec<u8>,
}

impl FbBuild {
    fn new() -> Self {
        Self { buf: Vec::new() }
    }

    fn reserve_bytes(&mut self, bytes: &[u8]) -> usize {
        while !self.buf.len().is_multiple_of(8) {
            self.buf.push(0);
        }
        let pos = self.buf.len();
        self.buf.extend_from_slice(bytes);
        pos
    }

    fn add_string_at_end(&mut self, s: &str) -> usize {
        while !self.buf.len().is_multiple_of(4) {
            self.buf.push(0);
        }
        let pos = self.buf.len();
        self.buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
        self.buf.extend_from_slice(s.as_bytes());
        self.buf.push(0);
        pos
    }

    fn add_vec_bytes_at_end(&mut self, bytes: &[u8], count: usize) -> usize {
        while !self.buf.len().is_multiple_of(8) {
            self.buf.push(0);
        }
        let pos = self.buf.len();
        self.buf.extend_from_slice(&(count as u32).to_le_bytes());
        self.buf.extend_from_slice(bytes);
        pos
    }

    fn patch_u32_rel(&mut self, field_pos: usize, target_pos: usize) {
        assert!(target_pos >= field_pos, "FlatBuffer offset must be forward");
        let rel = (target_pos - field_pos) as u32;
        self.buf[field_pos..field_pos + 4].copy_from_slice(&rel.to_le_bytes());
    }

    fn add_vec_offsets_reserved(&mut self, count: usize) -> (usize, Vec<usize>) {
        while !self.buf.len().is_multiple_of(4) {
            self.buf.push(0);
        }
        let pos = self.buf.len();
        self.buf.extend_from_slice(&(count as u32).to_le_bytes());
        let mut slots = Vec::with_capacity(count);
        for _ in 0..count {
            slots.push(self.buf.len());
            self.buf.extend_from_slice(&0u32.to_le_bytes());
        }
        (pos, slots)
    }

    /// Reserves a table with `slots` entries of `(byte_size, inline_bytes)`.
    /// Returns `(table_pos, field_positions)` so forward offsets can be patched.
    fn reserve_table(&mut self, slots: &[(usize, &[u8])]) -> (usize, Vec<usize>) {
        while !self.buf.len().is_multiple_of(4) {
            self.buf.push(0);
        }
        let vtable_len = 4 + slots.len() * 2;
        let vtable_pos = self.buf.len();
        self.buf.resize(vtable_pos + vtable_len, 0);
        let obj_pos = self.buf.len();
        self.buf.extend_from_slice(&0i32.to_le_bytes());
        let mut cur = 4usize;
        let mut fpos = Vec::with_capacity(slots.len());
        for (i, (sz, raw)) in slots.iter().enumerate() {
            let field_abs = obj_pos + cur;
            fpos.push(field_abs);
            if *sz == 0 {
                continue;
            }
            self.buf[vtable_pos + 4 + i * 2..vtable_pos + 6 + i * 2]
                .copy_from_slice(&(cur as u16).to_le_bytes());
            if raw.is_empty() {
                self.buf.resize(self.buf.len() + *sz, 0);
            } else {
                self.buf.extend_from_slice(raw);
            }
            cur += *sz;
        }
        self.buf[vtable_pos..vtable_pos + 2].copy_from_slice(&(vtable_len as u16).to_le_bytes());
        self.buf[vtable_pos + 2..vtable_pos + 4].copy_from_slice(&(cur as u16).to_le_bytes());
        let soff = (obj_pos - vtable_pos) as i32;
        self.buf[obj_pos..obj_pos + 4].copy_from_slice(&soff.to_le_bytes());
        (obj_pos, fpos)
    }

    fn finish(self, root: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.buf.len());
        out.extend_from_slice(&((root + 4) as u32).to_le_bytes());
        out.extend_from_slice(&self.buf);
        out
    }
}

fn build_arrow_stream_single_utf8(col_name: &str, values: &[&str]) -> Vec<u8> {
    // 1. Schema message (root -> msg_tbl -> schema_tbl -> fields_vec -> field_tbl -> name / utf8)
    let mut fb = FbBuild::new();
    let (msg_tbl, msg_f) = fb.reserve_table(&[
        (2, &4i16.to_le_bytes()),
        (1, &[1]), // MessageHeader::Schema
        (4, &[]),  // header offset
        (8, &0i64.to_le_bytes()),
    ]);
    let (schema_tbl, schema_f) = fb.reserve_table(&[
        (2, &0i16.to_le_bytes()),
        (4, &[]), // fields vector offset
    ]);
    fb.patch_u32_rel(msg_f[2], schema_tbl);
    let (fields_vec, field_slots) = fb.add_vec_offsets_reserved(1);
    fb.patch_u32_rel(schema_f[1], fields_vec);
    let (field_tbl, field_f) = fb.reserve_table(&[
        (4, &[]), // name
        (1, &[1]),
        (1, &[5]), // Utf8
        (4, &[]),  // type table
    ]);
    fb.patch_u32_rel(field_slots[0], field_tbl);
    let name_pos = fb.add_string_at_end(col_name);
    fb.patch_u32_rel(field_f[0], name_pos);
    let (utf8_tbl, _) = fb.reserve_table(&[]);
    fb.patch_u32_rel(field_f[3], utf8_tbl);
    let schema_meta = fb.finish(msg_tbl);

    // 2. RecordBatch body
    let mut offsets = Vec::new();
    let mut data = Vec::new();
    offsets.extend_from_slice(&0i32.to_le_bytes());
    for v in values {
        data.extend_from_slice(v.as_bytes());
        offsets.extend_from_slice(&(data.len() as i32).to_le_bytes());
    }
    let mut body = Vec::new();
    let off_start = body.len() as i64;
    body.extend_from_slice(&offsets);
    let data_start = body.len() as i64;
    body.extend_from_slice(&data);

    let mut fb = FbBuild::new();
    let (msg_tbl, msg_f) = fb.reserve_table(&[
        (2, &4i16.to_le_bytes()),
        (1, &[3]), // MessageHeader::RecordBatch
        (4, &[]),  // header offset
        (8, &(body.len() as i64).to_le_bytes()),
    ]);
    let (rb_tbl, rb_f) = fb.reserve_table(&[
        (8, &(values.len() as i64).to_le_bytes()),
        (4, &[]), // nodes
        (4, &[]), // buffers
    ]);
    fb.patch_u32_rel(msg_f[2], rb_tbl);
    let mut nodes_bytes = Vec::new();
    nodes_bytes.extend_from_slice(&(values.len() as i64).to_le_bytes());
    nodes_bytes.extend_from_slice(&0i64.to_le_bytes());
    let nodes_vec = fb.add_vec_bytes_at_end(&nodes_bytes, 1);
    fb.patch_u32_rel(rb_f[1], nodes_vec);

    let mut bufs_bytes = Vec::new();
    // validity (empty)
    bufs_bytes.extend_from_slice(&0i64.to_le_bytes());
    bufs_bytes.extend_from_slice(&0i64.to_le_bytes());
    // offsets
    bufs_bytes.extend_from_slice(&off_start.to_le_bytes());
    bufs_bytes.extend_from_slice(&(offsets.len() as i64).to_le_bytes());
    // data
    bufs_bytes.extend_from_slice(&data_start.to_le_bytes());
    bufs_bytes.extend_from_slice(&(data.len() as i64).to_le_bytes());
    let bufs_vec = fb.add_vec_bytes_at_end(&bufs_bytes, 3);
    fb.patch_u32_rel(rb_f[2], bufs_vec);
    let _ = fb.reserve_bytes(&[]);
    let rb_meta = fb.finish(msg_tbl);

    let mut out = Vec::new();
    out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    out.extend_from_slice(&(schema_meta.len() as u32).to_le_bytes());
    out.extend_from_slice(&schema_meta);
    out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    out.extend_from_slice(&(rb_meta.len() as u32).to_le_bytes());
    out.extend_from_slice(&rb_meta);
    out.extend_from_slice(&body);
    out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out
}

#[test]
fn arrow_ipc_stream_reads_utf8_rows() {
    let stream = build_arrow_stream_single_utf8("card", &[PAN, EMAIL]);
    let found = units("export.arrows", &stream);
    let (rows, header) = text_at(&found, "export.arrows!/rows");
    assert_eq!(header.as_deref(), Some("card"));
    assert!(rows.contains(PAN), "{rows}");
    assert!(rows.contains(EMAIL), "{rows}");
}

#[test]
fn arrow_file_and_feather_v1_reject_corrupt_and_plain_text() {
    let found = units("notes.txt", b"FEA1: follow up later\n");
    assert!(found.iter().all(|u| matches!(u, ScanUnit::Text { .. })));

    let corrupt_arrow = b"ARROW1\0\0\x05\x00\x00\x00ARROW1";
    let sk = skipped(&units("bad.arrow", corrupt_arrow));
    assert!(sk.iter().any(|(_, r)| r == "corrupt"), "{sk:?}");

    let corrupt_feather = b"FEA1\0\0\x05\x00\x00\x00FEA1";
    let sk = skipped(&units("bad.feather", corrupt_feather));
    assert!(sk.iter().any(|(_, r)| r == "corrupt"), "{sk:?}");
}

// --- Round 1 Review Bot regression tests ---

#[test]
fn avro_dos_huge_array_map_decimal_scale_and_diamond_schema() {
    // 1. Huge array of null (count = 2^40) must fail fast with limit_size/limit_ratio.
    let arr_schema = r#"{"type":"record","name":"R","fields":[{"name":"a","type":{"type":"array","items":"null"}}]}"#;
    let mut payload = Vec::new();
    avro_zigzag(1i64 << 40, &mut payload);
    let avro = build_avro(arr_schema, "null", &payload, 1);
    let sk = skipped(&units("bomb_arr.avro", &avro));
    assert!(
        sk.iter()
            .any(|(_, r)| r == "limit_size" || r == "limit_ratio"),
        "expected limit error for 2^40 array: {sk:?}"
    );

    // 2. Huge map count (2^40) must fail fast.
    let map_schema = r#"{"type":"record","name":"R","fields":[{"name":"m","type":{"type":"map","values":"null"}}]}"#;
    let mut mpayload = Vec::new();
    avro_zigzag(1i64 << 40, &mut mpayload);
    let mavro = build_avro(map_schema, "null", &mpayload, 1);
    let sk = skipped(&units("bomb_map.avro", &mavro));
    assert!(
        sk.iter()
            .any(|(_, r)| r == "limit_size" || r == "limit_ratio"),
        "expected limit error for 2^40 map: {sk:?}"
    );

    // 3. Excessive decimal scale must fail with unsupported.
    let dec_schema = r#"{"type":"record","name":"R","fields":[{"name":"d","type":{"type":"bytes","logicalType":"decimal","precision":10,"scale":1099511627776}}]}"#;
    let davro = build_avro(dec_schema, "null", &[], 0);
    let sk = skipped(&units("bomb_dec.avro", &davro));
    assert!(sk.iter().any(|(_, r)| r == "unsupported"), "{sk:?}");

    // 4. Diamond named record references (no exponential clone via Rc).
    let diamond = r#"{
        "type": "record", "name": "L0",
        "fields": [
            {"name": "x", "type": {"type":"record","name":"L1","fields":[{"name":"v","type":"string"}]}},
            {"name": "y", "type": "L1"}
        ]
    }"#;
    let mut dpayload = Vec::new();
    avro_str(PAN, &mut dpayload);
    avro_str(EMAIL, &mut dpayload);
    let davro = build_avro(diamond, "null", &dpayload, 1);
    let (rows, _) = text_at(&units("diamond.avro", &davro), "diamond.avro!/rows");
    assert!(rows.contains(PAN) && rows.contains(EMAIL));
}

#[test]
fn orc_row_index_bloom_filter_dict_delta_and_dos_guards() {
    // Build an ORC stripe starting at stripe.offset with ROW_INDEX + BLOOM_FILTER
    // streams before a DICTIONARY_V2 string column whose lengths are Delta-encoded
    // (3 equal-length 16-char strings), just like pyarrow writes cards/phones.
    let vals = [PAN, "1111222233334444", "5555666677778888"];
    let row_index_bytes = b"IDX_SKIP_ME";
    let bloom_bytes = b"BLM_SKIP_ME";
    let mut dict_data = Vec::new();
    for v in vals {
        dict_data.extend_from_slice(v.as_bytes());
    }
    // Delta RLEv2 for [16, 16, 16]: b0 = 0b11_00000_0 (Delta, width=0), b1 = 2 (run=3),
    // first = 16, delta_base = 0.
    let dict_lens = vec![0xC0u8, 0x02, 16, 0];
    // Direct RLEv2 for indices [0, 1, 2] with width=2 (fb=1): b0 = 0b01_00001_0, b1 = 2 (run=3).
    // Bits: 00 01 10 00 = 0x18.
    let idx_data = vec![0x42u8, 0x02, 0x18];

    let mut sf = Vec::new();
    for (kind, col, len) in [
        (6u64, 1u64, row_index_bytes.len()),
        (7u64, 1u64, bloom_bytes.len()),
        (3u64, 1u64, dict_data.len()),
        (2u64, 1u64, dict_lens.len()),
        (1u64, 1u64, idx_data.len()),
    ] {
        let mut st = Vec::new();
        pb_u64(1, kind, &mut st);
        pb_u64(2, col, &mut st);
        pb_u64(3, len as u64, &mut st);
        pb_bytes(1, &st, &mut sf);
    }
    let mut ce0 = Vec::new();
    pb_u64(1, 2, &mut ce0); // DIRECT_V2
    pb_bytes(2, &ce0, &mut sf);
    let mut ce1 = Vec::new();
    pb_u64(1, 3, &mut ce1); // DICTIONARY_V2
    pb_u64(2, vals.len() as u64, &mut ce1); // dictionarySize = 3
    pb_bytes(2, &ce1, &mut sf);

    let mut file = b"ORC\0".to_vec();
    let stripe_offset = file.len() as u64;
    file.extend_from_slice(row_index_bytes);
    file.extend_from_slice(bloom_bytes);
    let index_len = (row_index_bytes.len() + bloom_bytes.len()) as u64;
    file.extend_from_slice(&dict_data);
    file.extend_from_slice(&dict_lens);
    file.extend_from_slice(&idx_data);
    let data_len = (dict_data.len() + dict_lens.len() + idx_data.len()) as u64;
    file.extend_from_slice(&sf);

    let mut stripe = Vec::new();
    pb_u64(1, stripe_offset, &mut stripe);
    pb_u64(2, index_len, &mut stripe);
    pb_u64(3, data_len, &mut stripe);
    pb_u64(4, sf.len() as u64, &mut stripe);
    pb_u64(5, vals.len() as u64, &mut stripe);

    let mut t0 = Vec::new();
    pb_u64(1, 12, &mut t0);
    pb_u64(2, 1, &mut t0);
    pb_bytes(3, b"card", &mut t0);
    let mut t1 = Vec::new();
    pb_u64(1, 7, &mut t1);

    let mut footer = Vec::new();
    pb_u64(2, vals.len() as u64, &mut footer);
    pb_bytes(3, &stripe, &mut footer);
    pb_bytes(4, &t0, &mut footer);
    pb_bytes(4, &t1, &mut footer);
    file.extend_from_slice(&footer);

    let mut ps = Vec::new();
    pb_u64(1, footer.len() as u64, &mut ps);
    pb_u64(2, 0, &mut ps);
    pb_u64(3, 64 * 1024, &mut ps);
    pb_bytes(8000, b"ORC", &mut ps);
    file.extend_from_slice(&ps);
    file.push(ps.len() as u8);

    let (rows, header) = text_at(
        &units("pyarrow_style.orc", &file),
        "pyarrow_style.orc!/rows",
    );
    assert_eq!(header.as_deref(), Some("card"));
    assert!(rows.contains(PAN), "{rows}");
    assert!(rows.contains("5555666677778888"), "{rows}");

    // DAG type graph (same child referenced twice) must be rejected as unsupported.
    let mut t0_dag = Vec::new();
    pb_u64(1, 12, &mut t0_dag);
    pb_u64(2, 1, &mut t0_dag);
    pb_u64(2, 1, &mut t0_dag);
    pb_bytes(3, b"a", &mut t0_dag);
    pb_bytes(3, b"b", &mut t0_dag);
    let mut t1_dag = Vec::new();
    pb_u64(1, 7, &mut t1_dag);
    let mut f_dag = Vec::new();
    pb_bytes(4, &t0_dag, &mut f_dag);
    pb_bytes(4, &t1_dag, &mut f_dag);
    let mut ps_dag = Vec::new();
    pb_u64(1, f_dag.len() as u64, &mut ps_dag);
    pb_u64(2, 0, &mut ps_dag);
    pb_bytes(8000, b"ORC", &mut ps_dag);
    let mut dag_file = b"ORC\0".to_vec();
    dag_file.extend_from_slice(&f_dag);
    dag_file.extend_from_slice(&ps_dag);
    dag_file.push(ps_dag.len() as u8);
    let sk = skipped(&units("dag.orc", &dag_file));
    assert!(sk.iter().any(|(_, r)| r == "unsupported"), "{sk:?}");
}

#[test]
fn arrow_unsupported_column_keeps_alignment_and_null_bomb_stops() {
    // 1. Null column with 1e9 rows must fail with limit_size/limit_ratio.
    let mut fb = FbBuild::new();
    let (msg_tbl, msg_f) = fb.reserve_table(&[
        (2, &4i16.to_le_bytes()),
        (1, &[1]),
        (4, &[]),
        (8, &0i64.to_le_bytes()),
    ]);
    let (schema_tbl, schema_f) = fb.reserve_table(&[(2, &0i16.to_le_bytes()), (4, &[])]);
    fb.patch_u32_rel(msg_f[2], schema_tbl);
    let (fields_vec, field_slots) = fb.add_vec_offsets_reserved(1);
    fb.patch_u32_rel(schema_f[1], fields_vec);
    let (field_tbl, field_f) = fb.reserve_table(&[(4, &[]), (1, &[1]), (1, &[1]), (4, &[])]); // Null (1)
    fb.patch_u32_rel(field_slots[0], field_tbl);
    let name_pos = fb.add_string_at_end("n");
    fb.patch_u32_rel(field_f[0], name_pos);
    let (null_tbl, _) = fb.reserve_table(&[]);
    fb.patch_u32_rel(field_f[3], null_tbl);
    let schema_meta = fb.finish(msg_tbl);

    let mut fb = FbBuild::new();
    let (msg_tbl, msg_f) = fb.reserve_table(&[
        (2, &4i16.to_le_bytes()),
        (1, &[3]),
        (4, &[]),
        (8, &0i64.to_le_bytes()),
    ]);
    let (rb_tbl, rb_f) =
        fb.reserve_table(&[(8, &1_000_000_000i64.to_le_bytes()), (4, &[]), (4, &[])]);
    fb.patch_u32_rel(msg_f[2], rb_tbl);
    let mut nodes_bytes = Vec::new();
    nodes_bytes.extend_from_slice(&1_000_000_000i64.to_le_bytes());
    nodes_bytes.extend_from_slice(&1_000_000_000i64.to_le_bytes());
    let nodes_vec = fb.add_vec_bytes_at_end(&nodes_bytes, 1);
    fb.patch_u32_rel(rb_f[1], nodes_vec);
    let bufs_vec = fb.add_vec_bytes_at_end(&[], 0);
    fb.patch_u32_rel(rb_f[2], bufs_vec);
    let rb_meta = fb.finish(msg_tbl);

    let mut stream = Vec::new();
    stream.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    stream.extend_from_slice(&(schema_meta.len() as u32).to_le_bytes());
    stream.extend_from_slice(&schema_meta);
    stream.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    stream.extend_from_slice(&(rb_meta.len() as u32).to_le_bytes());
    stream.extend_from_slice(&rb_meta);
    stream.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    stream.extend_from_slice(&0u32.to_le_bytes());
    let sk = skipped(&units("bomb_null.arrows", &stream));
    assert!(
        sk.iter()
            .any(|(_, r)| r == "limit_size" || r == "limit_ratio"),
        "expected limit error for 1e9 Null: {sk:?}"
    );

    // 2. Interval (unsupported, 2 buffers) followed by Utf8 column with PAN.
    let mut fb = FbBuild::new();
    let (msg_tbl, msg_f) = fb.reserve_table(&[
        (2, &4i16.to_le_bytes()),
        (1, &[1]),
        (4, &[]),
        (8, &0i64.to_le_bytes()),
    ]);
    let (schema_tbl, schema_f) = fb.reserve_table(&[(2, &0i16.to_le_bytes()), (4, &[])]);
    fb.patch_u32_rel(msg_f[2], schema_tbl);
    let (fields_vec, field_slots) = fb.add_vec_offsets_reserved(2);
    fb.patch_u32_rel(schema_f[1], fields_vec);
    let (f0, f0p) = fb.reserve_table(&[(4, &[]), (1, &[1]), (1, &[11]), (4, &[])]); // Interval
    fb.patch_u32_rel(field_slots[0], f0);
    let n0 = fb.add_string_at_end("iv");
    fb.patch_u32_rel(f0p[0], n0);
    let (t0, _) = fb.reserve_table(&[]);
    fb.patch_u32_rel(f0p[3], t0);
    let (f1, f1p) = fb.reserve_table(&[(4, &[]), (1, &[1]), (1, &[5]), (4, &[])]); // Utf8
    fb.patch_u32_rel(field_slots[1], f1);
    let n1 = fb.add_string_at_end("card");
    fb.patch_u32_rel(f1p[0], n1);
    let (t1, _) = fb.reserve_table(&[]);
    fb.patch_u32_rel(f1p[3], t1);
    let schema_meta = fb.finish(msg_tbl);

    let mut offsets = Vec::new();
    offsets.extend_from_slice(&0i32.to_le_bytes());
    offsets.extend_from_slice(&(PAN.len() as i32).to_le_bytes());
    let mut body = Vec::new();
    let off_start = body.len() as i64;
    body.extend_from_slice(&offsets);
    let data_start = body.len() as i64;
    body.extend_from_slice(PAN.as_bytes());

    let mut fb = FbBuild::new();
    let (msg_tbl, msg_f) = fb.reserve_table(&[
        (2, &4i16.to_le_bytes()),
        (1, &[3]),
        (4, &[]),
        (8, &(body.len() as i64).to_le_bytes()),
    ]);
    let (rb_tbl, rb_f) = fb.reserve_table(&[(8, &1i64.to_le_bytes()), (4, &[]), (4, &[])]);
    fb.patch_u32_rel(msg_f[2], rb_tbl);
    let mut nodes_bytes = Vec::new();
    for _ in 0..2 {
        nodes_bytes.extend_from_slice(&1i64.to_le_bytes());
        nodes_bytes.extend_from_slice(&0i64.to_le_bytes());
    }
    let nodes_vec = fb.add_vec_bytes_at_end(&nodes_bytes, 2);
    fb.patch_u32_rel(rb_f[1], nodes_vec);
    let mut bufs_bytes = Vec::new();
    // Interval: validity + data (empty)
    bufs_bytes.extend_from_slice(&[0u8; 32]);
    // Utf8: validity (empty), offsets, data
    bufs_bytes.extend_from_slice(&[0u8; 16]);
    bufs_bytes.extend_from_slice(&off_start.to_le_bytes());
    bufs_bytes.extend_from_slice(&(offsets.len() as i64).to_le_bytes());
    bufs_bytes.extend_from_slice(&data_start.to_le_bytes());
    bufs_bytes.extend_from_slice(&(PAN.len() as i64).to_le_bytes());
    let bufs_vec = fb.add_vec_bytes_at_end(&bufs_bytes, 5);
    fb.patch_u32_rel(rb_f[2], bufs_vec);
    let rb_meta = fb.finish(msg_tbl);

    let mut out = Vec::new();
    out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    out.extend_from_slice(&(schema_meta.len() as u32).to_le_bytes());
    out.extend_from_slice(&schema_meta);
    out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    out.extend_from_slice(&(rb_meta.len() as u32).to_le_bytes());
    out.extend_from_slice(&rb_meta);
    out.extend_from_slice(&body);
    out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());

    let found = units("mixed.arrows", &out);
    let (rows, header) = text_at(&found, "mixed.arrows!/rows");
    assert_eq!(header.as_deref(), Some("iv\tcard"));
    assert!(rows.contains(PAN), "PAN lost after unsupported col: {rows}");
    let sk = skipped(&found);
    assert!(sk.iter().any(|(_, r)| r == "unsupported"), "{sk:?}");
}

// --- Round 2 Review Bot regression tests ---

#[test]
fn avro_row_budget_stops_field_name_enum_and_decimal_scale_bombs() {
    let one_mb = "x".repeat(1024 * 1024);

    // 1. array of record with 1 MB field name (600 elements > 512 MiB)
    let rec_schema = format!(
        r#"{{"type":"record","name":"R","fields":[{{"name":"a","type":{{"type":"array","items":{{"type":"record","name":"I","fields":[{{"name":"{one_mb}","type":"null"}}]}}}}}}]}}"#
    );
    let mut payload = Vec::new();
    avro_zigzag(600, &mut payload);
    avro_zigzag(0, &mut payload);
    let avro = build_avro(&rec_schema, "null", &payload, 1);
    let sk = skipped(&units("bomb_fname.avro", &avro));
    assert!(sk.iter().any(|(_, r)| r == "limit_size"), "{sk:?}");

    // 2. array of enum with 1 MB symbol (600 elements > 512 MiB)
    let enum_schema = format!(
        r#"{{"type":"record","name":"R","fields":[{{"name":"e","type":{{"type":"array","items":{{"type":"enum","name":"E","symbols":["{one_mb}"]}}}}}}]}}"#
    );
    let mut epayload = Vec::new();
    avro_zigzag(600, &mut epayload);
    for _ in 0..600 {
        avro_zigzag(0, &mut epayload);
    }
    avro_zigzag(0, &mut epayload);
    let eavro = build_avro(&enum_schema, "null", &epayload, 1);
    let sk = skipped(&units("bomb_enum.avro", &eavro));
    assert!(sk.iter().any(|(_, r)| r == "limit_size"), "{sk:?}");

    // 3. decimal with scale = 1000 must be rejected (MAX_DECIMAL_SCALE = 76)
    let dec_schema = r#"{"type":"record","name":"R","fields":[{"name":"d","type":{"type":"bytes","logicalType":"decimal","precision":100,"scale":1000}}]}"#;
    let davro = build_avro(dec_schema, "null", &[], 0);
    let sk = skipped(&units("bomb_scale.avro", &davro));
    assert!(sk.iter().any(|(_, r)| r == "unsupported"), "{sk:?}");
}

#[test]
fn orc_row_budget_stops_list_dict_and_list_struct_bombs() {
    let one_mb = "z".repeat(1024 * 1024);

    // 1. LIST<STRING> with 1 MB dict string, 600 elements -> limit_size
    let list_len = vec![0x40u8, 0x00]; // wait: RLEv1 lit 1: [600]
    let _ = list_len;
    let mut s_list_len = vec![0xFFu8]; // RLEv1 literal count 1
    pb_varint(600, &mut s_list_len);
    let mut s_dict_len = vec![0xFFu8]; // 1 dict entry of 1 MiB
    pb_varint(one_mb.len() as u64, &mut s_dict_len);
    // Short repeat or RLEv1 run of 600 zeros (600 = 5 * 120)
    let mut s_idx = Vec::new();
    for _ in 0..5 {
        s_idx.push(117u8); // run = 117 + 3 = 120
        s_idx.push(0u8); // delta = 0
        s_idx.push(0u8); // base = 0
    }

    let mut sf = Vec::new();
    for (kind, col, len) in [
        (2u64, 1u64, s_list_len.len()),
        (3u64, 2u64, one_mb.len()),
        (2u64, 2u64, s_dict_len.len()),
        (1u64, 2u64, s_idx.len()),
    ] {
        let mut st = Vec::new();
        pb_u64(1, kind, &mut st);
        pb_u64(2, col, &mut st);
        pb_u64(3, len as u64, &mut st);
        pb_bytes(1, &st, &mut sf);
    }
    let mut ce_dir = Vec::new();
    pb_u64(1, 0, &mut ce_dir); // DIRECT
    pb_bytes(2, &ce_dir, &mut sf);
    pb_bytes(2, &ce_dir, &mut sf);
    let mut ce_dict = Vec::new();
    pb_u64(1, 1, &mut ce_dict); // DICTIONARY (RLEv1)
    pb_u64(2, 1, &mut ce_dict);
    pb_bytes(2, &ce_dict, &mut sf);

    let mut file = b"ORC\0".to_vec();
    let stripe_offset = file.len() as u64;
    file.extend_from_slice(&s_list_len);
    file.extend_from_slice(one_mb.as_bytes());
    file.extend_from_slice(&s_dict_len);
    file.extend_from_slice(&s_idx);
    let data_len = (s_list_len.len() + one_mb.len() + s_dict_len.len() + s_idx.len()) as u64;
    file.extend_from_slice(&sf);

    let mut stripe = Vec::new();
    pb_u64(1, stripe_offset, &mut stripe);
    pb_u64(2, 0, &mut stripe);
    pb_u64(3, data_len, &mut stripe);
    pb_u64(4, sf.len() as u64, &mut stripe);
    pb_u64(5, 1, &mut stripe);

    let mut t0 = Vec::new();
    pb_u64(1, 12, &mut t0);
    pb_u64(2, 1, &mut t0);
    pb_bytes(3, b"items", &mut t0);
    let mut t1 = Vec::new();
    pb_u64(1, 10, &mut t1); // LIST
    pb_u64(2, 2, &mut t1);
    let mut t2 = Vec::new();
    pb_u64(1, 7, &mut t2); // STRING

    let mut footer = Vec::new();
    pb_u64(2, 1, &mut footer);
    pb_bytes(3, &stripe, &mut footer);
    pb_bytes(4, &t0, &mut footer);
    pb_bytes(4, &t1, &mut footer);
    pb_bytes(4, &t2, &mut footer);
    file.extend_from_slice(&footer);
    let mut ps = Vec::new();
    pb_u64(1, footer.len() as u64, &mut ps);
    pb_u64(2, 0, &mut ps);
    pb_u64(3, 64 * 1024, &mut ps);
    pb_bytes(8000, b"ORC", &mut ps);
    file.extend_from_slice(&ps);
    file.push(ps.len() as u8);

    let sk = skipped(&units("bomb_dict_list.orc", &file));
    assert!(sk.iter().any(|(_, r)| r == "limit_size"), "{sk:?}");
}

#[test]
fn arrow_nested_binary_zip_struct_and_dict_are_opened() {
    let mut zip_buf = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut zip_buf);
        zw.start_file("inner.txt", zip::write::SimpleFileOptions::default())
            .unwrap();
        zw.write_all(format!("card={PAN}\n").as_bytes()).unwrap();
        zw.finish().unwrap();
    }
    let zip_bytes = zip_buf.into_inner();

    // Schema: struct<b: binary>
    let mut fb = FbBuild::new();
    let (msg_tbl, msg_f) = fb.reserve_table(&[
        (2, &4i16.to_le_bytes()),
        (1, &[1]),
        (4, &[]),
        (8, &0i64.to_le_bytes()),
    ]);
    let (schema_tbl, schema_f) = fb.reserve_table(&[(2, &0i16.to_le_bytes()), (4, &[])]);
    fb.patch_u32_rel(msg_f[2], schema_tbl);
    let (fields_vec, field_slots) = fb.add_vec_offsets_reserved(1);
    fb.patch_u32_rel(schema_f[1], fields_vec);
    let (s_field, s_fp) = fb.reserve_table(&[
        (4, &[]),
        (1, &[1]),
        (1, &[13]), // Struct
        (4, &[]),
        (0, &[]), // dictionary
        (4, &[]), // children
    ]);
    fb.patch_u32_rel(field_slots[0], s_field);
    let s_name = fb.add_string_at_end("s");
    fb.patch_u32_rel(s_fp[0], s_name);
    let (s_ty, _) = fb.reserve_table(&[]);
    fb.patch_u32_rel(s_fp[3], s_ty);
    let (children_vec, child_slots) = fb.add_vec_offsets_reserved(1);
    fb.patch_u32_rel(s_fp[5], children_vec);
    let (b_field, b_fp) = fb.reserve_table(&[(4, &[]), (1, &[1]), (1, &[4]), (4, &[])]); // Binary
    fb.patch_u32_rel(child_slots[0], b_field);
    let b_name = fb.add_string_at_end("b");
    fb.patch_u32_rel(b_fp[0], b_name);
    let (b_ty, _) = fb.reserve_table(&[]);
    fb.patch_u32_rel(b_fp[3], b_ty);
    let schema_meta = fb.finish(msg_tbl);

    let mut offsets = Vec::new();
    offsets.extend_from_slice(&0i32.to_le_bytes());
    offsets.extend_from_slice(&(zip_bytes.len() as i32).to_le_bytes());
    let mut body = Vec::new();
    let off_start = body.len() as i64;
    body.extend_from_slice(&offsets);
    let data_start = body.len() as i64;
    body.extend_from_slice(&zip_bytes);

    let mut fb = FbBuild::new();
    let (msg_tbl, msg_f) = fb.reserve_table(&[
        (2, &4i16.to_le_bytes()),
        (1, &[3]),
        (4, &[]),
        (8, &(body.len() as i64).to_le_bytes()),
    ]);
    let (rb_tbl, rb_f) = fb.reserve_table(&[(8, &1i64.to_le_bytes()), (4, &[]), (4, &[])]);
    fb.patch_u32_rel(msg_f[2], rb_tbl);
    let mut nodes = Vec::new();
    for _ in 0..2 {
        nodes.extend_from_slice(&1i64.to_le_bytes());
        nodes.extend_from_slice(&0i64.to_le_bytes());
    }
    let nodes_vec = fb.add_vec_bytes_at_end(&nodes, 2);
    fb.patch_u32_rel(rb_f[1], nodes_vec);
    let mut bufs = Vec::new();
    bufs.extend_from_slice(&[0u8; 16]); // struct validity
    bufs.extend_from_slice(&[0u8; 16]); // binary validity
    bufs.extend_from_slice(&off_start.to_le_bytes());
    bufs.extend_from_slice(&(offsets.len() as i64).to_le_bytes());
    bufs.extend_from_slice(&data_start.to_le_bytes());
    bufs.extend_from_slice(&(zip_bytes.len() as i64).to_le_bytes());
    let bufs_vec = fb.add_vec_bytes_at_end(&bufs, 4);
    fb.patch_u32_rel(rb_f[2], bufs_vec);
    let rb_meta = fb.finish(msg_tbl);

    let mut out = Vec::new();
    out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    out.extend_from_slice(&(schema_meta.len() as u32).to_le_bytes());
    out.extend_from_slice(&schema_meta);
    out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    out.extend_from_slice(&(rb_meta.len() as u32).to_le_bytes());
    out.extend_from_slice(&rb_meta);
    out.extend_from_slice(&body);
    out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());

    let found = units("nested_bin.arrows", &out);
    assert!(
        found.iter().any(|u| match u {
            ScanUnit::Text {
                location, content, ..
            } => {
                location.path.display().to_string().contains("inner.txt")
                    && String::from_utf8_lossy(content).contains(PAN)
            }
            _ => false,
        }),
        "nested zip inside Arrow struct<binary> was not opened"
    );
}

#[test]
fn arrow_run_end_encoded_zero_own_buffers_and_truncated_stream() {
    // RunEndEncoded (tag 22, 0 own buffers, 2 children) followed by Utf8 with PAN.
    let mut fb = FbBuild::new();
    let (msg_tbl, msg_f) = fb.reserve_table(&[
        (2, &4i16.to_le_bytes()),
        (1, &[1]),
        (4, &[]),
        (8, &0i64.to_le_bytes()),
    ]);
    let (schema_tbl, schema_f) = fb.reserve_table(&[(2, &0i16.to_le_bytes()), (4, &[])]);
    fb.patch_u32_rel(msg_f[2], schema_tbl);
    let (fields_vec, field_slots) = fb.add_vec_offsets_reserved(2);
    fb.patch_u32_rel(schema_f[1], fields_vec);
    let (ree_f, ree_p) = fb.reserve_table(&[
        (4, &[]),
        (1, &[1]),
        (1, &[22]), // RunEndEncoded
        (4, &[]),
        (0, &[]),
        (4, &[]), // children
    ]);
    fb.patch_u32_rel(field_slots[0], ree_f);
    let n_ree = fb.add_string_at_end("ree");
    fb.patch_u32_rel(ree_p[0], n_ree);
    let (t_ree, _) = fb.reserve_table(&[]);
    fb.patch_u32_rel(ree_p[3], t_ree);
    let (ch_vec, ch_slots) = fb.add_vec_offsets_reserved(2);
    fb.patch_u32_rel(ree_p[5], ch_vec);
    for slot in ch_slots {
        let (cf, cfp) = fb.reserve_table(&[(4, &[]), (1, &[1]), (1, &[2]), (4, &[])]); // Int
        fb.patch_u32_rel(slot, cf);
        let cn = fb.add_string_at_end("c");
        fb.patch_u32_rel(cfp[0], cn);
        let (ct, _) = fb.reserve_table(&[(4, &32i32.to_le_bytes()), (1, &[1])]);
        fb.patch_u32_rel(cfp[3], ct);
    }
    let (utf_f, utf_p) = fb.reserve_table(&[(4, &[]), (1, &[1]), (1, &[5]), (4, &[])]); // Utf8
    fb.patch_u32_rel(field_slots[1], utf_f);
    let n_card = fb.add_string_at_end("card");
    fb.patch_u32_rel(utf_p[0], n_card);
    let (t_utf, _) = fb.reserve_table(&[]);
    fb.patch_u32_rel(utf_p[3], t_utf);
    let schema_meta = fb.finish(msg_tbl);

    let mut offsets = Vec::new();
    offsets.extend_from_slice(&0i32.to_le_bytes());
    offsets.extend_from_slice(&(PAN.len() as i32).to_le_bytes());
    let mut body = Vec::new();
    let off_start = body.len() as i64;
    body.extend_from_slice(&offsets);
    let data_start = body.len() as i64;
    body.extend_from_slice(PAN.as_bytes());

    let mut fb = FbBuild::new();
    let (msg_tbl, msg_f) = fb.reserve_table(&[
        (2, &4i16.to_le_bytes()),
        (1, &[3]),
        (4, &[]),
        (8, &(body.len() as i64).to_le_bytes()),
    ]);
    let (rb_tbl, rb_f) = fb.reserve_table(&[(8, &1i64.to_le_bytes()), (4, &[]), (4, &[])]);
    fb.patch_u32_rel(msg_f[2], rb_tbl);
    // 4 nodes: ree, run_ends, values, card
    let mut nodes = Vec::new();
    for _ in 0..4 {
        nodes.extend_from_slice(&1i64.to_le_bytes());
        nodes.extend_from_slice(&0i64.to_le_bytes());
    }
    let nodes_vec = fb.add_vec_bytes_at_end(&nodes, 4);
    fb.patch_u32_rel(rb_f[1], nodes_vec);
    // 0 own buffers for REE + 2 for run_ends + 2 for values + 3 for card = 7 buffers.
    let mut bufs = Vec::new();
    bufs.extend_from_slice(&[0u8; 4 * 16]); // run_ends (2) + values (2)
    bufs.extend_from_slice(&[0u8; 16]); // card validity
    bufs.extend_from_slice(&off_start.to_le_bytes());
    bufs.extend_from_slice(&(offsets.len() as i64).to_le_bytes());
    bufs.extend_from_slice(&data_start.to_le_bytes());
    bufs.extend_from_slice(&(PAN.len() as i64).to_le_bytes());
    let bufs_vec = fb.add_vec_bytes_at_end(&bufs, 7);
    fb.patch_u32_rel(rb_f[2], bufs_vec);
    let rb_meta = fb.finish(msg_tbl);

    let mut out = Vec::new();
    out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    out.extend_from_slice(&(schema_meta.len() as u32).to_le_bytes());
    out.extend_from_slice(&schema_meta);
    out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    out.extend_from_slice(&(rb_meta.len() as u32).to_le_bytes());
    out.extend_from_slice(&rb_meta);
    out.extend_from_slice(&body);
    // 3 trailing non-zero bytes -> truncated stream must emit corrupt!
    out.extend_from_slice(&[0xAA, 0xBB, 0xCC]);

    let found = units("ree_trunc.arrows", &out);
    let (rows, header) = text_at(&found, "ree_trunc.arrows!/rows");
    assert_eq!(header.as_deref(), Some("ree\tcard"));
    assert!(rows.contains(PAN), "PAN lost after RunEndEncoded: {rows}");
    let sk = skipped(&found);
    assert!(sk.iter().any(|(_, r)| r == "corrupt"), "{sk:?}");
}

#[test]
fn feather_v1_int32_category_metadata_decodes_strings() {
    // pyarrow writes pandas Categorical columns as vtype=INT32 (3) with metadata_type=CategoryMetadata (1).
    let mut body = b"FEA1\0\0\0\0".to_vec();
    let idx_off = body.len() as i64;
    body.extend_from_slice(&0i32.to_le_bytes());
    body.extend_from_slice(&1i32.to_le_bytes());
    let idx_total = 8i64;

    let lv_off = body.len() as i64;
    // offsets: [0, 16, 16 + email.len()], padded to 8 bytes
    let mut lv_buf = Vec::new();
    lv_buf.extend_from_slice(&0i32.to_le_bytes());
    lv_buf.extend_from_slice(&(PAN.len() as i32).to_le_bytes());
    lv_buf.extend_from_slice(&((PAN.len() + EMAIL.len()) as i32).to_le_bytes());
    while !lv_buf.len().is_multiple_of(8) {
        lv_buf.push(0);
    }
    lv_buf.extend_from_slice(PAN.as_bytes());
    lv_buf.extend_from_slice(EMAIL.as_bytes());
    let lv_total = lv_buf.len() as i64;
    body.extend_from_slice(&lv_buf);

    let mut fb = FbBuild::new();
    let (ctable, ct_f) = fb.reserve_table(&[
        (0, &[]),
        (8, &2i64.to_le_bytes()), // num_rows = 2
        (4, &[]),                 // columns
    ]);
    let (cols_vec, col_slots) = fb.add_vec_offsets_reserved(1);
    fb.patch_u32_rel(ct_f[2], cols_vec);
    let (col_tbl, col_f) = fb.reserve_table(&[
        (4, &[]),  // name
        (4, &[]),  // values (PrimitiveArray)
        (1, &[1]), // metadata_type = CategoryMetadata (1)
        (4, &[]),  // metadata
    ]);
    fb.patch_u32_rel(col_slots[0], col_tbl);
    let cname = fb.add_string_at_end("cat");
    fb.patch_u32_rel(col_f[0], cname);
    let (arr, _) = fb.reserve_table(&[
        (1, &[3]), // INT32!
        (1, &[0]), // PLAIN
        (8, &idx_off.to_le_bytes()),
        (8, &2i64.to_le_bytes()),
        (8, &0i64.to_le_bytes()),
        (8, &idx_total.to_le_bytes()),
    ]);
    fb.patch_u32_rel(col_f[1], arr);
    let (cat_meta, cm_f) = fb.reserve_table(&[(4, &[])]);
    fb.patch_u32_rel(col_f[3], cat_meta);
    let (larr, _) = fb.reserve_table(&[
        (1, &[11]), // UTF8
        (1, &[0]),
        (8, &lv_off.to_le_bytes()),
        (8, &2i64.to_le_bytes()),
        (8, &0i64.to_le_bytes()),
        (8, &lv_total.to_le_bytes()),
    ]);
    fb.patch_u32_rel(cm_f[0], larr);
    let meta = fb.finish(ctable);
    body.extend_from_slice(&meta);
    body.extend_from_slice(&(meta.len() as u32).to_le_bytes());
    body.extend_from_slice(b"FEA1");

    let (rows, header) = text_at(&units("cat.feather", &body), "cat.feather!/rows");
    assert_eq!(header.as_deref(), Some("cat"));
    assert!(rows.contains(PAN) && rows.contains(EMAIL), "{rows}");
}

// --- Round 4 Review Bot regression tests ---

#[test]
fn arrow_bool_truncated_buffer_is_corrupt() {
    // Declare 1000 bools but supply only 1 data byte -> must return corrupt (never pad false).
    let mut fb = FbBuild::new();
    let (msg_tbl, msg_f) = fb.reserve_table(&[
        (2, &4i16.to_le_bytes()),
        (1, &[1]),
        (4, &[]),
        (8, &0i64.to_le_bytes()),
    ]);
    let (schema_tbl, schema_f) = fb.reserve_table(&[(2, &0i16.to_le_bytes()), (4, &[])]);
    fb.patch_u32_rel(msg_f[2], schema_tbl);
    let (fields_vec, field_slots) = fb.add_vec_offsets_reserved(1);
    fb.patch_u32_rel(schema_f[1], fields_vec);
    let (f0, f0p) = fb.reserve_table(&[(4, &[]), (1, &[1]), (1, &[6]), (4, &[])]); // Bool (6)
    fb.patch_u32_rel(field_slots[0], f0);
    let n0 = fb.add_string_at_end("b");
    fb.patch_u32_rel(f0p[0], n0);
    let (t0, _) = fb.reserve_table(&[]);
    fb.patch_u32_rel(f0p[3], t0);
    let schema_meta = fb.finish(msg_tbl);

    let body = vec![0xFFu8; 1];
    let mut fb = FbBuild::new();
    let (msg_tbl, msg_f) = fb.reserve_table(&[
        (2, &4i16.to_le_bytes()),
        (1, &[3]),
        (4, &[]),
        (8, &(body.len() as i64).to_le_bytes()),
    ]);
    let (rb_tbl, rb_f) = fb.reserve_table(&[(8, &1000i64.to_le_bytes()), (4, &[]), (4, &[])]);
    fb.patch_u32_rel(msg_f[2], rb_tbl);
    let mut nodes = Vec::new();
    nodes.extend_from_slice(&1000i64.to_le_bytes());
    nodes.extend_from_slice(&0i64.to_le_bytes());
    let nodes_vec = fb.add_vec_bytes_at_end(&nodes, 1);
    fb.patch_u32_rel(rb_f[1], nodes_vec);
    let mut bufs = Vec::new();
    bufs.extend_from_slice(&[0u8; 16]); // validity
    bufs.extend_from_slice(&0i64.to_le_bytes()); // data offset
    bufs.extend_from_slice(&1i64.to_le_bytes()); // only 1 byte for 1000 bools!
    let bufs_vec = fb.add_vec_bytes_at_end(&bufs, 2);
    fb.patch_u32_rel(rb_f[2], bufs_vec);
    let rb_meta = fb.finish(msg_tbl);

    let mut out = Vec::new();
    out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    out.extend_from_slice(&(schema_meta.len() as u32).to_le_bytes());
    out.extend_from_slice(&schema_meta);
    out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    out.extend_from_slice(&(rb_meta.len() as u32).to_le_bytes());
    out.extend_from_slice(&rb_meta);
    out.extend_from_slice(&body);
    out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());

    let sk = skipped(&units("trunc_bool.arrows", &out));
    assert!(sk.iter().any(|(_, r)| r == "corrupt"), "{sk:?}");
}

#[test]
fn feather_v1_bool_truncated_and_category_bomb() {
    // 1. Feather v1 bool column declaring 1000 values with only 1 data byte -> corrupt.
    let mut body = b"FEA1\0\0\0\0".to_vec();
    let off = body.len() as i64;
    body.push(0x01);
    let mut fb = FbBuild::new();
    let (ctable, ct_f) = fb.reserve_table(&[(0, &[]), (8, &1000i64.to_le_bytes()), (4, &[])]);
    let (cols_vec, col_slots) = fb.add_vec_offsets_reserved(1);
    fb.patch_u32_rel(ct_f[2], cols_vec);
    let (col_tbl, col_f) = fb.reserve_table(&[(4, &[]), (4, &[])]);
    fb.patch_u32_rel(col_slots[0], col_tbl);
    let cname = fb.add_string_at_end("b");
    fb.patch_u32_rel(col_f[0], cname);
    let (arr, _) = fb.reserve_table(&[
        (1, &[0]), // BOOL
        (1, &[0]),
        (8, &off.to_le_bytes()),
        (8, &1000i64.to_le_bytes()),
        (8, &0i64.to_le_bytes()),
        (8, &1i64.to_le_bytes()),
    ]);
    fb.patch_u32_rel(col_f[1], arr);
    let meta = fb.finish(ctable);
    body.extend_from_slice(&meta);
    body.extend_from_slice(&(meta.len() as u32).to_le_bytes());
    body.extend_from_slice(b"FEA1");
    let sk = skipped(&units("trunc_bool.feather", &body));
    assert!(sk.iter().any(|(_, r)| r == "corrupt"), "{sk:?}");

    // 2. Feather v1 category column: 600 rows referencing one 1 MiB category -> limit_size.
    let one_mb = "c".repeat(1024 * 1024);
    let mut cbody = b"FEA1\0\0\0\0".to_vec();
    let idx_off = cbody.len() as i64;
    for _ in 0..600 {
        cbody.extend_from_slice(&0i32.to_le_bytes());
    }
    let idx_total = (600 * 4) as i64;
    let lv_off = cbody.len() as i64;
    let mut lv_buf = Vec::new();
    lv_buf.extend_from_slice(&0i32.to_le_bytes());
    lv_buf.extend_from_slice(&(one_mb.len() as i32).to_le_bytes());
    lv_buf.extend_from_slice(one_mb.as_bytes());
    let lv_total = lv_buf.len() as i64;
    cbody.extend_from_slice(&lv_buf);

    let mut fb = FbBuild::new();
    let (ctable, ct_f) = fb.reserve_table(&[(0, &[]), (8, &600i64.to_le_bytes()), (4, &[])]);
    let (cols_vec, col_slots) = fb.add_vec_offsets_reserved(1);
    fb.patch_u32_rel(ct_f[2], cols_vec);
    let (col_tbl, col_f) = fb.reserve_table(&[(4, &[]), (4, &[]), (1, &[1]), (4, &[])]);
    fb.patch_u32_rel(col_slots[0], col_tbl);
    let cname = fb.add_string_at_end("cat");
    fb.patch_u32_rel(col_f[0], cname);
    let (arr, _) = fb.reserve_table(&[
        (1, &[3]), // INT32
        (1, &[0]),
        (8, &idx_off.to_le_bytes()),
        (8, &600i64.to_le_bytes()),
        (8, &0i64.to_le_bytes()),
        (8, &idx_total.to_le_bytes()),
    ]);
    fb.patch_u32_rel(col_f[1], arr);
    let (cat_meta, cm_f) = fb.reserve_table(&[(4, &[])]);
    fb.patch_u32_rel(col_f[3], cat_meta);
    let (larr, _) = fb.reserve_table(&[
        (1, &[11]), // UTF8
        (1, &[0]),
        (8, &lv_off.to_le_bytes()),
        (8, &1i64.to_le_bytes()),
        (8, &0i64.to_le_bytes()),
        (8, &lv_total.to_le_bytes()),
    ]);
    fb.patch_u32_rel(cm_f[0], larr);
    let meta = fb.finish(ctable);
    cbody.extend_from_slice(&meta);
    cbody.extend_from_slice(&(meta.len() as u32).to_le_bytes());
    cbody.extend_from_slice(b"FEA1");
    let sk = skipped(&units("bomb_cat.feather", &cbody));
    assert!(sk.iter().any(|(_, r)| r == "limit_size"), "{sk:?}");
}

#[test]
fn real_pyarrow_and_fastavro_fixtures() {
    let fixtures = [
        "fastavro_bzip2.avro",
        "fastavro_deflate.avro",
        "fastavro_null.avro",
        "fastavro_xz.avro",
        "pyarrow_dict.orc",
        "pyarrow_lz4.arrow",
        "pyarrow_lz4.orc",
        "pyarrow_plain.arrow",
        "pyarrow_snappy.orc",
        "pyarrow_stream.arrows",
        "pyarrow_uncompressed.orc",
        "pyarrow_v1.feather",
        "pyarrow_zlib.orc",
        "pyarrow_zstd.arrow",
        "pyarrow_zstd.orc",
    ];
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/datalake");

    for name in fixtures {
        let bytes = std::fs::read(dir.join(name))
            .unwrap_or_else(|e| panic!("failed to read fixture {name}: {e}"));
        let found = units(name, &bytes);
        let sk = skipped(&found);
        assert!(sk.is_empty(), "{name}: unexpected skipped units: {sk:?}");

        let mut full_text = String::new();
        for u in &found {
            if let ScanUnit::Text { content, .. } = u {
                full_text.push_str(&String::from_utf8_lossy(content));
            }
        }
        let rows: Vec<&str> = full_text.lines().filter(|l| !l.trim().is_empty()).collect();
        assert_eq!(
            rows.len(),
            40,
            "{name}: expected 40 data rows, got {}",
            rows.len()
        );
        assert_eq!(
            full_text.matches(PAN).count(),
            40,
            "{name}: expected 40 PAN matches"
        );
        assert_eq!(
            full_text.matches(EMAIL).count(),
            40,
            "{name}: expected 40 EMAIL matches"
        );
        assert_eq!(
            full_text.matches("closed").count(),
            13,
            "{name}: expected 13 'closed' occurrences"
        );
    }
}
