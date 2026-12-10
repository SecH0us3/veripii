//! PostgreSQL custom-format dump (`PGDMP`) reader.
//!
//! Parses the archive header, TOC entries (`COPY ... FROM stdin` column headers),
//! and `BLK_DATA` blocks in memory, decompressing zlib, lz4, or zstd payloads.

use std::collections::HashMap;
use std::path::Path;

use zeroize::Zeroizing;

use super::{CHUNK_BYTES, MAX_ENTRIES, Reason, Walker, join};

const MAGIC: &[u8; 5] = b"PGDMP";
const FORMAT_CUSTOM: u8 = 1;
const BLK_DATA: u8 = 1;
const BLK_BLOBS: u8 = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Compression {
    None,
    Zlib,
    Lz4,
    Zstd,
}

struct TableMeta {
    name: String,
    header: Option<String>,
}

struct PgCursor<'a> {
    data: &'a [u8],
    pos: usize,
    int_size: usize,
    off_size: usize,
}

impl<'a> PgCursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            int_size: 4,
            off_size: 8,
        }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Result<u8, Reason> {
        let &b = self.data.get(self.pos).ok_or("corrupt")?;
        self.pos += 1;
        Ok(b)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], Reason> {
        let end = self.pos.checked_add(len).ok_or("corrupt")?;
        let slice = self.data.get(self.pos..end).ok_or("corrupt")?;
        self.pos = end;
        Ok(slice)
    }

    fn read_pg_int(&mut self) -> Result<i64, Reason> {
        let sign = self.read_u8()?;
        let raw = self.read_bytes(self.int_size)?;
        let mut mag: u64 = 0;
        for (i, &b) in raw.iter().enumerate() {
            if i < 8 {
                mag |= (b as u64) << (i * 8);
            }
        }
        let val = i64::try_from(mag).map_err(|_| "corrupt")?;
        Ok(if sign != 0 { -val } else { val })
    }

    fn skip_pg_offset(&mut self) -> Result<(), Reason> {
        let _ = self.read_bytes(self.off_size)?;
        Ok(())
    }

    fn read_pg_str(&mut self) -> Result<Option<String>, Reason> {
        let len = self.read_pg_int()?;
        if len < 0 {
            return Ok(None);
        }
        let len_usize = usize::try_from(len).map_err(|_| "corrupt")?;
        let raw = self.read_bytes(len_usize)?;
        Ok(Some(String::from_utf8_lossy(raw).into_owned()))
    }
}

fn parse_copy_header(copy_stmt: &str) -> Option<String> {
    let open = copy_stmt.find('(')?;
    let close = copy_stmt[open + 1..].find(')')?;
    let cols_raw = &copy_stmt[open + 1..open + 1 + close];
    let cols: Vec<&str> = cols_raw
        .split(',')
        .map(|c| c.trim().trim_matches('"'))
        .filter(|c| !c.is_empty())
        .collect();
    if cols.is_empty() {
        None
    } else {
        Some(cols.join("\t"))
    }
}

impl Walker {
    pub(super) fn pg_dump(&mut self, path: &Path, bytes: &[u8]) -> Result<(), Reason> {
        let mut cur = PgCursor::new(bytes);
        let magic = cur.read_bytes(5)?;
        if magic != MAGIC {
            return Err("corrupt");
        }
        let vmaj = cur.read_u8()?;
        let vmin = cur.read_u8()?;
        let vrev = cur.read_u8()?;
        let int_size = cur.read_u8()? as usize;
        let off_size = cur.read_u8()? as usize;
        let format = cur.read_u8()?;

        if !matches!(int_size, 4 | 8) || !matches!(off_size, 4 | 8) {
            return Err("corrupt");
        }
        if format != FORMAT_CUSTOM {
            return Err("unsupported");
        }
        cur.int_size = int_size;
        cur.off_size = off_size;

        let ver = ((vmaj as u32) << 16) | ((vmin as u32) << 8) | (vrev as u32);
        let compression = if ver >= 0x01_0f_00 {
            match cur.read_u8()? {
                0 => Compression::None,
                1 => Compression::Zlib,
                2 => Compression::Lz4,
                3 => Compression::Zstd,
                _ => return Err("unsupported"),
            }
        } else if cur.read_pg_int()? == 0 {
            Compression::None
        } else {
            Compression::Zlib
        };

        // Timestamp: sec, min, hour, mday, mon, year, isdst
        for _ in 0..7 {
            let _ = cur.read_pg_int()?;
        }
        // dbname, server_version, dump_version
        for _ in 0..3 {
            let _ = cur.read_pg_str()?;
        }

        let toc_count = cur.read_pg_int()?;
        if toc_count < 0 {
            return Err("corrupt");
        }
        let toc_count = usize::try_from(toc_count).map_err(|_| "corrupt")?;
        if toc_count > MAX_ENTRIES {
            return Err("limit_entries");
        }

        let mut tables: HashMap<i64, TableMeta> = HashMap::new();
        for _ in 0..toc_count {
            let dump_id = cur.read_pg_int()?;
            let _had_dumper = cur.read_pg_int()?;
            let _table_oid = cur.read_pg_str()?;
            let _oid = cur.read_pg_str()?;
            let tag = cur.read_pg_str()?.unwrap_or_default();
            let desc = cur.read_pg_str()?.unwrap_or_default();
            let _section = cur.read_pg_int()?;
            let _defn = cur.read_pg_str()?;
            let _drop_stmt = cur.read_pg_str()?;
            let copy_stmt = cur.read_pg_str()?;
            let namespace = cur.read_pg_str()?;
            let _tablespace = cur.read_pg_str()?;
            if ver >= 0x01_0e_00 {
                let _tableam = cur.read_pg_str()?;
            }
            if ver >= 0x01_10_00 {
                let _relkind = cur.read_pg_int()?; // ReadInt in PostgreSQL 17
            }
            let _owner = cur.read_pg_str()?;
            let _with_oids = cur.read_pg_str()?;

            while cur.read_pg_str()?.is_some() {}
            let _data_state = cur.read_u8()?;
            cur.skip_pg_offset()?;

            if desc == "TABLE DATA" || copy_stmt.is_some() {
                let table_name = match namespace.as_deref() {
                    Some(ns) if !ns.is_empty() && !tag.is_empty() => format!("{ns}.{tag}"),
                    _ if !tag.is_empty() => tag,
                    _ => format!("table_{dump_id}"),
                };
                let header = copy_stmt.as_deref().and_then(parse_copy_header);
                tables.insert(
                    dump_id,
                    TableMeta {
                        name: table_name,
                        header,
                    },
                );
            }
        }

        while cur.remaining() > 0 && !self.exhausted {
            let block_type = cur.read_u8()?;
            if block_type == 0 {
                break;
            }
            let dump_id = cur.read_pg_int()?;
            if block_type == BLK_BLOBS {
                // Large objects are not read; say so instead of reporting a clean file.
                self.skip(path, "unsupported");
                loop {
                    let oid = cur.read_pg_int()?;
                    if oid == 0 {
                        break;
                    }
                    loop {
                        let chunk_len = cur.read_pg_int()?;
                        if chunk_len <= 0 {
                            break;
                        }
                        let len = usize::try_from(chunk_len).map_err(|_| "corrupt")?;
                        let _ = cur.read_bytes(len)?;
                    }
                }
                continue;
            }
            if block_type != BLK_DATA {
                break;
            }

            let mut compressed = Zeroizing::new(Vec::new());
            loop {
                let chunk_len = cur.read_pg_int()?;
                if chunk_len < 0 {
                    return Err("corrupt");
                }
                if chunk_len == 0 {
                    break;
                }
                let len = usize::try_from(chunk_len).map_err(|_| "corrupt")?;
                if compressed.len() as u64 + len as u64 > self.bytes_left {
                    return Err("limit_size");
                }
                compressed.extend_from_slice(cur.read_bytes(len)?);
            }

            if compressed.is_empty() || !self.take_entry(path) {
                continue;
            }

            let packed = compressed.len() as u64;
            let raw = match compression {
                Compression::None => {
                    self.charge(compressed.len())?;
                    compressed
                }
                Compression::Zlib => {
                    match self.read(
                        flate2::read::ZlibDecoder::new(compressed.as_slice()),
                        packed,
                    ) {
                        Ok(d) => d,
                        Err(_) => {
                            self.read(flate2::read::GzDecoder::new(compressed.as_slice()), packed)?
                        }
                    }
                }
                Compression::Lz4 => self.read(
                    lz4_flex::frame::FrameDecoder::new(compressed.as_slice()),
                    packed,
                )?,
                Compression::Zstd => {
                    let dec = ruzstd::decoding::StreamingDecoder::new(compressed.as_slice())
                        .map_err(|_| "corrupt")?;
                    self.read(dec, packed)?
                }
            };

            let meta = tables.get(&dump_id);
            let table_name = meta.map(|m| m.name.as_str()).unwrap_or("data");
            let header = meta.and_then(|m| m.header.as_deref());
            let addr = join(path, table_name);
            let text = Zeroizing::new(String::from_utf8_lossy(&raw).into_owned());

            let mut chunk = String::new();
            let mut chunk_start_line: u32 = 1;
            let mut current_line: u32 = 1;
            for line in text.lines() {
                if !chunk.is_empty() && chunk.len() + line.len() + 1 > CHUNK_BYTES {
                    let out_chunk = std::mem::take(&mut chunk);
                    self.rows(addr.clone(), out_chunk, header, chunk_start_line);
                    chunk_start_line = current_line;
                }
                if !chunk.is_empty() {
                    chunk.push('\n');
                }
                chunk.push_str(line);
                current_line = current_line.saturating_add(1);
            }
            if !chunk.is_empty() {
                self.rows(addr, chunk, header, chunk_start_line);
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::path::Path;

    use flate2::Compression as FlateCompression;
    use flate2::write::ZlibEncoder;
    use veripii_core::ScanUnit;

    use crate::container::expand;

    fn write_pg_int(buf: &mut Vec<u8>, val: i32) {
        if val < 0 {
            buf.push(1);
            buf.extend_from_slice(&val.unsigned_abs().to_le_bytes());
        } else {
            buf.push(0);
            buf.extend_from_slice(&(val as u32).to_le_bytes());
        }
    }

    fn write_pg_str(buf: &mut Vec<u8>, s: Option<&str>) {
        match s {
            None => write_pg_int(buf, -1),
            Some(v) => {
                write_pg_int(buf, v.len() as i32);
                buf.extend_from_slice(v.as_bytes());
            }
        }
    }

    fn build_synthetic_pg_dump(compress: bool) -> Vec<u8> {
        build_pg_dump(14, if compress { Algo::Zlib } else { Algo::None })
    }

    #[derive(Clone, Copy)]
    enum Algo {
        None,
        Zlib,
        Lz4,
        Zstd,
    }

    /// `minor` 14 is the PostgreSQL 15 layout, 16 the PostgreSQL 17 one.
    fn build_pg_dump(minor: u8, algo: Algo) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"PGDMP");
        out.extend_from_slice(&[1, minor, 0, 4, 8, 1]); // int=4, off=8, custom=1
        if minor >= 15 {
            // PostgreSQL 16+: one byte naming the algorithm.
            out.push(match algo {
                Algo::None => 0,
                Algo::Zlib => 1,
                Algo::Lz4 => 2,
                Algo::Zstd => 3,
            });
        } else {
            write_pg_int(&mut out, if matches!(algo, Algo::None) { 0 } else { 6 });
        }
        for _ in 0..7 {
            write_pg_int(&mut out, 0);
        }
        write_pg_str(&mut out, Some("appdb"));
        write_pg_str(&mut out, Some("15.4"));
        write_pg_str(&mut out, Some("15.4"));

        // 1 TOC entry
        write_pg_int(&mut out, 1);
        write_pg_int(&mut out, 1); // dump_id
        write_pg_int(&mut out, 0); // had_dumper
        write_pg_str(&mut out, Some("16384")); // table_oid
        write_pg_str(&mut out, Some("16384")); // oid
        write_pg_str(&mut out, Some("users")); // tag
        write_pg_str(&mut out, Some("TABLE DATA")); // desc
        write_pg_int(&mut out, 3); // section
        write_pg_str(&mut out, None); // defn
        write_pg_str(&mut out, None); // drop_stmt
        write_pg_str(
            &mut out,
            Some("COPY public.users (id, email, phone) FROM stdin;\n"),
        );
        write_pg_str(&mut out, Some("public")); // namespace
        write_pg_str(&mut out, None); // tablespace
        write_pg_str(&mut out, None); // tableam (v1.14)
        if minor >= 16 {
            write_pg_int(&mut out, i32::from(b'r')); // relkind: ReadInt in v1.16
        }
        write_pg_str(&mut out, Some("postgres")); // owner
        write_pg_str(&mut out, Some("false")); // with_oids
        write_pg_str(&mut out, None); // end deps
        out.push(2); // data_state
        out.extend_from_slice(&0u64.to_le_bytes()); // offset

        // Data block
        out.push(1); // BLK_DATA
        write_pg_int(&mut out, 1); // dump_id
        let payload = b"1\talice@example.com\t+14155550199\n\\.\n";
        let data_bytes = match algo {
            Algo::None => payload.to_vec(),
            Algo::Zlib => {
                let mut enc = ZlibEncoder::new(Vec::new(), FlateCompression::default());
                enc.write_all(payload).unwrap();
                enc.finish().unwrap()
            }
            Algo::Lz4 => {
                let mut enc = lz4_flex::frame::FrameEncoder::new(Vec::new());
                enc.write_all(payload).unwrap();
                enc.finish().unwrap()
            }
            Algo::Zstd => ruzstd::encoding::compress_to_vec(
                &payload[..],
                ruzstd::encoding::CompressionLevel::Fastest,
            ),
        };
        write_pg_int(&mut out, data_bytes.len() as i32);
        out.extend_from_slice(&data_bytes);
        write_pg_int(&mut out, 0); // end of chunks
        out.push(0); // EOF

        out
    }

    #[test]
    fn pg_dump_extracts_uncompressed_and_zlib_table_rows() {
        for compress in [false, true] {
            let raw = build_synthetic_pg_dump(compress);
            let units = expand(Path::new("backup.dump"), None, &raw);
            assert!(units.iter().any(|u| matches!(
                u,
                ScanUnit::Text {
                    location,
                    content,
                    csv_header,
                    ..
                } if location.path.to_string_lossy().ends_with("public.users")
                    && String::from_utf8_lossy(content).contains("alice@example.com")
                    && csv_header.as_deref() == Some(b"id\temail\tphone".as_slice())
            )));
        }
    }

    #[test]
    fn postgresql_17_layout_reads_every_compression() {
        // PostgreSQL 16 and 17 write a one-byte algorithm and, from 17, `relkind` as an int.
        for minor in [15, 16] {
            for algo in [Algo::None, Algo::Zlib, Algo::Lz4, Algo::Zstd] {
                let raw = build_pg_dump(minor, algo);
                let units = expand(Path::new("backup.dump"), None, &raw);
                assert!(
                    units.iter().any(|u| matches!(
                        u,
                        ScanUnit::Text { content, .. }
                            if String::from_utf8_lossy(content).contains("alice@example.com")
                    )),
                    "no rows for 1.{minor}"
                );
            }
        }
    }

    #[test]
    fn large_objects_are_reported_as_skipped() {
        let mut raw = build_pg_dump(14, Algo::None);
        raw.pop(); // drop the EOF marker
        raw.push(3); // BLK_BLOBS
        write_pg_int(&mut raw, 2);
        write_pg_int(&mut raw, 16385); // large object oid
        write_pg_int(&mut raw, 3);
        raw.extend_from_slice(b"abc");
        write_pg_int(&mut raw, 0); // end of this object's data
        write_pg_int(&mut raw, 0); // end of objects
        raw.push(0); // EOF
        let units = expand(Path::new("backup.dump"), None, &raw);
        assert!(units.iter().any(|u| matches!(
            u,
            ScanUnit::Skipped { reason, .. } if reason == "unsupported"
        )));
    }

    #[test]
    fn truncated_pg_dump_reports_corrupt() {
        let units = expand(
            Path::new("broken.dump"),
            None,
            b"PGDMP\x01\x0e\x00\x04\x08\x01",
        );
        assert!(units.iter().any(|u| matches!(
            u,
            ScanUnit::Skipped { reason, .. } if reason == "corrupt"
        )));
    }
}
