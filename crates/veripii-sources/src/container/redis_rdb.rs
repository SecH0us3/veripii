//! Pure-Rust, zero-dependency Redis RDB (`REDIS00xx`) reader.
//!
//! Walks standard RDB opcodes (strings, lists, sets, sorted sets, hashes, and
//! LZF-compressed strings) and falls back to bounded printable UTF-8 extraction
//! for compact encodings (ziplist/listpack/stream) so PII stored in Redis
//! snapshots is surfaced without writing anything to disk.

use std::path::Path;

use zeroize::Zeroizing;

use super::{CHUNK_BYTES, Walker, join};

/// Maximum decompressed size for a single LZF-compressed RDB string (16 MiB).
const MAX_LZF_STRING_BYTES: usize = 16 * 1024 * 1024;
/// Maximum number of elements read from a single collection value to prevent DoS.
const MAX_COLLECTION_ITEMS: usize = 100_000;

/// Returns `true` when `head` begins with a valid Redis RDB magic (`REDIS` + 4 ASCII digits).
pub(super) fn is_redis_rdb(head: &[u8]) -> bool {
    head.len() >= 9 && head.starts_with(b"REDIS") && head[5..9].iter().all(|b| b.is_ascii_digit())
}

pub(super) fn read(walker: &mut Walker, path: &Path, bytes: &[u8]) {
    if !is_redis_rdb(bytes) {
        walker.skip(path, "corrupt");
        return;
    }

    let mut parser = RdbParser { bytes, pos: 9 };
    let mut lines = Zeroizing::new(Vec::<u8>::new());
    let mut chunk_idx = 0usize;
    let mut emitted_any = false;
    let mut hit_unknown_opcode = false;

    while parser.pos < bytes.len() {
        let Some(opcode) = parser.read_u8() else {
            break;
        };
        match opcode {
            // EOF (followed by optional 8-byte CRC64 checksum)
            0xFF => break,
            // AUX metadata field: key string, value string
            0xFA => {
                let Some(_k) = parser.read_string(walker.bytes_left) else {
                    hit_unknown_opcode = true;
                    break;
                };
                let Some(_v) = parser.read_string(walker.bytes_left) else {
                    hit_unknown_opcode = true;
                    break;
                };
            }
            // SELECTDB
            0xFE => {
                if parser.read_length().is_none() {
                    hit_unknown_opcode = true;
                    break;
                }
            }
            // RESIZEDB: db_hash_table_size, expires_hash_table_size
            0xFB => {
                if parser.read_length().is_none() || parser.read_length().is_none() {
                    hit_unknown_opcode = true;
                    break;
                }
            }
            // EXPIRETIME (seconds, 4 bytes)
            0xFD => {
                if !parser.skip_bytes(4) {
                    break;
                }
            }
            // EXPIRETIME_MS (milliseconds, 8 bytes)
            0xFC => {
                if !parser.skip_bytes(8) {
                    break;
                }
            }
            // String value: key, value
            0x00 => {
                let (Some(key), Some(val)) = (
                    parser.read_string(walker.bytes_left),
                    parser.read_string(walker.bytes_left),
                ) else {
                    hit_unknown_opcode = true;
                    break;
                };
                append_sanitized(&mut lines, &key);
                lines.push(b'=');
                append_sanitized(&mut lines, &val);
                lines.push(b'\n');
            }
            // List (0x01) or Set (0x02): key, len, elements...
            0x01 | 0x02 => {
                let (Some(key), Some(count)) = (
                    parser.read_string(walker.bytes_left),
                    parser.read_length_plain(),
                ) else {
                    hit_unknown_opcode = true;
                    break;
                };
                append_sanitized(&mut lines, &key);
                lines.push(b'=');
                let mut ok = true;
                for i in 0..count.min(MAX_COLLECTION_ITEMS) {
                    let Some(item) = parser.read_string(walker.bytes_left) else {
                        ok = false;
                        break;
                    };
                    if i > 0 {
                        lines.push(b' ');
                    }
                    append_sanitized(&mut lines, &item);
                }
                lines.push(b'\n');
                if !ok || count > MAX_COLLECTION_ITEMS {
                    hit_unknown_opcode = true;
                    break;
                }
            }
            // Sorted Set (0x03: string score, 0x05: 8-byte double score)
            0x03 | 0x05 => {
                let (Some(key), Some(count)) = (
                    parser.read_string(walker.bytes_left),
                    parser.read_length_plain(),
                ) else {
                    hit_unknown_opcode = true;
                    break;
                };
                append_sanitized(&mut lines, &key);
                lines.push(b'=');
                let mut ok = true;
                for i in 0..count.min(MAX_COLLECTION_ITEMS) {
                    let Some(member) = parser.read_string(walker.bytes_left) else {
                        ok = false;
                        break;
                    };
                    if opcode == 0x03 {
                        let Some(score_len) = parser.read_u8() else {
                            ok = false;
                            break;
                        };
                        if score_len < 253 && !parser.skip_bytes(usize::from(score_len)) {
                            ok = false;
                            break;
                        }
                    } else if !parser.skip_bytes(8) {
                        ok = false;
                        break;
                    }
                    if i > 0 {
                        lines.push(b' ');
                    }
                    append_sanitized(&mut lines, &member);
                }
                lines.push(b'\n');
                if !ok || count > MAX_COLLECTION_ITEMS {
                    hit_unknown_opcode = true;
                    break;
                }
            }
            // Hash (0x04): key, len, (field, value)...
            0x04 => {
                let (Some(key), Some(count)) = (
                    parser.read_string(walker.bytes_left),
                    parser.read_length_plain(),
                ) else {
                    hit_unknown_opcode = true;
                    break;
                };
                append_sanitized(&mut lines, &key);
                lines.extend_from_slice(b": ");
                let mut ok = true;
                for i in 0..count.min(MAX_COLLECTION_ITEMS) {
                    let (Some(field), Some(val)) = (
                        parser.read_string(walker.bytes_left),
                        parser.read_string(walker.bytes_left),
                    ) else {
                        ok = false;
                        break;
                    };
                    if i > 0 {
                        lines.push(b' ');
                    }
                    append_sanitized(&mut lines, &field);
                    lines.push(b'=');
                    append_sanitized(&mut lines, &val);
                }
                lines.push(b'\n');
                if !ok || count > MAX_COLLECTION_ITEMS {
                    hit_unknown_opcode = true;
                    break;
                }
            }
            // Compact/newer RDB encodings (ziplist, listpack, quicklist, stream, module, etc.):
            // fall back to bounded printable UTF-8 extraction on the remaining bytes.
            _ => {
                hit_unknown_opcode = true;
                break;
            }
        }

        if lines.len() >= CHUNK_BYTES
            && !flush_chunk(walker, path, &mut lines, &mut chunk_idx, &mut emitted_any)
        {
            return;
        }
    }

    if hit_unknown_opcode && parser.pos < bytes.len() {
        let start = parser.pos.saturating_sub(1);
        extract_printable_runs(&bytes[start..], &mut lines, CHUNK_BYTES);
    }

    if !lines.is_empty() {
        let _ = flush_chunk(walker, path, &mut lines, &mut chunk_idx, &mut emitted_any);
    }
}

fn flush_chunk(
    walker: &mut Walker,
    path: &Path,
    lines: &mut Zeroizing<Vec<u8>>,
    chunk_idx: &mut usize,
    emitted_any: &mut bool,
) -> bool {
    if lines.is_empty() {
        return true;
    }
    if let Err(reason) = walker.charge(lines.len()) {
        walker.skip(path, reason);
        lines.clear();
        return false;
    }
    let name = if *chunk_idx == 0 {
        "entries".to_string()
    } else {
        format!("entries-{}", *chunk_idx + 1)
    };
    *chunk_idx += 1;
    let addr = join(path, &name);
    let text = String::from_utf8_lossy(lines).into_owned();
    lines.clear();
    walker.rows(addr, text, None, 1);
    *emitted_any = true;
    true
}

fn append_sanitized(out: &mut Vec<u8>, raw: &[u8]) {
    for &b in raw {
        if b == b'\n' || b == b'\r' || b == 0 {
            out.push(b' ');
        } else {
            out.push(b);
        }
    }
}

/// Extracts printable ASCII/UTF-8 runs (length >= 4) from opaque RDB encodings
/// such as listpack/ziplist/stream payloads.
fn extract_printable_runs(data: &[u8], out: &mut Vec<u8>, max_out: usize) {
    let mut run_start: Option<usize> = None;
    for (idx, &b) in data.iter().enumerate() {
        let printable = (0x20..=0x7E).contains(&b) || b >= 0x80;
        if printable {
            if run_start.is_none() {
                run_start = Some(idx);
            }
        } else if let Some(start) = run_start.take()
            && idx - start >= 4
        {
            if out.len() + (idx - start) + 1 > max_out {
                return;
            }
            out.extend_from_slice(&data[start..idx]);
            out.push(b'\n');
        }
    }
    if let Some(start) = run_start
        && data.len() - start >= 4
        && out.len() + (data.len() - start) < max_out
    {
        out.extend_from_slice(&data[start..]);
        out.push(b'\n');
    }
}

enum RdbLength {
    Plain(usize),
    Encoded(u8),
}

struct RdbParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> RdbParser<'a> {
    fn read_u8(&mut self) -> Option<u8> {
        let &b = self.bytes.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn read_exact(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn skip_bytes(&mut self, len: usize) -> bool {
        self.read_exact(len).is_some()
    }

    fn read_length(&mut self) -> Option<RdbLength> {
        let first = self.read_u8()?;
        let kind = (first & 0xC0) >> 6;
        match kind {
            0 => Some(RdbLength::Plain(usize::from(first & 0x3F))),
            1 => {
                let next = self.read_u8()?;
                let val = ((usize::from(first & 0x3F)) << 8) | usize::from(next);
                Some(RdbLength::Plain(val))
            }
            2 => {
                if first == 0x80 {
                    let b = self.read_exact(4)?;
                    let val = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
                    Some(RdbLength::Plain(usize::try_from(val).ok()?))
                } else if first == 0x81 {
                    let b = self.read_exact(8)?;
                    let val = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                    Some(RdbLength::Plain(usize::try_from(val).ok()?))
                } else {
                    None
                }
            }
            3 => Some(RdbLength::Encoded(first & 0x3F)),
            _ => None,
        }
    }

    fn read_length_plain(&mut self) -> Option<usize> {
        match self.read_length()? {
            RdbLength::Plain(n) => Some(n),
            RdbLength::Encoded(_) => None,
        }
    }

    fn read_string(&mut self, max_bytes: u64) -> Option<Zeroizing<Vec<u8>>> {
        match self.read_length()? {
            RdbLength::Plain(len) => {
                let slice = self.read_exact(len)?;
                Some(Zeroizing::new(slice.to_vec()))
            }
            RdbLength::Encoded(enc) => match enc {
                // 8-bit signed integer
                0 => {
                    let v = self.read_u8()? as i8;
                    Some(Zeroizing::new(v.to_string().into_bytes()))
                }
                // 16-bit little-endian signed integer
                1 => {
                    let b = self.read_exact(2)?;
                    let v = i16::from_le_bytes([b[0], b[1]]);
                    Some(Zeroizing::new(v.to_string().into_bytes()))
                }
                // 32-bit little-endian signed integer
                2 => {
                    let b = self.read_exact(4)?;
                    let v = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                    Some(Zeroizing::new(v.to_string().into_bytes()))
                }
                // LZF-compressed string
                3 => {
                    let compressed_len = self.read_length_plain()?;
                    let uncompressed_len = self.read_length_plain()?;
                    let cap = (max_bytes as usize).min(MAX_LZF_STRING_BYTES);
                    if uncompressed_len > cap {
                        return None;
                    }
                    let compressed = self.read_exact(compressed_len)?;
                    decompress_lzf(compressed, uncompressed_len)
                }
                _ => None,
            },
        }
    }
}

/// Bounded pure-Rust LZF decompressor used by Redis RDB string encoding `0xC3`.
fn decompress_lzf(input: &[u8], expected_len: usize) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(expected_len.min(64 * 1024)));
    let mut i = 0usize;
    while i < input.len() {
        let ctrl = usize::from(input[i]);
        i += 1;
        if ctrl < 32 {
            // Literal run of (ctrl + 1) bytes
            let run_len = ctrl + 1;
            let end = i.checked_add(run_len)?;
            let slice = input.get(i..end)?;
            if out.len().checked_add(run_len)? > expected_len {
                return None;
            }
            out.extend_from_slice(slice);
            i = end;
        } else {
            // Back-reference
            let mut len = ctrl >> 5;
            let mut ref_offset = (ctrl & 0x1F) << 8;
            if len == 7 {
                len += usize::from(*input.get(i)?);
                i += 1;
            }
            ref_offset |= usize::from(*input.get(i)?);
            i += 1;
            len += 2;
            let back = ref_offset + 1;
            if back > out.len() || out.len().checked_add(len)? > expected_len {
                return None;
            }
            for _ in 0..len {
                let b = out[out.len() - back];
                out.push(b);
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_rdb_str(buf: &mut Vec<u8>, s: &str) {
        let bytes = s.as_bytes();
        assert!(bytes.len() < 64);
        buf.push(bytes.len() as u8);
        buf.extend_from_slice(bytes);
    }

    #[test]
    fn detects_redis_rdb_magic() {
        assert!(is_redis_rdb(b"REDIS0011\xff"));
        assert!(is_redis_rdb(b"REDIS0009\xfe\x00"));
        assert!(!is_redis_rdb(b"REDISabcd"));
        assert!(!is_redis_rdb(b"REDIS00"));
    }

    #[test]
    fn parses_string_and_hash_entries() {
        let mut rdb = b"REDIS0011".to_vec();
        // SELECTDB 0
        rdb.push(0xFE);
        rdb.push(0x00);
        // String: user:1:email = ivan.petrov@nordic-corp.io
        rdb.push(0x00);
        push_rdb_str(&mut rdb, "user:1:email");
        push_rdb_str(&mut rdb, "ivan.petrov@nordic-corp.io");
        // Hash: user:1 -> name=Ivan Petrov, phone=+491701234567
        rdb.push(0x04);
        push_rdb_str(&mut rdb, "user:1");
        rdb.push(0x02);
        push_rdb_str(&mut rdb, "name");
        push_rdb_str(&mut rdb, "Ivan Petrov");
        push_rdb_str(&mut rdb, "phone");
        push_rdb_str(&mut rdb, "+491701234567");
        // EOF
        rdb.push(0xFF);

        let units = crate::container::expand(Path::new("dump.rdb"), None, &rdb);
        let texts: Vec<String> = units
            .iter()
            .filter_map(|u| match u {
                veripii_core::ScanUnit::Text { content, .. } => {
                    Some(String::from_utf8_lossy(content).into_owned())
                }
                _ => None,
            })
            .collect();
        let combined = texts.join("\n");
        assert!(combined.contains("user:1:email=ivan.petrov@nordic-corp.io"));
        assert!(combined.contains("name=Ivan Petrov"));
        assert!(combined.contains("phone=+491701234567"));
    }

    #[test]
    fn lzf_decompression_rejects_oversized_or_truncated_input() {
        // Literal run of 5 bytes: ctrl=4, "hello"
        let ok = decompress_lzf(b"\x04hello", 5).unwrap();
        assert_eq!(&*ok, b"hello");
        // Back-reference out of bounds must return None, never panic.
        assert!(decompress_lzf(b"\x20\x05", 10).is_none());
    }
}
