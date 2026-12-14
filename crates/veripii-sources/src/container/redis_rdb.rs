//! Pure-Rust, zero-dependency Redis RDB (`REDIS00xx`) reader.
//!
//! Walks the RDB opcodes and decodes strings (LZF too), lists, sets, sorted
//! sets and hashes, including their compact forms (listpack, ziplist,
//! quicklist, intset). From the first value it cannot decode (streams, modules,
//! newer types) it takes the printable runs of the rest and reports the file as
//! `unsupported`; a damaged or cut file is reported as `corrupt`.

use std::path::Path;

use zeroize::Zeroizing;

use super::dump_sink::DumpSink;
use super::{Reason, Walker, is_container};

/// Maximum decompressed size for a single LZF-compressed RDB string (16 MiB).
const MAX_LZF_STRING_BYTES: usize = 16 * 1024 * 1024;

/// Returns `true` for a Redis RDB magic (`REDIS` + 4 digits) followed by an
/// opcode or value type, so that a text file that starts this way stays text.
pub(super) fn is_redis_rdb(head: &[u8]) -> bool {
    crate::binary::is_redis_rdb_head(head)
}

pub(super) fn read(walker: &mut Walker, path: &Path, bytes: &[u8], depth: usize) {
    if !is_redis_rdb(bytes) {
        walker.skip(path, "corrupt");
        return;
    }
    let mut parser = RdbParser { bytes, pos: 9 };
    let mut sink = DumpSink::new(walker, path, "entries", bytes.len(), depth);
    let problem = match read_records(&mut parser, &mut sink) {
        Ok(()) => read_tail(parser.pos, bytes, &mut sink),
        Err(Stop::Unsupported(start)) => Some(
            push_printable_runs(&bytes[start..], &mut sink)
                .err()
                .unwrap_or("unsupported"),
        ),
        Err(Stop::Failed(reason)) => Some(reason),
    };
    sink.finish(problem);
}

/// What follows the end marker: the checksum, then nothing, except in an
/// append-only file, where the commands written since the snapshot follow.
fn read_tail(end: usize, bytes: &[u8], sink: &mut DumpSink<'_>) -> Option<Reason> {
    let checksum = if &bytes[5..9] >= b"0005".as_slice() {
        8
    } else {
        0
    };
    let tail = bytes
        .get(end + checksum..)
        .filter(|tail| !tail.is_empty())?;
    let failed = push_printable_runs(tail, sink).err();
    failed.or_else(|| tail.contains(&0).then_some("unsupported"))
}

enum Stop {
    /// A record this reader does not decode, starting at this offset.
    Unsupported(usize),
    Failed(Reason),
}

impl From<Reason> for Stop {
    fn from(reason: Reason) -> Self {
        Stop::Failed(reason)
    }
}

fn read_records(parser: &mut RdbParser<'_>, sink: &mut DumpSink<'_>) -> Result<(), Stop> {
    const CUT: Stop = Stop::Failed("corrupt");
    loop {
        let start = parser.pos;
        let opcode = parser.read_u8().ok_or(CUT)?;
        match opcode {
            // EOF (followed by an optional 8-byte checksum)
            0xFF => return Ok(()),
            // AUX: key, value
            0xFA => {
                parser.string(sink)?;
                parser.string(sink)?;
            }
            // SELECTDB
            0xFE => {
                parser.read_length().ok_or(CUT)?;
            }
            // RESIZEDB
            0xFB => {
                parser.read_length().ok_or(CUT)?;
                parser.read_length().ok_or(CUT)?;
            }
            // SLOT_INFO
            0xF4 => {
                for _ in 0..3 {
                    parser.read_length().ok_or(CUT)?;
                }
            }
            // FUNCTION2: library source
            0xF5 => {
                let code = parser.string(sink)?;
                sink.push(&code)?;
                sink.end_line()?;
            }
            // IDLE (LRU) and FREQ (LFU), written before a key
            0xF8 => {
                parser.read_length().ok_or(CUT)?;
            }
            0xF9 => {
                parser.read_u8().ok_or(CUT)?;
            }
            // EXPIRETIME, EXPIRETIME_MS
            0xFD => {
                parser.read_exact(4).ok_or(CUT)?;
            }
            0xFC => {
                parser.read_exact(8).ok_or(CUT)?;
            }
            kind => read_value(parser, sink, kind, start)?,
        }
    }
}

fn read_value(
    parser: &mut RdbParser<'_>,
    sink: &mut DumpSink<'_>,
    kind: u8,
    start: usize,
) -> Result<(), Stop> {
    const CUT: Stop = Stop::Failed("corrupt");
    if !matches!(kind, 0x00..=0x05 | 0x0A..=0x0E | 0x10..=0x12 | 0x14) {
        return Err(Stop::Unsupported(start));
    }
    let key = parser.string(sink)?;
    sink.push(&key)?;
    let hash = matches!(kind, 0x04 | 0x0D | 0x10);
    sink.push(if hash { b": " } else { b"=" })?;
    let mut items = Items {
        sink,
        hash,
        count: 0,
    };
    match kind {
        // string
        0x00 => {
            let value = parser.string(items.sink)?;
            items.add(&value)?;
        }
        // list, set
        0x01 | 0x02 => {
            for _ in 0..parser.read_length_plain().ok_or(CUT)? {
                let item = parser.string(items.sink)?;
                items.add(&item)?;
            }
        }
        // sorted set with a text or a binary score
        0x03 | 0x05 => {
            for _ in 0..parser.read_length_plain().ok_or(CUT)? {
                let member = parser.string(items.sink)?;
                items.add(&member)?;
                if kind == 0x03 {
                    // 253 to 255 stand for NaN and the infinities.
                    let len = parser.read_u8().ok_or(CUT)?;
                    if len < 253 {
                        let score = parser.read_exact(usize::from(len)).ok_or(CUT)?;
                        items.add(score)?;
                    }
                } else {
                    let score = parser.read_exact(8).ok_or(CUT)?;
                    let mut raw = [0; 8];
                    raw.copy_from_slice(score);
                    items.add(f64::from_le_bytes(raw).to_string().as_bytes())?;
                }
            }
        }
        // hash
        0x04 => {
            for _ in 0..parser.read_length_plain().ok_or(CUT)? {
                let field = parser.string(items.sink)?;
                items.add(&field)?;
                let value = parser.string(items.sink)?;
                items.add(&value)?;
            }
        }
        // list or set as one blob
        0x0A => {
            let blob = parser.string(items.sink)?;
            ziplist(&blob, &mut items)?;
        }
        0x0B => {
            let blob = parser.string(items.sink)?;
            intset(&blob, &mut items)?;
        }
        // sorted set and hash as ziplist
        0x0C | 0x0D => {
            let blob = parser.string(items.sink)?;
            ziplist(&blob, &mut items)?;
        }
        // quicklist of ziplists
        0x0E => {
            for _ in 0..parser.read_length_plain().ok_or(CUT)? {
                let blob = parser.string(items.sink)?;
                ziplist(&blob, &mut items)?;
            }
        }
        // hash, sorted set, set as listpack
        0x10 | 0x11 | 0x14 => {
            let blob = parser.string(items.sink)?;
            listpack(&blob, &mut items)?;
        }
        // quicklist of listpacks and plain nodes
        _ => {
            for _ in 0..parser.read_length_plain().ok_or(CUT)? {
                let container = parser.read_length_plain().ok_or(CUT)?;
                let blob = parser.string(items.sink)?;
                if container == 1 {
                    items.add(&blob)?;
                } else {
                    listpack(&blob, &mut items)?;
                }
            }
        }
    }
    items.sink.end_line()?;
    Ok(())
}

/// Writes the elements of one value on its line: `a, b`, or `f=v, g=w` for a hash.
struct Items<'a, 'w> {
    sink: &'a mut DumpSink<'w>,
    hash: bool,
    count: usize,
}

impl Items<'_, '_> {
    fn add(&mut self, item: &[u8]) -> Result<(), Reason> {
        if self.count > 0 {
            let value_of_field = self.hash && self.count % 2 == 1;
            // Not a lone space: card and phone rules read across one.
            self.sink.push(if value_of_field { b"=" } else { b", " })?;
        }
        self.count += 1;
        // Compressed values are not text; anything else goes on the line.
        if std::str::from_utf8(item).is_err() && is_container(Path::new("value"), item) {
            self.sink.attach(item);
            return Ok(());
        }
        self.sink.push(item)
    }
}

fn le_int(bytes: &[u8]) -> i64 {
    let negative = bytes.last().is_some_and(|b| b & 0x80 != 0);
    let mut full = [if negative { 0xFF } else { 0 }; 8];
    full[..bytes.len()].copy_from_slice(bytes);
    i64::from_le_bytes(full)
}

fn listpack(blob: &[u8], items: &mut Items<'_, '_>) -> Result<(), Reason> {
    if blob.is_empty() {
        return Ok(());
    }
    let mut at = RdbParser {
        bytes: blob,
        pos: 6,
    };
    loop {
        let start = at.pos;
        let first = at.read_u8().ok_or("corrupt")?;
        let mut take = |len: usize| at.read_exact(len).ok_or("corrupt");
        match first {
            0xFF => return Ok(()),
            0x00..=0x7F => items.add(first.to_string().as_bytes())?,
            0x80..=0xBF => items.add(take(usize::from(first & 0x3F))?)?,
            0xC0..=0xDF => {
                let low = take(1)?[0];
                let raw = (i64::from(first & 0x1F) << 8) | i64::from(low);
                let value = if raw >= 4096 { raw - 8192 } else { raw };
                items.add(value.to_string().as_bytes())?;
            }
            0xE0..=0xEF => {
                let low = take(1)?[0];
                let len = (usize::from(first & 0x0F) << 8) | usize::from(low);
                items.add(take(len)?)?;
            }
            0xF0 => {
                let len = take(4)?;
                let len = u32::from_le_bytes([len[0], len[1], len[2], len[3]]) as usize;
                items.add(take(len)?)?;
            }
            0xF1..=0xF4 => {
                let width = match first {
                    0xF1 => 2,
                    0xF2 => 3,
                    0xF3 => 4,
                    _ => 8,
                };
                items.add(le_int(take(width)?).to_string().as_bytes())?;
            }
            _ => return Err("corrupt"),
        }
        // Each entry ends with its own length, to walk the list backwards.
        let back = match at.pos - start {
            0..=127 => 1,
            // As `lpEncodeBacklen` does, whose upper bounds are exclusive.
            128..=16_382 => 2,
            16_383..=2_097_150 => 3,
            2_097_151..=268_435_454 => 4,
            _ => 5,
        };
        at.read_exact(back).ok_or("corrupt")?;
    }
}

fn ziplist(blob: &[u8], items: &mut Items<'_, '_>) -> Result<(), Reason> {
    if blob.is_empty() {
        return Ok(());
    }
    let mut at = RdbParser {
        bytes: blob,
        pos: 10,
    };
    loop {
        let previous = at.read_u8().ok_or("corrupt")?;
        if previous == 0xFF {
            return Ok(());
        }
        if previous == 0xFE {
            at.read_exact(4).ok_or("corrupt")?;
        }
        let first = at.read_u8().ok_or("corrupt")?;
        let mut take = |len: usize| at.read_exact(len).ok_or("corrupt");
        match first {
            0x00..=0x3F => items.add(take(usize::from(first))?)?,
            0x40..=0x7F => {
                let low = take(1)?[0];
                let len = (usize::from(first & 0x3F) << 8) | usize::from(low);
                items.add(take(len)?)?;
            }
            0x80 => {
                let len = take(4)?;
                let len = u32::from_be_bytes([len[0], len[1], len[2], len[3]]) as usize;
                items.add(take(len)?)?;
            }
            0xC0 | 0xD0 | 0xE0 | 0xF0 | 0xFE => {
                let width = match first {
                    0xC0 => 2,
                    0xD0 => 4,
                    0xE0 => 8,
                    0xF0 => 3,
                    _ => 1,
                };
                items.add(le_int(take(width)?).to_string().as_bytes())?;
            }
            0xF1..=0xFD => items.add(((first & 0x0F) - 1).to_string().as_bytes())?,
            _ => return Err("corrupt"),
        }
    }
}

fn intset(blob: &[u8], items: &mut Items<'_, '_>) -> Result<(), Reason> {
    if blob.is_empty() {
        return Ok(());
    }
    let width = match blob.get(..4) {
        Some([2, 0, 0, 0]) => 2,
        Some([4, 0, 0, 0]) => 4,
        Some([8, 0, 0, 0]) => 8,
        _ => return Err("corrupt"),
    };
    let values = blob.get(8..).ok_or("corrupt")?;
    for value in values.chunks_exact(width) {
        items.add(le_int(value).to_string().as_bytes())?;
    }
    Ok(())
}

/// Printable runs (4 bytes or more) of data this reader does not decode.
fn push_printable_runs(data: &[u8], sink: &mut DumpSink<'_>) -> Result<(), Reason> {
    for run in data.split(|&b| b < 0x20 || b == 0x7F) {
        if run.len() >= 4 {
            sink.push(run)?;
            sink.end_line()?;
        }
    }
    Ok(())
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

    /// The next string. One that is too large is passed over and remembered,
    /// so that the records after it are still read.
    fn string(&mut self, sink: &mut DumpSink<'_>) -> Result<Zeroizing<Vec<u8>>, Stop> {
        match self.read_string(sink.bytes_left()) {
            Some(Ok(value)) => Ok(value),
            Some(Err(reason)) => {
                sink.omit(reason);
                Ok(Zeroizing::new(Vec::new()))
            }
            None => Err(Stop::Failed("corrupt")),
        }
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

    /// `None` for damaged data, `Some(Err)` for a string over a limit.
    fn read_string(&mut self, max_bytes: u64) -> Option<Result<Zeroizing<Vec<u8>>, Reason>> {
        match self.read_length()? {
            RdbLength::Plain(len) => {
                let slice = self.read_exact(len)?;
                if len as u64 > max_bytes {
                    return Some(Err("limit_size"));
                }
                Some(Ok(Zeroizing::new(slice.to_vec())))
            }
            RdbLength::Encoded(enc) => match enc {
                // 8-bit signed integer
                0 => {
                    let v = self.read_u8()? as i8;
                    Some(Ok(Zeroizing::new(v.to_string().into_bytes())))
                }
                // 16-bit little-endian signed integer
                1 => {
                    let b = self.read_exact(2)?;
                    let v = i16::from_le_bytes([b[0], b[1]]);
                    Some(Ok(Zeroizing::new(v.to_string().into_bytes())))
                }
                // 32-bit little-endian signed integer
                2 => {
                    let b = self.read_exact(4)?;
                    let v = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                    Some(Ok(Zeroizing::new(v.to_string().into_bytes())))
                }
                // LZF-compressed string
                3 => {
                    let compressed_len = self.read_length_plain()?;
                    let uncompressed_len = self.read_length_plain()?;
                    let compressed = self.read_exact(compressed_len)?;
                    if uncompressed_len > MAX_LZF_STRING_BYTES {
                        return Some(Err("limit_size"));
                    }
                    if uncompressed_len as u64 > max_bytes {
                        return Some(Err("limit_ratio"));
                    }
                    decompress_lzf(compressed, uncompressed_len).map(Ok)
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
    (out.len() == expected_len).then_some(out)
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

    fn texts(rdb: &[u8]) -> (String, Vec<String>) {
        let mut text = String::new();
        let mut skipped = Vec::new();
        for unit in crate::container::expand(Path::new("dump.rdb"), None, rdb) {
            match &unit {
                veripii_core::ScanUnit::Text { content, .. } => {
                    text.push_str(&String::from_utf8_lossy(content));
                }
                veripii_core::ScanUnit::Skipped { reason, .. } => skipped.push(reason.clone()),
                _ => {}
            }
        }
        (text, skipped)
    }

    fn listpack_of(entries: &[&[u8]]) -> Vec<u8> {
        let mut blob = vec![0; 6];
        for entry in entries {
            blob.extend_from_slice(entry);
            blob.push(entry.len() as u8);
        }
        blob.push(0xFF);
        blob
    }

    #[test]
    fn decodes_compact_values_after_lfu_and_lru_opcodes() {
        let blob = listpack_of(&[
            b"\x84name",
            b"\x84Anna",
            b"\x83dob",
            b"\xF3\x15\xCD\x5B\x07",
        ]);
        let mut rdb = b"REDIS0011\xfe\x00\xf9\x05\xf8\x01\x10".to_vec();
        push_rdb_str(&mut rdb, "user:1");
        rdb.push(blob.len() as u8);
        rdb.extend_from_slice(&blob);
        rdb.push(0xFF);

        let (text, skipped) = texts(&rdb);
        assert_eq!(text, "user:1: name=Anna, dob=123456789\n");
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    #[test]
    fn a_cut_or_undecoded_file_is_reported_as_skipped() {
        let mut cut = b"REDIS0011\x00".to_vec();
        push_rdb_str(&mut cut, "key");
        assert_eq!(texts(&cut).1, ["corrupt"]);

        let mut stream = b"REDIS0011\x15".to_vec();
        stream.extend_from_slice(b"\x01note from a stream\x00");
        let (text, skipped) = texts(&stream);
        assert!(text.contains("note from a stream"), "{text}");
        assert_eq!(skipped, ["unsupported"]);
    }

    #[test]
    fn a_long_collection_is_handed_over_in_chunks() {
        // One 1 MiB LZF string (a byte, then back-references), repeated in a list.
        let mut lzf = vec![0x00, b'a'];
        for _ in 0..3971 {
            lzf.extend_from_slice(&[0xE0, 0xFF, 0x00]);
        }
        let len = 1 + 3971 * 264_u32;
        let mut rdb = b"REDIS0011\x01\x01k\x14".to_vec();
        for _ in 0..20 {
            rdb.push(0xC3);
            rdb.push(0x80);
            rdb.extend_from_slice(&(lzf.len() as u32).to_be_bytes());
            rdb.push(0x80);
            rdb.extend_from_slice(&len.to_be_bytes());
            rdb.extend_from_slice(&lzf);
        }
        rdb.push(0xFF);

        let units = crate::container::expand(Path::new("dump.rdb"), None, &rdb);
        let sizes: Vec<usize> = units
            .iter()
            .filter_map(|unit| match unit {
                veripii_core::ScanUnit::Text { content, .. } => Some(content.len()),
                _ => None,
            })
            .collect();
        assert!(sizes.len() > 1, "{sizes:?}");
        assert!(
            sizes.iter().all(|&size| size < 18 * 1024 * 1024),
            "{sizes:?}"
        );
    }

    #[test]
    fn reads_past_a_huge_string_and_the_commands_after_the_end() {
        let mut rdb = b"REDIS0011\x00\x03big\xC3\x01\x80".to_vec();
        rdb.extend_from_slice(&(32 * 1024 * 1024_u32).to_be_bytes());
        rdb.extend_from_slice(b"\x00\x00\x05after\x05value\xff12345678");
        rdb.extend_from_slice(b"*3\r\n$3\r\nSET\r\n$5\r\nlater\r\n$8\r\nappended\r\n");

        let (text, skipped) = texts(&rdb);
        assert!(text.contains("after=value"), "{text}");
        assert!(text.contains("appended"), "{text}");
        assert_eq!(skipped, ["limit_size"]);
    }

    #[test]
    fn neighbouring_numbers_stay_apart() {
        let mut rdb = b"REDIS0011\x02\x01k\x02".to_vec();
        push_rdb_str(&mut rdb, "12345");
        push_rdb_str(&mut rdb, "67890");
        rdb.push(0xFF);
        assert_eq!(texts(&rdb).0, "k=12345, 67890\n");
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
