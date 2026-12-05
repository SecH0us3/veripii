//! Parquet files: every row of every row group, read with the `parquet` crate
//! (record API, no Arrow).
//!
//! Page headers are read first, so the unpacked size is known and limited
//! before the library decompresses anything.

use std::fmt::Write as _;
use std::path::Path;

use bytes::Bytes;
use parquet::file::metadata::RowGroupMetaData;
use parquet::file::reader::{FileReader, SerializedFileReader};
use parquet::record::Field;
use zeroize::{Zeroize, Zeroizing};

use super::{
    CHUNK_BYTES, MAX_RATIO, RATIO_FLOOR_BYTES, Reason, Walker, format_of, join, push_line,
};

/// Every page costs at least this much, so millions of empty pages stop early.
const PAGE_COST: u64 = 64;
/// Every row costs at least this much: a small file of millions of empty
/// rows would otherwise take far more memory to scan than it is large.
const ROW_COST: usize = 32;
/// Thrift structs nested deeper than this are not a page header.
const MAX_NESTING: usize = 32;
/// Values nested deeper than this are not written out.
const MAX_VALUE_NESTING: usize = 64;
/// Deepest schema handed to the library, which builds it recursively:
/// a deeper one could overflow the stack, which cannot be caught.
const MAX_SCHEMA_DEPTH: usize = 64;

/// Reads just enough of Thrift's compact protocol to find page sizes.
struct Thrift<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Thrift<'_> {
    fn byte(&mut self) -> Result<u8, Reason> {
        let byte = *self.bytes.get(self.at).ok_or("corrupt")?;
        self.at += 1;
        Ok(byte)
    }

    fn varint(&mut self) -> Result<u64, Reason> {
        let mut value = 0u64;
        for shift in (0..70).step_by(7) {
            let byte = self.byte()?;
            value |= u64::from(byte & 0x7f) << shift.min(63);
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err("corrupt")
    }

    fn zigzag(&mut self) -> Result<i64, Reason> {
        let n = self.varint()?;
        Ok((n >> 1) as i64 ^ -((n & 1) as i64))
    }

    fn advance(&mut self, count: u64) -> Result<(), Reason> {
        let count = usize::try_from(count).map_err(|_| "corrupt")?;
        let end = self.at.checked_add(count).ok_or("corrupt")?;
        if end > self.bytes.len() {
            return Err("corrupt");
        }
        self.at = end;
        Ok(())
    }

    /// Skips one value of a compact type. Booleans inside a struct carry
    /// their value in the type and take no bytes.
    fn skip(&mut self, kind: u8, depth: usize, in_struct: bool) -> Result<(), Reason> {
        if depth > MAX_NESTING {
            return Err("corrupt");
        }
        match kind {
            1 | 2 if in_struct => Ok(()),
            1..=3 => self.advance(1),
            4..=6 => self.varint().map(drop),
            7 => self.advance(8),
            8 => {
                let length = self.varint()?;
                self.advance(length)
            }
            9 | 10 => {
                let head = self.byte()?;
                let count = match head >> 4 {
                    15 => self.varint()?,
                    n => u64::from(n),
                };
                // Every element takes at least one byte.
                if count > (self.bytes.len() - self.at) as u64 {
                    return Err("corrupt");
                }
                for _ in 0..count {
                    self.skip(head & 0x0f, depth + 1, false)?;
                }
                Ok(())
            }
            11 => {
                let count = self.varint()?;
                if count == 0 {
                    return Ok(());
                }
                if count > (self.bytes.len() - self.at) as u64 {
                    return Err("corrupt");
                }
                let kinds = self.byte()?;
                for _ in 0..count {
                    self.skip(kinds >> 4, depth + 1, false)?;
                    self.skip(kinds & 0x0f, depth + 1, false)?;
                }
                Ok(())
            }
            12 => self.fields(depth + 1, |_, _, _| Ok(false)),
            _ => Err("corrupt"),
        }
    }

    /// Reads the fields of a struct. `field` returns whether it read the value.
    fn fields(
        &mut self,
        depth: usize,
        mut field: impl FnMut(&mut Self, i64, u8) -> Result<bool, Reason>,
    ) -> Result<(), Reason> {
        let mut id = 0i64;
        loop {
            let head = self.byte()?;
            if head == 0 {
                return Ok(());
            }
            let kind = head & 0x0f;
            id = match head >> 4 {
                0 => self.zigzag()?,
                delta => id + i64::from(delta),
            };
            if !field(self, id, kind)? {
                self.skip(kind, depth, true)?;
            }
        }
    }

    /// Unpacked and packed size of the page whose header starts here.
    fn page_header(&mut self) -> Result<(u64, u64), Reason> {
        let (mut unpacked, mut packed) = (None, None);
        self.fields(0, |t, id, kind| {
            Ok(match (id, kind) {
                (2, 5) => {
                    unpacked = Some(t.zigzag()?);
                    true
                }
                (3, 5) => {
                    packed = Some(t.zigzag()?);
                    true
                }
                _ => false,
            })
        })?;
        match (unpacked, packed) {
            (Some(u), Some(p)) if u >= 0 && p >= 0 => Ok((u as u64, p as u64)),
            _ => Err("corrupt"),
        }
    }
}

/// How deep the schema in the footer nests, read before the library sees it.
fn schema_depth(bytes: &[u8]) -> Result<usize, Reason> {
    let end = bytes.len() - 8;
    let length = u32::from_le_bytes([bytes[end], bytes[end + 1], bytes[end + 2], bytes[end + 3]]);
    let start = end
        .checked_sub(usize::try_from(length).map_err(|_| "corrupt")?)
        .ok_or("corrupt")?;
    let mut reader = Thrift {
        bytes: &bytes[start..end],
        at: 0,
    };
    let mut children: Vec<i64> = Vec::new();
    let mut deepest = 0;
    reader.fields(0, |t, id, kind| {
        // Field 2 of the file metadata: the schema, one element per node in
        // depth-first order, each with its number of children (field 5).
        if (id, kind) != (2, 9) {
            return Ok(false);
        }
        let head = t.byte()?;
        let count = match head >> 4 {
            15 => t.varint()?,
            n => u64::from(n),
        };
        if head & 0x0f != 12 || count > (t.bytes.len() - t.at) as u64 {
            return Err("corrupt");
        }
        for _ in 0..count {
            let mut own = 0i64;
            t.fields(1, |t, id, kind| {
                Ok(if (id, kind) == (5, 5) {
                    own = t.zigzag()?;
                    true
                } else {
                    false
                })
            })?;
            while children.last() == Some(&0) {
                children.pop();
            }
            if let Some(left) = children.last_mut() {
                *left -= 1;
            }
            if own > 0 {
                children.push(own);
                deepest = deepest.max(children.len());
                if deepest > MAX_SCHEMA_DEPTH {
                    return Err("unsupported");
                }
            }
        }
        Ok(true)
    })?;
    Ok(deepest)
}

/// Unpacked size of the pages of a row group, from their headers. Fails when
/// a page would unpack beyond the compression ratio or the total beyond `allowed`.
fn unpacked_size(bytes: &[u8], group: &RowGroupMetaData, allowed: u64) -> Result<u64, Reason> {
    let mut total = 0u64;
    for column in group.columns() {
        let (start, length) = column.byte_range();
        let end = start.checked_add(length).ok_or("corrupt")?;
        let chunk = usize::try_from(start)
            .ok()
            .zip(usize::try_from(end).ok())
            .and_then(|(start, end)| bytes.get(start..end))
            .ok_or("corrupt")?;
        let mut reader = Thrift {
            bytes: chunk,
            at: 0,
        };
        while reader.at < chunk.len() {
            let (unpacked, packed) = reader.page_header()?;
            if unpacked > packed.saturating_mul(MAX_RATIO).max(RATIO_FLOOR_BYTES) {
                return Err("limit_ratio");
            }
            total = total.saturating_add(unpacked.max(PAGE_COST));
            if total > allowed {
                return Err("limit_size");
            }
            reader.advance(packed)?;
        }
    }
    Ok(total)
}

impl Walker {
    pub(super) fn parquet(
        &mut self,
        path: &Path,
        bytes: &[u8],
        depth: usize,
    ) -> Result<(), Reason> {
        if bytes.len() >= 8 && bytes.ends_with(b"PARE") {
            return Err("encrypted");
        }
        if bytes.len() < 12 || !bytes.ends_with(b"PAR1") {
            return Err("corrupt");
        }
        // The library needs an owned buffer; it is wiped when done.
        let data = Bytes::from(bytes.to_vec());
        let result = self.parquet_rows(path, bytes, data.clone(), depth);
        if let Ok(mut owned) = data.try_into_mut() {
            owned[..].zeroize();
        }
        result
    }

    fn parquet_rows(
        &mut self,
        path: &Path,
        bytes: &[u8],
        data: Bytes,
        depth: usize,
    ) -> Result<(), Reason> {
        schema_depth(bytes)?;
        let reader = SerializedFileReader::new(data).map_err(|_| "corrupt")?;
        // Pages to unpack, counted apart from the text they give (as for SQLite).
        let mut unpack_left = self.bytes_left;

        let header = reader
            .metadata()
            .file_metadata()
            .schema_descr()
            .root_schema()
            .get_fields()
            .iter()
            .map(|f| f.name().replace(['\n', '\r', '\t'], " "))
            .collect::<Vec<_>>()
            .join("\t");
        let address = join(path, "rows");
        let mut text = Zeroizing::new(format!("{header}\n"));
        let mut first_line = 1u32;
        let mut line = 1u32;
        let mut binary = false;
        let mut attachments = Vec::new();

        let mut read = || -> Result<(), Reason> {
            for (index, group) in reader.metadata().row_groups().iter().enumerate() {
                // Sizes are checked before the library unpacks anything.
                unpack_left -= unpacked_size(bytes, group, unpack_left)?;
                let group = reader.get_row_group(index).map_err(|_| "corrupt")?;
                for row in group.get_row_iter(None).map_err(|_| "corrupt")? {
                    let row = row.map_err(|_| "corrupt")?;
                    let start = text.len();
                    line = line.saturating_add(1);
                    for (index, (_, value)) in row.get_column_iter().enumerate() {
                        if index > 0 {
                            text.push('\t');
                        }
                        let mut blob = |raw: &[u8], text: &mut String| {
                            if format_of(Path::new("value"), raw).is_some() {
                                let name = format!("row-{line}-column-{}", index + 1);
                                attachments.push((name, Zeroizing::new(raw.to_vec())));
                            } else if raw.contains(&0) {
                                binary = true;
                            } else {
                                push_line(
                                    text,
                                    &Zeroizing::new(String::from_utf8_lossy(raw).into_owned()),
                                );
                            }
                        };
                        write_value(&mut text, value, &mut blob, 0);
                    }
                    text.push('\n');
                    self.charge((text.len() - start).max(ROW_COST))?;
                    if text.len() >= CHUNK_BYTES {
                        let chunk = std::mem::take(&mut *text);
                        self.rows(address.clone(), chunk, Some(&header), first_line);
                        first_line = line.saturating_add(1);
                    }
                }
            }
            Ok(())
        };
        let walked = read();

        // Rows read before a damaged page are still scanned.
        if !text.is_empty() && line > 1 {
            let chunk = std::mem::take(&mut *text);
            self.rows(address.clone(), chunk, Some(&header), first_line);
        }
        if binary {
            self.skip(&address, "binary");
        }
        for (name, data) in attachments {
            if !self.take_entry(path) {
                break;
            }
            self.entry(join(&address, &name), data, depth);
        }
        walked
    }
}

/// Writes a value on one line: text as it is, nested values like
/// `{name: value, ...}` and `[a, b]`. Binary values go to `blob`.
fn write_value(
    text: &mut String,
    value: &Field,
    blob: &mut impl FnMut(&[u8], &mut String),
    depth: usize,
) {
    if depth > MAX_VALUE_NESTING {
        return;
    }
    match value {
        Field::Null => {}
        Field::Str(s) => push_line(text, s),
        Field::Bytes(b) => blob(b.data(), text),
        Field::Group(row) => {
            text.push('{');
            for (i, (name, inner)) in row.get_column_iter().enumerate() {
                if i > 0 {
                    text.push_str(", ");
                }
                push_line(text, name);
                text.push_str(": ");
                write_value(text, inner, blob, depth + 1);
            }
            text.push('}');
        }
        Field::ListInternal(list) => {
            text.push('[');
            for (i, inner) in list.elements().iter().enumerate() {
                if i > 0 {
                    text.push_str(", ");
                }
                write_value(text, inner, blob, depth + 1);
            }
            text.push(']');
        }
        Field::MapInternal(map) => {
            text.push('{');
            for (i, (key, inner)) in map.entries().iter().enumerate() {
                if i > 0 {
                    text.push_str(", ");
                }
                write_value(text, key, blob, depth + 1);
                text.push_str(": ");
                write_value(text, inner, blob, depth + 1);
            }
            text.push('}');
        }
        // Written out in full: the library would write `4.5E15`.
        Field::Float(n) => {
            let _ = write!(text, "{n}");
        }
        Field::Double(n) => {
            let _ = write!(text, "{n}");
        }
        // Other numbers, dates and times as the library writes them.
        other => {
            let _ = write!(text, "{other}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_headers_give_their_sizes() {
        // type=0 (i32), uncompressed=300, compressed=20, then a nested struct, stop.
        let header = [
            0x15, 0x00, 0x15, 0xd8, 0x04, 0x15, 0x28, 0x2c, 0x15, 0x02, 0x00, 0x00,
        ];
        let mut reader = Thrift {
            bytes: &header,
            at: 0,
        };
        assert_eq!(reader.page_header(), Ok((300, 20)));
        assert_eq!(reader.at, header.len());
    }

    #[test]
    fn deep_or_cut_headers_are_corrupt() {
        let deep = vec![0x1c; 100];
        let mut reader = Thrift {
            bytes: &deep,
            at: 0,
        };
        assert_eq!(reader.page_header(), Err("corrupt"));

        let cut = [0x15, 0x00, 0x15];
        let mut reader = Thrift { bytes: &cut, at: 0 };
        assert_eq!(reader.page_header(), Err("corrupt"));
    }
}
